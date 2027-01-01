use std::io::Read;
use std::os::fd::AsRawFd;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use super::*;

mod defer;
mod order;

/// A forked child that has not ended by then is killed, with the processes it forked.
const CHILD_DEADLINE: Duration = Duration::from_secs(30);

/// What a forked child did: wait status and what it wrote to stderr.
struct ChildResult {
    status: libc::c_int,
    stderr: Vec<u8>,
}

/// Runs `child` in a forked process with stderr redirected to a pipe. The child must
/// only use async-signal-safe calls (no allocation) and ends by signal or `_exit`.
fn in_child(child: impl FnOnce()) -> ChildResult {
    // Close-on-exec: a program that another test starts must not keep the write end open.
    let (reader, writer) = io::pipe().expect("pipe");
    // SAFETY: the child runs only the closure, which restricts itself to async-signal-safe
    // calls, and then `_exit`s.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        // SAFETY: valid descriptors from `pipe`. An own session has an own group, which lets the
        // watchdog end the child together with the processes it forks.
        unsafe {
            libc::setsid();
            libc::dup2(writer.as_raw_fd(), libc::STDERR_FILENO);
            libc::close(reader.as_raw_fd());
        }
        // The copy of the registry may name another test's terminal; the handler must not
        // touch it.
        ECHO_FD.store(-1, Ordering::SeqCst);
        child();
        // SAFETY: leaves the forked copy of the test harness without running its exit code.
        unsafe { libc::_exit(99) };
    }
    drop(writer);
    collect(pid, reader)
}

/// Reads the stderr of child `pid` and reaps it. A watchdog thread kills the child's group when
/// that takes longer than `CHILD_DEADLINE`; a signal to the child alone would not do, as the
/// handler under test blocks the other signals.
fn collect(pid: libc::pid_t, mut reader: io::PipeReader) -> ChildResult {
    let (done, waiting) = mpsc::channel::<()>();
    let watchdog = thread::spawn(move || {
        let late = waiting.recv_timeout(CHILD_DEADLINE) == Err(RecvTimeoutError::Timeout);
        if late {
            // SAFETY: a negative PID names the child's process group; no memory is involved.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
        late
    });
    let mut stderr = Vec::new();
    reader.read_to_end(&mut stderr).expect("read child stderr");
    let mut status = 0;
    // SAFETY: `status` is a valid out-pointer and `pid` is our child.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    drop(done);
    assert!(!watchdog.join().unwrap(), "the forked child did not end");
    ChildResult { status, stderr }
}

fn exited_with(result: &ChildResult) -> Option<libc::c_int> {
    libc::WIFEXITED(result.status).then(|| libc::WEXITSTATUS(result.status))
}

/// A page shared with forked children, so the parent can see what the handler did.
struct SharedPage(*mut u8);

impl SharedPage {
    fn new() -> Self {
        // SAFETY: anonymous shared mapping; no file or address is involved.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                LINE_CAPACITY,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANON,
                -1,
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED);
        Self(ptr.cast())
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: the mapping is LINE_CAPACITY bytes long and lives as long as `self`.
        unsafe { std::slice::from_raw_parts(self.0, LINE_CAPACITY) }
    }
}

impl Drop for SharedPage {
    fn drop(&mut self) {
        // SAFETY: unmaps the region mapped in `new`.
        unsafe { libc::munmap(self.0.cast(), LINE_CAPACITY) };
    }
}

/// Registers the shared page like a `ProtectedLine`, as the handler sees it.
fn register_page(page: &SharedPage) {
    REGION_PTR[0].store(page.0, Ordering::SeqCst);
    REGION_LEN[0].store(LINE_CAPACITY, Ordering::SeqCst);
}

fn fill_page(page: &SharedPage) {
    // SAFETY: the page is LINE_CAPACITY writable bytes.
    unsafe { page.0.write_bytes(0xA5, LINE_CAPACITY) };
}

/// A test runner started in the background may have SIGINT or SIGHUP ignored; the child must
/// not depend on that.
fn reset_to_default() {
    for signal in SIGNALS {
        // SAFETY: SIG_DFL is valid for these signals.
        unsafe { libc::signal(signal, libc::SIG_DFL) };
    }
}

fn deliver(signal: libc::c_int, sigint_status: u8) -> (ChildResult, SharedPage) {
    let page = SharedPage::new();
    fill_page(&page);
    let result = in_child(|| {
        register_page(&page);
        reset_to_default();
        let _guard = SignalGuard::install(sigint_status).ok();
        // SAFETY: raising a signal that the guard handles.
        unsafe { libc::raise(signal) };
    });
    (result, page)
}

#[test]
fn signals_zero_the_registered_buffer_and_exit_with_128_plus_signal() {
    for (signal, status, notice) in [
        (libc::SIGHUP, 129, "nyckel: terminated by SIGHUP\n"),
        (libc::SIGINT, 130, "nyckel: interrupted by SIGINT\n"),
        (libc::SIGTERM, 143, "nyckel: terminated by SIGTERM\n"),
        (libc::SIGQUIT, 131, "nyckel: terminated by SIGQUIT\n"),
    ] {
        let (result, page) = deliver(signal, SIGINT_STATUS);

        assert_eq!(exited_with(&result), Some(status), "signal {signal}");
        assert_eq!(String::from_utf8_lossy(&result.stderr), notice);
        assert!(page.bytes().iter().all(|&b| b == 0), "signal {signal}");
    }
}

#[test]
fn sigint_uses_the_configured_status_and_other_signals_do_not() {
    let (sigint, _page) = deliver(libc::SIGINT, 1);
    let (sigterm, _page2) = deliver(libc::SIGTERM, 1);

    assert_eq!(exited_with(&sigint), Some(1));
    assert_eq!(exited_with(&sigterm), Some(143));
}

/// Gives this process, a forked child, `terminal` as its controlling terminal, with its group in
/// the foreground. Async-signal-safe.
fn take_terminal(terminal: libc::c_int) {
    // SAFETY: TIOCSCTTY takes an integer; `_exit` is async-signal-safe.
    unsafe {
        if libc::ioctl(terminal, libc::TIOCSCTTY as _, 0) != 0 {
            libc::_exit(6);
        }
    }
}

#[test]
fn signal_restores_a_changed_echo_state() {
    let (mut master, mut slave) = (0, 0);
    // SAFETY: valid out-pointers; null name, termios and winsize are allowed.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0);
    let result = in_child(|| {
        take_terminal(slave);
        // SAFETY: all-zero is a valid termios; slave is an open terminal.
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        unsafe { libc::tcgetattr(slave, &mut termios) };
        let original = termios.c_lflag;
        termios.c_lflag &= !libc::ECHO;
        unsafe { libc::tcsetattr(slave, libc::TCSANOW, &termios) };
        // Echo must be on before and off now, or "restored" below would prove nothing.
        unsafe { libc::tcgetattr(slave, &mut termios) };
        if original & libc::ECHO == 0 || termios.c_lflag & libc::ECHO != 0 {
            // SAFETY: `_exit` is async-signal-safe.
            unsafe { libc::_exit(5) };
        }
        let _watch = watch_echo(slave, original);
        reset_to_default();
        let _guard = SignalGuard::install(SIGINT_STATUS).ok();
        unsafe { libc::raise(libc::SIGTERM) };
    });

    // SAFETY: all-zero is a valid termios; `master` is an open terminal.
    let mut termios: libc::termios = unsafe { std::mem::zeroed() };
    unsafe { libc::tcgetattr(master, &mut termios) };
    // SAFETY: both descriptors came from openpty and are closed once.
    unsafe {
        libc::close(master);
        libc::close(slave);
    }
    assert_eq!(exited_with(&result), Some(143));
    assert_ne!(termios.c_lflag & libc::ECHO, 0, "echo was not restored");
}

// BR-80: the release has a watch of its own inside that of the pick run
#[test]
fn the_end_of_an_inner_watch_leaves_the_outer_one() {
    let result = in_child(|| {
        let watched = || (watched_requester(), REQUESTER_PIDFD.load(Ordering::SeqCst));
        let outer = watch_requester(7, Some(3));
        let inner = watch_requester(7, None);
        let during = watched();
        drop(inner);
        let after_inner = watched();
        drop(outer);
        let all = [during, after_inner, watched()];
        let expected = [(7, -1), (7, 3), (0, -1)];
        // SAFETY: `_exit` is async-signal-safe.
        unsafe { libc::_exit(if all == expected { 0 } else { 3 }) };
    });

    assert_eq!(exited_with(&result), Some(0));
}

#[test]
fn handler_zeroing_reaches_a_protected_line_and_drop_unregisters_it() {
    // Built before the fork; the child works on its private copy of the registry, so
    // other tests that register lines at the same time cannot disturb the check.
    let mut line = ProtectedLine::new().expect("slot");
    line.spare()[..3].copy_from_slice(b"abc");
    line.advance(3);
    assert_eq!(line.as_bytes(), b"abc");

    let result = in_child(|| {
        zero_registered_regions();
        let zeroed = line.as_bytes() == [0u8; 3];
        let slot = line.slot;
        drop(line);
        let unregistered = REGION_PTR[slot].load(Ordering::SeqCst).is_null()
            && REGION_LEN[slot].load(Ordering::SeqCst) == 0;
        // SAFETY: `_exit` is async-signal-safe.
        unsafe { libc::_exit(if zeroed && unregistered { 0 } else { 3 }) };
    });

    assert_eq!(exited_with(&result), Some(0));
}

#[test]
fn core_limit_helper_sets_the_soft_limit_to_zero() {
    let result = in_child(|| {
        let lowered = limit_core_dump().is_ok() && core_soft_limit() == 0;
        // SAFETY: `_exit` is async-signal-safe.
        unsafe { libc::_exit(if lowered { 0 } else { 3 }) };
    });

    assert_eq!(exited_with(&result), Some(0));
}

fn core_soft_limit() -> libc::rlim_t {
    let mut limit = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 0,
    };
    // SAFETY: valid out-pointer.
    unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) };
    limit.rlim_cur
}

/// The handler address of `signal`, or `SIG_DFL`/`SIG_IGN`.
fn disposition(signal: libc::c_int) -> libc::sighandler_t {
    // SAFETY: all-zero is a valid `sigaction`; a null new action only queries.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    unsafe { libc::sigaction(signal, std::ptr::null(), &mut action) };
    action.sa_sigaction
}

fn set_disposition(signal: libc::c_int, handler: libc::sighandler_t) {
    // SAFETY: the handler is SIG_DFL, SIG_IGN or a function with the handler signature.
    unsafe { libc::signal(signal, handler) };
}

extern "C" fn other_handler(_: libc::c_int) {}

#[test]
fn drop_restores_the_previous_handler_not_the_default() {
    let other = other_handler as extern "C" fn(libc::c_int) as libc::sighandler_t;
    let result = in_child(|| {
        reset_to_default();
        set_disposition(libc::SIGHUP, other);
        let guard = SignalGuard::install(SIGINT_STATUS).expect("install");
        let installed = disposition(libc::SIGHUP) != other;
        drop(guard);
        let restored =
            disposition(libc::SIGHUP) == other && disposition(libc::SIGINT) == libc::SIG_DFL;
        // SAFETY: `_exit` is async-signal-safe.
        unsafe { libc::_exit(if installed && restored { 0 } else { 3 }) };
    });

    assert_eq!(exited_with(&result), Some(0));
}

#[test]
fn an_inherited_ignore_is_kept_and_survives_the_guard() {
    let result = in_child(|| {
        reset_to_default();
        set_disposition(libc::SIGHUP, libc::SIG_IGN);
        let guard = SignalGuard::install(SIGINT_STATUS).expect("install");
        let kept = disposition(libc::SIGHUP) == libc::SIG_IGN;
        // SAFETY: raising an ignored signal does nothing.
        unsafe { libc::raise(libc::SIGHUP) };
        drop(guard);
        let after = disposition(libc::SIGHUP) == libc::SIG_IGN;
        // SAFETY: `_exit` is async-signal-safe.
        unsafe { libc::_exit(if kept && after { 0 } else { 3 }) };
    });

    assert_eq!(exited_with(&result), Some(0));
}

#[cfg(target_os = "linux")]
#[test]
fn core_limit_helper_makes_the_process_non_dumpable_on_linux() {
    let result = in_child(|| {
        let ok = limit_core_dump().is_ok();
        // SAFETY: as above.
        let after = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        // SAFETY: `_exit` is async-signal-safe.
        unsafe { libc::_exit(if ok && after == 0 { 0 } else { 3 }) };
    });

    assert_eq!(exited_with(&result), Some(0));
}

/// Forks a process that sends SIGHUP to its parent as fast as it can; returns its PID once the
/// first signal is sent, or `None` when the start failed. Uses async-signal-safe calls only.
fn flood_parent_with_sighup() -> Option<libc::pid_t> {
    let mut pipe = [0; 2];
    let mut byte = 0u8;
    // SAFETY: `pipe` and `byte` are valid for the calls; the rest takes only integers.
    unsafe {
        let parent = libc::getpid();
        if libc::pipe(pipe.as_mut_ptr()) != 0 {
            return None;
        }
        let pid = libc::fork();
        if pid == 0 {
            libc::kill(parent, libc::SIGHUP);
            libc::write(pipe[1], (&raw const byte).cast(), 1);
            while libc::getppid() == parent {
                libc::kill(parent, libc::SIGHUP);
            }
            libc::_exit(0);
        }
        libc::close(pipe[1]);
        let started = libc::read(pipe[0], (&raw mut byte).cast(), 1) == 1;
        libc::close(pipe[0]);
        (pid > 0 && started).then_some(pid)
    }
}

// The guard must not handle an ignored signal even for a moment: under `nohup` a SIGHUP that
// arrives during `install` would end nyckel.
#[test]
fn a_signal_that_is_ignored_on_entry_cannot_end_the_process_during_the_installation() {
    const ROUNDS: usize = 20_000;

    let result = in_child(|| {
        set_disposition(libc::SIGHUP, libc::SIG_IGN);
        let Some(sender) = flood_parent_with_sighup() else {
            return;
        };
        for _ in 0..ROUNDS {
            drop(SignalGuard::install(SIGINT_STATUS));
        }
        // SAFETY: `sender` is the child of this process; `_exit` is async-signal-safe.
        unsafe {
            libc::kill(sender, libc::SIGKILL);
            libc::waitpid(sender, std::ptr::null_mut(), 0);
            libc::_exit(0);
        }
    });

    assert_eq!(String::from_utf8_lossy(&result.stderr), "");
    assert_eq!(exited_with(&result), Some(0));
}
