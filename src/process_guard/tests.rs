use std::fs::File;
use std::io::Read;
use std::os::fd::FromRawFd;

use super::*;

/// What a forked child did: wait status and what it wrote to stderr.
struct ChildResult {
    status: libc::c_int,
    stderr: Vec<u8>,
}

/// Runs `child` in a forked process with stderr redirected to a pipe. The child must
/// only use async-signal-safe calls (no allocation) and ends by signal or `_exit`.
fn in_child(child: impl FnOnce()) -> ChildResult {
    let mut fds = [0; 2];
    // SAFETY: `fds` is a valid array of two descriptors.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: the child runs only the closure, which restricts itself to async-signal-safe
    // calls, and then `_exit`s.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        // SAFETY: valid descriptors from `pipe`.
        unsafe {
            libc::dup2(fds[1], libc::STDERR_FILENO);
            libc::close(fds[0]);
        }
        // The copy of the registry may name another test's terminal; the handler must not
        // touch it.
        ECHO_FD.store(-1, Ordering::SeqCst);
        child();
        // SAFETY: leaves the forked copy of the test harness without running its exit code.
        unsafe { libc::_exit(99) };
    }
    // SAFETY: valid descriptor from `pipe`, owned here.
    unsafe { libc::close(fds[1]) };
    // SAFETY: `fds[0]` is an open descriptor that nothing else owns.
    let mut reader = unsafe { File::from_raw_fd(fds[0]) };
    let mut stderr = Vec::new();
    reader.read_to_end(&mut stderr).expect("read child stderr");
    let mut status = 0;
    // SAFETY: `status` is a valid out-pointer and `pid` is our child.
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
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
        (libc::SIGHUP, 129, "ssh-pass: terminated by SIGHUP\n"),
        (libc::SIGINT, 130, "ssh-pass: interrupted by SIGINT\n"),
        (libc::SIGTERM, 143, "ssh-pass: terminated by SIGTERM\n"),
        (libc::SIGQUIT, 131, "ssh-pass: terminated by SIGQUIT\n"),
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
        // SAFETY: all-zero is a valid termios; slave is an open terminal.
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        unsafe { libc::tcgetattr(slave, &mut termios) };
        let original = termios.c_lflag;
        termios.c_lflag &= !libc::ECHO;
        unsafe { libc::tcsetattr(slave, libc::TCSANOW, &termios) };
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

/// Offsets in the page that a handler-order test shares with its forked processes.
mod order_page {
    /// The handler's step log (`STEP_LOG`): a count, then one byte per step.
    pub const LOG: usize = 0;
    /// `i32`: PID of the `op` stand-in, 0 when there is none.
    pub const OP_PID: usize = 16;
    /// How many SIGTERMs R has received.
    pub const R_SIGTERMS: usize = 20;
    /// 1 when the `op` stand-in still existed as R received SIGTERM.
    pub const R_SAW_OP: usize = 21;
    /// `i32`: wait status of the askpass stand-in, as R reaped it.
    pub const ASKPASS_STATUS: usize = 24;
}

/// R's view of the shared page; set in R after the fork, so parallel tests cannot clash.
static R_PAGE: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

/// R's SIGTERM handler: counts the SIGTERMs and notes whether the `op` stand-in still existed
/// (`kill(pid, 0)` succeeds on a zombie, so "gone" means reaped).
extern "C" fn requester_on_sigterm(_: libc::c_int) {
    let page = R_PAGE.load(Ordering::SeqCst);
    // SAFETY: `page` is the live shared page; the offsets are inside it and aligned for i32.
    unsafe {
        let op = page.add(order_page::OP_PID).cast::<i32>().read_volatile();
        let saw_op = op > 0 && libc::kill(op, 0) == 0;
        page.add(order_page::R_SAW_OP)
            .write_volatile(u8::from(saw_op));
        let count = page.add(order_page::R_SIGTERMS);
        count.write_volatile(count.read_volatile().saturating_add(1));
    }
}

/// Forks an `op` stand-in that only waits, notes its PID in `shared` and publishes it as the
/// `op read` child.
fn start_op_stand_in(shared: &SharedPage) -> op_child::ChildWatch {
    // SAFETY: the child only calls `alarm` and `pause`, both async-signal-safe.
    let op = unsafe { libc::fork() };
    if op == 0 {
        wait_until_killed();
    }
    if op < 0 {
        // SAFETY: no panic in a forked child; `_exit` is async-signal-safe. R sees status 4.
        unsafe { libc::_exit(4) };
    }
    // SAFETY: the offset is inside the shared page and aligned for i32.
    unsafe {
        shared
            .0
            .add(order_page::OP_PID)
            .cast::<i32>()
            .write_volatile(op);
    }
    op_child::watch_pid(op)
}

/// The `op` stand-in's life: wait for SIGKILL; a stray one ends by SIGALRM after 30 s.
fn wait_until_killed() -> ! {
    // SAFETY: `alarm` takes a number of seconds.
    unsafe { libc::alarm(30) };
    loop {
        // SAFETY: `pause` takes no arguments.
        unsafe { libc::pause() };
    }
}

/// The askpass stand-in, a child of R: registers the secret page, logs the handler's steps
/// into `shared`, watches R and, `with_op`, publishes a forked `op` stand-in that only waits.
/// Then it raises SIGTERM; the handler ends the process.
fn askpass_in_release_state(secret: &SharedPage, shared: &SharedPage, with_op: bool) -> ! {
    register_page(secret);
    STEP_LOG.store(shared.0.wrapping_add(order_page::LOG), Ordering::SeqCst);
    // Replaces R's SIGTERM handler, which this process inherited.
    let _guard = SignalGuard::install(SIGINT_STATUS).ok();
    // SAFETY: getppid takes no arguments and cannot fail.
    let _requester = watch_requester(unsafe { libc::getppid() }, None);
    let _op = with_op.then(|| start_op_stand_in(shared));
    // SAFETY: raising a signal that the guard handles.
    unsafe { libc::raise(libc::SIGTERM) };
    // SAFETY: not reached when the handler ran; `_exit` is async-signal-safe.
    unsafe { libc::_exit(99) }
}

/// The R stand-in: catches SIGTERM (`requester_on_sigterm`), forks the askpass stand-in, reaps
/// it and stores its wait status in `shared`. Exit 0; 2 when the fork failed, 3 when `waitpid`
/// failed with anything but EINTR.
fn requester_stand_in(secret: &SharedPage, shared: &SharedPage, with_op: bool) -> ! {
    R_PAGE.store(shared.0, Ordering::SeqCst);
    reset_to_default();
    // SAFETY: an all-zero sigaction is valid; the handler only uses async-signal-safe calls.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = requester_on_sigterm as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: valid pointers for the call.
    unsafe { libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()) };
    // SAFETY: the child runs only async-signal-safe calls and ends in `_exit`.
    let askpass = unsafe { libc::fork() };
    if askpass == 0 {
        askpass_in_release_state(secret, shared, with_op);
    }
    let status = if askpass < 0 { None } else { reap(askpass) };
    let Some(status) = status else {
        // SAFETY: `_exit` is async-signal-safe.
        unsafe { libc::_exit(if askpass < 0 { 2 } else { 3 }) }
    };
    // SAFETY: the offset is inside the shared page and aligned for i32.
    unsafe {
        shared
            .0
            .add(order_page::ASKPASS_STATUS)
            .cast::<i32>()
            .write_volatile(status);
        libc::_exit(0)
    }
}

/// The wait status of child `pid`; retries on EINTR (R's own SIGTERM), `None` on any other
/// error. `last_os_error` reads errno without allocating.
fn reap(pid: libc::pid_t) -> Option<libc::c_int> {
    let mut status = 0;
    // SAFETY: `status` is a valid out-pointer.
    while unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
        if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return None;
        }
    }
    Some(status)
}

/// What a handler-order run left: R's result, the secret page and the shared page.
fn signal_in_release_state(with_op: bool) -> (ChildResult, SharedPage, SharedPage) {
    // While held, no other test has a PID published that the forked copies would inherit.
    let _one = CHILD_PID_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let secret = SharedPage::new();
    fill_page(&secret);
    let shared = SharedPage::new();
    let result = in_child(|| requester_stand_in(&secret, &shared, with_op));
    (result, secret, shared)
}

fn steps_logged(shared: &SharedPage) -> Vec<u8> {
    let log = &shared.bytes()[order_page::LOG..];
    log[1..=usize::from(log[0])].to_vec()
}

fn shared_i32(shared: &SharedPage, offset: usize) -> i32 {
    let bytes = &shared.bytes()[offset..offset + 4];
    i32::from_ne_bytes(bytes.try_into().expect("four bytes"))
}

// SC-206: FR-246, FR-234, E-79
#[test]
fn the_handler_zeroes_the_buffer_before_it_ends_the_op_child() {
    let (result, secret, shared) = signal_in_release_state(true);

    assert_eq!(exited_with(&result), Some(0), "R");
    let askpass = shared_i32(&shared, order_page::ASKPASS_STATUS);
    assert!(libc::WIFEXITED(askpass) && libc::WEXITSTATUS(askpass) == 143);
    assert_eq!(
        steps_logged(&shared),
        [
            Step::Zeroed as u8,
            Step::OpEnded as u8,
            Step::RequesterSignalled as u8
        ]
    );
    assert!(secret.bytes().iter().all(|&b| b == 0));
    assert_eq!(shared.bytes()[order_page::R_SIGTERMS], 1);
    assert_eq!(
        shared.bytes()[order_page::R_SAW_OP],
        0,
        "op was there at SIGTERM"
    );
    let op = shared_i32(&shared, order_page::OP_PID);
    assert!(op > 0);
    // SAFETY: signal 0 only checks that the PID exists.
    assert_ne!(unsafe { libc::kill(op, 0) }, 0, "op stand-in still exists");
    assert_eq!(
        String::from_utf8_lossy(&result.stderr),
        "ssh-pass: terminated by SIGTERM\n"
    );
}

// SC-212: FR-246 for a native entry (no `op` child)
#[test]
fn the_handler_zeroes_the_buffer_before_it_signals_the_requester() {
    let (result, secret, shared) = signal_in_release_state(false);

    assert_eq!(exited_with(&result), Some(0), "R");
    let askpass = shared_i32(&shared, order_page::ASKPASS_STATUS);
    assert!(libc::WIFEXITED(askpass) && libc::WEXITSTATUS(askpass) == 143);
    assert_eq!(
        steps_logged(&shared),
        [Step::Zeroed as u8, Step::RequesterSignalled as u8]
    );
    assert!(secret.bytes().iter().all(|&b| b == 0));
    assert_eq!(shared.bytes()[order_page::R_SIGTERMS], 1);
}
