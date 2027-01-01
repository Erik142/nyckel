//! Process-level protection for secrets: core-dump limit (FR-48) and the signal guard
//! (FR-70 to FR-72). On SIGINT, SIGTERM, SIGHUP or SIGQUIT the guard zeroes every live `ProtectedLine`,
//! restores a changed terminal echo state, writes one `nyckel: ` stderr line and exits with
//! 128 plus the signal number, without writing to stdout.
//!
//! The handler may only call async-signal-safe functions, so everything it needs lives in
//! lock-free statics: a small table of registered buffers, the terminal to restore, and the
//! exit status for SIGINT. The statics are process-wide because signal handlers are.

use std::io;
use std::sync::atomic::{AtomicI32, AtomicPtr, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use zeroize::Zeroize;

mod defer;
mod op_child;
mod reap;
mod terminal;
pub use defer::{defer_signals, signal_waits};
#[cfg(test)]
pub(crate) use op_child::CHILD_PID_TEST_LOCK;
pub use op_child::{end_watched_child, spawn_watched, spawn_watched_on_terminal};
pub use reap::{POLL_STEP, REAP_WAIT};
pub use terminal::{TerminalWatch, restore_terminal, watch_terminal};

/// Longest answer ssh accepts from askpass (C-07) plus the LF that ends it.
pub const LINE_CAPACITY: usize = 1024;
/// Registered buffers that can be live at once. Production needs two (the answers of
/// `add`/`set`, FR-35); the rest is headroom for unit tests that run in parallel.
const SLOTS: usize = 64;
/// The flags of a terminal that `tty` switches off while it reads or discards what is typed.
const INPUT_FLAGS: libc::tcflag_t = libc::ECHO | libc::ICANON;
/// Exit status for SIGINT when a caller does not choose another one (E-29, E-38).
pub const SIGINT_STATUS: u8 = 130;

const SIGNALS: [libc::c_int; 4] = [libc::SIGHUP, libc::SIGINT, libc::SIGTERM, libc::SIGQUIT];

static REGION_PTR: [AtomicPtr<u8>; SLOTS] = [const { AtomicPtr::new(std::ptr::null_mut()) }; SLOTS];
static REGION_LEN: [AtomicUsize; SLOTS] = [const { AtomicUsize::new(0) }; SLOTS];
/// Terminal whose `INPUT_FLAGS` the handler restores; -1 when none.
static ECHO_FD: AtomicI32 = AtomicI32::new(-1);
/// The terminal's `c_lflag` from before they were switched off.
static ECHO_ORIGINAL: AtomicU64 = AtomicU64::new(0);
/// PID of the bound requester while a signal has to end it too (`RequesterWatch`); 0 when none.
static REQUESTER_PID: AtomicI32 = AtomicI32::new(0);
/// Its pidfd where the kernel has one; -1 when none.
static REQUESTER_PIDFD: AtomicI32 = AtomicI32::new(-1);
static SIGINT_EXIT: AtomicU8 = AtomicU8::new(SIGINT_STATUS);
/// The thread that installed the handlers (`pthread_t`); 0 before that.
static OWNER_THREAD: AtomicUsize = AtomicUsize::new(0);

/// The diagnostic text when `SignalGuard::install` fails (E-43, E-45, E-46).
pub fn install_failure(error: &io::Error) -> String {
    format!("cannot install the signal handlers: {error}")
}

/// Sets the soft core-dump size limit to 0 so a crash cannot write a secret to disk (FR-48).
/// On Linux the process also becomes non-dumpable, so a same-user process cannot read its
/// memory through ptrace or `/proc/<pid>/mem`.
pub fn limit_core_dump() -> io::Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid out-pointer for the call.
    if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    limit.rlim_cur = 0;
    // SAFETY: `limit` is a valid in-pointer; lowering the soft limit is always permitted.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    make_non_dumpable()
}

#[cfg(target_os = "linux")]
fn make_non_dumpable() -> io::Result<()> {
    // SAFETY: PR_SET_DUMPABLE takes one integer argument; the unused ones are zero.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
#[allow(
    clippy::unnecessary_wraps,
    reason = "same signature as the Linux version"
)]
fn make_non_dumpable() -> io::Result<()> {
    Ok(())
}

/// A zeroizing answer buffer of fixed size whose storage the signal handler zeroes (FR-70).
/// The storage never moves (it is heap allocated once), so the handler can reach it.
pub struct ProtectedLine {
    bytes: Box<[u8; LINE_CAPACITY]>,
    len: usize,
    slot: usize,
}

impl ProtectedLine {
    /// Allocates and registers the buffer.
    ///
    /// # Errors
    /// When `SLOTS` lines are already live. No flow of nyckel needs more than two (the two
    /// answers of `add`/`set`), so this only happens under heavy parallel tests.
    pub fn new() -> io::Result<Self> {
        let mut bytes = Box::new([0u8; LINE_CAPACITY]);
        let ptr = bytes.as_mut_ptr();
        let slot = REGION_PTR
            .iter()
            .position(|p| {
                p.compare_exchange(
                    std::ptr::null_mut(),
                    ptr,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_ok()
            })
            .ok_or_else(|| io::Error::other("too many protected buffers are live"))?;
        REGION_LEN[slot].store(LINE_CAPACITY, Ordering::SeqCst);
        // Best effort: keep the secret out of swap. Failure (for example a low RLIMIT_MEMLOCK)
        // is silent and not fatal. There is no munlock on drop: the lock covers whole pages,
        // which another live line may share, and the process is short-lived.
        // SAFETY: `ptr` points to `LINE_CAPACITY` bytes of live heap storage owned by `bytes`.
        unsafe { libc::mlock(ptr.cast_const().cast(), LINE_CAPACITY) };
        Ok(Self {
            bytes,
            len: 0,
            slot,
        })
    }

    /// Bytes still free.
    pub fn remaining(&self) -> usize {
        LINE_CAPACITY - self.len
    }

    /// The unused tail, for reading into. Call `advance` with the number of bytes written.
    pub fn spare(&mut self) -> &mut [u8] {
        &mut self.bytes[self.len..]
    }

    pub fn advance(&mut self, count: usize) {
        assert!(count <= self.remaining(), "advance beyond the buffer");
        self.len += count;
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Appends the LF that ends an askpass answer and returns the whole answer, ready for one
    /// `write` (FR-66). A line of at most 1023 bytes always has room for it.
    pub fn finish_with_lf(&mut self) -> &[u8] {
        self.spare()[0] = b'\n';
        self.advance(1);
        self.as_bytes()
    }
}

impl Drop for ProtectedLine {
    fn drop(&mut self) {
        // Unregister first so the handler never touches storage that is about to be freed.
        REGION_LEN[self.slot].store(0, Ordering::SeqCst);
        REGION_PTR[self.slot].store(std::ptr::null_mut(), Ordering::SeqCst);
        self.bytes.zeroize();
    }
}

/// Makes the handler restore the `INPUT_FLAGS` of terminal `fd` (FR-71, FR-304). Dropping the
/// watch ends it.
pub struct EchoWatch {
    fd: libc::c_int,
}

/// `original_lflag` is the terminal's `c_lflag` from before a flag was switched off.
pub fn watch_echo(fd: libc::c_int, original_lflag: libc::tcflag_t) -> EchoWatch {
    #[allow(
        clippy::useless_conversion,
        reason = "tcflag_t is u32 on Linux and u64 on macOS; the atomic is u64 on both"
    )]
    ECHO_ORIGINAL.store(u64::from(original_lflag), Ordering::SeqCst);
    ECHO_FD.store(fd, Ordering::SeqCst);
    EchoWatch { fd }
}

impl Drop for EchoWatch {
    fn drop(&mut self) {
        let _ = ECHO_FD.compare_exchange(self.fd, -1, Ordering::SeqCst, Ordering::SeqCst);
    }
}

/// Makes the handler end the bound requester `pid` with SIGTERM before askpass exits, for as
/// long as the watch lives: during a release, and in a pick run from before the handlers are
/// installed until nyckel exits or goes on to the normal prompt (BR-80). ssh waits for askpass,
/// and when askpass dies of a signal without an answer, ssh sends an empty password (C-07) and so
/// breaks the one-attempt rule (A-04). Residual risk: this is SIGTERM only, with no SIGKILL
/// escalation as in the abort action (BR-13 f); an ssh process that ignores SIGTERM goes on
/// with the empty answer.
///
/// A watch can live inside another one: dropping it puts back what was watched before.
pub struct RequesterWatch {
    previous_pid: libc::pid_t,
    previous_pidfd: libc::c_int,
}

pub fn watch_requester(pid: libc::pid_t, pidfd: Option<libc::c_int>) -> RequesterWatch {
    RequesterWatch {
        previous_pidfd: REQUESTER_PIDFD.swap(pidfd.unwrap_or(-1), Ordering::SeqCst),
        previous_pid: REQUESTER_PID.swap(pid, Ordering::SeqCst),
    }
}

impl Drop for RequesterWatch {
    fn drop(&mut self) {
        REQUESTER_PID.store(self.previous_pid, Ordering::SeqCst);
        REQUESTER_PIDFD.store(self.previous_pidfd, Ordering::SeqCst);
    }
}

/// The PID of the process that the handler ends; 0 for none.
#[cfg(test)]
pub(crate) fn watched_requester() -> libc::pid_t {
    REQUESTER_PID.load(Ordering::SeqCst)
}

/// Blocks the four handled signals in the calling thread. The abort action (BR-13) runs with
/// them blocked: a signal must not end askpass before SIGTERM or SIGKILL has reached ssh,
/// or ssh would send an empty password (C-07). The abort bounds itself (about 2 s) and ends
/// in exit 1, so nothing stays blocked.
pub fn block_handled_signals() {
    // SAFETY: an all-zero sigset_t is valid input for sigemptyset, which initialises it; the
    // pointers are valid for the calls.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for signal in SIGNALS {
            libc::sigaddset(&mut set, signal);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
}

/// Async-signal-safe: `getppid`, `kill` and `pidfd_send_signal` are plain system calls. Only
/// while `getppid()` is still the requester: when it died, askpass was handed to another
/// parent and the PID may belong to someone else.
/// True when a SIGTERM was sent.
fn terminate_requester() -> bool {
    let pid = REQUESTER_PID.load(Ordering::SeqCst);
    // SAFETY: getppid cannot fail and takes no arguments.
    if pid <= 0 || unsafe { libc::getppid() } != pid {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let pidfd = REQUESTER_PIDFD.load(Ordering::SeqCst);
        if pidfd >= 0 {
            // SAFETY: descriptor, signal number, no siginfo (null), flags 0.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd,
                    libc::SIGTERM,
                    std::ptr::null::<libc::siginfo_t>(),
                    0u32,
                );
            }
            return true;
        }
    }
    // SAFETY: kill takes a PID and a signal number; no memory is involved.
    unsafe { libc::kill(pid, libc::SIGTERM) };
    true
}

/// Installed signal handlers for SIGINT, SIGTERM, SIGHUP and SIGQUIT; dropping puts back what
/// was there before.
pub struct SignalGuard {
    /// The disposition each signal had before `install`, `None` where nothing was changed.
    previous: [Option<libc::sigaction>; SIGNALS.len()],
}

impl SignalGuard {
    /// Installs the handlers. `sigint_status` is the exit status after SIGINT; SIGHUP, SIGTERM
    /// and SIGQUIT always give 129, 143 and 131. Askpass uses `SIGINT_STATUS` while it holds a
    /// secret and 1 while it reads a delegated answer (E-23).
    ///
    /// A signal that the parent set to ignore (`nohup`, a background job) stays ignored: it
    /// cannot end the process, so no secret is exposed by it, and overriding the choice of the
    /// caller would turn a deliberately ignored signal into a kill.
    pub fn install(sigint_status: u8) -> io::Result<Self> {
        SIGINT_EXIT.store(sigint_status, Ordering::SeqCst);
        // SAFETY: pthread_self cannot fail and takes no arguments.
        OWNER_THREAD.store(unsafe { libc::pthread_self() } as usize, Ordering::SeqCst);
        // On an early error the guard is dropped and restores what was already replaced.
        let mut guard = Self {
            previous: [None; SIGNALS.len()],
        };
        for (slot, signal) in SIGNALS.into_iter().enumerate() {
            guard.previous[slot] = replace_handler(signal)?;
        }
        Ok(guard)
    }
}

/// Changes the exit status after SIGINT while a guard is installed.
pub fn set_sigint_status(status: u8) {
    SIGINT_EXIT.store(status, Ordering::SeqCst);
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        let changed = SIGNALS.into_iter().zip(&self.previous);
        for (signal, action) in
            changed.filter_map(|(signal, prev)| prev.as_ref().map(|a| (signal, a)))
        {
            // Restoring a disposition that was valid before cannot fail.
            // SAFETY: `action` came from a successful `sigaction` call for this signal.
            unsafe { libc::sigaction(signal, action, std::ptr::null_mut()) };
        }
    }
}

/// Installs `on_signal` for `signal` and returns the old action, or `None` when the signal was
/// ignored and is left that way. The old action is read first, so the handler is never in place
/// for an ignored signal, not even for a moment. Nothing else in nyckel changes these
/// dispositions, so the action cannot change between the two calls.
fn replace_handler(signal: libc::c_int) -> io::Result<Option<libc::sigaction>> {
    let old = current_action(signal)?;
    if old.sa_sigaction == libc::SIG_IGN {
        return Ok(None);
    }
    // SAFETY: an all-zero `sigaction` is valid; the fields used are set below.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: `sa_mask` is a valid sigset_t to initialise. Block all signals inside the handler.
    unsafe { libc::sigfillset(&mut action.sa_mask) };
    // SAFETY: `action` is a valid in-pointer; the old action is not asked for again.
    if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(old))
}

/// What happens on `signal` now.
fn current_action(signal: libc::c_int) -> io::Result<libc::sigaction> {
    // SAFETY: all-zero is a valid `sigaction` to receive the action.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: a null new action only queries; `action` is a valid out-pointer.
    if unsafe { libc::sigaction(signal, std::ptr::null(), &mut action) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(action)
}

extern "C" fn on_signal(signal: libc::c_int) {
    if passed_to_owner(signal) {
        return;
    }
    // The secret goes first, so an `op` that does not die cannot hold it up (FR-246, A-79).
    // Nothing refills the buffer: the reading thread is the one running this handler.
    zero_registered_regions();
    record(Step::Zeroed);
    // Then the watched child (`op read`, `fzf` or `tmux`) ends and is reaped, so none outlives us
    // and ssh never meets it (FR-234, DN-17), and the terminal is put back (FR-312); only then does
    // R get its SIGTERM.
    if op_child::kill_and_wait() {
        record(Step::OpEnded);
    }
    if restore_echo() {
        record(Step::TerminalRestored);
    }
    if terminate_requester() {
        record(Step::RequesterSignalled);
    }
    write_notice(signal);
    // SAFETY: `_exit` is async-signal-safe and does not run destructors or flush buffers.
    unsafe { libc::_exit(exit_status(signal)) }
}

/// The system gives a signal to any thread that does not block it, such as one of the D-Bus client
/// or one that reads the output of a child. The handler has to stop the thread that works, and to
/// wait while that thread blocks the signal, so any other thread passes the signal on.
/// Async-signal-safe: `pthread_self` and `pthread_kill`. True when the signal was passed on.
fn passed_to_owner(signal: libc::c_int) -> bool {
    let owner = OWNER_THREAD.load(Ordering::SeqCst) as libc::pthread_t;
    // SAFETY: the main thread installs the handlers and lives as long as the process, so `owner`
    // is a live thread.
    unsafe { owner != libc::pthread_self() && libc::pthread_kill(owner, signal) == 0 }
}

/// A step of the handler that a test can observe (SC-206, SC-212).
#[derive(Clone, Copy)]
#[repr(u8)]
enum Step {
    Zeroed = 1,
    OpEnded = 2,
    TerminalRestored = 3,
    RequesterSignalled = 4,
}

/// Release builds record nothing.
#[cfg(not(test))]
fn record(_step: Step) {}

/// Test builds only: where the handler logs its steps, a page shared with the test (byte 0
/// counts the entries that follow); null when no test asked for a log.
#[cfg(test)]
static STEP_LOG: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
/// Entries the log page has room for.
#[cfg(test)]
const STEP_LOG_ENTRIES: usize = 15;

/// Async-signal-safe: an atomic load and volatile stores.
#[cfg(test)]
fn record(step: Step) {
    let log = STEP_LOG.load(Ordering::SeqCst);
    if log.is_null() {
        return;
    }
    // SAFETY: a test that sets `STEP_LOG` points it at a live page of at least
    // `STEP_LOG_ENTRIES + 1` bytes.
    unsafe {
        let count = usize::from(log.read_volatile());
        if count < STEP_LOG_ENTRIES {
            log.add(1 + count).write_volatile(step as u8);
            log.write_volatile(count as u8 + 1);
        }
    }
}

fn exit_status(signal: libc::c_int) -> libc::c_int {
    if signal == libc::SIGINT {
        libc::c_int::from(SIGINT_EXIT.load(Ordering::SeqCst))
    } else {
        128 + signal
    }
}

/// Async-signal-safe: atomics and volatile stores only.
fn zero_registered_regions() {
    for slot in 0..SLOTS {
        let len = REGION_LEN[slot].load(Ordering::SeqCst);
        let ptr = REGION_PTR[slot].load(Ordering::SeqCst);
        if ptr.is_null() {
            continue;
        }
        for offset in 0..len {
            // SAFETY: a registered region is the live storage of a `ProtectedLine` of at least
            // `len` bytes; `Drop` unregisters it before the storage is freed.
            unsafe { ptr.add(offset).write_volatile(0) };
        }
    }
    std::sync::atomic::fence(Ordering::SeqCst);
}

/// Async-signal-safe: `tcgetpgrp`, `getpgrp`, `tcgetattr` and `tcsetattr` are plain system calls.
/// True when the flags were set.
fn restore_echo() -> bool {
    let fd = ECHO_FD.load(Ordering::SeqCst);
    if fd < 0 {
        return false;
    }
    // Not when the shell has the terminal back, after Ctrl-Z: it has made its own settings then.
    // SAFETY: both calls take and return integers only.
    if unsafe { libc::tcgetpgrp(fd) != libc::getpgrp() } {
        return false;
    }
    // SAFETY: all-zero is a valid `termios`; `tcgetattr` fills it in.
    let mut termios: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `termios` is a valid out-pointer.
    if unsafe { libc::tcgetattr(fd, &mut termios) } != 0 {
        return false;
    }
    let original = ECHO_ORIGINAL.load(Ordering::SeqCst) as libc::tcflag_t;
    termios.c_lflag = (termios.c_lflag & !INPUT_FLAGS) | (original & INPUT_FLAGS);
    // SAFETY: `termios` is a valid in-pointer.
    unsafe { libc::tcsetattr(fd, libc::TCSANOW, &termios) == 0 }
}

/// Async-signal-safe: one `write` of a static text to stderr; a failed write is ignored.
fn write_notice(signal: libc::c_int) {
    let text: &[u8] = match signal {
        libc::SIGHUP => b"nyckel: terminated by SIGHUP\n",
        libc::SIGINT => b"nyckel: interrupted by SIGINT\n",
        libc::SIGQUIT => b"nyckel: terminated by SIGQUIT\n",
        _ => b"nyckel: terminated by SIGTERM\n",
    };
    // SAFETY: `text` is valid for `text.len()` bytes.
    unsafe { libc::write(libc::STDERR_FILENO, text.as_ptr().cast(), text.len()) };
}

#[cfg(test)]
mod tests;
