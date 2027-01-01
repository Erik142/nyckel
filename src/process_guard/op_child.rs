//! The child that must not outlive nyckel: `op read` in the release state (FR-234, DN-17), `fzf` in
//! the picker of a pick run (FR-312), `tmux` and `fzf` in `fill` (FR-289). Its PID is published to
//! the signal handler, which ends the child after zeroing the buffers and before it signals R
//! (FR-246). There is never more than one such child at a time.
//! The `op --version` child is not published; it is left to end by itself (A-77).

use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use super::{POLL_STEP, REAP_WAIT, SIGNALS, restore_terminal};

/// The shared reap limits (`reap.rs`) in the units of the handler's system calls.
const REAP_WAIT_MS: i64 = REAP_WAIT.as_millis() as i64;
const POLL_STEP_NS: libc::c_long = POLL_STEP.subsec_nanos() as libc::c_long;
/// How long a child that uses the terminal may take after SIGTERM to put it back.
const TERMINAL_WAIT_MS: i64 = 500;
/// PID of the running watched child; 0 when none.
static CHILD_PID: AtomicI32 = AtomicI32::new(0);
/// The child has changed the terminal and puts it back on SIGTERM.
static CHILD_USES_TERMINAL: AtomicBool = AtomicBool::new(false);
/// Every test that starts a watched child holds this, here and in `backend::onepassword`: they
/// all share `CHILD_PID`.
#[cfg(test)]
pub(crate) static CHILD_PID_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Keeps the child's PID published. Dropping it withdraws the PID.
pub struct ChildWatch(libc::pid_t);

impl Drop for ChildWatch {
    fn drop(&mut self) {
        let _ = CHILD_PID.compare_exchange(self.0, 0, Ordering::SeqCst, Ordering::SeqCst);
    }
}

/// Test builds only: publishes `pid`, a child that the test started itself (in a forked
/// process, where `Command` must not be used).
#[cfg(test)]
pub(super) fn watch_pid(pid: libc::pid_t) -> ChildWatch {
    CHILD_PID.store(pid, Ordering::SeqCst);
    ChildWatch(pid)
}

/// Starts `command` and publishes the child's PID. The handled signals are blocked from before
/// the start until the PID is published, so a signal in between waits and then finds the child.
/// The child gets the caller's signal mask back before `exec`: std would pass on the blocked one.
pub fn spawn_watched(command: &mut Command) -> io::Result<(Child, ChildWatch)> {
    CHILD_USES_TERMINAL.store(false, Ordering::SeqCst);
    spawn_then(command, || {})
}

/// `spawn_watched` for a full-screen program: the handler asks it to end with SIGTERM first, so
/// that it restores the terminal (E-107).
pub fn spawn_watched_on_terminal(command: &mut Command) -> io::Result<(Child, ChildWatch)> {
    CHILD_USES_TERMINAL.store(true, Ordering::SeqCst);
    spawn_then(command, || {})
}

/// `spawn_watched`, running `after_spawn` between the start and the publication of the PID.
/// Production passes nothing; a test raises a handled signal there.
fn spawn_then(
    command: &mut Command,
    after_spawn: impl FnOnce(),
) -> io::Result<(Child, ChildWatch)> {
    let previous = block_handled_signals();
    // SAFETY: the closure calls `pthread_sigmask` only, which is async-signal-safe.
    unsafe {
        command.pre_exec(move || {
            libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut());
            Ok(())
        });
    }
    let spawned = command.spawn().inspect(|_| after_spawn()).map(|child| {
        // A PID always fits `pid_t`.
        let watch = ChildWatch(child.id() as libc::pid_t);
        CHILD_PID.store(watch.0, Ordering::SeqCst);
        (child, watch)
    });
    // SAFETY: `previous` was filled in by `pthread_sigmask`; a signal that arrived meanwhile is
    // delivered here, when the handler can see the PID.
    unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut()) };
    spawned
}

/// Blocks the handled signals in this thread and returns the mask from before.
pub(super) fn block_handled_signals() -> libc::sigset_t {
    // SAFETY: an all-zero sigset_t is valid input for sigemptyset; the pointers are valid.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for signal in SIGNALS {
            libc::sigaddset(&mut set, signal);
        }
        let mut previous: libc::sigset_t = std::mem::zeroed();
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut previous);
        previous
    }
}

/// How a watched child ended.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Exited,
    /// By a signal, or unknown because the main flow has reaped the child.
    Otherwise,
}

/// Async-signal-safe: `waitpid`, `kill`, `clock_gettime` and `nanosleep` are system calls.
/// SIGKILL goes to the child process only, never its group (A-78). The wait is at most 2000 ms;
/// a child that has not ended by then is left (BR-46 e). A terminal that the child has not put
/// back is repaired. True when a signal was sent.
pub(super) fn kill_and_wait() -> bool {
    let pid = CHILD_PID.load(Ordering::SeqCst);
    if pid <= 0 {
        return false;
    }
    let uses_terminal = CHILD_USES_TERMINAL.load(Ordering::SeqCst);
    // `waitpid` first: the PID of a child that was reaped may belong to someone else now. The
    // handler interrupts the main flow, so nothing reaps between this check and the kill.
    let mut end = reap(pid);
    let was_running = end.is_none();
    if was_running && uses_terminal {
        end = end_after(pid, libc::SIGTERM, TERMINAL_WAIT_MS);
    }
    if end.is_none() {
        end = end_after(pid, libc::SIGKILL, REAP_WAIT_MS);
    }
    if uses_terminal && end != Some(End::Exited) {
        restore_terminal();
    }
    was_running
}

/// Ends the watched child outside the signal handler, in the same way.
pub fn end_watched_child() {
    kill_and_wait();
}

/// Sends `signal` to the running child `pid` and reaps it; `None` when it takes longer than
/// `wait_ms` to end.
fn end_after(pid: libc::pid_t, signal: libc::c_int, wait_ms: i64) -> Option<End> {
    // SAFETY: kill takes a PID and a signal number; no memory is involved.
    unsafe { libc::kill(pid, signal) };
    let start = monotonic_ms();
    loop {
        let end = reap(pid);
        if end.is_some() || monotonic_ms() - start >= wait_ms {
            return end;
        }
        let step = libc::timespec {
            tv_sec: 0,
            tv_nsec: POLL_STEP_NS,
        };
        // SAFETY: `step` is a valid timespec; the remainder pointer may be null.
        unsafe { libc::nanosleep(&step, std::ptr::null_mut()) };
    }
}

/// `None` while `pid` is a child that runs. `waitpid` with `WNOHANG` reaps the child once it has
/// ended, which is the "wait" of FR-234.
fn reap(pid: libc::pid_t) -> Option<End> {
    let mut status = 0;
    // SAFETY: `status` is a valid out-pointer; `pid` is a child of this process or gone.
    match unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } {
        0 => None,
        ended if ended == pid && libc::WIFEXITED(status) => Some(End::Exited),
        _ => Some(End::Otherwise),
    }
}

fn monotonic_ms() -> i64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid out-pointer; CLOCK_MONOTONIC exists on every supported target.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    #[allow(
        clippy::useless_conversion,
        reason = "time_t and c_long are i64 on Linux and macOS, narrower on some targets"
    )]
    let ms = i64::from(now.tv_sec) * 1000 + i64::from(now.tv_nsec) / 1_000_000;
    ms
}

#[cfg(test)]
mod tests;
