//! Abort action (BR-13): ends the connection of the bound ssh process so that it cannot try
//! another password.
//!
//! Order: report on stderr, close stdout, then stop the ssh process: SIGTERM, poll for up to
//! 2000 ms, SIGKILL if it is still there, exit 1. The process is identified again before every
//! signal, by parent PID and start time, or on Linux through the pidfd opened at binding, so a
//! signal never reaches a process that took over the PID (DN-05). macOS has no PID-stable
//! handle: the window between check and signal stays open there (A-16, accepted). Linux kernels
//! before 5.3 have no pidfd either: there the signal goes through `kill(pid)` after the
//! start-time check, with the same residual window as on macOS.

use std::ffi::OsStr;
use std::io::{self, Write};
use std::os::fd::RawFd;
use std::time::Duration;

use crate::binding::Requester;
use crate::display::display_one_line;
use crate::process_guard;
use crate::procinfo::{self, Pid};

/// Exit status of askpass after an abort (BR-13 g).
const ABORT_STATUS: i32 = 1;
/// Poll interval and limit of BR-13 e: 40 polls of 50 ms are 2000 ms.
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const POLLS: u32 = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signal {
    Term,
    Kill,
}

impl Signal {
    fn number(self) -> libc::c_int {
        match self {
            Self::Term => libc::SIGTERM,
            Self::Kill => libc::SIGKILL,
        }
    }
}

/// What the abort needs from the operating system. The one seam of this module: tests replace
/// it, so no test signals a real process or waits for a real clock (A8).
trait Os {
    fn pid(&self) -> Pid;
    /// BR-13 b: closes stdout without writing to it.
    fn close_stdout(&self);
    /// BR-13 c: the process is still the ssh process that was bound.
    fn requester_matches(&self) -> bool;
    fn signal_requester(&self, signal: Signal) -> io::Result<()>;
    fn pause(&self, duration: Duration);
}

/// The bound ssh process, seen through the real operating system.
struct Live<'a>(&'a Requester);

impl Os for Live<'_> {
    fn pid(&self) -> Pid {
        self.0.pid
    }

    fn close_stdout(&self) {
        close_fd(libc::STDOUT_FILENO);
    }

    fn requester_matches(&self) -> bool {
        // SAFETY: getppid cannot fail and takes no arguments.
        let parent = unsafe { libc::getppid() };
        parent == self.0.pid && same_process(self.0)
    }

    fn signal_requester(&self, signal: Signal) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(pidfd) = &self.0.pidfd {
            return pidfd_send_signal(pidfd, signal);
        }
        // SAFETY: kill takes a PID and a signal number; no memory is involved.
        match unsafe { libc::kill(self.0.pid, signal.number()) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    fn pause(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

/// The process with this PID is still the one whose start time was recorded.
fn start_time_matches(requester: &Requester) -> bool {
    procinfo::start_time(requester.pid).is_ok_and(|start| start == requester.start)
}

#[cfg(target_os = "linux")]
fn same_process(requester: &Requester) -> bool {
    match requester.pidfd.as_ref().map(has_terminated) {
        Some(Ok(terminated)) => !terminated,
        // No pidfd (kernel before 5.3) or no answer from it: the start time decides.
        _ => start_time_matches(requester),
    }
}

#[cfg(not(target_os = "linux"))]
fn same_process(requester: &Requester) -> bool {
    start_time_matches(requester)
}

/// A pidfd becomes readable when its process terminates (a zombie counts as terminated).
#[cfg(target_os = "linux")]
fn has_terminated(pidfd: &std::os::fd::OwnedFd) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    let mut poll = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `poll` is one valid pollfd and the timeout 0 makes the call return at once.
    match unsafe { libc::poll(&raw mut poll, 1, 0) } {
        -1 => Err(io::Error::last_os_error()),
        ready => Ok(ready > 0),
    }
}

/// Signals through the handle, so the signal reaches the process the handle was opened for
/// and no other (DN-05).
#[cfg(target_os = "linux")]
fn pidfd_send_signal(pidfd: &std::os::fd::OwnedFd, signal: Signal) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: arguments are the descriptor, a signal number, no siginfo (null) and flags 0.
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            signal.number(),
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Reports `reason`, closes stdout, stops the ssh process and ends askpass with status 1. `entry`
/// is `None` while a pick run has no chosen entry (BR-77).
pub fn abort_connection(requester: &Requester, entry: Option<&OsStr>, reason: &str) -> ! {
    // A signal during the abort must not end askpass before ssh has been signalled.
    process_guard::block_handled_signals();
    let status = run_abort(&Live(requester), entry, reason, &mut io::stderr());
    std::process::exit(status)
}

/// BR-13 a to f; returns the exit status of g. A closed stderr must not change it.
fn run_abort(os: &impl Os, entry: Option<&OsStr>, reason: &str, err: &mut impl Write) -> i32 {
    let entry = entry.map(|entry| format!(" (entry '{}')", display_one_line(entry)));
    let entry = entry.unwrap_or_default();
    let _ = writeln!(err, "nyckel: {reason}{entry}; aborting connection");
    os.close_stdout();
    stop_requester(os, err);
    ABORT_STATUS
}

/// BR-13 b: no write, so ssh reads end of file, never an answer. An error is ignored: there is
/// nothing to do about it and the abort goes on.
fn close_fd(fd: RawFd) {
    // SAFETY: close takes a descriptor number; a closed or invalid one only yields EBADF.
    unsafe { libc::close(fd) };
}

/// BR-13 c to f. Nothing here is fatal: every outcome ends in the caller's exit 1.
fn stop_requester(os: &impl Os, err: &mut impl Write) {
    let pid = os.pid();
    if !os.requester_matches() {
        report_gone(err, pid);
        return;
    }
    match os.signal_requester(Signal::Term) {
        Ok(()) => {}
        // The process ended between the check and the signal.
        Err(e) if e.raw_os_error() == Some(libc::ESRCH) => return report_gone(err, pid),
        Err(e) => return report_failure(err, pid, &e),
    }
    if wait_for_exit(os) {
        return;
    }
    // Checked again: the process may have ended in the instant after the last poll.
    if os.requester_matches() {
        kill(os, pid, err);
    }
}

/// BR-13 f. An ESRCH means the process is gone already, which is the goal of the action.
fn kill(os: &impl Os, pid: Pid, err: &mut impl Write) {
    if let Err(e) = os.signal_requester(Signal::Kill) {
        if e.raw_os_error() != Some(libc::ESRCH) {
            report_failure(err, pid, &e);
        }
    }
}

/// BR-13 e: `true` as soon as the identity check fails.
fn wait_for_exit(os: &impl Os) -> bool {
    for _ in 0..POLLS {
        os.pause(POLL_INTERVAL);
        if !os.requester_matches() {
            return true;
        }
    }
    false
}

fn report_gone(err: &mut impl Write, pid: Pid) {
    let _ = writeln!(
        err,
        "nyckel: ssh process {pid} already gone; no signal sent"
    );
}

fn report_failure(err: &mut impl Write, pid: Pid, error: &io::Error) {
    let _ = writeln!(err, "nyckel: could not stop ssh process {pid}: {error}");
}

#[cfg(test)]
mod tests;
