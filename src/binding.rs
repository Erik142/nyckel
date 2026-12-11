//! Binding (BR-04): is the process that started askpass the ssh process the wrapper started?
//!
//! Only that process may receive the secret. The wrapper tells every descendant who it is
//! through `SSH_PASS_WRAPPER_PID` and `SSH_PASS_WRAPPER_START`; askpass believes the claim only
//! if the operating system agrees: the requester is an executable named `ssh`, the wrapper is
//! reached through at most 64 parent steps without another `ssh` on the way, and the wrapper's
//! start time still matches (so a reused PID is not the wrapper). Anything unreadable means
//! "not bound" (BR-04 f).

use std::ffi::{OsStr, OsString};

use crate::procinfo::{self, Pid, StartTime, Unreadable};

/// Longest parent chain from the requester up to the wrapper (BR-04 c).
const MAX_PARENT_STEPS: usize = 64;
/// Executable file name of the bound process (BR-04 a).
const SSH_NAME: &str = "ssh";

/// The bound ssh process: the requester that may receive one release.
#[derive(Debug)]
pub struct Requester {
    pub pid: Pid,
    pub start: StartTime,
    /// Handle that keeps the identity of the process: the abort action signals through it
    /// where the kernel offers one (Linux 5.3 or later; DN-05).
    #[cfg(target_os = "linux")]
    pub pidfd: Option<std::os::fd::OwnedFd>,
}

impl Requester {
    /// The pidfd as a plain descriptor number, for the signal handler (which cannot own it).
    pub fn raw_pidfd(&self) -> Option<std::os::fd::RawFd> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            self.pidfd.as_ref().map(AsRawFd::as_raw_fd)
        }
        #[cfg(not(target_os = "linux"))]
        None
    }
}

#[cfg(test)]
impl Requester {
    /// A requester without an OS handle, for tests of code that only reads PID and start time.
    pub fn without_handle(pid: Pid, start: StartTime) -> Self {
        Self {
            pid,
            start,
            #[cfg(target_os = "linux")]
            pidfd: None,
        }
    }
}

/// What the wrapper claims about itself (FR-12, FR-13), parsed once at the boundary.
#[derive(Debug, PartialEq, Eq)]
struct Claim {
    pid: Pid,
    start: String,
}

impl Claim {
    /// `None` when either variable is missing, not a decimal PID, or not text.
    fn parse(pid: Option<&OsStr>, start: Option<&OsStr>) -> Option<Self> {
        let pid = pid?.to_str()?;
        let digits = !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit());
        let pid = pid.parse::<Pid>().ok().filter(|p| digits && *p > 0)?;
        let start = start?.to_str()?.to_owned();
        Some(Self { pid, start })
    }
}

/// The operating system's process table, as far as BR-04 reads it.
trait Processes {
    fn executable_name(&self, pid: Pid) -> Result<OsString, Unreadable>;
    fn parent_pid(&self, pid: Pid) -> Result<Pid, Unreadable>;
    fn start_time(&self, pid: Pid) -> Result<StartTime, Unreadable>;
}

struct Os;

impl Processes for Os {
    fn executable_name(&self, pid: Pid) -> Result<OsString, Unreadable> {
        procinfo::executable_name(pid)
    }
    fn parent_pid(&self, pid: Pid) -> Result<Pid, Unreadable> {
        procinfo::parent_pid(pid)
    }
    fn start_time(&self, pid: Pid) -> Result<StartTime, Unreadable> {
        procinfo::start_time(pid)
    }
}

/// Binds the process that started this askpass run (its parent) to the wrapper named in the
/// environment. `None`: not bound, the prompt is delegated.
pub fn bind() -> Option<Requester> {
    let claim = Claim::parse(
        std::env::var_os("SSH_PASS_WRAPPER_PID").as_deref(),
        std::env::var_os("SSH_PASS_WRAPPER_START").as_deref(),
    )?;
    // SAFETY: getppid cannot fail and takes no arguments.
    let requester = unsafe { libc::getppid() };
    let start = bound_start_time(&Os, requester, &claim)?;
    capture(requester, start)
}

/// Applies BR-04 a to f; returns the requester's start time when it is bound.
fn bound_start_time(procs: &impl Processes, requester: Pid, claim: &Claim) -> Option<StartTime> {
    if !is_ssh(&procs.executable_name(requester).ok()?) {
        return None;
    }
    if requester != claim.pid && !reaches_wrapper_without_ssh(procs, requester, claim.pid)? {
        return None;
    }
    if procs.start_time(claim.pid).ok()?.as_str() != claim.start {
        return None;
    }
    procs.start_time(requester).ok()
}

fn is_ssh(name: &OsStr) -> bool {
    name == SSH_NAME
}

/// Follows parent PIDs from `requester` to `wrapper` (BR-04 c, e). `Some(true)`: reached within
/// the step limit and no process on the way, the wrapper included, is named `ssh`.
/// `None`: process information was unreadable.
fn reaches_wrapper_without_ssh(
    procs: &impl Processes,
    requester: Pid,
    wrapper: Pid,
) -> Option<bool> {
    let mut current = requester;
    for _ in 0..MAX_PARENT_STEPS {
        current = procs.parent_pid(current).ok()?;
        if is_ssh(&procs.executable_name(current).ok()?) {
            return Some(false);
        }
        if current == wrapper {
            return Some(true);
        }
    }
    Some(false)
}

/// Completes the requester: re-reads the start time after the process handle exists, so the
/// handle and the recorded start time cannot belong to different processes.
#[cfg(target_os = "linux")]
fn capture(pid: Pid, start: StartTime) -> Option<Requester> {
    let pidfd = open_pidfd(pid);
    let unchanged = procinfo::start_time(pid).ok().as_ref() == Some(&start);
    unchanged.then_some(Requester { pid, start, pidfd })
}

#[cfg(not(target_os = "linux"))]
fn capture(pid: Pid, start: StartTime) -> Option<Requester> {
    Some(Requester { pid, start })
}

/// `pidfd_open(2)`; `None` on kernels before 5.3, where the abort action falls back to the
/// identity check by start time.
#[cfg(target_os = "linux")]
fn open_pidfd(pid: Pid) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::{FromRawFd, OwnedFd};
    // SAFETY: pidfd_open takes a PID and flags (0) and returns a new descriptor or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    let fd = libc::c_int::try_from(fd).ok().filter(|fd| *fd >= 0)?;
    // SAFETY: the kernel just returned `fd` and nothing else owns it.
    Some(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(test)]
mod tests;
