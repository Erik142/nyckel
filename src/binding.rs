//! Binding (BR-04): is the process that started askpass the ssh process the wrapper started?
//!
//! Only that process may receive the secret. The wrapper tells every descendant who it is
//! through `NYCKEL_WRAPPER_PID` and `NYCKEL_WRAPPER_START`; askpass believes the claim only
//! if the operating system agrees: the requester is an executable named `ssh`, the wrapper is
//! reached through at most 64 parent steps without another `ssh` on the way, and the wrapper's
//! start time still matches (so a reused PID is not the wrapper). Anything unreadable means
//! "not bound" (BR-04 f). Only in a pick run may another `ssh` be on the way (BR-71).

use std::ffi::{OsStr, OsString};
use std::fmt;

use crate::procinfo::{self, Pid, StartLookup, StartTime, Unreadable};

/// Longest parent chain from the requester up to the wrapper (BR-04 c).
const MAX_PARENT_STEPS: usize = 64;
/// Executable file name of the bound process (BR-04 a).
const SSH_NAME: &str = "ssh";

/// The bound ssh process: the requester that may receive one release.
#[derive(Debug)]
pub struct Requester {
    pub pid: Pid,
    pub start: StartTime,
    /// The wrapper's PID (W of BR-04). A host check is due when it differs from `pid`
    /// (BR-32 a).
    pub wrapper: Pid,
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
            wrapper: pid,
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

    fn of_environment() -> Option<Self> {
        Self::parse(
            std::env::var_os("NYCKEL_WRAPPER_PID").as_deref(),
            std::env::var_os("NYCKEL_WRAPPER_START").as_deref(),
        )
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

/// The conditions a. to f. of BR-04 that decide before the host check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Condition {
    A,
    B,
    C,
    D,
    E,
    F,
}

impl fmt::Display for Condition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::A => "a",
            Self::B => "b",
            Self::C => "c",
            Self::D => "d",
            Self::E => "e",
            Self::F => "f",
        })
    }
}

/// The requester failed a condition of BR-04: the prompt is delegated. Only the debug line of
/// BR-35 b item 2 uses the details.
#[derive(Debug)]
pub struct Unbound {
    pub pid: Pid,
    condition: Condition,
}

impl fmt::Display for Unbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "requester {}: not bound: BR-04 {}",
            self.pid, self.condition
        )
    }
}

/// Binds the process that started this askpass run (its parent) to the wrapper named in the
/// environment (BR-04 a to f; the host check of g is `askpass::hostcheck`).
pub fn bind() -> Result<Requester, Unbound> {
    bind_by(bound_start_time)
}

/// `bind` without BR-04 e, for a pick run only (BR-71): an `ssh` that another `ssh` started for a
/// jump host is bound too, because the operator sees its host and decides.
pub fn bind_in_pick_run() -> Result<Requester, Unbound> {
    bind_by(start_time_at_any_level)
}

/// `start_time` checks the requester against the claim and returns its start time.
fn bind_by(
    start_time: fn(&Os, Pid, &Claim) -> Result<StartTime, Condition>,
) -> Result<Requester, Unbound> {
    // SAFETY: getppid cannot fail and takes no arguments.
    let requester = unsafe { libc::getppid() };
    let unbound = |condition| Unbound {
        pid: requester,
        condition,
    };
    let claim = Claim::of_environment().ok_or(unbound(Condition::B))?;
    let start = start_time(&Os, requester, &claim).map_err(unbound)?;
    capture(requester, claim.pid, start).ok_or(unbound(Condition::F))
}

/// BR-50: the wrapper that this process is a command of, if any. Such a mapping-mode run passes
/// through, so it releases nothing; that is why an unreadable process counts as "is one".
pub fn outer_wrapper() -> Option<Pid> {
    let claim = Claim::of_environment()?;
    // SAFETY: getpid cannot fail and takes no arguments.
    let own = unsafe { libc::getpid() };
    let found = procinfo::start_lookup(claim.pid);
    is_command_of(&Os, own, &claim, &found).then_some(claim.pid)
}

/// BR-50 b and c: the claimed wrapper may still be that process, and no `ssh` is known to be on
/// the way to it. A `nyckel` that an `ssh` started (`ProxyCommand`) keeps its own entry.
fn is_command_of(procs: &impl Processes, own: Pid, claim: &Claim, wrapper: &StartLookup) -> bool {
    let may_be_wrapper = match wrapper {
        StartLookup::Found(start) => start.as_str() == claim.start,
        StartLookup::Gone => false,
        StartLookup::Unknown => true,
    };
    may_be_wrapper && (own == claim.pid || walk_to_wrapper(procs, own, claim.pid) != Ok(true))
}

/// Applies BR-04 a, c, d, e and f in letter order (b is the claim itself); returns the
/// requester's start time when it is bound.
fn bound_start_time(
    procs: &impl Processes,
    requester: Pid,
    claim: &Claim,
) -> Result<StartTime, Condition> {
    if is_below_another_ssh(procs, requester, claim)? {
        return Err(Condition::E);
    }
    procs.start_time(requester).map_err(|_| Condition::F)
}

/// `bound_start_time` without condition e.
fn start_time_at_any_level(
    procs: &impl Processes,
    requester: Pid,
    claim: &Claim,
) -> Result<StartTime, Condition> {
    is_below_another_ssh(procs, requester, claim)?;
    procs.start_time(requester).map_err(|_| Condition::F)
}

/// Applies BR-04 a, c, d and f; what is left is whether an `ssh` is on the way from the requester
/// to the wrapper, which condition e forbids.
fn is_below_another_ssh(
    procs: &impl Processes,
    requester: Pid,
    claim: &Claim,
) -> Result<bool, Condition> {
    let name = procs.executable_name(requester).map_err(|_| Condition::F)?;
    if !is_ssh(&name) {
        return Err(Condition::A);
    }
    let ssh_on_the_way = if requester == claim.pid {
        false
    } else {
        walk_to_wrapper(procs, requester, claim.pid)?
    };
    let wrapper_start = procs.start_time(claim.pid).map_err(|_| Condition::F)?;
    if wrapper_start.as_str() != claim.start {
        return Err(Condition::D);
    }
    Ok(ssh_on_the_way)
}

fn is_ssh(name: &OsStr) -> bool {
    name == SSH_NAME
}

/// Follows parent PIDs from `requester` to `wrapper` (BR-04 c). `Ok(ssh_seen)`: reached within
/// the step limit; `ssh_seen` tells whether a process on the way, the wrapper included, is named
/// `ssh` (BR-04 e). `Err(C)`: not reached; `Err(F)`: process information was unreadable.
fn walk_to_wrapper(
    procs: &impl Processes,
    requester: Pid,
    wrapper: Pid,
) -> Result<bool, Condition> {
    let mut current = requester;
    let mut ssh_seen = false;
    for _ in 0..MAX_PARENT_STEPS {
        current = procs.parent_pid(current).map_err(|_| Condition::F)?;
        let name = procs.executable_name(current).map_err(|_| Condition::F)?;
        ssh_seen |= is_ssh(&name);
        if current == wrapper {
            return Ok(ssh_seen);
        }
    }
    Err(Condition::C)
}

/// Completes the requester: re-reads the start time after the process handle exists, so the
/// handle and the recorded start time cannot belong to different processes.
#[cfg(target_os = "linux")]
fn capture(pid: Pid, wrapper: Pid, start: StartTime) -> Option<Requester> {
    let pidfd = open_pidfd(pid);
    let unchanged = procinfo::start_time(pid).ok().as_ref() == Some(&start);
    unchanged.then_some(Requester {
        pid,
        start,
        wrapper,
        pidfd,
    })
}

#[cfg(not(target_os = "linux"))]
fn capture(pid: Pid, wrapper: Pid, start: StartTime) -> Option<Requester> {
    Some(Requester {
        pid,
        start,
        wrapper,
    })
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
