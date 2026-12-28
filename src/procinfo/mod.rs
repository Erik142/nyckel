//! Process identity primitives: start time (BR-15), executable path and parent PID (BR-16)
//! and boot ID (BR-18). One implementation per platform behind the same functions; a failed
//! or unparsable query is `Unreadable`, never a guessed value.

pub mod args;
// Linux parsing is pure, so it also compiles for unit tests on other hosts.
#[cfg(any(target_os = "linux", test))]
mod linux;
#[cfg(target_os = "macos")]
mod macos;

use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

#[cfg(target_os = "linux")]
use linux as os;
#[cfg(target_os = "macos")]
use macos as os;

/// Process identifier as the operating system reports it.
pub type Pid = libc::pid_t;

/// The operating-system query failed (process gone, permission denied, non-dumpable process)
/// or returned a value that cannot be parsed (BR-16).
#[derive(Debug, PartialEq, Eq)]
pub struct Unreadable;

/// Start time in its fixed textual form (DN-01). Two start times are equal if and only if the
/// text is byte-identical (BR-15).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartTime(String);

/// Identifier of the current boot (DN-03).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootId(String);

impl StartTime {
    pub(crate) fn new(text: String) -> Self {
        Self(text)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl BootId {
    pub(crate) fn new(text: String) -> Self {
        Self(text)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StartTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for BootId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Outcome of a start-time query that tells "the process is gone" from "could not find out".
/// Only `Gone` is proof of absence; a resource or permission error must not be taken for it.
#[derive(Debug, PartialEq, Eq)]
pub enum StartLookup {
    Found(StartTime),
    /// The OS says there is no such process (ENOENT or ESRCH).
    Gone,
    /// Any other failure (EMFILE, ENOMEM, EACCES, unparsable data).
    Unknown,
}

/// True for the errno values that mean "no such process".
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn means_gone(errno: Option<i32>) -> bool {
    matches!(errno, Some(libc::ENOENT | libc::ESRCH))
}

/// Start time of `pid`, keeping "gone" apart from other failures.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn start_lookup(pid: Pid) -> StartLookup {
    os::start_lookup(pid)
}

/// Start time of `pid`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn start_time(pid: Pid) -> Result<StartTime, Unreadable> {
    os::start_time(pid)
}

/// Parent PID of `pid`, as the operating system reports it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn parent_pid(pid: Pid) -> Result<Pid, Unreadable> {
    os::parent_pid(pid)
}

/// Executable path of `pid`; a Linux "(deleted)" marker is already removed (BR-16).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn executable_path(pid: Pid) -> Result<PathBuf, Unreadable> {
    os::executable_path(pid)
}

/// Last component of the executable path of `pid`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn executable_name(pid: Pid) -> Result<OsString, Unreadable> {
    let path = executable_path(pid)?;
    path.file_name().map(ToOwned::to_owned).ok_or(Unreadable)
}

/// Identifier of the current boot; stable within a run.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn boot_id() -> Result<BootId, Unreadable> {
    os::boot_id()
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use std::ffi::OsStr;
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::*;

    fn own_pid() -> Pid {
        Pid::try_from(std::process::id()).expect("pid fits pid_t")
    }

    #[test]
    fn own_process_is_readable() {
        let pid = own_pid();
        let exe = std::env::current_exe().expect("current exe");
        assert!(!start_time(pid).expect("start time").as_str().is_empty());
        assert_eq!(
            executable_path(pid).expect("exe path"),
            exe.canonicalize().expect("canonical exe")
        );
        assert_eq!(
            executable_name(pid).expect("exe name"),
            exe.file_name().expect("file name")
        );
        assert_eq!(
            parent_pid(pid).expect("ppid"),
            Pid::try_from(std::os::unix::process::parent_id()).expect("ppid fits")
        );
    }

    #[test]
    fn boot_id_is_non_empty_and_stable() {
        let first = boot_id().expect("boot id");
        assert!(!first.as_str().is_empty());
        assert!(!first.as_str().ends_with('\n'));
        assert_eq!(boot_id().expect("boot id again"), first);
    }

    #[test]
    fn only_no_such_process_errors_mean_gone() {
        assert!(means_gone(Some(libc::ENOENT)));
        assert!(means_gone(Some(libc::ESRCH)));
        for other in [libc::EMFILE, libc::ENOMEM, libc::EACCES, libc::EPERM] {
            assert!(!means_gone(Some(other)), "errno {other}");
        }
        assert!(!means_gone(None));
    }

    #[test]
    fn lookup_finds_own_process_and_reports_a_missing_one_as_gone() {
        assert_eq!(
            start_lookup(own_pid()),
            StartLookup::Found(start_time(own_pid()).expect("start time"))
        );
        assert_eq!(start_lookup(Pid::MAX), StartLookup::Gone);
    }

    #[test]
    fn nonexistent_pid_is_unreadable() {
        // pid_t::MAX is above every kernel's pid limit.
        let gone = Pid::MAX;
        assert_eq!(start_time(gone), Err(Unreadable));
        assert_eq!(parent_pid(gone), Err(Unreadable));
        assert_eq!(executable_path(gone), Err(Unreadable));
    }

    #[test]
    fn start_time_is_identical_before_and_after_exec() {
        // The shell waits on stdin, then replaces itself with `sleep` (same pid, same process).
        let mut child = Command::new("sh")
            .args(["-c", "read line; exec sleep 30"])
            .stdin(Stdio::piped())
            .spawn()
            .expect("spawn sh");
        let pid = Pid::try_from(child.id()).expect("pid fits");
        let before = start_time(pid).expect("start time before exec");

        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(b"go\n")
            .expect("release shell");
        // On macOS, sh first replaces itself with bash.
        let deadline = Instant::now() + Duration::from_secs(10);
        while executable_name(pid).as_deref() != Ok(OsStr::new("sleep"))
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        let after = start_time(pid).expect("start time after exec");
        let name = executable_name(pid);
        child.kill().expect("kill child");
        child.wait().expect("reap child");

        assert_eq!(name.as_deref(), Ok(OsStr::new("sleep")));
        assert_eq!(before.as_str(), after.as_str());
    }
}
