//! Wrapper pre-flight (BR-14 steps 2 and 3): the OpenSSH version check (FR-07, BR-08) and the
//! entry-existence check (FR-08). Nothing here reads a secret.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use crate::backend::{Backend, EntryName};
use crate::error::{Failure, code};

/// How long `ssh -V` may run before it is killed (E-08).
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// After the kill, how long to wait for the probe to be reaped.
const REAP_GRACE: Duration = Duration::from_secs(1);
/// `ssh -V` prints one short line; anything beyond this is not read.
const PROBE_READ_LIMIT: u64 = 4096;
/// Longest part of an unrecognised `ssh -V` line quoted in a diagnostic (E-06).
const QUOTE_LIMIT: usize = 120;
const VERSION_PREFIX: &str = "OpenSSH_";

/// OpenSSH `<major>.<minor>`; the derived order compares major first, numerically (BR-08).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Version {
    major: u32,
    minor: u32,
}

const MIN_VERSION: Version = Version { major: 8, minor: 4 };

/// Runs the pre-flight in BR-14 order and returns the `ssh` executable that passed the version
/// check, so the wrapper can exec that very file (SC-09).
pub fn run(
    entry: &EntryName,
    backend: &dyn Backend,
    path_var: Option<&OsStr>,
) -> Result<PathBuf, Failure> {
    let ssh = find_ssh(path_var).ok_or_else(|| {
        Failure::new(
            code::SSH_UNUSABLE,
            "ssh: not found in PATH (OpenSSH 8.4 or newer is required)",
        )
    })?;
    verify_ssh_version(&ssh, PROBE_TIMEOUT)?;
    check_entry_exists(entry, backend)?;
    Ok(ssh)
}

/// First `ssh` in `path_var` that is a regular file with an execute bit, as `execvp` would
/// pick it. (`selfpath` has a private copy of this lookup for BR-17; it returns canonical
/// paths and is not reusable here.)
fn find_ssh(path_var: Option<&OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path_var?)
        .map(|dir| dir.join("ssh"))
        .find(|candidate| {
            fs::metadata(candidate)
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
}

fn check_entry_exists(entry: &EntryName, backend: &dyn Backend) -> Result<(), Failure> {
    match backend.exists(entry) {
        Ok(true) => Ok(()),
        Ok(false) => Err(Failure::new(
            code::ENTRY_NOT_FOUND,
            format!("entry '{entry}' not found"),
        )),
        Err(error) => Err(Failure::from(&error)),
    }
}

fn verify_ssh_version(ssh: &Path, timeout: Duration) -> Result<(), Failure> {
    let mut command = Command::new(ssh);
    command.arg("-V");
    match probe(command, timeout) {
        Ok(text) => check_version(&text),
        Err(error) => Err(probe_failure(ssh, timeout, &error)),
    }
}

fn probe_failure(ssh: &Path, timeout: Duration, error: &ProbeError) -> Failure {
    let message = match error {
        ProbeError::Spawn(e) => format!("cannot run {} -V: {e}", ssh.display()),
        ProbeError::Thread(e) => format!("cannot start a thread to run {} -V: {e}", ssh.display()),
        ProbeError::TimedOut => format!(
            "{} -V timed out after {} s",
            ssh.display(),
            timeout.as_secs()
        ),
    };
    Failure::new(code::SSH_UNUSABLE, message)
}

fn check_version(output: &str) -> Result<(), Failure> {
    let Some(found) = parse_version(output) else {
        return Err(Failure::new(
            code::SSH_UNUSABLE,
            format!(
                "cannot determine the OpenSSH version, ssh -V printed: \"{}\"",
                first_line(output)
            ),
        ));
    };
    if found < MIN_VERSION {
        return Err(Failure::new(
            code::SSH_UNUSABLE,
            format!(
                "found OpenSSH {}.{}, but {}.{} or newer is required",
                found.major, found.minor, MIN_VERSION.major, MIN_VERSION.minor
            ),
        ));
    }
    Ok(())
}

/// First `OpenSSH_<major>.<minor>` in `text` (BR-08).
fn parse_version(text: &str) -> Option<Version> {
    text.match_indices(VERSION_PREFIX)
        .find_map(|(at, _)| parse_major_minor(&text[at + VERSION_PREFIX.len()..]))
}

fn parse_major_minor(text: &str) -> Option<Version> {
    let (major, rest) = split_number(text)?;
    let (minor, _) = split_number(rest.strip_prefix('.')?)?;
    Some(Version { major, minor })
}

/// Leading decimal digits of `text` as a number, and the rest.
fn split_number(text: &str) -> Option<(u32, &str)> {
    let end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    Some((text[..end].parse().ok()?, &text[end..]))
}

fn first_line(text: &str) -> String {
    let line = text.lines().map(str::trim).find(|l| !l.is_empty());
    line.unwrap_or("").chars().take(QUOTE_LIMIT).collect()
}

#[derive(Debug)]
enum ProbeError {
    Spawn(io::Error),
    /// The thread that reads the probe's output could not be started.
    Thread(io::Error),
    TimedOut,
}

/// Runs `command` and returns its combined stdout and stderr. A command that has not finished
/// after `timeout` is killed together with its process group and reaped.
fn probe(mut command: Command, timeout: Duration) -> Result<String, ProbeError> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Own group, so a probe that forked cannot outlive the kill.
        .process_group(0)
        .spawn()
        .map_err(ProbeError::Spawn)?;
    let pid = child.id();
    let (sender, receiver) = mpsc::channel();
    // A thread, because reading the pipes blocks for as long as the probe runs.
    let reader = thread::Builder::new()
        .name("ssh-version-probe".to_owned())
        .spawn(move || drop(sender.send(collect_and_reap(&mut child))));
    if let Err(error) = reader {
        // The child moved into the closure and is gone with it; stop the probe itself.
        kill_group(pid);
        return Err(ProbeError::Thread(error));
    }
    match receiver.recv_timeout(timeout) {
        Ok(text) => Ok(text),
        Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
            kill_group(pid);
            // The killed probe closes its pipes, so the thread finishes and reaps it.
            drop(receiver.recv_timeout(REAP_GRACE));
            Err(ProbeError::TimedOut)
        }
    }
}

fn collect_and_reap(child: &mut Child) -> String {
    let mut text = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        drop(stdout.take(PROBE_READ_LIMIT).read_to_end(&mut text));
    }
    if let Some(stderr) = child.stderr.take() {
        drop(stderr.take(PROBE_READ_LIMIT).read_to_end(&mut text));
    }
    drop(child.wait());
    String::from_utf8_lossy(&text).into_owned()
}

fn kill_group(pid: u32) {
    let Ok(group) = libc::pid_t::try_from(pid) else {
        return;
    };
    // SAFETY: kill takes two integers and touches no memory; a negative PID names the process
    // group that `process_group(0)` made the probe the leader of.
    unsafe { libc::kill(-group, libc::SIGKILL) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{BackendError, WriteRequest};
    use crate::secret::Secret;

    fn version(major: u32, minor: u32) -> Option<Version> {
        Some(Version { major, minor })
    }

    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    #[test]
    fn parses_the_version_from_real_ssh_strings() {
        let cases = [
            ("OpenSSH_10.6p1, OpenSSL 4.1.0", version(10, 6)),
            ("OpenSSH_10.0p2, OpenSSL 3.0.0", version(10, 0)),
            ("OpenSSH_8.4p1, OpenSSL 1.1.1w", version(8, 4)),
            ("OpenSSH_9.9p2, LibreSSL 3.3.6", version(9, 9)),
            ("Debian: OpenSSH_9.2p1 Debian-2", version(9, 2)),
            ("OpenSSH_x.1 then OpenSSH_7.9p1", version(7, 9)),
            ("dropbear v2022.83", None),
            ("OpenSSH_8", None),
            ("OpenSSH_8.", None),
            ("OpenSSH_.4", None),
            ("OpenSSH_99999999999.1", None),
            ("", None),
        ];
        for (text, expected) in cases {
            assert_eq!(parse_version(text), expected, "{text:?}");
        }
    }

    #[test]
    fn versions_compare_numerically_major_first() {
        assert!(
            Version {
                major: 10,
                minor: 0
            } > MIN_VERSION
        );
        assert!(
            Version {
                major: 8,
                minor: 10
            } > MIN_VERSION
        );
        assert!(Version { major: 8, minor: 3 } < MIN_VERSION);
        assert!(
            Version {
                major: 7,
                minor: 99
            } < MIN_VERSION
        );
    }

    #[test]
    fn accepted_versions_pass_the_check() {
        for text in [
            "OpenSSH_8.4p1",
            "OpenSSH_10.0p2",
            "OpenSSH_9.9p2, LibreSSL 3.3.6",
        ] {
            assert_eq!(check_version(text), Ok(()), "{text}");
        }
    }

    #[test]
    fn old_version_is_exit_6_naming_found_and_minimum() {
        let failure = check_version("OpenSSH_8.3p1, OpenSSL 1.1.1w").unwrap_err();

        assert_eq!(failure.code, 6);
        assert_eq!(
            failure.message,
            "found OpenSSH 8.3, but 8.4 or newer is required"
        );
    }

    #[test]
    fn unrecognised_version_quotes_the_first_non_empty_line() {
        let failure = check_version("\n  dropbear v2022.83  \nsecond line\n").unwrap_err();

        assert_eq!(failure.code, 6);
        assert_eq!(
            failure.message,
            "cannot determine the OpenSSH version, ssh -V printed: \"dropbear v2022.83\""
        );
    }

    #[test]
    fn quoted_line_is_truncated() {
        let long = "x".repeat(500);

        assert_eq!(first_line(&long).len(), QUOTE_LIMIT);
    }

    #[test]
    fn probe_returns_stdout_and_stderr_combined() {
        let text = probe(shell("echo out; echo err >&2"), Duration::from_secs(10)).unwrap();

        assert_eq!(text, "out\nerr\n");
    }

    #[test]
    fn probe_kills_a_command_that_outlives_the_timeout() {
        let started = std::time::Instant::now();

        let result = probe(shell("sleep 30"), Duration::from_millis(200));

        assert!(matches!(result, Err(ProbeError::TimedOut)), "{result:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_thread_that_cannot_start_is_reported_as_an_unusable_ssh_with_the_cause() {
        let cause = io::Error::from_raw_os_error(libc::EAGAIN);
        let expected = format!("cannot start a thread to run /usr/bin/ssh -V: {cause}");

        let failure = probe_failure(
            Path::new("/usr/bin/ssh"),
            Duration::from_secs(5),
            &ProbeError::Thread(cause),
        );

        assert_eq!(failure.code, code::SSH_UNUSABLE);
        assert_eq!(failure.message, expected);
    }

    #[test]
    fn probe_of_a_missing_program_is_a_spawn_error() {
        let result = probe(Command::new("/nonexistent/ssh"), Duration::from_secs(1));

        assert!(matches!(result, Err(ProbeError::Spawn(_))), "{result:?}");
    }

    #[test]
    fn find_ssh_skips_directories_without_an_executable_ssh() {
        let dir = tempfile::tempdir().unwrap();
        let empty = tempfile::tempdir().unwrap();
        let ssh = dir.path().join("ssh");
        fs::write(&ssh, "").unwrap();
        let path = std::env::join_paths([empty.path(), dir.path()]).unwrap();
        assert_eq!(find_ssh(Some(&path)), None, "no execute bit yet");

        fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(find_ssh(Some(&path)), Some(ssh));
        assert_eq!(find_ssh(None), None);
    }

    /// Backend whose `exists` answers with a fixed result; any other call is a test failure.
    struct ExistsOnly(fn() -> Result<bool, BackendError>);

    impl Backend for ExistsOnly {
        fn exists(&self, _entry: &EntryName) -> Result<bool, BackendError> {
            (self.0)()
        }
        fn read(&self, _entry: &EntryName) -> Result<Secret, BackendError> {
            unreachable!("pre-flight must not read a secret")
        }
        fn write(&self, _request: &WriteRequest<'_>) -> Result<(), BackendError> {
            unreachable!("pre-flight must not write")
        }
        fn delete(&self, _entry: &EntryName) -> Result<(), BackendError> {
            unreachable!("pre-flight must not delete")
        }
        fn list(&self) -> Result<Vec<String>, BackendError> {
            unreachable!("pre-flight must not list")
        }
    }

    fn router() -> EntryName {
        EntryName::parse(OsStr::new("router")).unwrap()
    }

    #[test]
    fn existing_entry_passes() {
        assert_eq!(
            check_entry_exists(&router(), &ExistsOnly(|| Ok(true))),
            Ok(())
        );
    }

    #[test]
    fn missing_entry_is_exit_3_naming_the_entry() {
        let failure = check_entry_exists(&router(), &ExistsOnly(|| Ok(false))).unwrap_err();

        assert_eq!(failure.code, 3);
        assert_eq!(failure.message, "entry 'router' not found");
    }

    #[test]
    fn backend_failures_keep_their_exit_codes() {
        let locked = check_entry_exists(&router(), &ExistsOnly(|| Err(BackendError::AccessDenied)));
        let down = check_entry_exists(
            &router(),
            &ExistsOnly(|| Err(BackendError::Unavailable("no bus".into()))),
        );

        assert_eq!(locked.unwrap_err().code, 4);
        assert_eq!(down.unwrap_err().code, 5);
    }

    #[test]
    fn missing_ssh_stops_before_the_backend_is_touched() {
        // `ExistsOnly` would answer exists; a call would change the exit code from 6.
        let failure = run(
            &router(),
            &ExistsOnly(|| panic!("backend reached before the ssh check")),
            Some(OsStr::new("/nonexistent-dir")),
        )
        .unwrap_err();

        assert_eq!(failure.code, 6);
        assert!(failure.message.contains("ssh"), "{}", failure.message);
    }
}
