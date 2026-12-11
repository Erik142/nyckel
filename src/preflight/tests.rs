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
