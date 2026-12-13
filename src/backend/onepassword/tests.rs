//! Tests of the `op` runner against shell scripts that stand in for `op`. Every script is
//! started by its own path, never through `PATH`, so these tests cannot reach a real `op`
//! (NFR-20); they use shell builtins and absolute paths of system tools only.

use std::fs;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use tempfile::TempDir;

use super::*;

pub(super) const SHORT: Duration = Duration::from_secs(10);
const REFERENCE: &str = "op://a/b/c";

/// Scripts are written and executed in the same process that forks other children in parallel
/// tests; on Linux that can fail with "text file busy". One test at a time avoids it.
static SERIAL: Mutex<()> = Mutex::new(());

pub(super) struct Fixture {
    pub(super) dir: TempDir,
    _serial: MutexGuard<'static, ()>,
}

pub(super) fn fixture() -> Fixture {
    Fixture {
        dir: tempfile::tempdir().unwrap(),
        _serial: SERIAL.lock().unwrap_or_else(PoisonError::into_inner),
    }
}

pub(super) fn spec(op: &Path, timeout: Duration) -> ReadSpec<'_> {
    ReadSpec {
        op,
        reference: REFERENCE,
        timeout,
    }
}

impl Fixture {
    /// An executable `op` script with `body`.
    pub(super) fn op(&self, body: &str) -> PathBuf {
        let path = self.dir.path().join("op");
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// `read_into` with a 1024-byte buffer; the secret is what the buffer holds afterwards.
    fn read(&self, body: &str, timeout: Duration) -> (Result<(), ReadError>, Vec<u8>) {
        let op = self.op(body);
        let mut buffer = [0u8; 1024];
        let result = read_into(&mut buffer, &spec(&op, timeout), &|_| {});
        match result {
            Ok(len) => (Ok(()), buffer[..len].to_vec()),
            Err(e) => (Err(e), Vec::new()),
        }
    }
}

fn reason(result: Result<(), ReadError>) -> String {
    result.expect_err("the read should fail").to_string()
}

// SC-180: arguments, FR-221, FR-240
#[test]
fn op_is_started_with_exactly_read_no_newline_and_the_reference() {
    let f = fixture();
    let log = f.dir.path().join("argv");
    let body = format!("printf '%s|' \"$@\" > '{}'; printf secret", log.display());

    let (result, secret) = f.read(&body, SHORT);

    assert!(result.is_ok());
    assert_eq!(secret, b"secret");
    assert_eq!(
        fs::read_to_string(log).unwrap(),
        "read|--no-newline|op://a/b/c|"
    );
}

#[test]
fn one_trailing_lf_is_removed_and_the_rest_is_kept() {
    let f = fixture();

    let (result, secret) = f.read("printf 'pw one\\n'", SHORT);

    assert!(result.is_ok());
    assert_eq!(secret, b"pw one");
}

// SC-182 rows
#[test]
fn the_output_limits_follow_br07_and_the_1024_byte_buffer() {
    let f = fixture();
    let cases: [(&str, bool); 8] = [
        ("printf ''", false),
        ("printf 'a\\n\\n'", false),
        ("printf 'a\\rb'", false),
        ("printf 'a\\0b'", false),
        ("printf 'a%.0s' $(seq 1 1023)", true),
        ("printf 'a%.0s' $(seq 1 1023); printf '\\n'", true),
        ("printf 'a%.0s' $(seq 1 1024)", false),
        ("printf '\\n'", false),
    ];
    for (body, accepted) in cases {
        let (result, _) = f.read(body, SHORT);

        assert_eq!(result.is_ok(), accepted, "{body}");
        if !accepted {
            assert_eq!(reason(result), "invalid secret from 1Password", "{body}");
        }
    }
}

#[test]
fn more_than_1024_bytes_end_the_child_and_are_refused_without_waiting_for_it() {
    let f = fixture();
    let started = Instant::now();

    let (result, secret) = f.read("printf 'a%.0s' $(seq 1 1025); /bin/sleep 30", SHORT);

    assert_eq!(reason(result), "invalid secret from 1Password");
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(secret, b"", "nothing is kept");
}

// BR-46 f
#[test]
fn a_failed_read_names_the_first_stderr_line() {
    let f = fixture();

    let (result, secret) = f.read(
        "echo 'first line' >&2; echo second >&2; printf leaked; exit 1",
        SHORT,
    );

    assert_eq!(reason(result), "1Password read failed: first line");
    assert_eq!(secret, b"", "stdout bytes are not kept on failure");
}

#[test]
fn a_failed_read_without_stderr_names_the_exit_status_or_the_signal() {
    let f = fixture();

    let (exited, _) = f.read("exit 3", SHORT);
    let (killed, _) = f.read("kill -9 $$", SHORT);

    assert_eq!(reason(exited), "1Password read failed: exit status 3");
    assert_eq!(reason(killed), "1Password read failed: killed by signal 9");
}

#[test]
fn quoted_stderr_is_cut_at_200_raw_bytes_then_shown_in_display_form() {
    let f = fixture();

    let (long, _) = f.read("printf 'x%.0s' $(seq 1 300) >&2; exit 1", SHORT);
    let (escape, _) = f.read("printf 'a\\033[2Jb\\n' >&2; exit 1", SHORT);

    assert_eq!(
        reason(long),
        format!("1Password read failed: {}", "x".repeat(200))
    );
    assert_eq!(reason(escape), "1Password read failed: a^[[2Jb");
}

#[test]
fn a_full_stderr_pipe_does_not_block_the_child() {
    // SC-196: 1 MiB on stderr, then the secret.
    let f = fixture();

    let (result, secret) = f.read(
        "/usr/bin/head -c 1048576 /dev/zero >&2; printf secret",
        SHORT,
    );

    assert!(result.is_ok());
    assert_eq!(secret, b"secret");
}

#[test]
fn a_child_that_never_exits_is_killed_at_the_timeout() {
    let f = fixture();
    let started = Instant::now();

    let (result, _) = f.read("/bin/sleep 30", Duration::from_millis(300));

    assert_eq!(reason(result), "1Password read timed out after 60 s");
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn a_missing_or_unrunnable_op_is_a_start_failure() {
    let f = fixture();
    let mut buffer = [0u8; 1024];
    let missing = f.dir.path().join("none");
    let plain = f.dir.path().join("plain");
    fs::write(&plain, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&plain, fs::Permissions::from_mode(0o644)).unwrap();

    let missing = read_into(&mut buffer, &spec(&missing, SHORT), &|_| {}).unwrap_err();
    let plain = read_into(&mut buffer, &spec(&plain, SHORT), &|_| {}).unwrap_err();

    assert!(
        missing
            .to_string()
            .starts_with("1Password unavailable: cannot run op: ")
    );
    assert!(
        plain
            .to_string()
            .starts_with("1Password unavailable: cannot run op: ")
    );
    assert!(plain.to_string().contains("Permission denied"), "{plain}");
}

#[test]
fn the_not_found_reason_is_fixed() {
    assert_eq!(
        ReadError::NotFound.to_string(),
        "1Password unavailable: op not found"
    );
}

// BR-46 a, BR-45 a
#[test]
fn find_op_takes_the_first_regular_file_named_op_on_the_path() {
    let f = fixture();
    let (first, second) = (f.dir.path().join("a"), f.dir.path().join("b"));
    for dir in [&first, &second] {
        fs::create_dir(dir).unwrap();
    }
    fs::create_dir(first.join("op")).unwrap();
    fs::write(second.join("op"), "x").unwrap();
    let path = std::env::join_paths([&first, &second]).unwrap();

    assert_eq!(find_op(Some(&path)), Some(second.join("op")));
    assert_eq!(find_op(Some(OsStr::new(""))), None);
    assert_eq!(find_op(None), None);
}

#[test]
fn locate_op_reports_a_missing_and_a_not_executable_file() {
    let f = fixture();
    let path = f.dir.path().as_os_str();
    assert_eq!(locate_op(Some(path)), Err(LookupError::NotFound));
    assert_eq!(LookupError::NotFound.to_string(), "op not found");
    let file = f.dir.path().join("op");
    fs::write(&file, "x").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();

    let error = locate_op(Some(path)).unwrap_err();

    assert_eq!(
        error.to_string(),
        format!("op is not executable: {}", file.display())
    );
    fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(locate_op(Some(path)), Ok(file));
}

// BR-47, SC-181
#[test]
fn the_child_environment_drops_ssh_askpass_and_ssh_pass_variables_only() {
    let vars = [
        ("SSH_ASKPASS", "x"),
        ("SSH_ASKPASS_REQUIRE", "force"),
        ("SSH_ASKPASS_PROMPT", "keep"),
        ("SSH_PASS_ENTRY", "x"),
        ("SSH_PASS_", "x"),
        ("SSH_PASSWORD", "keep"),
        ("OP_ACCOUNT", "acme"),
        ("OP_SERVICE_ACCOUNT_TOKEN", "t"),
        ("FOO", "bar"),
    ]
    .map(|(k, v)| (OsString::from(k), OsString::from(v)));

    let kept = child_environment(vars.into_iter());

    let names: Vec<_> = kept.iter().map(|(k, _)| k.to_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "SSH_ASKPASS_PROMPT",
            "SSH_PASSWORD",
            "OP_ACCOUNT",
            "OP_SERVICE_ACCOUNT_TOKEN",
            "FOO"
        ]
    );
}

#[test]
fn the_child_gets_no_ssh_pass_variable_and_keeps_op_variables() {
    let f = fixture();
    let log = f.dir.path().join("env");
    let body = format!("/usr/bin/env > '{}'; printf secret", log.display());

    let (result, _) = f.read(&body, SHORT);

    assert!(result.is_ok());
    let env = fs::read_to_string(log).unwrap();
    assert!(
        !env.lines()
            .any(|l| l.starts_with("SSH_PASS_") || l.starts_with("SSH_ASKPASS"))
    );
}

/// The debug lines of BR-35 b item 5a that `read_into` writes for `body`.
fn logged(f: &Fixture, body: &str, timeout: Duration) -> Vec<String> {
    let op = f.op(body);
    let lines = std::cell::RefCell::new(Vec::new());
    let mut buffer = [0u8; 1024];
    drop(read_into(&mut buffer, &spec(&op, timeout), &|line| {
        lines.borrow_mut().push(line.to_owned());
    }));
    lines.into_inner()
}

// BR-35 b item 5a
#[test]
fn a_successful_read_logs_its_status_and_the_first_stderr_line_but_no_value() {
    let f = fixture();

    let lines = logged(
        &f,
        "echo 'first' >&2; echo 'second' >&2; printf 'canary-value'",
        SHORT,
    );

    let prefix = format!(
        "1Password: {}: exit status 0 after ",
        f.dir.path().join("op").display()
    );
    assert!(
        lines[0].starts_with(&prefix) && lines[0].ends_with(" ms"),
        "{lines:?}"
    );
    assert_eq!(lines[1], "1Password: stderr: first");
    assert_eq!(lines.len(), 2);
}

#[test]
fn a_signal_and_a_timeout_are_logged_without_stderr_when_it_is_empty() {
    let f = fixture();

    let killed = logged(&f, "kill -9 $$", SHORT);
    let timed_out = logged(&f, "sleep 5", Duration::from_millis(100));

    assert!(
        killed[0].contains(": killed by signal 9 after "),
        "{killed:?}"
    );
    assert_eq!(killed.len(), 1);
    assert!(
        timed_out[0].ends_with(": timed out after 60 s"),
        "{timed_out:?}"
    );
    assert_eq!(timed_out.len(), 1);
}

#[test]
fn a_start_failure_logs_the_path_and_the_os_error() {
    let f = fixture();
    let missing = f.dir.path().join("none");
    let lines = std::cell::RefCell::new(Vec::new());

    drop(read_into(
        &mut [0u8; 1024],
        &spec(&missing, SHORT),
        &|line| {
            lines.borrow_mut().push(line.to_owned());
        },
    ));

    let expected = format!(
        "1Password: cannot run {}: No such file or directory (os error 2)",
        missing.display()
    );
    assert_eq!(lines.into_inner(), [expected]);
}
