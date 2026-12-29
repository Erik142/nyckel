//! Tests of the `op --version` check (BR-45 b) against shell scripts; see `tests.rs` for how
//! the scripts are started.

use std::fs;
use std::time::Instant;

use super::*;
use crate::backend::onepassword::tests::{Fixture, SHORT, fixture};

// BR-45 b
#[test]
fn version_text_must_start_with_three_numbers() {
    for (line, expected) in [
        (&b"2.41.1"[..], Some((2, 41, 1))),
        (b"2.0.0", Some((2, 0, 0))),
        (b"2.30.0-beta.01", Some((2, 30, 0))),
        (b"10.1.0", Some((10, 1, 0))),
        (b"1.12.4", Some((1, 12, 4))),
        (b"2.1.0 (build)", Some((2, 1, 0))),
        (b"op version 2", None),
        (b"2.1", None),
        (b".1.2", None),
        (b"2..1", None),
        (b"", None),
        (b"99999999999.0.0", None),
    ] {
        assert_eq!(
            parse_version(line),
            expected,
            "{}",
            String::from_utf8_lossy(line)
        );
    }
}

fn version_of(f: &Fixture, body: &str) -> Result<(), String> {
    let op = f.op(body);
    check_version_within(&op, SHORT)
        .map(drop)
        .map_err(|e| e.to_string())
}

#[test]
fn op_version_2_or_later_passes() {
    let f = fixture();
    for text in ["2.41.1", "2.0.0", "2.30.0-beta.01", "10.1.0"] {
        assert_eq!(version_of(&f, &format!("echo '{text}'")), Ok(()), "{text}");
    }
}

#[test]
fn op_version_failures_carry_the_cause_of_br45_b() {
    let f = fixture();
    let cases = [
        ("echo 1.12.4", "op 1.12.4 is older than 2.0.0"),
        (
            "echo 'op version 2'",
            "unrecognised op version 'op version 2'",
        ),
        ("printf ''", "unrecognised op version ''"),
        ("echo boom >&2; exit 3", "op --version failed: boom"),
        ("exit 4", "op --version failed: exit status 4"),
        ("kill -9 $$", "op --version failed: killed by signal 9"),
    ];
    for (body, cause) in cases {
        assert_eq!(version_of(&f, body), Err(cause.to_owned()), "{body}");
    }
}

#[test]
fn only_the_first_line_of_the_version_output_counts() {
    let f = fixture();

    assert_eq!(version_of(&f, "printf '2.1.0\\nnot a version\\n'"), Ok(()));
    assert_eq!(
        version_of(&f, "printf 'x\\n2.1.0\\n'"),
        Err("unrecognised op version 'x'".to_owned())
    );
}

#[test]
fn a_long_version_line_is_cut_at_200_bytes_and_a_flood_does_not_block() {
    let f = fixture();

    let result = version_of(
        &f,
        "/usr/bin/head -c 100000 /dev/zero | /usr/bin/tr '\\0' a",
    );

    let expected = format!("unrecognised op version '{}'", "a".repeat(200));
    assert_eq!(result, Err(expected));
}

#[test]
fn a_version_check_that_does_not_end_is_killed_with_its_group() {
    let f = fixture();
    let pid_file = f.dir.path().join("grandchild");
    let op = f.op(&format!(
        "/bin/sleep 120 & echo $! > '{}'; wait",
        pid_file.display()
    ));

    // The script must have written the PID within the limit, hence the product's own 5 s.
    let result = check_version_within(&op, VERSION_TIMEOUT);

    assert_eq!(
        result,
        Err(Unavailable("op --version timed out".to_owned()))
    );
    let pid: libc::pid_t = fs::read_to_string(pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    // SAFETY: signal 0 only checks that the process exists.
    while unsafe { libc::kill(pid, 0) } == 0 {
        assert!(Instant::now() < deadline, "grandchild {pid} still running");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_version_check_of_a_file_that_cannot_start_names_the_os_error() {
    let f = fixture();

    let error = check_version_within(&f.dir.path().join("none"), SHORT).unwrap_err();

    assert!(error.0.starts_with("cannot run op: "), "{error}");
}

// BR-45 b: the limit is 5 s; the test knob only exists in test-backend builds and is not set here.
#[test]
fn the_default_version_timeout_is_five_seconds() {
    assert_eq!(VERSION_TIMEOUT, Duration::from_secs(5));
    assert_eq!(version_timeout(), Duration::from_secs(5));
}
