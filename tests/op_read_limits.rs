//! The limits of `op read` (SC-182: output size and content; SC-184: the read timeout, run with
//! the test-backend scaling knob `SSH_PASS_TEST_OP_TIMEOUT_MS`, so no test waits 60 s).
#![cfg(feature = "test-backend")]

#[path = "abort/support.rs"]
mod abort_support;
mod common;
#[path = "op_read/support.rs"]
mod op_support;
#[path = "release/support.rs"]
mod support;

use std::fs;
use std::time::{Duration, Instant};

use common::{Sandbox, stderr_of};
use op_support::{asking_once, assert_aborted, process_exists, read_end, read_pid};

const INVALID: &str = "invalid secret from 1Password";
/// The scaled read timeout: long enough that a loaded machine has started the fake op first.
const SCALED_MS: u64 = 2500;
/// Scaled timeout, the 2000 ms wait after SIGKILL (BR-46 e) and a margin.
const PROMPT: Duration = Duration::from_millis(SCALED_MS + 2000 + 1500);

/// Runs one read whose `op` writes `output` and returns the sandbox and the process output.
fn read_outputting(output: &[u8], extra: &[(&str, &str)]) -> (Sandbox, std::process::Output) {
    let sandbox = Sandbox::new();
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("raw");
    fs::write(&raw, output).unwrap();
    let mut cmd = asking_once(&sandbox);
    cmd.env("FAKE_OP_READ_RAW_FILE", &raw);
    for (name, value) in extra {
        cmd.env(name, value);
    }
    let result = sandbox.run(&mut cmd);
    (sandbox, result)
}

fn a(count: usize) -> Vec<u8> {
    vec![b'a'; count]
}

// SC-182: the valid rows
#[test]
fn valid_outputs_are_released_exactly_once_without_the_trailing_lf() {
    let with_lf = [a(1023), b"\n".to_vec()].concat();
    let rows: [(Vec<u8>, Vec<u8>); 4] = [
        (a(1023), a(1023)),
        (with_lf, a(1023)),
        (b"op-canary-4b1d9e\n".to_vec(), b"op-canary-4b1d9e".to_vec()),
        (b"a".to_vec(), b"a".to_vec()),
    ];
    for (output, secret) in rows {
        let (sandbox, result) = read_outputting(&output, &[]);

        assert_eq!(result.status.code(), Some(0), "{}", stderr_of(&result));
        assert_eq!(sandbox.record("answer"), secret);
        // ssh reads at most 1023 bytes (C-07): the 1023-byte secret leaves the LF unread.
        let written = [secret.as_slice(), b"\n"].concat();
        assert_eq!(
            sandbox.record("askpass_stdout"),
            written[..written.len().min(1023)]
        );
        assert_eq!(sandbox.op_invocations(), ["read"]);
        assert!(!process_exists(read_pid(&sandbox)));
        assert!(!sandbox.records_dir().join("orig").join("argv1").exists());
    }
}

// SC-182: the invalid rows, E-78
#[test]
fn invalid_outputs_abort_and_release_nothing() {
    let rows: [(&str, Vec<u8>); 7] = [
        ("1024 bytes", a(1024)),
        ("1025 bytes with LF", [a(1024), b"\n".to_vec()].concat()),
        ("empty", Vec::new()),
        ("only LF", b"\n".to_vec()),
        ("two LF", b"op-canary-4b1d9e\n\n".to_vec()),
        ("CR", b"op-canary\r4b1d9e".to_vec()),
        ("NUL", b"op-canary\x004b1d9e".to_vec()),
    ];
    for (what, output) in rows {
        let (sandbox, result) = read_outputting(&output, &[]);

        assert_aborted(&sandbox, &result, INVALID);
        let stderr = stderr_of(&result);
        assert!(!stderr.contains("op-canary"), "{what}: {stderr}");
        assert!(!stderr.contains(&"a".repeat(16)), "{what}: {stderr}");
        assert_eq!(sandbox.op_invocations(), ["read"], "{what}");
        assert!(!process_exists(read_pid(&sandbox)), "{what}");
    }
}

// SC-182 last row, FR-227, FR-233: 2 MiB ends the child without reading further.
#[test]
fn a_two_mebibyte_output_kills_op_and_aborts_quickly() {
    let sandbox = Sandbox::new();
    let mut cmd = asking_once(&sandbox);
    cmd.env("FAKE_OP_READ_BIG", "1");
    let started = Instant::now();

    let result = sandbox.run(&mut cmd);

    assert_aborted(&sandbox, &result, INVALID);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(read_end(&sandbox), None);
    assert!(!process_exists(read_pid(&sandbox)));
    assert!(!stderr_of(&result).contains(&"a".repeat(16)));
}

// FR-227, FR-233: an op that ignores the closed pipe is ended by SIGKILL, not by its EPIPE.
#[test]
fn an_over_limit_op_that_ignores_the_closed_pipe_is_killed_and_reaped() {
    let sandbox = Sandbox::new();
    let mut cmd = asking_once(&sandbox);
    cmd.env("FAKE_OP_READ_BIG", "1")
        .env("FAKE_OP_READ_LINGER", "1");
    let started = Instant::now();

    let result = sandbox.run(&mut cmd);

    assert_aborted(&sandbox, &result, INVALID);
    // Under load the start of op is slow; the kill itself needs far less than the 2000 ms wait.
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(!process_exists(read_pid(&sandbox)), "op was left running");
    assert_eq!(read_end(&sandbox), None);
}

/// SC-184 setup: the scaled timeout; returns the sandbox, the output and the run time.
fn read_timing_out(knob: (&str, &str)) -> (Sandbox, std::process::Output, Duration) {
    let sandbox = Sandbox::new();
    let mut cmd = asking_once(&sandbox);
    cmd.env("SSH_PASS_TEST_OP_TIMEOUT_MS", SCALED_MS.to_string())
        .env(knob.0, knob.1);
    let started = Instant::now();
    let result = sandbox.run(&mut cmd);
    (sandbox, result, started.elapsed())
}

// SC-184 row 1, FR-229, FR-230, E-77: the reason names 60 s, whatever the scaled wait was.
#[test]
fn an_op_that_never_exits_is_killed_at_the_timeout() {
    let (sandbox, result, elapsed) = read_timing_out(("FAKE_OP_READ_SLEEP_MS", "120000"));

    assert_aborted(&sandbox, &result, "1Password read timed out after 60 s");
    assert!(elapsed >= Duration::from_millis(SCALED_MS), "{elapsed:?}");
    assert!(elapsed < PROMPT, "{elapsed:?}");
    assert_eq!(read_end(&sandbox), None);
    assert_eq!(sandbox.op_invocations(), ["read"]);
    assert!(!process_exists(read_pid(&sandbox)));
}

/// Ends the process that `FAKE_OP_READ_HOLD` left behind, also when an assertion fails.
struct Holder(i32);

impl Drop for Holder {
    fn drop(&mut self) {
        // SAFETY: SIGKILL to the PID of the `sleep` that the fake op started.
        unsafe { libc::kill(self.0, libc::SIGKILL) };
    }
}

// SC-184 row 2, A-78: op exited 0 with the value, but a process of it holds stdout open.
#[test]
fn a_process_that_holds_stdout_open_ends_the_read_at_the_timeout_and_is_left_alone() {
    let (sandbox, result, elapsed) = read_timing_out(("FAKE_OP_READ_HOLD", "1"));

    let holder = Holder(
        String::from_utf8(sandbox.record_in("op", "holder_pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap(),
    );
    assert_aborted(&sandbox, &result, "1Password read timed out after 60 s");
    assert!(elapsed >= Duration::from_millis(SCALED_MS), "{elapsed:?}");
    assert!(elapsed < PROMPT, "{elapsed:?}");
    assert_eq!(read_end(&sandbox), Some(b"done".to_vec()));
    assert!(!process_exists(read_pid(&sandbox)), "op was not reaped");
    assert!(process_exists(holder.0), "the holder was signalled");
    assert!(!stderr_of(&result).contains("op-canary"));
}

// BR-13 b, E-78, E-77: a refused or timed out read leaves askpass's stdout closed and empty.
#[test]
fn a_refused_or_timed_out_read_closes_stdout_without_writing() {
    for (knob, value) in [
        ("FAKE_OP_READ_BIG", "1"),
        ("FAKE_OP_READ_SLEEP_MS", "120000"),
    ] {
        let sandbox = Sandbox::new();
        let mut cmd = asking_once(&sandbox);
        cmd.env("FAKE_SSH_SIGTERM", "catch")
            .env("SSH_PASS_TEST_OP_TIMEOUT_MS", SCALED_MS.to_string())
            .env(knob, value);

        let result = sandbox.run(&mut cmd);

        op_support::assert_stdout_closed_empty(&sandbox, &result);
    }
}
