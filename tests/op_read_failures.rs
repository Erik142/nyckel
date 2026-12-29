//! A failed `op read` at the password prompt aborts the connection and is never delegated or
//! retried (FR-24, FR-231, FR-232, FR-235, FR-244, FR-245, BR-46 f and g, E-75, E-76); the
//! release record exists before `op` runs (SC-197), a large stderr does not block (SC-196).
//! Revision 3.1: a bidi override in `op`'s stderr is shown as `?` (SC-209), and an `op` that
//! only an empty or relative `PATH` element reaches is not found (SC-213).
#![cfg(feature = "test-backend")]

#[path = "abort/support.rs"]
mod abort_support;
mod common;
#[path = "op_read/support.rs"]
mod op_support;
#[path = "release/support.rs"]
mod support;

use std::fs;
use std::path::Path;
use std::time::Duration;

use abort_support::assert_ended_by_signal;
use common::executable::{copy_executable, write_executable};
use common::{FAKE_OP_EXE, OP_CANARY, Sandbox, stderr_of};
use op_support::{
    REFERENCE, asking, asking_once, assert_aborted, assert_ended_in_time, process_exists, read_end,
    read_pid,
};
use support::{PASSWORD_PROMPT, record_names, wait_until};

/// A directory inside the sandbox that holds `op` with `mode` (NFR-21 accepts it).
fn path_with_op(sandbox: &Sandbox, mode: u32) -> String {
    let dir = sandbox.bin_dir().join("only-op");
    fs::create_dir_all(&dir).unwrap();
    let op = dir.join("op");
    write_executable(&op, b"not a program", mode);
    format!("{}:/usr/bin:/bin", dir.display())
}

// SC-183 rows 1, 3, 4, 5: the cause is the first stderr line (cut at 200 bytes, display form)
// or the exit status.
#[test]
fn a_non_zero_exit_aborts_with_the_first_stderr_line_or_the_status() {
    let long = format!("{}\nsecond\n", "x".repeat(300));
    let cut_at_200 = format!("{}ZY\ntail\n", "\x01".repeat(199));
    let cases: [(&str, Option<&str>, String); 5] = [
        (
            "1",
            Some("[ERROR] 2026/12/13 10:00:00 authorization prompt dismissed\n"),
            "1Password read failed: [ERROR] 2026/12/13 10:00:00 authorization prompt dismissed"
                .to_owned(),
        ),
        ("6", None, "1Password read failed: exit status 6".to_owned()),
        (
            "1",
            Some(&long),
            format!("1Password read failed: {}", "x".repeat(200)),
        ),
        (
            "1",
            Some("a\x1b[2Jb\n"),
            "1Password read failed: a^[[2Jb".to_owned(),
        ),
        (
            "1",
            Some(&cut_at_200),
            format!("1Password read failed: {}Z", "^A".repeat(199)),
        ),
    ];
    for (code, stderr, reason) in cases {
        let sandbox = Sandbox::new();
        let mut cmd = asking_once(&sandbox);
        cmd.env("FAKE_OP_READ_EXIT", code);
        if let Some(text) = stderr {
            cmd.env("FAKE_OP_READ_STDERR", text);
        }

        let output = sandbox.run(&mut cmd);

        assert_aborted(&sandbox, &output, &reason);
        assert_eq!(sandbox.op_invocations(), ["read"], "{reason}");
        assert!(!process_exists(op_support::read_pid(&sandbox)), "{reason}");
    }
}

// BR-46 f: an empty first line is no cause; the status is, even when a later line has text.
#[test]
fn an_empty_first_stderr_line_falls_back_to_the_exit_status() {
    let sandbox = Sandbox::new();
    let mut cmd = asking_once(&sandbox);
    cmd.env("FAKE_OP_READ_EXIT", "3")
        .env("FAKE_OP_READ_STDERR", "\nsecond\n");

    let output = sandbox.run(&mut cmd);

    assert_aborted(&sandbox, &output, "1Password read failed: exit status 3");
    assert!(!stderr_of(&output).contains("second"));
}

// BR-47: the test knob starts with SSH_PASS_, so the op child never sees it.
#[test]
fn the_timeout_knob_does_not_reach_the_op_child() {
    let sandbox = Sandbox::new();
    let mut cmd = asking_once(&sandbox);
    cmd.env("SSH_PASS_TEST_OP_TIMEOUT_MS", "60000");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let env = sandbox.op_record_list("env_read");
    assert!(!env.iter().any(|var| var.contains("TIMEOUT_MS")), "{env:?}");
}

// SC-183 row 2
#[test]
fn a_reference_without_an_item_aborts_with_the_error_line_of_op() {
    let sandbox = Sandbox::new();
    sandbox.op_table(&[("op://Infra/other/password", "x")]);

    let output = sandbox.run(&mut asking_once(&sandbox));

    let reason = format!("1Password read failed: [ERROR] fake-op: no item for {REFERENCE}");
    assert_aborted(&sandbox, &output, &reason);
    assert_eq!(sandbox.op_invocations(), ["read"]);
}

// SC-183 row 6, FR-244
#[test]
fn an_op_killed_by_a_signal_aborts_with_the_signal_number() {
    let sandbox = Sandbox::new();
    let mut cmd = asking_once(&sandbox);
    cmd.env("FAKE_OP_READ_KILL", "1");

    let output = sandbox.run(&mut cmd);

    assert_aborted(
        &sandbox,
        &output,
        "1Password read failed: killed by signal 9",
    );
    assert_eq!(sandbox.op_invocations(), ["read"]);
    assert_eq!(read_end(&sandbox), None);
}

// SC-183 row 7, FR-244: a killed op that had written to stderr names that line.
#[test]
fn an_op_killed_by_a_signal_names_its_stderr_line_when_it_has_one() {
    let sandbox = Sandbox::new();
    let mut cmd = asking_once(&sandbox);
    cmd.env("FAKE_OP_READ_KILL", "1")
        .env("FAKE_OP_READ_STDERR", "[ERROR] interrupted\n");

    let output = sandbox.run(&mut cmd);

    assert_aborted(
        &sandbox,
        &output,
        "1Password read failed: [ERROR] interrupted",
    );
}

// SC-183 row 8, FR-232, E-75
#[test]
fn an_askpass_path_without_op_aborts_with_op_not_found() {
    let sandbox = Sandbox::new();
    let empty = sandbox.bin_dir().join("empty");
    fs::create_dir(&empty).unwrap();
    let mut cmd = asking_once(&sandbox);
    cmd.env("PATH", format!("{}:/usr/bin:/bin", empty.display()));

    let output = sandbox.run(&mut cmd);

    assert_aborted(&sandbox, &output, "1Password unavailable: op not found");
    assert_eq!(sandbox.op_invocations(), Vec::<String>::new());
}

// SC-183 row 9, FR-245, E-75
#[test]
fn an_op_file_that_cannot_be_started_aborts_with_the_os_error() {
    let sandbox = Sandbox::new();
    let mut cmd = asking_once(&sandbox);
    cmd.env("PATH", path_with_op(&sandbox, 0o644));

    let output = sandbox.run(&mut cmd);

    assert_ended_by_signal(&output, libc::SIGTERM);
    let stderr = stderr_of(&output);
    let line = stderr
        .lines()
        .find(|line| line.starts_with("ssh-pass: 1Password unavailable: cannot run op: "))
        .unwrap_or_else(|| panic!("no unavailable line in {stderr:?}"));
    assert!(line.contains("Permission denied"), "{line}");
    assert!(line.ends_with("; aborting connection"), "{line}");
    assert!(line.contains(&format!("(entry '{REFERENCE}')")), "{line}");
    assert_eq!(sandbox.op_invocations(), Vec::<String>::new());
}

// SC-186, FR-235
#[test]
fn a_second_password_prompt_starts_no_second_read() {
    let sandbox = Sandbox::new();
    let prompts = format!("(admin@h) Password: \n{PASSWORD_PROMPT}");

    let output = sandbox.run(&mut asking(&sandbox, &prompts));

    assert_ended_by_signal(&output, libc::SIGTERM);
    assert_eq!(sandbox.record("answer"), OP_CANARY.as_bytes());
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains(REFERENCE) && stderr.contains("aborting connection"),
        "{stderr}"
    );
    assert_eq!(sandbox.op_invocations(), ["read"]);
}

// SC-196, BR-46 c
#[test]
fn a_large_stderr_does_not_block_the_read() {
    let sandbox = Sandbox::new();
    let mut cmd = asking_once(&sandbox);
    cmd.env("FAKE_OP_READ_STDERR_BIG", "1");

    // Undrained, op would block until the 60 s read timeout, past the runner's 30 s limit.
    let output = sandbox.run(&mut cmd);
    assert_ended_in_time(&sandbox, Duration::ZERO);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.record("answer"), OP_CANARY.as_bytes());
    assert_eq!(read_end(&sandbox), Some(b"done".to_vec()));
}

/// Waits for the read invocation, returns what the release records hold, and then lets `op`
/// go on. The go file is written in every case, so that a failed wait cannot hang the op.
fn observe_records_then_release(
    argv: &Path,
    records: &Path,
    go: &Path,
) -> std::thread::Result<Vec<Vec<u8>>> {
    let seen = std::panic::catch_unwind(|| {
        wait_until("the read invocation", || argv.exists());
        record_names(records)
            .into_iter()
            .map(|name| fs::read(records.join(name)).expect("read the release record"))
            .collect()
    });
    fs::write(go, b"").unwrap();
    seen
}

// SC-197, FR-22, BR-24 step 4: while op waits, the record is there and holds no secret.
#[test]
fn the_release_record_exists_before_op_runs_and_holds_no_secret() {
    let sandbox = Sandbox::new();
    let go_dir = tempfile::tempdir().unwrap();
    let go = go_dir.path().join("go");
    let mut cmd = asking_once(&sandbox);
    cmd.env("FAKE_OP_READ_WAIT", &go);
    let argv = sandbox.op_records_dir().join("argv_read");
    let records = sandbox.release_record_dir();
    let observer = std::thread::spawn(move || observe_records_then_release(&argv, &records, &go));

    let output = sandbox.run(&mut cmd);

    let contents = observer.join().unwrap().expect("observer failed");
    assert_eq!(contents.len(), 1, "release records seen while op waited");
    // A record that could not be read or is still empty would hold no secret either.
    let record = String::from_utf8_lossy(&contents[0]);
    assert!(record.ends_with(&format!("\n{REFERENCE}\n")), "{record:?}");
    assert!(!record.contains("op-canary"), "the record holds the secret");
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.record("answer"), OP_CANARY.as_bytes());
    assert!(!process_exists(read_pid(&sandbox)));
}

// SC-209: BR-21 h, i, BR-46 f
#[test]
fn a_bidi_override_in_the_stderr_of_op_is_made_visible() {
    let sandbox = Sandbox::new();
    let mut cmd = asking_once(&sandbox);
    cmd.env("FAKE_OP_READ_EXIT", "1")
        .env("FAKE_OP_READ_STDERR", "[ERROR] \u{202E}dekcol\n");

    let output = sandbox.run(&mut cmd);

    assert_aborted(&sandbox, &output, "1Password read failed: [ERROR] ?dekcol");
    assert!(
        !output.stderr.windows(3).any(|w| w == "\u{202E}".as_bytes()),
        "U+202E reached stderr: {:?}",
        stderr_of(&output)
    );
    assert!(output.stdout.is_empty());
}

/// A directory with a copy of the fake `op`, and `sub` below it with another one. Under `bin/`,
/// which the canary sweep leaves out like the fake `op` itself.
fn dir_with_op_and_sub(sandbox: &Sandbox) -> std::path::PathBuf {
    let dir = sandbox.bin_dir().join("cwd");
    fs::create_dir_all(dir.join("sub")).unwrap();
    for op in [dir.join("op"), dir.join("sub").join("op")] {
        copy_executable(FAKE_OP_EXE, &op);
    }
    dir
}

// SC-213: BR-46 a, f, g, FR-232, E-75, A-81
#[test]
fn an_op_reachable_only_through_an_empty_or_relative_path_element_is_not_found_at_the_prompt() {
    for row in 0..5 {
        let sandbox = Sandbox::new();
        let cwd = dir_with_op_and_sub(&sandbox);
        let empty = sandbox.bin_dir().join("empty");
        fs::create_dir(&empty).unwrap();
        let (c, e) = (cwd.display(), empty.display());
        let path = match row {
            0 => ".".to_owned(),
            1 => format!(":{e}"),
            2 => format!("{e}:"),
            3 => format!("sub:{e}"),
            _ => c.to_string(),
        };
        let mut cmd = asking_once(&sandbox);
        cmd.env("PATH", &path).current_dir(&cwd);

        let output = sandbox.run(&mut cmd);

        if row == 4 {
            assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
            assert_eq!(sandbox.record("answer"), OP_CANARY.as_bytes());
            assert_eq!(sandbox.op_invocations(), ["read"]);
        } else {
            assert_aborted(&sandbox, &output, "1Password unavailable: op not found");
            assert_eq!(
                sandbox.op_invocations(),
                Vec::<String>::new(),
                "PATH {path}"
            );
        }
    }
}
