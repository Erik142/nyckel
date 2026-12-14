//! The ways the availability check of a 1Password entry fails (SC-191; FR-219, FR-220, BR-45 a,
//! b, d, BR-40 e, E-73, E-74): exit 5, the line `1Password unavailable: <cause>`, no target, no
//! `op read`. `op` is always the fake `op` of the sandbox (NFR-20). Revision 3.1: an `op` that
//! only an empty or relative `PATH` element reaches is not found (SC-214, A-81).
#![cfg(feature = "test-backend")]

mod common;
#[path = "op_preflight/support.rs"]
mod op_support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use common::{FAKE_OP_EXE, FAKE_SSH_EXE, Sandbox, stderr_of};
use op_support::{REFERENCE, assert_unavailable, pass_reference, target_started};

/// Scaled replacement of the 5 s limit (test-backend builds only). Only the row whose fake `op`
/// sleeps 30 s uses it, so a slow machine cannot turn another row into a timeout.
const SCALED_LIMIT_MS: &str = "2500";

/// Runs the wrapper with the fake `op` knobs and checks the cause; `op --version` ran once.
fn assert_cause(knobs: &[(&str, &str)], cause: &str) {
    let sandbox = Sandbox::new();
    let mut cmd = pass_reference(&sandbox);
    cmd.envs(knobs.iter().copied());

    let output = sandbox.run(&mut cmd);

    assert_unavailable(&sandbox, &output, cause);
    assert_eq!(sandbox.op_invocations(), ["version"], "{cause:.60}");
}

// SC-191, BR-45 b, d: the version text
#[test]
fn an_unusable_version_text_is_exit_5_with_its_cause() {
    let long_line = "x".repeat(300);
    let no_lf = format!("2{}", "9".repeat(5000));
    assert_cause(
        &[("FAKE_OP_VERSION", "1.12.4")],
        "op 1.12.4 is older than 2.0.0",
    );
    assert_cause(
        &[("FAKE_OP_VERSION", "op version 2")],
        "unrecognised op version 'op version 2'",
    );
    assert_cause(&[("FAKE_OP_VERSION", "")], "unrecognised op version ''");
    // 200 raw bytes of the quoted line, not 201
    assert_cause(
        &[("FAKE_OP_VERSION", &long_line)],
        &format!("unrecognised op version '{}'", &long_line[..200]),
    );
    // no LF: the first 4096 bytes are the first line, quoted at 200
    assert_cause(
        &[("FAKE_OP_VERSION", &no_lf), ("FAKE_OP_VERSION_NO_LF", "1")],
        &format!("unrecognised op version '{}'", &no_lf[..200]),
    );
}

// SC-191, BR-45 b, d: the child fails
#[test]
fn a_failing_child_is_exit_5_with_its_stderr_line_or_status() {
    assert_cause(
        &[
            ("FAKE_OP_VERSION_EXIT", "3"),
            ("FAKE_OP_VERSION_STDERR", "boom\n"),
        ],
        "op --version failed: boom",
    );
    assert_cause(
        &[("FAKE_OP_VERSION_EXIT", "3")],
        "op --version failed: exit status 3",
    );
    assert_cause(
        &[("FAKE_OP_VERSION_KILL", "1")],
        "op --version failed: killed by signal 9",
    );
    // a control byte of the child is shown in display form (BR-21)
    assert_cause(
        &[
            ("FAKE_OP_VERSION_EXIT", "3"),
            ("FAKE_OP_VERSION_STDERR", "a\u{1b}b\n"),
        ],
        "op --version failed: a^[b",
    );
}

// SC-191, BR-45 b: no answer within the limit
#[test]
fn an_op_version_that_does_not_finish_is_killed_and_reaped() {
    let sandbox = Sandbox::new();
    let mut cmd = pass_reference(&sandbox);
    cmd.env("FAKE_OP_VERSION_SLEEP_MS", "30000")
        .env("SSH_PASS_TEST_OP_VERSION_TIMEOUT_MS", SCALED_LIMIT_MS);

    let output = sandbox.run(&mut cmd);

    assert_unavailable(&sandbox, &output, "op --version timed out");
    // BR-47: the test knob is an SSH_PASS_ variable, so the child never sees it.
    let env = sandbox.op_record_list("env_version");
    assert!(!env.iter().any(|v| v.starts_with("SSH_PASS_")), "{env:?}");
    let pid: u32 = String::from_utf8(sandbox.record_in("op", "pid_version"))
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        !process_exists(pid),
        "the op --version process is still there"
    );
    assert!(!sandbox.op_records_dir().join("version_end").exists());
}

fn process_exists(pid: u32) -> bool {
    // SAFETY: signal 0 only checks that the process exists; no memory is involved.
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

// SC-191, BR-45 a: lookup failures
#[test]
fn a_missing_or_unrunnable_op_is_exit_5() {
    let missing = Sandbox::new();
    missing.remove_op();
    let output = missing.run(&mut pass_reference(&missing));
    assert_unavailable(&missing, &output, "op not found");

    let not_executable = Sandbox::new();
    let op = not_executable.bin_dir().join("op");
    fs::set_permissions(&op, fs::Permissions::from_mode(0o644)).unwrap();
    let output = not_executable.run(&mut pass_reference(&not_executable));
    assert_unavailable(
        &not_executable,
        &output,
        &format!("op is not executable: {}", op.display()),
    );
    assert_eq!(not_executable.op_invocations(), Vec::<String>::new());
}

// SC-191: a file that is executable but no program
#[test]
fn an_op_that_cannot_be_started_is_exit_5_with_the_os_description() {
    let sandbox = Sandbox::new();
    let op = sandbox.bin_dir().join("op");
    fs::write(&op, "not a program").unwrap();
    fs::set_permissions(&op, fs::Permissions::from_mode(0o755)).unwrap();

    let output = sandbox.run(&mut pass_reference(&sandbox));

    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(5), "{stderr}");
    // macOS runs a file without `#!` line through /bin/sh instead of failing with ENOEXEC, so
    // there the check fails on the shell's exit status instead of a start failure.
    let cause = if cfg!(target_os = "linux") {
        "cannot run op: "
    } else {
        "op --version failed: "
    };
    assert!(
        stderr.starts_with(&format!("ssh-pass: 1Password unavailable: {cause}")),
        "{stderr}"
    );
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(!target_started(&sandbox));
}

// SC-191 (BR-40 e): mapping mode never falls back to pass-through, and a command target is
// not started either
#[test]
fn a_failing_check_ends_mapping_and_generic_mode_without_the_target() {
    let sandbox = Sandbox::new();
    sandbox.remove_op();
    sandbox.write_config(&format!(
        "[[host]]\nmatch = \"admin@h\"\nentry = \"{REFERENCE}\"\n"
    ));
    let output = sandbox.run(&mut sandbox.ssh_pass(&["admin@h"]));
    assert_unavailable(&sandbox, &output, "op not found");

    let generic = Sandbox::new();
    generic.remove_op();
    generic.catch_all_config(REFERENCE);
    let output = generic.run(&mut generic.ssh_pass(&[
        "--pass",
        REFERENCE,
        "--",
        "scp",
        "f",
        "admin@h:/tmp/",
    ]));
    assert_unavailable(&generic, &output, "op not found");
    assert!(!generic.records_dir().join("scp/argv").exists());
}

/// The directories of SC-214, under `bin/`, which the canary sweep leaves out like the fake
/// `op` itself: `cwd` with a fake `op` and `cwd/sub` with another, and `s` with only `ssh`.
fn cwd_with_op_and_ssh_only_dir(sandbox: &Sandbox) -> (PathBuf, PathBuf) {
    let (cwd, ssh_only) = (sandbox.bin_dir().join("cwd"), sandbox.bin_dir().join("s"));
    fs::create_dir_all(cwd.join("sub")).unwrap();
    fs::create_dir(&ssh_only).unwrap();
    for op in [cwd.join("op"), cwd.join("sub").join("op")] {
        fs::copy(FAKE_OP_EXE, &op).unwrap();
        fs::set_permissions(&op, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::copy(FAKE_SSH_EXE, ssh_only.join("ssh")).unwrap();
    (cwd, ssh_only)
}

/// Builds a row's `PATH` from the `cwd` and `s` directories.
type PathOf = fn(&str, &str) -> String;

/// What a row of SC-214 expects.
#[derive(Clone, Copy, PartialEq)]
enum Outcome {
    Exit5,
    /// Exit 5 of `--dry-run`, whose report on stdout ends at `entry status: unavailable`.
    DryRunExit5,
    Connects,
}

// SC-214: BR-45 a, d, FR-219, FR-220, E-73, A-81
#[test]
fn an_op_reachable_only_through_an_empty_or_relative_path_element_is_exit_5() {
    let rows: [(PathOf, Outcome); 6] = [
        (|_, s| format!(".:{s}"), Outcome::Exit5),
        (|_, s| format!(":{s}"), Outcome::Exit5),
        (|_, s| format!("{s}:"), Outcome::Exit5),
        (|_, s| format!("sub:{s}"), Outcome::Exit5),
        (|_, s| format!(".:{s}"), Outcome::DryRunExit5),
        (|c, s| format!("{c}:{s}"), Outcome::Connects),
    ];
    for (path_of, outcome) in rows {
        let sandbox = Sandbox::new();
        let (cwd, ssh_only) = cwd_with_op_and_ssh_only_dir(&sandbox);
        let path = path_of(&cwd.display().to_string(), &ssh_only.display().to_string());
        let mut cmd = if outcome == Outcome::DryRunExit5 {
            sandbox.ssh_pass(&["--dry-run", "--pass", REFERENCE, "h"])
        } else {
            pass_reference(&sandbox)
        };
        cmd.env("PATH", &path).current_dir(&cwd);

        let output = sandbox.run(&mut cmd);

        match outcome {
            Outcome::Exit5 => assert_unavailable(&sandbox, &output, "op not found"),
            Outcome::DryRunExit5 => {
                assert_eq!(output.status.code(), Some(5), "PATH {path}");
                let stderr = stderr_of(&output);
                let line = "ssh-pass: 1Password unavailable: op not found";
                assert!(stderr.lines().any(|l| l == line), "{stderr}");
                assert!(!target_started(&sandbox));
                assert_eq!(sandbox.fake_store().total_operations(), 0);
            }
            Outcome::Connects => assert!(target_started(&sandbox), "{}", stderr_of(&output)),
        }
        if outcome != Outcome::Connects {
            assert_eq!(
                sandbox.op_invocations(),
                Vec::<String>::new(),
                "PATH {path}"
            );
        }
    }
}
