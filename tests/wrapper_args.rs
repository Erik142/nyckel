//! Wrapper mode argument contract: usage errors, entry-name validation, and the argv that the
//! target receives (SC-04, SC-07 wrapper rows, SC-09 to SC-11, SC-18, SC-19).
#![cfg(feature = "test-backend")]

mod common;

use std::fs;

use common::executable::copy_executable;
use common::{Sandbox, stderr_of};

const BAD_NAME: &str = "invalid entry name: use 1 to 128 characters from A-Z a-z 0-9 . _ @ / + -, \
                        not starting with '-'";
const BAD_REFERENCE: &str = "invalid 1Password reference: use op://<vault>/<item>/<field> or \
    op://<vault>/<item>/<section>/<field>, each part made of A-Z a-z 0-9 - _ . and single spaces \
    between them, at most 512 bytes";

/// Replaces the `ssh` of the sandbox by a script that logs every invocation, `-V` included,
/// to `invocations` and answers `-V` with an accepted version. A missing log means that
/// ssh-pass never ran `ssh` at all.
fn install_logging_ssh(sandbox: &Sandbox) {
    sandbox.install_script(
        "ssh",
        r#"echo "$*" >> "$FAKE_SSH_RECORD_DIR/invocations"; echo OpenSSH_9.9p1 >&2"#,
    );
}

fn assert_nothing_started(sandbox: &Sandbox, context: &str) {
    assert!(
        !sandbox.records_dir().join("invocations").exists(),
        "{context}: ssh must not run, not even for -V"
    );
    assert_eq!(
        sandbox.fake_store().total_operations(),
        0,
        "{context}: backend must not be touched"
    );
}

/// Usage error with the exact BR-38 reason (SC-04, SC-111).
fn assert_usage_error(args: &[&str], reason: &str) {
    let sandbox = Sandbox::new();
    install_logging_ssh(&sandbox);

    let output = sandbox.run(&mut sandbox.ssh_pass(args));

    assert_eq!(output.status.code(), Some(2), "{args:?}");
    assert!(output.stdout.is_empty(), "{args:?}");
    let expected = format!("ssh-pass: {reason}\nUsage:");
    assert!(
        stderr_of(&output).starts_with(&expected),
        "{args:?}: {}",
        stderr_of(&output)
    );
    assert_nothing_started(&sandbox, &format!("{args:?}"));
}

#[test]
fn sc04_arguments_that_match_no_mode_are_usage_errors() {
    let cases: [(&[&str], &str); 3] = [
        (&["--pass"], "--pass needs an entry name"),
        (&[], "no arguments"),
        (&["--help", "extra"], "unrecognised arguments"),
    ];
    for (args, reason) in cases {
        assert_usage_error(args, reason);
    }
}

#[test]
fn sc111_argument_lists_that_are_usage_errors() {
    let cases: [(&[&str], &str); 11] = [
        (&["-v"], "no destination after the options"),
        (&["--dry-run"], "no destination after the options"),
        (&["-v", "--dry-run"], "no destination after the options"),
        (&["-v", "-v", "h"], "option -v given twice"),
        (&["-v", "ls"], "-v cannot be used with ls"),
        (
            &["--dry-run", "add", "sw1"],
            "--dry-run cannot be used with add",
        ),
        (&["-v", "--help"], "-v cannot be used with --help"),
        (
            &["--dry-run", "explain", "h"],
            "--dry-run cannot be used with explain",
        ),
        (&["explain"], "explain needs ssh arguments"),
        (
            &["--", "scp", "f", "h:/tmp/"],
            "generic mode needs --pass <entry>",
        ),
        (
            &["-v", "--", "scp", "f", "h:/tmp/"],
            "generic mode needs --pass <entry>",
        ),
    ];
    for (args, reason) in cases {
        assert_usage_error(args, reason);
    }
}

#[test]
fn sc07_invalid_entry_names_are_rejected_before_anything_else() {
    let too_long = "a".repeat(129);
    let rows = [
        ("bad name", BAD_NAME),
        ("-x", BAD_NAME),
        ("op://vault/x", BAD_REFERENCE),
        (&too_long, BAD_NAME),
        ("tab\there", BAD_NAME),
        ("", BAD_NAME),
    ];
    for (bad, reason) in rows {
        assert_usage_error(&["--pass", bad, "h"], reason);
    }
}

#[test]
fn sc07_longest_valid_entry_name_is_accepted() {
    let sandbox = Sandbox::new();
    let name = "a".repeat(128);
    sandbox.fake_store().configure().entry(&name, "pw").save();

    let output = sandbox.run(&mut sandbox.ssh_pass(&["--pass", &name, "h"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.record_list("argv").len(), 3);
}

#[test]
fn sc18_missing_destination_is_a_usage_error() {
    assert_usage_error(
        &["--pass", "router"],
        "no ssh arguments after the entry name",
    );
}

#[test]
fn sc19_missing_command_after_separator_is_a_usage_error() {
    assert_usage_error(&["--pass", "router", "--"], "no command after --");
}

#[test]
fn sc09_plain_mode_passes_injected_option_then_arguments_unchanged() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&mut sandbox.ssh_pass(&[
        "--pass",
        "router",
        "-p",
        "2222",
        "admin@10.0.0.1",
        "uptime",
    ]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(
        sandbox.record_list("argv"),
        [
            "-o",
            "NumberOfPasswordPrompts=1",
            "-p",
            "2222",
            "admin@10.0.0.1",
            "uptime"
        ]
    );
}

#[test]
fn sc09_target_is_the_same_process_and_the_same_file_that_answered_version_probe() {
    let sandbox = Sandbox::new();

    sandbox.run(&mut sandbox.ssh_pass(&["--pass", "router", "h"]));

    let pid = String::from_utf8(sandbox.record("pid")).unwrap();
    let env = sandbox.record_list("env");
    assert!(
        env.contains(&format!("SSH_PASS_WRAPPER_PID={pid}")),
        "{pid}"
    );
    let exe = String::from_utf8(sandbox.record("exe")).unwrap();
    assert_eq!(
        fs::canonicalize(exe).unwrap(),
        fs::canonicalize(sandbox.bin_dir().join("ssh")).unwrap()
    );
}

#[test]
fn sc09_first_ssh_on_path_is_the_one_that_runs() {
    let sandbox = Sandbox::new();
    let later = tempfile::tempdir().unwrap();
    copy_executable(common::FAKE_SSH_EXE, later.path().join("ssh"));
    let path = format!("{}:{}", sandbox.bin_dir().display(), later.path().display());
    let mut cmd = sandbox.ssh_pass(&["--pass", "router", "h"]);

    sandbox.run(cmd.env("PATH", path));

    let exe = String::from_utf8(sandbox.record("exe")).unwrap();
    assert_eq!(
        fs::canonicalize(exe).unwrap(),
        fs::canonicalize(sandbox.bin_dir().join("ssh")).unwrap()
    );
}

#[test]
fn sc10_injected_option_precedes_a_user_supplied_prompt_count() {
    let sandbox = Sandbox::new();

    sandbox.run(&mut sandbox.ssh_pass(&[
        "--pass",
        "router",
        "-o",
        "NumberOfPasswordPrompts=3",
        "h",
    ]));

    assert_eq!(
        sandbox.record_list("argv"),
        [
            "-o",
            "NumberOfPasswordPrompts=1",
            "-o",
            "NumberOfPasswordPrompts=3",
            "h"
        ]
    );
}

#[test]
fn sc11_generic_mode_passes_arguments_exactly_and_keeps_the_pid() {
    let sandbox = Sandbox::new();
    sandbox.catch_all_config("router");

    let output = sandbox.run(&mut sandbox.ssh_pass(&[
        "--pass",
        "router",
        "--",
        "scp",
        "-P",
        "2222",
        "f",
        "admin@h:/tmp/",
    ]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(
        sandbox.record_list_in("scp", "argv"),
        ["-P", "2222", "f", "admin@h:/tmp/"]
    );
    let pid = String::from_utf8(sandbox.record_in("scp", "pid")).unwrap();
    let env = sandbox.record_list_in("scp", "env");
    assert!(
        env.contains(&format!("SSH_PASS_WRAPPER_PID={pid}")),
        "{pid}"
    );
}
