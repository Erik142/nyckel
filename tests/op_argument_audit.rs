//! Suite-wide argument-list audit of the fake `op` (SC-203; FR-240, FR-217). Every `Sandbox`
//! runs `common::op_audit` when its test ends, so no test of the suite can have started `op`
//! with anything but `--version` or `read --no-newline <reference>`. This file proves the audit
//! itself: it accepts the two lists, rejects everything else, and trips a test that breaks it.
#![cfg(feature = "test-backend")]

mod common;
#[path = "op_preflight/support.rs"]
mod op_support;

use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use common::op_audit::violations;
use common::{Sandbox, stderr_of};
use op_support::pass_reference;

/// Writes the records the fake `op` leaves for one start of `kind` with `argv`.
fn record(dir: &Path, kind: &str, nth: usize, argv: &[&str]) {
    let mut log = fs::read_to_string(dir.join("invocations")).unwrap_or_default();
    log.push_str(&format!("{kind}\n"));
    fs::write(dir.join("invocations"), log).unwrap();
    let suffix = if nth == 1 {
        String::new()
    } else {
        format!(".{nth}")
    };
    let raw: Vec<u8> = argv
        .iter()
        .flat_map(|a| [a.as_bytes(), b"\0"].concat())
        .collect();
    fs::write(dir.join(format!("argv_{kind}{suffix}")), raw).unwrap();
}

#[test]
fn a_real_wrapper_run_leaves_only_the_two_allowed_argument_lists() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&mut pass_reference(&sandbox));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.op_invocations(), ["version"]);
    assert_eq!(violations(&sandbox.op_records_dir()), Vec::<String>::new());
}

#[test]
fn a_dir_without_a_log_has_no_violations() {
    let dir = tempfile::tempdir().unwrap();

    assert_eq!(violations(dir.path()), Vec::<String>::new());
}

#[test]
fn both_allowed_lists_pass_also_from_the_second_start_on() {
    let dir = tempfile::tempdir().unwrap();
    record(dir.path(), "version", 1, &["--version"]);
    record(
        dir.path(),
        "read",
        1,
        &["read", "--no-newline", "op://V/i/f"],
    );
    record(
        dir.path(),
        "read",
        2,
        &["read", "--no-newline", "op://V/i/s/f"],
    );

    assert_eq!(violations(dir.path()), Vec::<String>::new());
}

#[test]
fn every_other_argument_list_is_a_violation() {
    let cases: [(&str, &[&str]); 7] = [
        ("other", &["item", "list"]),
        ("version", &["--version", "--format", "json"]),
        ("version", &["-v"]),
        ("read", &["read", "op://V/i/f"]),
        ("read", &["read", "--no-newline", "not-a-reference"]),
        (
            "read",
            &["read", "--no-newline", "op://V/i/f", "--account", "x"],
        ),
        ("read", &["read", "--no-newline"]),
    ];
    for (kind, argv) in cases {
        let dir = tempfile::tempdir().unwrap();
        record(dir.path(), kind, 1, argv);

        let found = violations(dir.path());

        assert_eq!(found.len(), 1, "{kind} {argv:?}: {found:?}");
        assert!(found[0].contains(kind), "{found:?}");
    }
}

#[test]
fn a_violation_after_an_allowed_start_names_the_start() {
    let dir = tempfile::tempdir().unwrap();
    record(
        dir.path(),
        "read",
        1,
        &["read", "--no-newline", "op://V/i/f"],
    );
    record(dir.path(), "read", 2, &["read", "--no-newline", "x"]);

    let found = violations(dir.path());

    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with("start 2 of kind read"), "{found:?}");
}

#[test]
fn a_start_without_a_recorded_argument_list_is_a_violation() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("invocations"), "read\n").unwrap();

    assert_eq!(
        violations(dir.path()),
        ["start 1 of kind read: argv not recorded"]
    );
}

// The hook of every test: a sandbox whose fake `op` saw another list fails its own test.
#[test]
fn a_sandbox_whose_op_was_started_with_other_arguments_fails_its_test_on_drop() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command(sandbox.bin_dir().join("op"));
    cmd.args(["item", "list"]);
    let output = sandbox.run(&mut cmd);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(sandbox.op_invocations(), ["other"]);

    let dropped = catch_unwind(AssertUnwindSafe(move || drop(sandbox)));

    let message = *dropped.unwrap_err().downcast::<String>().unwrap();
    assert!(message.contains("FR-240"), "{message}");
    assert!(message.contains("start 1 of kind other"), "{message}");
    assert!(message.contains("item"), "{message}");
}
