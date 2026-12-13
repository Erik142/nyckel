//! `explain`, `--dry-run` and `-v` with a 1Password entry (SC-192, SC-193; FR-218, BR-45 c and
//! d, BR-36 items 7 and 8, BR-35 a item 7a and b item 5a, A-70, E-73). The report never starts
//! `op`; `-v` shows how the read ended and never the value. `op` is always the fake `op` of the
//! sandbox (NFR-20).
#![cfg(feature = "test-backend")]

#[path = "abort/support.rs"]
mod abort_support;
mod common;
#[path = "op_preflight/support.rs"]
mod op_support;
#[path = "op_read/support.rs"]
mod read_support;
#[path = "release/support.rs"]
mod support;

use std::process::{Command, Output};

use common::{OP_CANARY, Sandbox, stderr_of, stdout_of};
use op_support::{REFERENCE, target_started};
use read_support::{asking_once, assert_aborted};
use support::{PASSWORD_PROMPT, install_orig_askpass};

const PREFIX: &str = "ssh-pass: debug: ";
const SPACED: &str = "op://Private/Core switch/password";
const ADMIN_RULE: &str = "[[host]]\nmatch = \"admin@h\"\nentry = \"op://Infra/router/password\"\n";
const TAIL: &str = "backend: 1Password\nentry status: not checked (1Password)\n";
const WRAPPER_HEAD: &str =
    "rule: --pass\nentry: op://Infra/router/password\nhost check: none (--pass)\n";

/// Runs `args` after `setup` and returns the output and the sandbox.
fn run_with(setup: impl FnOnce(&Sandbox), args: &[&str]) -> (Sandbox, Output) {
    let sandbox = Sandbox::new();
    setup(&sandbox);
    let output = sandbox.run(&mut sandbox.ssh_pass(args));
    (sandbox, output)
}

/// FR-218 and SC-192: the report, and not one `op` start, target start or backend call.
fn assert_report(sandbox: &Sandbox, output: &Output, code: i32, report: &str) {
    let report = report
        .replace("<P>", &sandbox.config_path().display().to_string())
        .replace("<S>", &sandbox.bin_dir().join("ssh").display().to_string());
    assert_eq!(output.status.code(), Some(code), "{}", stderr_of(output));
    assert_eq!(stdout_of(output), report);
    assert_eq!(sandbox.op_invocations(), Vec::<String>::new(), "op ran");
    assert!(!target_started(sandbox), "the connecting ssh ran");
    assert!(!sandbox.records_dir().join("scp/argv").exists(), "scp ran");
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

fn mapping_head(reference: &str) -> String {
    format!(
        "destination: admin@h\nrule: <P>:1 admin@h\nentry: {reference}\nhost check: each password \
         prompt\n"
    )
}

// SC-192 rows 1 and 2
#[test]
fn explain_and_dry_run_of_a_rule_report_1password_without_starting_op() {
    let head = mapping_head(REFERENCE);
    let command = "command: <S> -o NumberOfPasswordPrompts=1 admin@h\n";
    for (args, extra) in [
        (["explain", "admin@h"], ""),
        (["--dry-run", "admin@h"], command),
    ] {
        let (sandbox, output) = run_with(|s| s.write_config(ADMIN_RULE), &args);

        assert_report(&sandbox, &output, 0, &format!("{head}{TAIL}{extra}"));
    }
}

// SC-192 row 3, and the default entry (BR-36 item 6)
#[test]
fn a_spaced_reference_and_the_default_report_the_same_rows() {
    let (sandbox, output) = run_with(|_| (), &["--dry-run", "--pass", SPACED, "admin@h"]);
    assert_report(
        &sandbox,
        &output,
        0,
        &format!(
            "rule: --pass\nentry: {SPACED}\nhost check: none (--pass)\n{TAIL}command: <S> -o \
             NumberOfPasswordPrompts=1 admin@h\n"
        ),
    );

    let (sandbox, output) = run_with(
        |s| s.write_config(&format!("default = \"{REFERENCE}\"\n")),
        &["explain", "bob@x"],
    );
    assert_report(
        &sandbox,
        &output,
        0,
        &format!(
            "destination: bob@x\nrule: default\nentry: {REFERENCE}\nhost check: none (default \
             entry)\n{TAIL}"
        ),
    );
}

// SC-192 last row: generic mode, fake scp is not started
#[test]
fn generic_mode_dry_run_reports_the_binding_and_starts_nothing() {
    let args = [
        "--dry-run",
        "--pass",
        REFERENCE,
        "--",
        "scp",
        "f",
        "admin@h:/tmp/",
    ];

    let (sandbox, output) = run_with(|s| s.write_config(ADMIN_RULE), &args);

    assert_report(
        &sandbox,
        &output,
        0,
        &format!(
            "rule: --pass\nbinding: <P>:1 admin@h\nentry: {REFERENCE}\nhost check: each password \
             prompt\n{TAIL}command: scp f admin@h:/tmp/\n"
        ),
    );
}

// SC-192 rows 4 and 5, BR-45 d, E-73: no `op` on PATH
#[test]
fn a_missing_op_ends_the_report_at_unavailable_with_exit_5() {
    let unavailable = "backend: 1Password\nentry status: unavailable\n";
    let rows: [(&[&str], String); 2] = [
        (
            &["explain", "admin@h"],
            format!("{}{unavailable}", mapping_head(REFERENCE)),
        ),
        (
            &["--dry-run", "--pass", REFERENCE, "admin@h"],
            format!("{WRAPPER_HEAD}{unavailable}"),
        ),
    ];
    for (args, report) in rows {
        let (sandbox, output) = run_with(
            |s| {
                s.write_config(ADMIN_RULE);
                s.remove_op();
            },
            args,
        );

        assert_report(&sandbox, &output, 5, &report);
        assert_eq!(
            stderr_of(&output),
            "ssh-pass: 1Password unavailable: op not found\n"
        );
    }
}

fn debug_lines(output: &Output) -> Vec<String> {
    stderr_of(output)
        .lines()
        .filter_map(|line| line.strip_prefix(PREFIX))
        .map(str::to_owned)
        .collect()
}

fn position(lines: &[String], starts_with: &str) -> usize {
    lines
        .iter()
        .position(|line| line.starts_with(starts_with))
        .unwrap_or_else(|| panic!("no debug line {starts_with:?} in {lines:#?}"))
}

fn op_path(sandbox: &Sandbox) -> String {
    sandbox.bin_dir().join("op").display().to_string()
}

// BR-35 a item 7a: the check of `explain` and `--dry-run` logs that `op` was found, not started
#[test]
fn v_with_explain_and_dry_run_logs_that_op_was_found_and_not_started() {
    for args in [["-v", "explain", "admin@h"], ["-v", "--dry-run", "admin@h"]] {
        let (sandbox, output) = run_with(|s| s.write_config(ADMIN_RULE), &args);

        let lines = debug_lines(&output);
        let found = format!("op: {}: found, not started", op_path(&sandbox));
        assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
        assert!(position(&lines, "host check: ") < position(&lines, &found));
        assert_eq!(sandbox.op_invocations(), Vec::<String>::new(), "op ran");
        assert!(!stdout_of(&output).contains("op: "), "debug line on stdout");
    }
}

/// A wrapper run: fake ssh asks one password prompt for `REFERENCE`, as `-v` with `extra`.
fn asking(sandbox: &Sandbox, flags: &[&str]) -> Command {
    let orig = install_orig_askpass(sandbox);
    let mut args = flags.to_vec();
    args.extend(["--pass", REFERENCE, "admin@10.0.0.1"]);
    let mut cmd = sandbox.ssh_pass(&args);
    cmd.env("FAKE_SSH_PROMPTS", PASSWORD_PROMPT)
        .env("SSH_ASKPASS", orig);
    cmd
}

// SC-193
#[test]
fn v_logs_the_version_and_how_the_read_ended_after_a_successful_read_and_never_the_value() {
    let sandbox = Sandbox::new();
    let mut cmd = asking(&sandbox, &["-v"]);
    cmd.env(
        "FAKE_OP_READ_STDERR",
        "warning: a newer version of op is available\n",
    );

    let output = sandbox.run(&mut cmd);

    let lines = debug_lines(&output);
    let op = op_path(&sandbox);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let host_check = position(&lines, "host check: none (--pass)");
    let version = lines
        .iter()
        .position(|l| *l == format!("op: {op}: version 2.41.1"))
        .expect("the version line");
    assert!(
        host_check < version && version < position(&lines, "exec: "),
        "{lines:#?}"
    );
    let ended = position(&lines, &format!("1Password: {op}: exit status 0 after "));
    let stderr_line = lines
        .iter()
        .position(|l| l == "1Password: stderr: warning: a newer version of op is available")
        .expect("the stderr line");
    assert_eq!(stderr_line, ended + 1, "{lines:#?}");
    assert!(
        stderr_line < position(&lines, "action: release"),
        "{lines:#?}"
    );
    assert_eq!(sandbox.record("answer"), OP_CANARY.as_bytes());
    assert!(!stderr_of(&output).contains("op-canary"));
    sandbox.assert_no_canary();
}

// SC-193, last row: op's stderr after a successful read is shown only with -v
#[test]
fn without_v_the_stderr_of_a_successful_read_is_not_shown() {
    let sandbox = Sandbox::new();
    let mut cmd = asking(&sandbox, &[]);
    cmd.env(
        "FAKE_OP_READ_STDERR",
        "warning: a newer version of op is available\n",
    );

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert!(!stderr_of(&output).contains("newer version"));
    assert!(debug_lines(&output).is_empty());
}

// BR-35 b item 5a: a failed read; the stderr line is cut at 200 bytes, in display form
#[test]
fn v_logs_a_failed_read_with_status_and_the_first_stderr_line_in_display_form() {
    let sandbox = Sandbox::new();
    let long = format!("a\x1b[2J{}\nsecond line\n", "x".repeat(300));
    let mut cmd = asking(&sandbox, &["-v"]);
    cmd.env("FAKE_OP_READ_EXIT", "1")
        .env("FAKE_OP_READ_STDERR", long);

    let output = sandbox.run(&mut cmd);

    let lines = debug_lines(&output);
    let op = op_path(&sandbox);
    let ended = position(&lines, &format!("1Password: {op}: exit status 1 after "));
    let shown = format!("1Password: stderr: a^[[2J{}", "x".repeat(200 - 5));
    assert_eq!(lines[ended + 1], shown, "{lines:#?}");
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("action: abort: 1Password read failed: a^[[2J"))
    );
    assert!(!lines.iter().any(|l| l.contains("second line")));
    assert!(!stderr_of(&output).contains("op-canary"));
}

// BR-35 b item 5a: an empty stderr gives no stderr line; a signal names the signal
#[test]
fn v_logs_no_stderr_line_for_an_empty_stderr() {
    let sandbox = Sandbox::new();
    let mut cmd = asking(&sandbox, &["-v"]);
    cmd.env("FAKE_OP_READ_KILL", "1");

    let output = sandbox.run(&mut cmd);

    let lines = debug_lines(&output);
    let op = op_path(&sandbox);
    position(
        &lines,
        &format!("1Password: {op}: killed by signal 9 after "),
    );
    assert!(
        !lines.iter().any(|l| l.starts_with("1Password: stderr:")),
        "{lines:#?}"
    );
    sandbox.assert_no_canary();
}

// BR-35 b item 5a: an oversize output ends the child by SIGKILL; no byte of it is logged
#[test]
fn v_logs_the_sigkill_of_a_child_whose_output_is_too_long() {
    let sandbox = Sandbox::new();
    let raw = sandbox.bin_dir().join("raw-output");
    std::fs::write(&raw, vec![b'a'; 1025]).unwrap();
    let mut cmd = asking_once(&sandbox);
    cmd.env("SSH_PASS_VERBOSE", "1")
        .env("FAKE_OP_READ_RAW_FILE", &raw);

    let output = sandbox.run(&mut cmd);

    let lines = debug_lines(&output);
    let op = op_path(&sandbox);
    position(
        &lines,
        &format!("1Password: {op}: killed by signal 9 after "),
    );
    assert_aborted(&sandbox, &output, "invalid secret from 1Password");
    assert!(!stderr_of(&output).contains("aaaa"));
    sandbox.assert_no_canary();
}

// BR-35 b item 5a, BR-46 f: askpass finds no `op` on its PATH
#[test]
fn v_logs_op_not_found_and_the_abort_reason_when_askpass_finds_no_op() {
    let sandbox = Sandbox::new();
    sandbox.remove_op();
    let mut cmd = asking_once(&sandbox);
    cmd.env("SSH_PASS_VERBOSE", "1");

    let output = sandbox.run(&mut cmd);

    let lines = debug_lines(&output);
    assert!(
        position(&lines, "1Password: op not found")
            < position(&lines, "action: abort: 1Password unavailable: op not found"),
        "{lines:#?}"
    );
    assert_aborted(&sandbox, &output, "1Password unavailable: op not found");
    assert_eq!(sandbox.op_invocations(), Vec::<String>::new());
}
