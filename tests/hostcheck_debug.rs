//! `-v` in askpass mode (SC-129, SC-130 askpass side, SC-157, FR-161 to FR-163, FR-174 to
//! FR-176, BR-35 b): decisions are logged, values never.
#![cfg(feature = "test-backend")]

mod common;
#[path = "release/support.rs"]
mod support;

use std::fs;
use std::process::{Command, Output};
use std::time::Duration;

use common::pty::Pty;
use common::{CANARY, Sandbox, ssh_pass_exe, stderr_of};
use support::{askpass_env, install_orig_askpass, self_bound, text_record};

const PREFIX: &str = "ssh-pass: debug: ";
const CATCH_ALL: &str = "[[host]]\nmatch = \"*\"\nentry = \"router\"\n";
const PASSWORD: &str = "admin@h's password: ";

fn debug_lines(stderr: &str) -> Vec<String> {
    stderr
        .lines()
        .filter_map(|line| line.strip_prefix(PREFIX))
        .map(str::to_owned)
        .collect()
}

/// `ssh-pass -v --pass router -- ssh-runner admin@h` with the config `config`.
fn generic_verbose(sandbox: &Sandbox, config: &str, destination: &str, prompts: &str) -> Command {
    let orig = install_orig_askpass(sandbox);
    sandbox.write_config(config);
    let args = ["-v", "--pass", "router", "--", "ssh-runner", destination];
    let mut cmd = sandbox.ssh_pass(&args);
    cmd.env("SSH_ASKPASS", orig)
        .env("FAKE_SSH_PROMPTS", prompts);
    cmd
}

/// The debug lines from the first askpass `prompt:` line on (the wrapper's come before).
fn askpass_lines(output: &Output) -> Vec<String> {
    let lines = debug_lines(&stderr_of(output));
    let first = lines
        .iter()
        .position(|l| l.starts_with("prompt: "))
        .unwrap();
    lines[first..].to_vec()
}

// SC-129
#[test]
fn sc129_decisions_are_logged_and_neither_secret_nor_answer_appears() {
    let sandbox = Sandbox::new();
    let orig = install_orig_askpass(&sandbox);
    let confirm = "Are you sure you want to continue connecting (yes/no/[fingerprint])? ";
    let mut cmd = sandbox.ssh_pass(&["-v", "--pass", "router", "admin@h"]);
    cmd.env("SSH_ASKPASS", orig)
        .env("FAKE_SSH_PROMPTS", format!("{confirm}\n{PASSWORD}"));

    let output = sandbox.run(&mut cmd);

    let stderr = stderr_of(&output);
    let lines = debug_lines(&stderr);
    let wanted = |text: &str| assert!(lines.iter().any(|l| l == text), "{text:?} in {lines:?}");
    wanted(&format!("prompt: other prompt: {confirm}"));
    wanted("action: delegate: original askpass");
    wanted(&format!("prompt: password prompt: {PASSWORD}"));
    wanted("action: release");
    let pid = text_record(&sandbox, "pid");
    wanted(&format!("requester {pid}: bound"));
    assert!(
        !stderr.contains(CANARY) && !stderr.contains("orig-answer"),
        "{stderr}"
    );
}

// SC-130, askpass side
#[test]
fn sc130_without_v_and_with_a_stale_marker_nothing_is_logged() {
    let sandbox = Sandbox::new();
    let orig = install_orig_askpass(&sandbox);
    let mut cmd = sandbox.ssh_pass(&["--pass", "router", "admin@h"]);
    cmd.env("SSH_ASKPASS", orig)
        .env("SSH_PASS_VERBOSE", "1")
        .env("FAKE_SSH_PROMPTS", PASSWORD);

    let output = sandbox.run(&mut cmd);

    assert!(
        !stderr_of(&output).contains(PREFIX),
        "{}",
        stderr_of(&output)
    );
}

#[test]
fn only_the_value_1_turns_the_askpass_debug_lines_on() {
    for (value, logged) in [
        (None, false),
        (Some("0"), false),
        (Some("true"), false),
        (Some("1"), true),
    ] {
        let sandbox = Sandbox::new();
        let mut cmd = self_bound(&sandbox, "ssh", PASSWORD);
        if let Some(value) = value {
            cmd.env("SSH_PASS_VERBOSE", value);
        }

        let output = sandbox.run(&mut cmd);

        assert_eq!(stderr_of(&output).contains(PREFIX), logged, "{value:?}");
    }
}

#[test]
fn a_release_in_generic_mode_logs_the_host_check_in_order() {
    let sandbox = Sandbox::new();
    let mut cmd = generic_verbose(&sandbox, CATCH_ALL, "admin@h", PASSWORD);

    let output = sandbox.run(&mut cmd);

    let pid = text_record(&sandbox, "pid");
    assert_eq!(
        askpass_lines(&output),
        [
            format!("prompt: password prompt: {PASSWORD}"),
            "release record: none".to_owned(),
            format!("destination of {pid}: admin@h: rule 1 '*' names 'router'"),
            format!("requester {pid}: bound"),
            "action: release".to_owned(),
        ]
    );
}

#[test]
fn an_unbound_destination_is_logged_with_the_failing_condition_g() {
    let sandbox = Sandbox::new();
    let config = "[[host]]\nmatch = \"admin@good\"\nentry = \"router\"\n";
    let mut cmd = generic_verbose(&sandbox, config, "admin@evil", PASSWORD);

    let output = sandbox.run(&mut cmd);

    let pid = text_record(&sandbox, "pid");
    assert_eq!(
        askpass_lines(&output)[1..],
        [
            "release record: none".to_owned(),
            format!("destination of {pid}: admin@evil: no rule matches"),
            format!("requester {pid}: not bound: BR-04 g"),
            "action: delegate: original askpass".to_owned(),
        ]
    );
}

#[test]
fn an_undeterminable_destination_is_logged_with_its_cause() {
    let sandbox = Sandbox::new();
    let mut cmd = generic_verbose(&sandbox, CATCH_ALL, "admin@h", PASSWORD);
    cmd.env("FAKE_SSH_G_EXIT", "255")
        .env("FAKE_SSH_G_STDERR", "bad config\n");

    let output = sandbox.run(&mut cmd);

    let pid = text_record(&sandbox, "pid");
    assert!(
        askpass_lines(&output)
            .contains(&format!("destination of {pid}: undeterminable: bad config")),
        "{:?}",
        askpass_lines(&output)
    );
}

#[test]
fn a_second_prompt_logs_the_existing_record_and_the_abort_reason() {
    let sandbox = Sandbox::new();
    let prompts = format!("{PASSWORD}\n{PASSWORD}");
    let mut cmd = generic_verbose(&sandbox, CATCH_ALL, "admin@h", &prompts);
    cmd.env("FAKE_SSH_SIGTERM", "catch");

    let output = sandbox.run(&mut cmd);

    let lines = askpass_lines(&output);
    let second = lines
        .iter()
        .rposition(|l| l.starts_with("prompt: "))
        .unwrap();
    assert_eq!(lines[second + 1], "release record: exists");
    assert_eq!(
        lines.last().unwrap(),
        "action: abort: password requested again by the same ssh process"
    );
}

#[test]
fn a_requester_that_fails_condition_b_is_logged_and_delegated() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.ssh_pass(&[PASSWORD]);
    askpass_env(&sandbox, &mut cmd, "");
    cmd.env("SSH_PASS_VERBOSE", "1");

    let output = sandbox.run(&mut cmd);

    let lines = debug_lines(&stderr_of(&output));
    assert!(lines[1].starts_with("requester ") && lines[1].ends_with(": not bound: BR-04 b"));
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[2], "action: delegate: original askpass");
}

// SC-157, FR-175
#[test]
fn sc157_a_terminal_answer_never_appears_in_a_debug_line() {
    let sandbox = Sandbox::new();
    let errors = sandbox.records_dir().join("askpass-stderr");
    let mut cmd = sandbox.command("/bin/sh");
    cmd.args(["-c", r#""$@" 2>"$0""#])
        .arg(&errors)
        .args([ssh_pass_exe(), "-v", "--pass", "router", "admin@h"])
        .env("FAKE_SSH_PROMPT", "Enter passphrase for key '/k': ");
    let mut pty = Pty::spawn(&mut cmd);
    assert!(pty.wait_for_output("Enter passphrase", Duration::from_secs(10)));

    pty.send("pp-5d2e\n");

    let code = pty
        .wait_exit(Duration::from_secs(10))
        .expect("exits")
        .code();
    assert_eq!(code, Some(0), "{:?}", pty.output());
    assert_eq!(sandbox.record("askpass_stdout"), b"pp-5d2e\n");
    let log = fs::read_to_string(&errors).unwrap();
    assert!(
        log.contains("ssh-pass: debug: action: delegate: terminal"),
        "{log}"
    );
    assert!(!log.contains("pp-5d2e"), "{log}");
}
