//! The host check at the password prompt in mapping mode with a matched rule (SC-144, SC-145
//! row 2; A-40, A-42, FR-168). The wrapper resolved the destination with `ssh -G`; askpass
//! resolves it again from the ssh process's arguments and compares it with the rules up to and
//! including the matched one.
#![cfg(feature = "test-backend")]

mod common;
#[path = "release/support.rs"]
mod support;

use std::process::Output;

use common::{Sandbox, stderr_of};
use support::{ORIG_ANSWER, install_orig_askpass, text_record};

const CONFIG: &str = "[[host]]\nmatch = \"admin@evil\"\nentry = \"other\"\n\
     [[host]]\nmatch = \"*\"\nentry = \"router\"\n";

fn g_invocations(sandbox: &Sandbox) -> usize {
    text_record(sandbox, "invocations")
        .lines()
        .filter(|line| *line == "G")
        .count()
}

/// `ssh-pass t` where fake-ssh's `-G` resolves `t` to admin@good the first time and to
/// admin@`second` from the second invocation on; the prompt names admin@good either way.
fn run_mapping(sandbox: &Sandbox, second: &str) -> Output {
    sandbox.write_config(CONFIG);
    let orig = install_orig_askpass(sandbox);
    let mut cmd = sandbox.ssh_pass(&["t"]);
    cmd.env("SSH_ASKPASS", orig)
        .env("FAKE_SSH_PROMPT", "admin@good's password: ")
        .env("FAKE_SSH_G_TABLE", "t\tadmin\tgood")
        .env("FAKE_SSH_G_TABLE2", format!("t\tadmin\t{second}"));
    let output = sandbox.run(&mut cmd);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    output
}

// SC-144
#[test]
fn sc144_the_second_resolution_decides_against_the_rules_up_to_the_matched_one() {
    let rows = [
        ("good", "canary-7f3a9c", None),
        ("other", "canary-7f3a9c", None),
        ("evil", "orig-answer", Some("admin@evil")),
    ];
    for (second, answer, not_bound) in rows {
        let sandbox = Sandbox::new();

        let output = run_mapping(&sandbox, second);

        let env = sandbox.record_list("env");
        assert!(
            env.contains(&"SSH_PASS_ENTRY=router".to_owned()),
            "{second}"
        );
        assert_eq!(g_invocations(&sandbox), 2, "{second}");
        assert_eq!(text_record(&sandbox, "answer"), answer, "{second}");
        let stderr = stderr_of(&output);
        match not_bound {
            Some(shown) => {
                let line =
                    format!("ssh-pass: entry 'router' is not bound to {shown}; prompt delegated");
                assert!(stderr.contains(&line), "{second}: {stderr}");
            }
            None => assert_eq!(stderr, "", "{second}"),
        }
        let reads = sandbox.fake_store().count("read", "router");
        assert_eq!(reads, u64::from(not_bound.is_none()), "{second}");
        assert_eq!(
            not_bound.is_some(),
            sandbox.record("askpass_stdout") == ORIG_ANSWER
        );
    }
}

// SC-145 row 2: the wrapper's `-G` and the first prompt's make two; the second prompt adds none
#[test]
fn sc145_a_second_prompt_in_mapping_mode_runs_no_third_ssh_g() {
    let sandbox = Sandbox::new();
    sandbox.catch_all_config("router");
    let mut cmd = sandbox.ssh_pass(&["admin@h"]);
    cmd.env(
        "FAKE_SSH_PROMPTS",
        "admin@h's password: \nadmin@h's password: ",
    )
    .env("FAKE_SSH_SIGTERM", "catch");

    let output = sandbox.run(&mut cmd);

    let stderr = stderr_of(&output);
    assert_eq!(sandbox.record("askpass_stdout"), b"canary-7f3a9c\n");
    assert!(stderr.contains("aborting connection"), "{stderr}");
    assert!(
        !stderr.contains("cannot determine the destination"),
        "{stderr}"
    );
    assert!(!sandbox.record("sigterm_arrival").is_empty());
    assert_eq!(g_invocations(&sandbox), 2);
    assert_eq!(sandbox.fake_store().count("read", "router"), 1);
}

/// `ssh-pass [-v] t` with the rule `admin@10.0.0.*` (a `*` not followed by `.`, so `explain`,
/// `--dry-run` and `-v` warn about it): fake-ssh resolves `t` to admin@10.0.0.7 and asks for
/// that user's password, so the askpass run matches the rule and delivers the secret.
fn run_wildcard_rule(sandbox: &Sandbox, args: &[&str]) -> Output {
    sandbox.write_config("[[host]]\nmatch = \"admin@10.0.0.*\"\nentry = \"router\"\n");
    let orig = install_orig_askpass(sandbox);
    let mut cmd = sandbox.ssh_pass(args);
    cmd.env("SSH_ASKPASS", orig)
        .env("FAKE_SSH_PROMPT", "admin@10.0.0.7's password: ")
        .env("FAKE_SSH_G_TABLE", "t\tadmin\t10.0.0.7");
    let output = sandbox.run(&mut cmd);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    output
}

const WARNING: &str = "warning: host pattern '10.0.0.*' has a '*' that is not followed by '.', so it also matches hostnames in other domains; prefer an exact hostname or a suffix pattern that starts with '*.', such as '*.corp.example'";

/// Every line of the run's output (the wrapper's stdout and stderr, and what the askpass run
/// wrote to its stdout) that contains "warning".
fn warning_lines(sandbox: &Sandbox, output: &Output) -> Vec<String> {
    let askpass_stdout = String::from_utf8_lossy(&sandbox.record("askpass_stdout")).into_owned();
    [
        String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr_of(output),
        askpass_stdout,
    ]
    .iter()
    .flat_map(|text| text.lines())
    .filter(|line| line.to_lowercase().contains("warning"))
    .map(str::to_owned)
    .collect()
}

fn assert_password_delivered(sandbox: &Sandbox, args: &[&str]) {
    assert_eq!(
        text_record(sandbox, "answer"),
        "canary-7f3a9c",
        "{args:?}: the password was not delivered"
    );
    assert_eq!(sandbox.fake_store().count("read", "router"), 1, "{args:?}");
}

// SC-148, last row (FR-173): the warning belongs to the report and the pre-flight debug line,
// never to the run that answers the password prompt
#[test]
fn sc148_the_askpass_run_prints_no_warning() {
    let args = ["t"];
    let sandbox = Sandbox::new();

    let output = run_wildcard_rule(&sandbox, &args);

    assert_eq!(warning_lines(&sandbox, &output), Vec::<String>::new());
    assert_password_delivered(&sandbox, &args);
}

// SC-148 with -v: FR-172 makes the wrapper's pre-flight write the warning once, as a debug
// line (row "ssh-pass -v t"); the askpass run that answers the prompt adds no second one
#[test]
fn sc148_with_v_the_askpass_run_adds_no_warning_to_the_one_preflight_debug_line() {
    let args = ["-v", "t"];
    let sandbox = Sandbox::new();

    let output = run_wildcard_rule(&sandbox, &args);

    assert_eq!(
        warning_lines(&sandbox, &output),
        [format!("ssh-pass: debug: {WARNING}")]
    );
    assert_password_delivered(&sandbox, &args);
}
