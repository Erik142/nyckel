//! Pass-through (BR-40) and the `--ssh` proxy form (BR-26 f) through the binary: an unmapped
//! destination runs plain `ssh` with the operator's environment and arguments and no backend
//! access (SC-158 to SC-161, SC-166). Failures are in `pass_through_failures.rs`, the reports
//! and the nesting under a generic-mode wrapper in `pass_through_report.rs`.
#![cfg(feature = "test-backend")]

mod common;
mod pass_through_support;

use std::fs;
use std::process::Output;

use common::{CANARY, Sandbox, StoreMode, stderr_of, stdout_of};
use pass_through_support::{
    OTHER_RULE, env_lines, g_count, has_variable, install_orig_askpass, run_with_pid, words,
};

const PASSWORD_PROMPT: &str = "admin@h's password: ";

// SC-158
#[test]
fn sc158_pass_through_starts_ssh_with_the_environment_and_arguments_it_was_given() {
    let rows: [(&str, &[&str]); 3] = [
        ("admin@h", &["admin@h"]),
        (
            "-p 2222 admin@h uptime",
            &["-p", "2222", "admin@h", "uptime"],
        ),
        (
            "--ssh -o NumberOfPasswordPrompts=3 admin@h",
            &["-o", "NumberOfPasswordPrompts=3", "admin@h"],
        ),
    ];
    for (args, ssh_args) in rows {
        let sandbox = Sandbox::new();
        sandbox.write_config(OTHER_RULE);
        let orig = install_orig_askpass(&sandbox);
        let mut cmd = sandbox.ssh_pass(&words(args));
        cmd.env("SSH_ASKPASS", orig)
            .env("SSH_ASKPASS_REQUIRE", "prefer")
            .env("SSH_PASS_VERBOSE", "1")
            .env("SSH_PASS_BINDING", "stale")
            // macOS adds this variable to a process without it as soon as CoreFoundation loads
            // (ssh-pass links it); a login session always has it, so the test sets it.
            .env("__CF_USER_TEXT_ENCODING", "0x1F5:0x0:0x7")
            .env("FAKE_SSH_PROMPT", PASSWORD_PROMPT);
        let given = env_lines(&cmd);

        let (output, pid) = run_with_pid(&mut cmd);

        assert_eq!(output.status.code(), Some(0), "{args}");
        assert_eq!(sandbox.record_list("argv"), ssh_args, "{args}");
        assert_whole_environment(&sandbox, &given, args);
        assert_eq!(sandbox.record("pid"), pid.to_string().as_bytes(), "{args}");
        assert_eq!(sandbox.record("askpass_stdout"), b"orig-answer\n", "{args}");
        assert_eq!(sandbox.fake_store().total_operations(), 0, "{args}");
        assert!(
            output.stdout.is_empty() && output.stderr.is_empty(),
            "{args}"
        );
    }
}

/// The connecting ssh got the environment of ssh-pass as a whole, and is the `ssh` that answered
/// `-V` (the first `ssh` on `PATH`).
fn assert_whole_environment(sandbox: &Sandbox, given: &[String], row: &str) {
    let mut recorded = sandbox.record_list("env");
    recorded.sort();
    assert_eq!(recorded, given, "{row}");
    let answering = fs::canonicalize(sandbox.bin_dir().join("ssh")).unwrap();
    assert_eq!(
        sandbox.record("exe"),
        answering.as_os_str().as_encoded_bytes(),
        "{row}"
    );
}

// SC-159
#[test]
fn sc159_pass_through_does_not_touch_a_locked_backend() {
    let sandbox = Sandbox::new();
    sandbox.write_config(OTHER_RULE);
    sandbox
        .fake_store()
        .configure()
        .entry("router", "pw")
        .mode(StoreMode::LockedUnlockCancelled)
        .save();

    let output = sandbox.run(&mut sandbox.ssh_pass(&["admin@h"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.record_list("argv"), ["admin@h"]);
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

// SC-160
#[test]
fn sc160_the_proxy_form_passes_every_argument_to_ssh() {
    let rows: [(&str, &[&str]); 6] = [
        ("-v admin@h", &["-v", "admin@h"]),
        ("-v -v admin@h", &["-v", "-v", "admin@h"]),
        ("--dry-run admin@h", &["--dry-run", "admin@h"]),
        ("ls", &["ls"]),
        ("rm router", &["rm", "router"]),
        ("explain admin@h", &["explain", "admin@h"]),
    ];
    for (args, argv) in rows {
        let sandbox = Sandbox::new();
        sandbox.write_config(OTHER_RULE);
        let mut line = vec!["--ssh"];
        line.extend(words(args));

        let output = sandbox.run(&mut sandbox.ssh_pass(&line));

        let shown = format!("{args}: {}", stderr_of(&output));
        assert_eq!(output.status.code(), Some(0), "{shown}");
        let mut resolution = vec!["-G"];
        resolution.extend(words(args));
        assert_eq!(sandbox.record_list("argv_G"), resolution, "{args}");
        assert_eq!(sandbox.record_list("argv"), argv, "{args}");
        assert!(!has_variable(&sandbox, "SSH_PASS_ENTRY"), "{args}");
        assert_quiet_and_intact(&sandbox, &output, args);
    }
}

#[test]
fn sc160_a_mapped_destination_after_ssh_gets_the_entry_and_the_prompt_limit() {
    let sandbox = Sandbox::new();
    sandbox.write_config(OTHER_RULE);

    let output = sandbox.run(&mut sandbox.ssh_pass(&["--ssh", "-v", "admin@other"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.record_list("argv_G"), ["-G", "-v", "admin@other"]);
    assert_eq!(
        sandbox.record_list("argv"),
        ["-o", "NumberOfPasswordPrompts=1", "-v", "admin@other"]
    );
    let env = sandbox.record_list("env");
    assert!(env.contains(&"SSH_PASS_ENTRY=router".to_owned()));
    assert_quiet_and_intact(&sandbox, &output, "admin@other");
}

/// No `ssh-pass: ` line on stderr, no write or delete in the backend, and `router` still held.
fn assert_quiet_and_intact(sandbox: &Sandbox, output: &Output, row: &str) {
    let store = sandbox.fake_store();
    assert_eq!(store.count("delete", "router"), 0, "{row}");
    assert_eq!(store.count("write", "router"), 0, "{row}");
    // No state file yet means the preloaded `router` entry was never touched.
    let held =
        !sandbox.state_file().exists() || store.secret_of("router").as_deref() == Some(CANARY);
    assert!(held, "{row}: router is gone or changed");
    let stderr = stderr_of(output);
    assert!(
        !stderr.lines().any(|l| l.starts_with("ssh-pass: ")),
        "{row}: {stderr}"
    );
}

// SC-161 row 2
#[test]
fn sc161_ssh_with_a_host_never_selects_askpass_mode() {
    let sandbox = Sandbox::new();
    sandbox.write_config(OTHER_RULE);
    let orig = install_orig_askpass(&sandbox);
    let mut cmd = sandbox.ssh_pass(&["--ssh", "myhost"]);
    cmd.env("SSH_PASS_ENTRY", "router")
        .env("SSH_PASS_ORIG_ASKPASS", orig);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert!(!sandbox.records_dir().join("orig/argv1").exists());
    assert_eq!(sandbox.record_list("argv"), ["myhost"]);
    assert_eq!(g_count(&sandbox), 1);
}

// SC-166
#[test]
fn sc166_without_rules_and_default_a_run_skips_ssh_g_and_explain_does_not() {
    let sandbox = Sandbox::new();
    sandbox.write_config("# no rules\n");

    let run = sandbox.run(&mut sandbox.ssh_pass(&["admin@h"]));

    assert_eq!(run.status.code(), Some(0), "{}", stderr_of(&run));
    assert_eq!(sandbox.record_list("argv"), ["admin@h"]);
    assert_eq!(g_count(&sandbox), 0);

    let explain = sandbox.run(&mut sandbox.ssh_pass(&["explain", "admin@h"]));

    assert_eq!(explain.status.code(), Some(0), "{}", stderr_of(&explain));
    assert_eq!(
        stdout_of(&explain),
        "destination: admin@h\nrule: none (pass-through)\nentry: none\n"
    );
    assert_eq!(g_count(&sandbox), 1);

    let dry = sandbox.run(&mut sandbox.ssh_pass(&["--dry-run", "admin@h"]));

    assert_eq!(dry.status.code(), Some(0), "{}", stderr_of(&dry));
    assert!(
        !stdout_of(&dry).contains("destination:"),
        "{}",
        stdout_of(&dry)
    );
    assert_eq!(g_count(&sandbox), 1, "--dry-run added no -G");
}
