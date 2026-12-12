//! Invocations that name no destination pass through (FR-193, BR-27 e, BR-40 a, E-68, E-69,
//! C-21): `--ssh` alone, `-V` and `-Q` (SC-161 row 1, SC-162, SC-165 rows 4 and 5).
#![cfg(feature = "test-backend")]

mod common;
mod pass_through_support;

use std::process::Output;

use common::{Sandbox, stderr_of, stdout_of};
use pass_through_support::{
    connecting_ssh_started, g_count, install_orig_askpass, run_with_pid, words,
};

const CATCH_ALL: &str = "[[host]]\nmatch = \"*\"\nentry = \"router\"\n";
const OTHER_RULE: &str = "[[host]]\nmatch = \"admin@x\"\nentry = \"router\"\n";

fn debug_lines(output: &Output) -> Vec<String> {
    stderr_of(output)
        .lines()
        .filter(|line| line.starts_with("ssh-pass: debug: "))
        .map(str::to_owned)
        .collect()
}

// SC-162
#[test]
fn sc162_invocations_without_a_destination_pass_through() {
    // (args, argv record, env record, pid record, expected argv, -G count). The second `-V` is
    // the one that replaced ssh-pass; the first is the version check.
    let rows: [(&str, [&str; 3], &[&str], usize); 3] = [
        ("", ["argv", "env", "pid"], &[], 0),
        ("-V", ["argv_V.2", "env_V.2", "pid_V.2"], &["-V"], 1),
        (
            "-Q cipher",
            ["argv_Q", "env_Q", "pid_Q"],
            &["-Q", "cipher"],
            1,
        ),
    ];
    for (args, [argv, env, pid_file], expected, g) in rows {
        let sandbox = Sandbox::new();
        sandbox.write_config(CATCH_ALL);
        let mut line = vec!["--ssh"];
        line.extend(words(args).into_iter().filter(|w| !w.is_empty()));
        let mut cmd = sandbox.ssh_pass(&line);

        let (output, pid) = run_with_pid(&mut cmd);

        let shown = format!("{args:?}: {}", stderr_of(&output));
        assert_eq!(output.status.code(), Some(0), "{shown}");
        assert_eq!(sandbox.record_list(argv), expected, "{shown}");
        assert_eq!(
            sandbox.record(pid_file),
            pid.to_string().as_bytes(),
            "{shown}"
        );
        let entry = sandbox
            .record_list(env)
            .into_iter()
            .find(|var| var.starts_with("SSH_PASS_ENTRY="));
        assert_eq!(entry, None, "{shown}");
        assert_eq!(g_count(&sandbox), g, "{shown}");
        assert_eq!(sandbox.fake_store().total_operations(), 0, "{shown}");
    }
}

// SC-161 row 1
#[test]
fn sc161_the_proxy_form_without_arguments_never_selects_askpass_mode() {
    let sandbox = Sandbox::new();
    sandbox.write_config(OTHER_RULE);
    let orig = install_orig_askpass(&sandbox);
    let mut cmd = sandbox.ssh_pass(&["--ssh"]);
    cmd.env("SSH_PASS_ENTRY", "router")
        .env("SSH_PASS_ORIG_ASKPASS", orig);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert!(connecting_ssh_started(&sandbox));
    assert_eq!(sandbox.record_list("argv"), Vec::<String>::new());
    assert!(!sandbox.records_dir().join("askpass_stdout").exists());
    assert_eq!(g_count(&sandbox), 0);
}

// SC-165 rows 4 and 5
#[test]
fn sc165_dry_run_and_explain_without_a_destination_report_pass_through() {
    let rows = [
        (
            "--dry-run --ssh",
            "rule: none (pass-through)\nentry: none\ncommand: <S>\n",
        ),
        ("explain -V", "rule: none (pass-through)\nentry: none\n"),
    ];
    for (args, report) in rows {
        let sandbox = Sandbox::new();
        sandbox.write_config(OTHER_RULE);
        let shown = sandbox.bin_dir().join("ssh").display().to_string();
        let mut line = vec!["-v"];
        line.extend(words(args));

        let output = sandbox.run(&mut sandbox.ssh_pass(&line));

        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(0), "{args}: {stderr}");
        assert_eq!(stdout_of(&output), report.replace("<S>", &shown), "{args}");
        assert!(!connecting_ssh_started(&sandbox), "{args}");
        assert_eq!(sandbox.fake_store().total_operations(), 0, "{args}");
        let debug = debug_lines(&output);
        assert!(
            !debug
                .iter()
                .any(|l| l.starts_with("ssh-pass: debug: destination:")),
            "{args}: {stderr}"
        );
        assert!(debug.contains(&"ssh-pass: debug: rule: none (pass-through)".to_owned()));
    }
}

// E-68
#[test]
fn e68_a_config_syntax_error_ends_the_run_before_the_no_arguments_skip() {
    for args in [&["--ssh"][..], &["--dry-run", "--ssh"]] {
        let sandbox = Sandbox::new();
        sandbox.write_config("this is not toml");

        let output = sandbox.run(&mut sandbox.ssh_pass(args));

        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(10), "{args:?}: {stderr}");
        assert_eq!(g_count(&sandbox), 0, "{args:?}");
        assert!(!connecting_ssh_started(&sandbox), "{args:?}");
        assert!(!stdout_of(&output).contains("command:"), "{args:?}");
    }
}

#[test]
fn a_valid_config_and_no_arguments_run_no_ssh_g() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CATCH_ALL);

    let output = sandbox.run(&mut sandbox.ssh_pass(&["--ssh"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(g_count(&sandbox), 0);
}
