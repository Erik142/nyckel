//! fake-ssh `-G`: default resolution and every knob of the spec's "fake-ssh with -G" fixture.

use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Output};

use crate::common::Sandbox;
use crate::text;

/// `ssh -G <args>` from the sandbox.
fn ssh_g(sandbox: &Sandbox, args: &[&str]) -> Command {
    let mut cmd = sandbox.command(sandbox.bin_dir().join("ssh"));
    cmd.arg("-G").args(args);
    cmd
}

fn stdout_of(output: Output) -> String {
    text(output.stdout)
}

fn g_count(sandbox: &Sandbox) -> usize {
    text(sandbox.record("invocations"))
        .lines()
        .filter(|l| *l == "G")
        .count()
}

#[test]
fn g_writes_the_default_resolution_and_exits_0() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["admin@Host.Example"]);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        stdout_of(output),
        "host admin@Host.Example\nuser admin\nhostname host.example\nport 22\n"
    );
}

#[test]
fn g_default_user_is_dollar_user_without_an_at_sign() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["Plain"]);
    cmd.env("USER", "operator");

    let output = stdout_of(sandbox.run(&mut cmd));

    assert_eq!(
        output,
        "host Plain\nuser operator\nhostname plain\nport 22\n"
    );
}

#[test]
fn g_login_option_beats_the_user_in_the_destination() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["-l", "bob", "alice@h"]);

    let output = stdout_of(sandbox.run(&mut cmd));

    assert!(output.contains("\nuser bob\n"), "{output}");
}

#[test]
fn g_splits_the_destination_at_the_last_at_sign() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["a@b@H"]);

    let output = stdout_of(sandbox.run(&mut cmd));

    assert!(output.contains("\nuser a@b\nhostname h\n"), "{output}");
}

#[test]
fn g_skips_every_option_that_takes_a_value_when_looking_for_the_destination() {
    // Not `-Q`: with `-G` it answers the query and names no destination (C-21).
    for option in "BbcDEeFIiJLlmOoPpRSWw".chars() {
        let sandbox = Sandbox::new();
        let flag = format!("-{option}");
        let mut cmd = ssh_g(&sandbox, &["-v", &flag, "value", "dest"]);

        let output = stdout_of(sandbox.run(&mut cmd));

        assert!(output.starts_with("host dest\n"), "{flag}: {output}");
    }
}

#[test]
fn g_records_argv_exe_cwd_and_descriptor_kinds() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["-p", "2222", "h"]);
    cmd.current_dir(sandbox.home_dir());

    sandbox.run(&mut cmd);

    assert_eq!(sandbox.record_list("argv_G"), ["-G", "-p", "2222", "h"]);
    assert_eq!(text(sandbox.record("invocations")), "G\n");
    let exe = text(sandbox.record("exe_G"));
    assert!(exe.ends_with("/bin/ssh"), "{exe}");
    let cwd = text(sandbox.record("cwd_G"));
    let home = sandbox.home_dir().canonicalize().unwrap();
    assert_eq!(cwd, home.to_string_lossy());
    assert_eq!(
        text(sandbox.record("fds_G")),
        "0 pipe\n1 pipe\n2 pipe\n",
        "stdin of the runner is a pipe"
    );
}

#[test]
fn g_reports_a_null_device_as_stdin() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["h"]);
    cmd.stdin(std::process::Stdio::null());

    // Not `sandbox.run`: that wires a pipe to stdin.
    let output = crate::common::guarded(&mut cmd).output().unwrap();

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(text(sandbox.record("fds_G")), "0 null\n1 pipe\n2 pipe\n");
}

#[test]
fn g_never_runs_askpass_or_starts_a_child() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["h"]);
    cmd.env("FAKE_SSH_PROMPT", "p: ")
        .env("SSH_ASKPASS", "/nonexistent")
        .env("FAKE_SSH_CHILD", "/nonexistent");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert!(!sandbox.records_dir().join("askpass_stdout").exists());
    assert!(!sandbox.records_dir().join("argv").exists());
}

#[test]
fn g_table_maps_a_destination_argument_to_a_user_and_hostname() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["alias"]);
    cmd.env("FAKE_SSH_G_TABLE", "other\tx\ty\nalias\troot\tReal.Example");

    let output = stdout_of(sandbox.run(&mut cmd));

    assert_eq!(
        output,
        "host alias\nuser root\nhostname Real.Example\nport 22\n"
    );
}

#[test]
fn g_exit_status_and_stderr_text_are_configurable() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["h"]);
    cmd.env("FAKE_SSH_G_EXIT", "255")
        .env("FAKE_SSH_G_STDERR", "bad config\n");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(255));
    assert_eq!(text(output.stderr), "bad config\n");
}

#[test]
fn g_sleeps_before_the_output() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["h"]);
    cmd.env("FAKE_SSH_G_SLEEP_MS", "300");
    let start = std::time::Instant::now();

    let output = sandbox.run(&mut cmd);

    assert!(start.elapsed() >= std::time::Duration::from_millis(300));
    assert!(stdout_of(output).contains("hostname h\n"));
}

#[test]
fn g_can_leave_out_the_user_or_the_hostname_line() {
    for (key, other) in [("user", "hostname"), ("hostname", "user")] {
        let sandbox = Sandbox::new();
        let mut cmd = ssh_g(&sandbox, &["a@h"]);
        cmd.env("FAKE_SSH_G_OMIT", key);

        let output = stdout_of(sandbox.run(&mut cmd));

        assert!(!output.contains(&format!("\n{key} ")), "{output}");
        assert!(output.contains(&format!("\n{other} ")), "{output}");
    }
}

#[test]
fn g_can_print_an_empty_user_or_hostname_value() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["a@h"]);
    cmd.env("FAKE_SSH_G_EMPTY", "hostname");

    let output = stdout_of(sandbox.run(&mut cmd));

    assert_eq!(output, "host a@h\nuser a\nhostname \nport 22\n");
}

#[test]
fn g_can_write_two_mebibytes_after_the_lines() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["a@h"]);
    cmd.env("FAKE_SSH_G_BIG", "1");

    let output = sandbox.run(&mut cmd);

    let head = "host a@h\nuser a\nhostname h\nport 22\n";
    assert_eq!(output.stdout.len(), head.len() + 2 * 1024 * 1024);
    assert!(output.stdout.starts_with(head.as_bytes()));
}

#[test]
fn g_can_kill_itself_with_sigkill_before_any_output() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["a@h"]);
    cmd.env("FAKE_SSH_G_KILL", "1");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.signal(), Some(9));
    assert!(output.stdout.is_empty());
}

#[test]
fn g_can_add_a_marker_line_a_second_user_line_and_a_cr_in_the_hostname() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["a@h"]);
    cmd.env("FAKE_SSH_G_MARKER", "1")
        .env("FAKE_SSH_G_SECOND_USER", "mallory")
        .env("FAKE_SSH_G_HOSTNAME_CR", "1");

    let output = stdout_of(sandbox.run(&mut cmd));

    assert_eq!(
        output,
        "host a@h\nuser a\nhostname h\rx\nport 22\nMARKER-G\nuser mallory\n"
    );
}

#[test]
fn g_second_invocation_uses_the_second_table_and_is_counted() {
    let sandbox = Sandbox::new();
    let vars = [
        ("FAKE_SSH_G_TABLE", "d\tfirst\tone"),
        ("FAKE_SSH_G_TABLE2", "d\tsecond\ttwo"),
    ];
    let mut outputs = Vec::new();
    for _ in 0..2 {
        let mut cmd = ssh_g(&sandbox, &["d"]);
        cmd.envs(vars);
        outputs.push(stdout_of(sandbox.run(&mut cmd)));
    }

    assert!(outputs[0].contains("user first\nhostname one\n"));
    assert!(outputs[1].contains("user second\nhostname two\n"));
    assert_eq!(g_count(&sandbox), 2);
    assert_eq!(sandbox.record_list("argv_G.2"), ["-G", "d"]);
    assert!(sandbox.records_dir().join("fds_G.2").exists());
}

#[test]
fn g_can_fail_with_255_from_the_second_invocation_on() {
    let sandbox = Sandbox::new();
    let mut codes = Vec::new();
    for _ in 0..3 {
        let mut cmd = ssh_g(&sandbox, &["h"]);
        cmd.env("FAKE_SSH_G_FAIL_FROM_SECOND", "1");
        let output = sandbox.run(&mut cmd);
        codes.push((output.status.code(), output.stdout.is_empty()));
    }

    assert_eq!(
        codes,
        [(Some(0), false), (Some(255), true), (Some(255), true)]
    );
    assert_eq!(g_count(&sandbox), 3);
}

#[test]
fn connection_records_the_descriptor_kinds_too() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command(sandbox.bin_dir().join("ssh"));
    cmd.arg("host");

    sandbox.run(&mut cmd);

    assert_eq!(text(sandbox.record("fds")), "0 pipe\n1 pipe\n2 pipe\n");
}

#[test]
fn g_reads_a_bare_two_letter_destination_as_the_destination_not_as_an_option() {
    // `rm` would be taken for the value option `-m` if its missing leading `-` were not checked.
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["rm"]);

    let output = stdout_of(sandbox.run(&mut cmd));

    assert_eq!(output, "host rm\nuser fakeuser\nhostname rm\nport 22\n");
}

#[test]
fn g_with_v_or_q_prints_no_user_and_no_hostname_line_and_exits_0() {
    let rows: [(&[&str], &str); 3] = [
        (&["-V"], ""),
        (&["-V", "host"], ""),
        (&["-Q", "cipher"], "aes128-ctr\n"),
    ];
    for (args, stdout) in rows {
        let sandbox = Sandbox::new();
        let mut cmd = ssh_g(&sandbox, args);

        let output = sandbox.run(&mut cmd);

        assert_eq!(output.status.code(), Some(0), "{args:?}");
        assert_eq!(stdout_of(output), stdout, "{args:?}");
        assert_eq!(g_count(&sandbox), 1, "{args:?}");
    }
}

#[test]
fn g_can_leave_out_both_the_user_and_the_hostname_line() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_g(&sandbox, &["a@h"]);
    cmd.env("FAKE_SSH_G_OMIT", "both");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout_of(output), "host a@h\nport 22\n");
}
