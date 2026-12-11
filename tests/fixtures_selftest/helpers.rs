//! chain, fake-scp, fake-git and orig-askpass.

use std::fs;
use std::os::unix::process::ExitStatusExt;

use crate::common::{CHAIN_EXE, ORIG_ASKPASS_EXE, Sandbox};
use crate::{install_askpass, text};

fn chain_and_ancestors(depth: &str) -> Vec<String> {
    let sandbox = Sandbox::new();
    let ssh = sandbox.bin_dir().join("ssh");
    let mut cmd = sandbox.command(CHAIN_EXE);
    cmd.args([depth]).arg(ssh).arg("host");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", text(output.stderr));
    text(sandbox.record("ancestors"))
        .split(',')
        .map(str::to_owned)
        .collect()
}

#[test]
fn chain_runs_the_program_below_exactly_n_chain_processes() {
    let this_test = std::process::id().to_string();

    for depth in [0, 1, 3] {
        let ancestors = chain_and_ancestors(&depth.to_string());

        // N chain processes, then the process that started the outermost one (this test).
        assert_eq!(ancestors[depth], this_test, "depth {depth}: {ancestors:?}");
        assert!(ancestors[..depth].iter().all(|p| *p != this_test));
    }
}

#[test]
fn chain_passes_the_program_arguments_and_exit_status_through_every_level() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command(CHAIN_EXE);
    cmd.args(["2", "/bin/sh", "-c", "exit 7"]);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(7));
}

#[test]
fn chain_reports_a_signal_death_of_the_program_as_128_plus_signal() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command(CHAIN_EXE);
    cmd.args(["1", "/bin/sh", "-c", "kill -TERM $$"]);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(128 + 15));
}

#[test]
fn chain_rejects_a_missing_depth_or_program() {
    let sandbox = Sandbox::new();
    let mut no_program = sandbox.command(CHAIN_EXE);
    no_program.arg("2");
    let mut bad_depth = sandbox.command(CHAIN_EXE);
    bad_depth.args(["x", "/bin/true"]);

    assert_eq!(sandbox.run(&mut no_program).status.code(), Some(2));
    assert_eq!(sandbox.run(&mut bad_depth).status.code(), Some(2));
}

#[test]
fn fake_scp_records_itself_and_starts_the_fake_ssh_found_through_path() {
    let sandbox = Sandbox::new();
    let askpass = install_askpass(&sandbox, "printf 'pw\\n'");
    let mut cmd = sandbox.command(sandbox.bin_dir().join("scp"));
    cmd.args(["-P", "2222", "f", "admin@h:/tmp/"])
        .env("SSH_ASKPASS", askpass)
        .env("FAKE_SSH_PROMPT", "p: ");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", text(output.stderr));
    assert_eq!(
        sandbox.record_list_in("scp", "argv"),
        ["-P", "2222", "f", "admin@h:/tmp/"]
    );
    assert!(
        sandbox
            .record_list_in("scp", "env")
            .iter()
            .any(|v| v.starts_with("SSH_ASKPASS="))
    );
    let scp_pid = text(sandbox.record_in("scp", "pid"));
    let ssh_ancestors = text(sandbox.record("ancestors"));
    assert_eq!(ssh_ancestors.split(',').next(), Some(scp_pid.as_str()));
    assert_eq!(sandbox.record_list("argv"), ["-x", "fake-host"]);
    assert_eq!(sandbox.record_in("scp", "ssh_status"), b"0");
    assert_eq!(sandbox.record("answer"), b"pw");
}

#[test]
fn fake_scp_fails_loudly_without_a_record_directory() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command(sandbox.bin_dir().join("scp"));
    cmd.env_remove("FAKE_SCP_RECORD_DIR");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        text(output.stderr),
        "fake-scp: FAKE_SCP_RECORD_DIR is not set\n"
    );
}

#[test]
fn fake_git_records_itself_and_runs_askpass_directly_with_the_default_prompt() {
    let sandbox = Sandbox::new();
    let log = sandbox.home_dir().join("prompts");
    let body = format!(
        r#"printf '%s|%s\n' "$1" "${{SSH_ASKPASS_PROMPT-unset}}" >> '{}'; printf 'pw\n'"#,
        log.display()
    );
    let mut cmd = sandbox.command(sandbox.bin_dir().join("git"));
    cmd.args(["clone", "https://host/x"])
        .env("SSH_ASKPASS", install_askpass(&sandbox, &body))
        .env("SSH_ASKPASS_PROMPT", "inherited");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", text(output.stderr));
    assert_eq!(
        sandbox.record_list_in("git", "argv"),
        ["clone", "https://host/x"]
    );
    assert_eq!(
        fs::read_to_string(log).unwrap(),
        "Password for 'https://user@host': |unset\n"
    );
    assert_eq!(sandbox.record_in("git", "answer"), b"pw");
    assert_eq!(sandbox.record_in("git", "askpass_status"), b"exit 0");
}

#[test]
fn fake_git_uses_the_configured_prompt_and_prompt_variable() {
    let sandbox = Sandbox::new();
    let log = sandbox.home_dir().join("prompts");
    let body = format!(
        r#"printf '%s|%s\n' "$1" "$SSH_ASKPASS_PROMPT" >> '{}'; exit 4"#,
        log.display()
    );
    let mut cmd = sandbox.command(sandbox.bin_dir().join("git"));
    cmd.env("SSH_ASKPASS", install_askpass(&sandbox, &body))
        .env("FAKE_GIT_PROMPT", "Username: ")
        .env("FAKE_GIT_PROMPT_VAR", "none");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(fs::read_to_string(log).unwrap(), "Username: |none\n");
    assert_eq!(sandbox.record_in("git", "askpass_status"), b"exit 4");
    assert_eq!(sandbox.record_in("git", "answer"), b"");
}

#[test]
fn orig_askpass_records_prompt_and_variable_and_prints_its_answer() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command(ORIG_ASKPASS_EXE);
    cmd.arg("Enter passphrase for key '/k': ")
        .env("SSH_ASKPASS_PROMPT", "confirm");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"orig-answer\n");
    assert_eq!(
        sandbox.record_in("orig", "argv1"),
        b"Enter passphrase for key '/k': "
    );
    assert_eq!(sandbox.record_in("orig", "prompt_var"), b"confirm");
}

#[test]
fn orig_askpass_marks_an_unset_prompt_variable_and_honours_the_exit_status() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command(ORIG_ASKPASS_EXE);
    cmd.arg("p: ").env("FAKE_ORIG_ASKPASS_STATUS", "5");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(5));
    assert_eq!(output.stdout, b"orig-answer\n");
    assert_eq!(sandbox.record_in("orig", "prompt_var"), b"unset");
}

#[test]
fn orig_askpass_without_a_record_directory_exits_99_and_prints_no_answer() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command(ORIG_ASKPASS_EXE);
    cmd.env_remove("FAKE_ORIG_ASKPASS_RECORD_DIR");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(99));
    assert!(output.stdout.is_empty());
    assert_eq!(output.status.signal(), None);
}
