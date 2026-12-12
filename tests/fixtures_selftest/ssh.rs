//! fake-ssh: each option of the spec, against a trivial askpass stub.

use std::fs;
use std::process::Command;

use crate::common::Sandbox;
use crate::{install_askpass, text};

/// `ssh host` from the sandbox, with the given askpass stub installed as `SSH_ASKPASS`.
pub(crate) fn ssh_with_askpass(sandbox: &Sandbox, askpass_body: &str) -> Command {
    let askpass = install_askpass(sandbox, askpass_body);
    let mut cmd = sandbox.command(sandbox.bin_dir().join("ssh"));
    cmd.arg("host").env("SSH_ASKPASS", askpass);
    cmd
}

#[test]
fn version_query_prints_default_and_configured_strings_to_stderr() {
    let sandbox = Sandbox::new();
    let mut plain = sandbox.command(sandbox.bin_dir().join("ssh"));
    plain.arg("-V");
    let mut custom = sandbox.command(sandbox.bin_dir().join("ssh"));
    custom.arg("-V").env("FAKE_SSH_VERSION", "OpenSSH_8.4p1");

    let default_run = sandbox.run(&mut plain);
    let custom_run = sandbox.run(&mut custom);

    assert_eq!(default_run.status.code(), Some(0));
    assert_eq!(
        text(default_run.stderr),
        "OpenSSH_10.6p1, OpenSSL 4.1.0 23 Oct 2026\n"
    );
    assert_eq!(text(custom_run.stderr), "OpenSSH_8.4p1\n");
    assert!(
        !sandbox.records_dir().join("argv").exists(),
        "-V must not record an invocation"
    );
}

#[test]
fn version_flag_with_other_arguments_is_a_normal_invocation() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command(sandbox.bin_dir().join("ssh"));
    cmd.args(["-V", "host"]);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(sandbox.record_list("argv"), ["-V", "host"]);
}

#[test]
fn invocation_record_holds_pid_start_exe_session_ancestors_argv_and_env() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command(sandbox.bin_dir().join("ssh"));
    cmd.args(["-o", "X=1", "host"]);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(sandbox.record_list("argv"), ["-o", "X=1", "host"]);
    assert!(
        sandbox
            .record_list("env")
            .iter()
            .any(|v| v.starts_with("FAKE_SSH_RECORD_DIR="))
    );
    let pid: u32 = text(sandbox.record("pid")).parse().unwrap();
    let start = text(sandbox.record("start"));
    let (seconds, micros) = start.split_once('.').unwrap_or((&start, ""));
    assert!(
        seconds.bytes().all(|b| b.is_ascii_digit()) && !seconds.is_empty(),
        "{start}"
    );
    // DN-01: macOS has six microsecond digits, Linux only the tick count.
    assert_eq!(
        micros.len(),
        if cfg!(target_os = "macos") { 6 } else { 0 },
        "{start}"
    );
    let exe = fs::canonicalize(sandbox.bin_dir().join("ssh")).unwrap();
    assert_eq!(text(sandbox.record("exe")), exe.display().to_string());
    // The runner started fake-ssh directly: its parent is this test process.
    let ancestors = text(sandbox.record("ancestors"));
    assert_eq!(
        ancestors.split(',').next(),
        Some(std::process::id().to_string().as_str())
    );
    assert_ne!(pid, std::process::id());
}

#[test]
fn each_prompt_runs_askpass_once_with_its_own_prompt_variable() {
    let sandbox = Sandbox::new();
    let log = sandbox.home_dir().join("askpass.log");
    let body = format!(
        r#"printf '%s|%s\n' "$1" "${{SSH_ASKPASS_PROMPT-unset}}" >> '{}'; printf 'pw\n'"#,
        log.display()
    );
    let mut cmd = ssh_with_askpass(&sandbox, &body);
    // A leaked value from the caller must not reach a prompt that configures none.
    cmd.env("SSH_ASKPASS_PROMPT", "leaked")
        .env("FAKE_SSH_PROMPTS", "first: \nsecond: \tconfirm");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(log).unwrap(),
        "first: |unset\nsecond: |confirm\n"
    );
    assert_eq!(sandbox.record("answer"), b"pw");
    assert_eq!(sandbox.record("answer.2"), b"pw");
}

#[test]
fn reader_cuts_the_answer_at_the_first_cr_or_lf_and_keeps_the_raw_output() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_with_askpass(&sandbox, r"printf 'abc\r\ndef\n'");
    cmd.env("FAKE_SSH_PROMPT", "p: ");

    sandbox.run(&mut cmd);

    assert_eq!(sandbox.record("askpass_stdout"), b"abc\r\ndef\n");
    assert_eq!(sandbox.record("answer"), b"abc");
    assert_eq!(sandbox.record("askpass_status"), b"exit 0");
}

/// A stub that ignores SIGPIPE and writes `width` bytes, `pause` seconds apart, until a write
/// fails (EPIPE), which can only happen once fake-ssh has closed its end, then exits 0. A plain
/// `printf` of more than 1023 bytes is racy: the reader may close the pipe while the writer is
/// still inside its write and kill it with SIGPIPE (status "signal 13", empty answer), which is
/// correct reader behaviour (C-07).
fn stub_writing_until_the_pipe_closes(width: usize, pause: &str) -> String {
    format!("trap '' PIPE; while printf '%0{width}d' 0 2>/dev/null; do sleep {pause}; done; exit 0")
}

#[test]
fn reader_stops_at_1023_bytes_and_closes_the_pipe() {
    let sandbox = Sandbox::new();
    // The stub never stops writing, so reaching its exit proves the reader closed the pipe, and
    // 1023 bytes proves it did not wait for end of file.
    let body = stub_writing_until_the_pipe_closes(1500, "0.01");
    let mut cmd = ssh_with_askpass(&sandbox, &body);
    cmd.env("FAKE_SSH_PROMPT", "p: ");

    sandbox.run(&mut cmd);

    assert_eq!(
        sandbox.record("askpass_stdout"),
        "0".repeat(1023).as_bytes()
    );
    assert_eq!(sandbox.record("answer"), "0".repeat(1023).as_bytes());
    assert_eq!(sandbox.record("askpass_status"), b"exit 0");
}

#[test]
fn reader_keeps_reading_until_1023_bytes_when_the_output_arrives_in_small_chunks() {
    let sandbox = Sandbox::new();
    // 250-byte writes 50 ms apart: a reader that returns after one read would stop at 250 bytes.
    let body = stub_writing_until_the_pipe_closes(250, "0.05");
    let mut cmd = ssh_with_askpass(&sandbox, &body);
    cmd.env("FAKE_SSH_PROMPT", "p: ");

    sandbox.run(&mut cmd);

    assert_eq!(
        sandbox.record("askpass_stdout"),
        "0".repeat(1023).as_bytes()
    );
    assert_eq!(sandbox.record("answer"), "0".repeat(1023).as_bytes());
    assert_eq!(sandbox.record("askpass_status"), b"exit 0");
}

#[test]
fn askpass_that_keeps_writing_after_the_1023rd_byte_is_killed_by_sigpipe() {
    let sandbox = Sandbox::new();
    // The default SIGPIPE action ends the stub with its first write after the reader closed.
    let mut cmd = ssh_with_askpass(
        &sandbox,
        "printf '%01023d' 0; while :; do printf x; sleep 0.01; done",
    );
    cmd.env("FAKE_SSH_PROMPT", "p: ");

    sandbox.run(&mut cmd);

    assert_eq!(
        sandbox.record("askpass_stdout"),
        "0".repeat(1023).as_bytes()
    );
    assert_eq!(sandbox.record("askpass_status"), b"signal 13");
    assert_eq!(sandbox.record("answer"), b"");
}

#[test]
fn reader_records_an_empty_answer_when_askpass_exits_non_zero() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_with_askpass(&sandbox, r"printf 'secret\n'; exit 3");
    cmd.env("FAKE_SSH_PROMPT", "p: ");

    sandbox.run(&mut cmd);

    assert_eq!(sandbox.record("askpass_status"), b"exit 3");
    assert_eq!(sandbox.record("askpass_stdout"), b"secret\n");
    assert_eq!(sandbox.record("answer"), b"");
}

#[test]
fn reader_records_an_empty_answer_when_askpass_is_killed_by_a_signal() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_with_askpass(&sandbox, r"printf 'secret\n'; kill -TERM $$");
    cmd.env("FAKE_SSH_PROMPT", "p: ");

    sandbox.run(&mut cmd);

    assert_eq!(sandbox.record("askpass_status"), b"signal 15");
    assert_eq!(sandbox.record("answer"), b"");
}

#[test]
fn query_prints_the_cipher_line_and_records_pid_argv_and_environment() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command(sandbox.bin_dir().join("ssh"));
    cmd.args(["-Q", "cipher"]).env("MARK", "seen");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(text(output.stdout), "aes128-ctr\n");
    assert_eq!(text(output.stderr), "");
    assert_eq!(text(sandbox.record("invocations")), "Q\n");
    assert_eq!(sandbox.record_list("argv_Q"), ["-Q", "cipher"]);
    assert!(
        sandbox
            .record_list("env_Q")
            .contains(&"MARK=seen".to_owned())
    );
    assert!(!sandbox.record("pid_Q").is_empty());
    assert!(!sandbox.records_dir().join("argv").exists());
}

#[test]
fn version_query_also_records_pid_argv_and_environment_numbered_per_invocation() {
    let sandbox = Sandbox::new();
    for _ in 0..2 {
        let mut cmd = sandbox.command(sandbox.bin_dir().join("ssh"));
        cmd.arg("-V").env("MARK", "seen");
        sandbox.run(&mut cmd);
    }

    assert_eq!(text(sandbox.record("invocations")), "V\nV\n");
    for name in ["argv_V", "argv_V.2"] {
        assert_eq!(sandbox.record_list(name), ["-V"], "{name}");
    }
    for name in ["env_V", "env_V.2"] {
        assert!(sandbox.record_list(name).contains(&"MARK=seen".to_owned()));
    }
    assert_ne!(sandbox.record("pid_V"), sandbox.record("pid_V.2"));
}

#[test]
fn a_connecting_run_writes_nothing_to_stdout_and_stderr() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command(sandbox.bin_dir().join("ssh"));
    cmd.args(["-p", "22", "host"]);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
}
