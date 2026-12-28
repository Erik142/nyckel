//! Routing of prompts that are not answered from the store: delegation to the original askpass
//! program, to the terminal, and the behaviour of both under failure and signals.
//!
//! fake-ssh is started directly (not through the wrapper) with `SSH_ASKPASS` set to ssh-pass,
//! so these tests do not depend on how the wrapper builds the environment.
#![cfg(feature = "test-backend")]

mod common;

use std::os::unix::fs::symlink;
use std::process::Command;
use std::time::Duration;

use common::pty::Pty;
use common::{Sandbox, ssh_pass_exe, stderr_of};

const WAIT: Duration = Duration::from_secs(10);
const PASSPHRASE_PROMPT: &str = "Enter passphrase for key '/k': ";
const HOST_KEY_PROMPT: &str =
    "Are you sure you want to continue connecting (yes/no/[fingerprint])? ";
const NOTIFICATION: &str = "Confirm user presence for key ED25519-SK SHA256:abc";

/// `ssh-pass` in askpass mode, started directly with `prompt`.
fn askpass(sandbox: &Sandbox, prompt: &str) -> Command {
    let mut cmd = sandbox.ssh_pass(&[prompt]);
    cmd.env("SSH_PASS_ENTRY", "router");
    cmd
}

/// fake-ssh asking for `prompts` (see `FAKE_SSH_PROMPTS`) through ssh-pass as `SSH_ASKPASS`.
fn fake_ssh(sandbox: &Sandbox, prompts: &str) -> Command {
    let mut cmd = sandbox.command(sandbox.bin_dir().join("ssh"));
    cmd.arg("admin@10.0.0.1")
        .env("SSH_ASKPASS", ssh_pass_exe())
        .env("SSH_PASS_ENTRY", "router")
        .env("FAKE_SSH_PROMPTS", prompts);
    cmd
}

fn with_orig_askpass(sandbox: &Sandbox, cmd: &mut Command) {
    sandbox.install("orig-askpass", env!("CARGO_BIN_EXE_orig-askpass"));
    cmd.env(
        "SSH_PASS_ORIG_ASKPASS",
        sandbox.bin_dir().join("orig-askpass"),
    );
}

/// Runs `cmd` under a terminal, types `input` once `wait_for` has appeared, and waits for exit.
fn on_terminal(mut cmd: Command, wait_for: &str, input: Option<&str>) -> Pty {
    let mut pty = Pty::spawn(&mut cmd);
    assert!(pty.wait_for_output(wait_for, WAIT), "{:?}", pty.output());
    if let Some(input) = input {
        pty.send(input);
    }
    pty
}

fn finish(pty: &mut Pty) -> Option<i32> {
    pty.wait_exit(WAIT).expect("process exits").code()
}

// SC-01
#[test]
fn other_prompt_goes_to_the_original_askpass_and_its_answer_is_relayed() {
    let sandbox = Sandbox::new();
    let mut cmd = askpass(&sandbox, PASSPHRASE_PROMPT);
    with_orig_askpass(&sandbox, &mut cmd);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"orig-answer\n");
    assert_eq!(stderr_of(&output), "");
    assert_eq!(
        sandbox.record_in("orig", "argv1"),
        PASSPHRASE_PROMPT.as_bytes()
    );
    assert_eq!(sandbox.fake_store().count("read", "router"), 0);
}

// SC-37
#[test]
fn original_askpass_failure_status_is_relayed_without_output_or_diagnostic() {
    let sandbox = Sandbox::new();
    sandbox.install_script("failing-askpass", "exit 1");
    let mut cmd = askpass(&sandbox, "(admin@h) Verification code: ");
    cmd.env(
        "SSH_PASS_ORIG_ASKPASS",
        sandbox.bin_dir().join("failing-askpass"),
    );

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(stderr_of(&output), "");
}

// SC-37
#[test]
fn original_askpass_status_other_than_one_is_relayed_unchanged() {
    let sandbox = Sandbox::new();
    sandbox.install_script("status-askpass", "printf 'x\\n'; exit 7");
    let mut cmd = askpass(&sandbox, PASSPHRASE_PROMPT);
    cmd.env(
        "SSH_PASS_ORIG_ASKPASS",
        sandbox.bin_dir().join("status-askpass"),
    );

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(7));
    assert_eq!(output.stdout, b"x\n");
    assert_eq!(stderr_of(&output), "");
}

// SC-38
#[test]
fn confirm_hint_reaches_the_original_askpass_and_the_store_is_not_read() {
    let sandbox = Sandbox::new();
    let mut cmd = askpass(&sandbox, "Password:");
    cmd.env("SSH_ASKPASS_PROMPT", "confirm");
    with_orig_askpass(&sandbox, &mut cmd);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(sandbox.record_in("orig", "prompt_var"), b"confirm");
    assert_eq!(sandbox.fake_store().count("read", "router"), 0);
}

#[test]
fn notification_hint_goes_to_the_original_askpass_when_there_is_one() {
    let sandbox = Sandbox::new();
    let mut cmd = askpass(&sandbox, NOTIFICATION);
    cmd.env("SSH_ASKPASS_PROMPT", "none");
    with_orig_askpass(&sandbox, &mut cmd);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(sandbox.record_in("orig", "argv1"), NOTIFICATION.as_bytes());
    assert_eq!(sandbox.record_in("orig", "prompt_var"), b"none");
}

#[test]
fn delegation_creates_no_release_record_and_does_not_touch_the_store() {
    let sandbox = Sandbox::new();
    let mut cmd = askpass(&sandbox, "(admin@h) Verification code: ");
    with_orig_askpass(&sandbox, &mut cmd);

    sandbox.run(&mut cmd);

    let records = sandbox.release_record_dir();
    let entries = std::fs::read_dir(&records).map_or(0, Iterator::count);
    assert_eq!(entries, 0, "{} must stay empty", records.display());
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

// SC-39
#[test]
fn passphrase_prompt_is_answered_at_the_terminal_without_echo() {
    let sandbox = Sandbox::new();
    let cmd = fake_ssh(&sandbox, PASSPHRASE_PROMPT);
    let mut pty = on_terminal(cmd, PASSPHRASE_PROMPT, Some("pp\n"));

    assert_eq!(finish(&mut pty), Some(0));

    assert!(!pty.output().contains("pp"), "{:?}", pty.output());
    assert_eq!(sandbox.record("askpass_stdout"), b"pp\n");
    assert_eq!(sandbox.record("askpass_status"), b"exit 0");
    assert!(pty.echo_enabled(), "echo must be back on");
}

// SC-40
#[test]
fn host_key_prompt_is_answered_at_the_terminal_with_echo() {
    let sandbox = Sandbox::new();
    let cmd = fake_ssh(&sandbox, HOST_KEY_PROMPT);
    let mut pty = on_terminal(cmd, HOST_KEY_PROMPT, Some("yes\n"));

    assert_eq!(finish(&mut pty), Some(0));

    assert!(pty.output().contains("yes"), "{:?}", pty.output());
    assert_eq!(sandbox.record("askpass_stdout"), b"yes\n");
}

// SC-41
#[test]
fn notification_without_original_askpass_prints_the_prompt_and_asks_nothing() {
    let sandbox = Sandbox::new();
    let cmd = fake_ssh(&sandbox, &format!("{NOTIFICATION}\tnone"));
    let mut pty = on_terminal(cmd, NOTIFICATION, None);

    assert_eq!(finish(&mut pty), Some(0));

    assert!(
        pty.output().contains(&format!("{NOTIFICATION}\r\n")),
        "{:?}",
        pty.output()
    );
    assert_eq!(sandbox.record("askpass_stdout"), b"");
    assert_eq!(sandbox.record("askpass_status"), b"exit 0");
}

// SC-42
#[test]
fn without_a_controlling_terminal_askpass_fails_and_ssh_sees_an_empty_answer() {
    let sandbox = Sandbox::new();
    // A shell between the runner and fake-ssh, so fake-ssh is not a process group leader and
    // can start a new session (no controlling terminal).
    let mut cmd = sandbox.command("/bin/sh");
    cmd.args(["-c", r#""$0" admin@10.0.0.1; true"#])
        .arg(sandbox.bin_dir().join("ssh"))
        .env("SSH_ASKPASS", ssh_pass_exe())
        .env("SSH_PASS_ENTRY", "router")
        .env("FAKE_SSH_NEW_SESSION", "1")
        .env("FAKE_SSH_PROMPTS", PASSPHRASE_PROMPT);

    let output = sandbox.run(&mut cmd);

    assert_eq!(sandbox.record("askpass_stdout"), b"");
    assert_eq!(sandbox.record("askpass_status"), b"exit 1");
    assert_eq!(sandbox.record("answer"), b"");
    let stderr = stderr_of(&output);
    assert!(
        stderr.starts_with("ssh-pass: cannot open /dev/tty"),
        "{stderr}"
    );
}

// SC-43
#[test]
fn end_of_input_at_the_terminal_fails_and_restores_echo() {
    let sandbox = Sandbox::new();
    let cmd = fake_ssh(&sandbox, PASSPHRASE_PROMPT);
    let mut pty = on_terminal(cmd, PASSPHRASE_PROMPT, None);
    pty.send_eof();

    assert_eq!(finish(&mut pty), Some(0), "fake-ssh itself succeeds");

    assert_eq!(sandbox.record("askpass_stdout"), b"");
    assert_eq!(sandbox.record("askpass_status"), b"exit 1");
    assert_eq!(sandbox.record("answer"), b"");
    assert!(
        pty.output().contains("ssh-pass: end of input"),
        "{:?}",
        pty.output()
    );
    assert!(pty.echo_enabled(), "echo must be back on");
}

// SC-43
#[test]
fn ctrl_c_at_the_terminal_exits_1_with_a_diagnostic_and_restores_echo() {
    let sandbox = Sandbox::new();
    let mut pty = on_terminal(
        askpass(&sandbox, PASSPHRASE_PROMPT),
        PASSPHRASE_PROMPT,
        None,
    );
    pty.send("\x03");

    assert_eq!(finish(&mut pty), Some(1));

    assert!(
        pty.output().contains("ssh-pass: interrupted"),
        "{:?}",
        pty.output()
    );
    assert!(pty.echo_enabled(), "echo must be back on");
}

#[test]
fn sigterm_while_waiting_for_the_answer_exits_143_and_restores_echo() {
    let sandbox = Sandbox::new();
    let mut pty = on_terminal(
        askpass(&sandbox, PASSPHRASE_PROMPT),
        PASSPHRASE_PROMPT,
        None,
    );
    assert!(!pty.echo_enabled(), "echo is off while waiting");
    pty.signal(libc::SIGTERM);

    assert_eq!(finish(&mut pty), Some(143));

    assert!(pty.output().contains("ssh-pass: terminated by SIGTERM"));
    assert!(pty.echo_enabled(), "echo must be back on");
}

// SC-44
#[test]
fn original_askpass_that_cannot_start_fails_without_a_prompt_on_the_terminal() {
    let sandbox = Sandbox::new();
    let mut cmd = askpass(&sandbox, "(admin@h) Verification code: ");
    cmd.env("SSH_PASS_ORIG_ASKPASS", "/nonexistent/askpass");
    let mut pty = Pty::spawn(&mut cmd);

    assert_eq!(finish(&mut pty), Some(1));

    let screen = pty.output();
    assert!(
        screen.starts_with("ssh-pass: cannot start the original askpass '/nonexistent/askpass'"),
        "{screen:?}"
    );
    assert!(!screen.contains("Verification code"), "{screen:?}");
}

// SC-45
#[test]
fn original_askpass_naming_ssh_pass_itself_falls_back_to_the_terminal() {
    let sandbox = Sandbox::new();
    symlink(ssh_pass_exe(), sandbox.bin_dir().join("ssh-pass")).expect("symlink to ssh-pass");
    let mut cmd = fake_ssh(&sandbox, PASSPHRASE_PROMPT);
    cmd.env("SSH_PASS_ORIG_ASKPASS", "ssh-pass");
    let mut pty = on_terminal(cmd, PASSPHRASE_PROMPT, Some("pp\n"));

    assert_eq!(finish(&mut pty), Some(0));

    assert_eq!(sandbox.record("askpass_stdout"), b"pp\n");
}

/// SC-91, Linux only: the macOS terminal driver holds at most 1024 bytes of a canonical input
/// line, so these lines cannot be typed there. The line reader's 1023/1024 boundary is also
/// covered by unit tests on both platforms.
#[cfg(target_os = "linux")]
mod answer_length_limit {
    use super::*;

    fn type_line(sandbox: &Sandbox, length: usize) -> Pty {
        let cmd = fake_ssh(sandbox, PASSPHRASE_PROMPT);
        let mut pty = on_terminal(cmd, PASSPHRASE_PROMPT, None);
        pty.send(&format!("{}\n", "a".repeat(length)));
        pty
    }

    // SC-91
    #[test]
    fn terminal_answer_of_1023_bytes_is_passed_on_with_its_lf() {
        let sandbox = Sandbox::new();
        // fake-ssh reads at most 1023 bytes, as ssh does (C-07), so its record cannot show the
        // LF. This askpass keeps everything ssh-pass wrote, then hands it on to fake-ssh.
        sandbox.install_script(
            "tee-askpass",
            &format!(
                r#"'{}' "$@" >"$HOME/written"; status=$?; cat "$HOME/written"; exit $status"#,
                ssh_pass_exe()
            ),
        );
        let mut cmd = fake_ssh(&sandbox, PASSPHRASE_PROMPT);
        cmd.env("SSH_ASKPASS", sandbox.bin_dir().join("tee-askpass"));
        let mut pty = on_terminal(cmd, PASSPHRASE_PROMPT, None);
        pty.send(&format!("{}\n", "a".repeat(1023)));

        assert_eq!(finish(&mut pty), Some(0));

        let written = std::fs::read(sandbox.home_dir().join("written")).unwrap();
        assert_eq!(written, format!("{}\n", "a".repeat(1023)).as_bytes());
        assert_eq!(sandbox.record("askpass_status"), b"exit 0");
        assert_eq!(sandbox.record("answer"), "a".repeat(1023).as_bytes());
    }

    // SC-91
    #[test]
    fn terminal_answer_of_1024_bytes_is_refused_with_no_stdout() {
        let sandbox = Sandbox::new();
        let mut pty = type_line(&sandbox, 1024);

        assert_eq!(finish(&mut pty), Some(0), "fake-ssh itself succeeds");

        assert_eq!(sandbox.record("askpass_stdout"), b"");
        assert_eq!(sandbox.record("askpass_status"), b"exit 1");
        assert_eq!(sandbox.record("answer"), b"");
        assert!(pty.output().contains("ssh-pass: "), "{:?}", pty.output());
        assert!(pty.echo_enabled(), "echo must be back on");
    }
}
