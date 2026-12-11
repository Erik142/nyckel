//! Delegation edge cases: a single non-reserved argument is a prompt (SC-103), the original
//! askpass receives the raw prompt bytes (SC-94), and handled signals during terminal
//! delegation (SC-102, FR-90, FR-91, E-47). The other delegation scenarios are in
//! `prompt_routing.rs`.
#![cfg(feature = "test-backend")]

mod common;

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::process::Command;
use std::time::Duration;

use common::pty::Pty;
use common::{Sandbox, ssh_pass_exe};

const WAIT: Duration = Duration::from_secs(10);
const PASSPHRASE_PROMPT: &str = "Enter passphrase for key '/k': ";

/// `ssh-pass` in askpass mode for entry `router`, with `orig-askpass` as the original askpass.
fn askpass_with_original(sandbox: &Sandbox, prompt: &OsStr) -> Command {
    sandbox.install("orig-askpass", env!("CARGO_BIN_EXE_orig-askpass"));
    let mut cmd = sandbox.command(ssh_pass_exe());
    cmd.arg(prompt).env("SSH_PASS_ENTRY", "router").env(
        "SSH_PASS_ORIG_ASKPASS",
        sandbox.bin_dir().join("orig-askpass"),
    );
    cmd
}

// SC-103
#[test]
fn add_without_an_entry_name_is_a_prompt_for_the_original_askpass() {
    let sandbox = Sandbox::new();
    let mut cmd = askpass_with_original(&sandbox, OsStr::new("add"));

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"orig-answer\n");
    assert_eq!(sandbox.record_in("orig", "argv1"), b"add");
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

// SC-94
#[test]
fn original_askpass_receives_the_raw_prompt_including_the_escape_byte() {
    let sandbox = Sandbox::new();
    let prompt = b"(admin@h) Code\x1b[2J: ";
    let mut cmd = askpass_with_original(&sandbox, OsStr::from_bytes(prompt));

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(sandbox.record_in("orig", "argv1"), prompt);
}

/// Askpass for a passphrase prompt on a terminal, its stdout redirected to a file so that
/// "no stdout" can be told apart from terminal output. Returns the pty and the file.
fn at_the_prompt(sandbox: &Sandbox) -> (Pty, std::path::PathBuf) {
    let stdout_file = sandbox.home_dir().join("askpass-stdout");
    let mut cmd = sandbox.command("/bin/sh");
    // `exec` keeps the PID: the harness signals the askpass process itself.
    cmd.args([
        "-c",
        r#"exec "$0" "$1" >"$2""#,
        ssh_pass_exe(),
        PASSPHRASE_PROMPT,
    ])
    .arg(&stdout_file)
    .env("SSH_PASS_ENTRY", "router");
    let pty = Pty::spawn(&mut cmd);
    assert!(
        pty.wait_for_output(PASSPHRASE_PROMPT, WAIT),
        "{:?}",
        pty.output()
    );
    assert!(!pty.echo_enabled(), "echo is off while waiting");
    (pty, stdout_file)
}

fn signal_during_delegation(signal: i32, expected_code: i32, notice: &str) {
    let sandbox = Sandbox::new();
    let (mut pty, stdout_file) = at_the_prompt(&sandbox);

    pty.signal(signal);

    let code = pty.wait_exit(WAIT).expect("process exits").code();
    assert_eq!(code, Some(expected_code), "{:?}", pty.output());
    assert!(pty.output().contains(notice), "{:?}", pty.output());
    assert_eq!(std::fs::read(stdout_file).unwrap(), b"");
    assert!(pty.echo_enabled(), "echo must be restored");
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

// SC-102
#[test]
fn sigint_during_terminal_delegation_exits_1() {
    signal_during_delegation(libc::SIGINT, 1, "ssh-pass: interrupted by SIGINT");
}

// SC-102
#[test]
fn sighup_during_terminal_delegation_exits_129() {
    signal_during_delegation(libc::SIGHUP, 129, "ssh-pass: terminated by SIGHUP");
}

// SC-102
#[test]
fn sigquit_during_terminal_delegation_exits_131() {
    signal_during_delegation(libc::SIGQUIT, 131, "ssh-pass: terminated by SIGQUIT");
}

// SC-102
#[test]
fn sigterm_during_terminal_delegation_exits_143() {
    signal_during_delegation(libc::SIGTERM, 143, "ssh-pass: terminated by SIGTERM");
}
