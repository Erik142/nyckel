//! Signals while `add` or `set` waits for or holds a secret (SC-58 Ctrl-C row, SC-89, SC-95,
//! FR-70 to FR-72, E-29, E-38, BR-20): exit 128 plus the signal number, a stderr line, echo
//! restored, nothing stored; a signal that was ignored at start stays ignored.
#![cfg(feature = "test-backend")]

mod common;

use std::time::Duration;

use std::process::Command;

use common::pty::Pty;
use common::{Sandbox, ssh_pass_exe};

const WAIT: Duration = Duration::from_secs(10);
const CTRL_C: &str = "\x03";

/// Starts `ssh-pass <verb> sw1` on a terminal with a prepared store, at its first prompt.
fn at_first_prompt(sandbox: &Sandbox, verb: &str) -> Pty {
    at_first_prompt_of(sandbox, &mut sandbox.ssh_pass(&[verb, "sw1"]))
}

fn at_first_prompt_of(sandbox: &Sandbox, cmd: &mut Command) -> Pty {
    sandbox.fake_store().configure().save();
    let pty = Pty::spawn(cmd);
    assert!(
        pty.wait_for_output("Secret for sw1: ", WAIT),
        "{:?}",
        pty.output()
    );
    assert!(!pty.echo_enabled(), "echo must be off at the first prompt");
    pty
}

fn assert_nothing_stored(sandbox: &Sandbox) {
    let store = sandbox.fake_store();
    assert_eq!(store.count("write", "sw1"), 0);
    assert_eq!(store.entries(), ["router"]);
}

#[test]
fn ctrl_c_at_the_first_prompt_exits_130_with_echo_restored() {
    let sandbox = Sandbox::new();
    let mut pty = at_first_prompt(&sandbox, "set");

    pty.send(CTRL_C);

    let code = pty.wait_exit(WAIT).expect("process exits").code();
    assert_eq!(code, Some(130), "{:?}", pty.output());
    assert!(pty.output().contains("ssh-pass: "), "{:?}", pty.output());
    assert!(pty.echo_enabled(), "echo must be restored");
    assert_nothing_stored(&sandbox);
}

/// SC-89: the first answer is in memory when the signal arrives at the second prompt.
fn signal_at_the_second_prompt(verb: &str, signal: i32, expected_code: i32, notice: &str) {
    let sandbox = Sandbox::new();
    let mut pty = at_first_prompt(&sandbox, verb);
    pty.send("pw\n");
    assert!(
        pty.wait_for_output("Repeat secret: ", WAIT),
        "{:?}",
        pty.output()
    );
    assert!(!pty.echo_enabled(), "echo must be off at the second prompt");

    pty.signal(signal);

    let code = pty.wait_exit(WAIT).expect("process exits").code();
    assert_eq!(code, Some(expected_code), "{verb}: {:?}", pty.output());
    assert!(pty.output().contains(notice), "{:?}", pty.output());
    assert!(!pty.output().contains("pw"), "{:?}", pty.output());
    assert!(pty.echo_enabled(), "echo must be restored");
    assert_nothing_stored(&sandbox);
}

// SC-89
#[test]
fn sigterm_at_the_second_prompt_exits_143() {
    signal_at_the_second_prompt("set", libc::SIGTERM, 143, "ssh-pass: terminated by SIGTERM");
}

// SC-89
#[test]
fn sighup_at_the_second_prompt_exits_129() {
    signal_at_the_second_prompt("set", libc::SIGHUP, 129, "ssh-pass: terminated by SIGHUP");
}

// SC-89
#[test]
fn sigint_at_the_second_prompt_exits_130() {
    signal_at_the_second_prompt("set", libc::SIGINT, 130, "ssh-pass: interrupted by SIGINT");
}

// SC-89
#[test]
fn sigquit_at_the_second_prompt_exits_131() {
    signal_at_the_second_prompt("set", libc::SIGQUIT, 131, "ssh-pass: terminated by SIGQUIT");
}

#[test]
fn add_handles_a_signal_at_the_second_prompt_like_set() {
    signal_at_the_second_prompt("add", libc::SIGTERM, 143, "ssh-pass: terminated by SIGTERM");
}

// SC-95: a shell that ignores SIGHUP before it execs `ssh-pass`, as `nohup` does. The ignored
// disposition survives the exec; the harness resets inherited ones only before this shell.
#[test]
fn sighup_ignored_at_start_stays_ignored_and_the_secret_is_stored() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command("/bin/sh");
    cmd.args([
        "-c",
        "trap '' HUP; exec \"$0\" \"$@\"",
        ssh_pass_exe(),
        "set",
        "sw1",
    ]);
    let mut pty = at_first_prompt_of(&sandbox, &mut cmd);
    pty.send("pw\n");
    assert!(
        pty.wait_for_output("Repeat secret: ", WAIT),
        "{:?}",
        pty.output()
    );

    pty.signal(libc::SIGHUP);
    pty.send("pw\n");

    let code = pty.wait_exit(WAIT).expect("process exits").code();
    assert_eq!(code, Some(0), "{:?}", pty.output());
    assert!(
        !pty.output().contains("terminated by SIGHUP"),
        "{:?}",
        pty.output()
    );
    assert_eq!(sandbox.fake_store().secret_of("sw1").as_deref(), Some("pw"));
}
