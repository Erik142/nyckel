//! A signal sent to askpass must not let ssh send an empty password (C-07): during the abort
//! (BR-13) askpass still signals ssh and exits 1, and in the release state (BR-22 a) askpass
//! ends ssh with SIGTERM before it exits 128 + n (FR-72, E-38).
#![cfg(feature = "test-backend")]

#[path = "abort/support.rs"]
mod abort_support;
mod common;
#[path = "release/support.rs"]
mod support;

use std::path::Path;

use abort_support::assert_ended_by_signal;
use common::Sandbox;
use support::{PASSWORD_PROMPT, default_dispositions, only_child_of, wait_until, wrapper};

/// Sends `signal` to the askpass process of the fake ssh that recorded its PID in `records`.
/// Returns kill's result.
fn signal_askpass(records: &Path, signal: i32) -> i32 {
    let ssh: u32 = std::fs::read_to_string(records.join("pid"))
        .expect("ssh PID record")
        .parse()
        .expect("ssh PID");
    let askpass = only_child_of(ssh);
    // SAFETY: kill takes a PID and a signal number; no memory is involved.
    unsafe { libc::kill(askpass as libc::pid_t, signal) }
}

#[test]
fn a_signal_during_the_abort_does_not_stop_sigkill_from_reaching_ssh() {
    // The second prompt aborts; fake-ssh catches SIGTERM, so the abort waits for SIGKILL.
    // Askpass gets SIGHUP while it waits. Without the signal mask it would exit 129 at once
    // and fake-ssh would carry on with an empty answer instead of dying of SIGKILL.
    let sandbox = Sandbox::new();
    let prompts = format!("{PASSWORD_PROMPT}\n{PASSWORD_PROMPT}");
    let mut cmd = wrapper(&sandbox, "router", &prompts);
    cmd.env("FAKE_SSH_SIGTERM", "catch");
    default_dispositions(&mut cmd);
    let arrival = sandbox.records_dir().join("sigterm_arrival");
    let records = sandbox.records_dir();
    // The record file exists from the start; it holds a line once SIGTERM has arrived.
    let watcher = std::thread::spawn(move || {
        wait_until("SIGTERM at ssh", || {
            std::fs::metadata(&arrival).is_ok_and(|m| m.len() > 0)
        });
        signal_askpass(&records, libc::SIGHUP)
    });

    let output = sandbox.run(&mut cmd);

    assert_eq!(watcher.join().unwrap(), 0, "SIGHUP was delivered");
    assert_ended_by_signal(&output, libc::SIGKILL);
}

#[test]
fn sigterm_while_the_backend_read_is_pending_ends_ssh_and_exits_143() {
    // E-38 in the release state: ssh must not be left to send an empty password.
    let sandbox = Sandbox::new();
    sandbox.fake_store().configure().block_read().save();
    let mut cmd = wrapper(&sandbox, "router", PASSWORD_PROMPT);
    cmd.env("FAKE_SSH_SIGTERM", "catch");
    default_dispositions(&mut cmd);
    let store = sandbox.fake_store();
    let records = sandbox.records_dir();
    let watcher = std::thread::spawn(move || {
        wait_until("the backend read", || store.count("read", "router") >= 1);
        signal_askpass(&records, libc::SIGTERM)
    });

    let output = sandbox.run(&mut cmd);

    assert_eq!(watcher.join().unwrap(), 0, "SIGTERM was delivered");
    let arrivals = String::from_utf8(sandbox.record("sigterm_arrival")).unwrap();
    assert_eq!(
        arrivals.lines().count(),
        1,
        "SIGTERM reached ssh: {arrivals:?}"
    );
    assert_eq!(sandbox.record("askpass_stdout"), b"");
    assert_eq!(sandbox.record("askpass_status"), b"exit 143");
    assert_eq!(sandbox.record("answer"), b"");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("ssh-pass: terminated by SIGTERM"),
        "{stderr}"
    );
}
