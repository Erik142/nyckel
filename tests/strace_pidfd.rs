//! Linux abort under `strace` (DN-05): the signal goes through a pidfd (`pidfd_open`,
//! `pidfd_send_signal`) and never through `kill`. Needs `strace` and Linux 5.3 or later.
//!
//! Run with `cargo test --features test-backend --test strace_pidfd -- --ignored`.
#![cfg(all(feature = "test-backend", target_os = "linux"))]

#[path = "abort/support.rs"]
mod abort_support;
mod common;
#[path = "release/support.rs"]
mod support;

use std::fs;

use abort_support::assert_ended_by_signal;
use common::{Sandbox, ssh_pass_exe};
use support::{PASSWORD_PROMPT, install_orig_askpass};

#[test]
#[ignore = "needs strace and permission to ptrace children"]
fn the_abort_signals_through_a_pidfd_and_never_through_kill() {
    let sandbox = Sandbox::new();
    let orig = install_orig_askpass(&sandbox);
    let trace = sandbox.home_dir().join("strace.out");
    let mut cmd = sandbox.command("strace");
    cmd.args([
        "-f",
        "-qq",
        "-e",
        "trace=pidfd_open,pidfd_send_signal,kill",
        "-o",
    ])
    .arg(&trace)
    .arg(ssh_pass_exe())
    .args(["--pass", "router", "admin@10.0.0.1"])
    .env(
        "FAKE_SSH_PROMPTS",
        format!("{PASSWORD_PROMPT}\n{PASSWORD_PROMPT}"),
    )
    .env("SSH_ASKPASS", orig);

    let output = sandbox.run(&mut cmd);

    assert_ended_by_signal(&output, libc::SIGTERM);
    let log = fs::read_to_string(&trace).unwrap();
    let calls = |name: &str| {
        log.lines()
            .filter(|l| l.contains(&format!("{name}(")))
            .count()
    };
    assert!(calls("pidfd_open") >= 1, "{log}");
    assert_eq!(calls("pidfd_send_signal"), 1, "{log}");
    assert_eq!(calls("kill"), 0, "{log}");
}
