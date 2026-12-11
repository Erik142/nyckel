//! Single-write delivery under `strace` (DN-06, FR-66; Linux only, needs `strace`):
//! a 1023-byte secret leaves askpass as exactly one `write(1, ..., 1024)`.
//!
//! Run with `cargo test --features test-backend --test strace_write -- --ignored`.
#![cfg(all(feature = "test-backend", target_os = "linux"))]

mod common;
#[path = "release/support.rs"]
mod support;

use std::fs;

use common::{Sandbox, ssh_pass_exe};
use support::{PASSWORD_PROMPT, install_orig_askpass};

#[test]
#[ignore = "needs strace and permission to ptrace children"]
fn secret_and_lf_are_one_write_of_1024_bytes() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .entry("long", &"a".repeat(1023))
        .save();
    let orig = install_orig_askpass(&sandbox);
    let trace = sandbox.home_dir().join("strace.out");
    let mut cmd = sandbox.command("strace");
    cmd.args(["-f", "-qq", "-e", "trace=write", "-s", "0", "-o"])
        .arg(&trace)
        .arg(ssh_pass_exe())
        .args(["--pass", "long", "admin@10.0.0.1"])
        .env("FAKE_SSH_PROMPTS", PASSWORD_PROMPT)
        .env("SSH_ASKPASS", orig);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    let log = fs::read_to_string(&trace).unwrap();
    let writes: Vec<&str> = log.lines().filter(|l| l.contains("write(1, ")).collect();
    assert_eq!(writes.len(), 1, "{writes:?}");
    assert!(writes[0].ends_with(", 1024) = 1024"), "{}", writes[0]);
}
