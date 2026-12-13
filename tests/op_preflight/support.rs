//! Helpers of the `op_preflight*` test crates (each includes this file with `#[path]`).
#![allow(
    dead_code,
    reason = "each op_preflight test crate uses a different subset"
)]

use std::process::{Command, Output};

use crate::common::{Sandbox, stderr_of};

pub const REFERENCE: &str = "op://Infra/router/password";

/// `ssh-pass --pass <reference> h`.
pub fn pass_reference(sandbox: &Sandbox) -> Command {
    sandbox.ssh_pass(&["--pass", REFERENCE, "h"])
}

/// Whether the connecting fake ssh (or the command target) ran.
pub fn target_started(sandbox: &Sandbox) -> bool {
    sandbox.records_dir().join("argv").exists()
}

/// Exit 5, the one stderr line of FR-220, and nothing else started (SC-191).
pub fn assert_unavailable(sandbox: &Sandbox, output: &Output, cause: &str) {
    assert_eq!(
        stderr_of(output),
        format!("ssh-pass: 1Password unavailable: {cause}\n")
    );
    assert_eq!(output.status.code(), Some(5));
    assert!(output.stdout.is_empty());
    assert!(!target_started(sandbox), "the target was started");
    assert!(!sandbox.op_invocations().contains(&"read".to_owned()));
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}
