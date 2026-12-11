//! Helpers shared by the `abort_*` test crates (each includes this file with `#[path]`).
//! The abort is observed from fake-ssh's side: how it ended, what it recorded, and what askpass
//! wrote to the stderr it inherited.
#![allow(dead_code, reason = "each abort test crate uses a different subset")]

use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Output};

use crate::common::Sandbox;

/// The harness started fake-ssh, so its status is the status the abort produced.
pub fn assert_ended_by_signal(output: &Output, signal: i32) {
    assert_eq!(
        output.status.signal(),
        Some(signal),
        "status {:?}, stderr {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

/// fake-ssh records an askpass run only after reading it; one that was aborted leaves no
/// record of an answer, with or without the numeric suffix.
pub fn assert_no_answer_recorded(sandbox: &Sandbox, suffix: &str) {
    for name in ["answer", "askpass_stdout", "askpass_status"] {
        let path = sandbox.records_dir().join(format!("{name}{suffix}"));
        assert!(!path.exists(), "{} exists", path.display());
    }
}

/// Whether `parent` still has a child process (`pgrep -P`). A process that died hands its
/// children to another parent at once, even while it waits to be collected.
pub fn has_children(parent: u32) -> bool {
    let out = Command::new("pgrep")
        .args(["-P", &parent.to_string()])
        .output()
        .expect("run pgrep");
    !out.stdout.is_empty()
}
