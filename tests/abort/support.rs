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

/// An aborted run leaves no answer and no exit status on record, with or without the numeric
/// suffix: fake-ssh never completed the run.
pub fn assert_no_answer_recorded(sandbox: &Sandbox, suffix: &str) {
    for name in ["answer", "askpass_status"] {
        let path = sandbox.records_dir().join(format!("{name}{suffix}"));
        assert!(!path.exists(), "{} exists", path.display());
    }
}

/// BR-13 b: ssh read end of file and nothing else. Needs a fake ssh that survives SIGTERM
/// (`FAKE_SSH_SIGTERM=catch`): it reads askpass's stdout to the end and records the bytes before
/// it waits for askpass to exit. Empty means closed without a write; a missing record means the
/// pipe was never closed (fake-ssh is then killed while it still reads).
pub fn assert_stdout_closed_unwritten(sandbox: &Sandbox, suffix: &str) {
    let path = sandbox
        .records_dir()
        .join(format!("askpass_stdout{suffix}"));
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(bytes, b"", "askpass wrote to stdout before it was closed");
}

/// Whether `parent` still has a child process (`pgrep -P`). A process that died hands its
/// children to another parent at once, even while it waits to be collected.
pub fn has_children(parent: u32) -> bool {
    let out = Command::new("pgrep")
        .args(["-P", &parent.to_string()])
        .output()
        .expect("run pgrep");
    // 1 is "no process matched"; anything else says nothing about the children.
    assert!(
        matches!(out.status.code(), Some(0 | 1)),
        "pgrep: {} {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    !out.stdout.is_empty()
}
