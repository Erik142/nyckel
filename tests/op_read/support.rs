//! Helpers shared by the `op_read_*` test crates (each includes this file with `#[path]` next
//! to `common`, `abort/support.rs` and `release/support.rs`). `op` is always the fake `op`.
#![allow(dead_code, reason = "each op_read test crate uses a different subset")]

use std::process::{Command, Output};
use std::time::Duration;

use crate::abort_support::{assert_ended_by_signal, assert_no_answer_recorded};
use crate::common::{Sandbox, stderr_of};
use crate::support::{PASSWORD_PROMPT, self_bound};

pub const REFERENCE: &str = "op://Infra/router/password";

/// A fake ssh that asks the prompts (LF separated) for the reference `REFERENCE`.
pub fn asking(sandbox: &Sandbox, prompts: &str) -> Command {
    let mut cmd = self_bound(sandbox, "ssh", prompts);
    cmd.env("SSH_PASS_ENTRY", REFERENCE);
    cmd
}

/// One password prompt for `REFERENCE`.
pub fn asking_once(sandbox: &Sandbox) -> Command {
    asking(sandbox, PASSWORD_PROMPT)
}

/// The stderr line of an abort for `REFERENCE` (BR-13).
pub fn abort_line(reason: &str) -> String {
    format!("ssh-pass: {reason} (entry '{REFERENCE}'); aborting connection")
}

/// BR-46 g: the connection is aborted with exactly `reason`, nothing is answered, and the
/// prompt is not handed to the original askpass.
pub fn assert_aborted(sandbox: &Sandbox, output: &Output, reason: &str) {
    assert_ended_by_signal(output, libc::SIGTERM);
    let stderr = stderr_of(output);
    let wanted = abort_line(reason);
    assert!(
        stderr.lines().any(|line| line == wanted),
        "missing {wanted:?} in {stderr:?}"
    );
    assert_no_answer_recorded(sandbox, "");
    assert!(
        !sandbox.records_dir().join("orig").join("argv1").exists(),
        "the prompt was delegated"
    );
}

/// Whether process `pid` still exists (a zombie counts).
pub fn process_exists(pid: i32) -> bool {
    // SAFETY: signal 0 only checks that the PID exists; no signal is sent.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// PID of the `op` that ran the `read` (FR-233: it is gone when askpass has exited).
pub fn read_pid(sandbox: &Sandbox) -> i32 {
    String::from_utf8(sandbox.record_in("op", "pid_read"))
        .expect("UTF-8 pid")
        .trim()
        .parse()
        .expect("numeric pid")
}

/// How long the run may last after `op` started, on top of a timeout the test waits for. The
/// product needs well under a second; the rest is for a loaded machine.
const MARGIN: Duration = Duration::from_secs(8);

/// Call right after the run: it ended within `timeout` plus a margin of the start of `op`. Not
/// measured from the start of the run, because starting the programs takes long on a loaded
/// machine and says nothing about ssh-pass.
pub fn assert_ended_in_time(sandbox: &Sandbox, timeout: Duration) {
    let started = std::fs::metadata(sandbox.op_records_dir().join("pid_read"))
        .and_then(|record| record.modified())
        .expect("op recorded its PID");
    let elapsed = started.elapsed().expect("the record is in the past");
    assert!(elapsed < timeout + MARGIN, "ended {elapsed:?} after op");
}

/// The fake op's `read_end` record, or `None` when it never got there.
pub fn read_end(sandbox: &Sandbox) -> Option<Vec<u8>> {
    std::fs::read(sandbox.op_records_dir().join("read_end")).ok()
}

/// BR-13 b: with a fake ssh that survives SIGTERM, the abort closed askpass's stdout without a
/// byte in it; the record must exist (ssh read end of file) and be empty. The run then ends
/// with the SIGKILL that follows 2 s later, so only a few tests use it.
pub fn assert_stdout_closed_empty(sandbox: &Sandbox, output: &Output) {
    assert_ended_by_signal(output, libc::SIGKILL);
    crate::abort_support::assert_stdout_closed_unwritten(sandbox, "");
}
