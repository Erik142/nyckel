//! Helpers shared by the `pass_through*` test crates (each declares `mod pass_through_support`).
#![allow(
    dead_code,
    reason = "each pass_through test crate uses a different subset"
)]

use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use crate::common::runner::{TEST_TIMEOUT, fail, wait_for};
use crate::common::{ORIG_ASKPASS_EXE, Sandbox, invocations};

/// The config of most scenarios: one rule that the destination `admin@h` does not match.
pub const OTHER_RULE: &str = "[[host]]\nmatch = \"admin@other\"\nentry = \"router\"\n";

pub fn words(text: &str) -> Vec<&str> {
    text.split(' ').collect()
}

pub fn install_orig_askpass(sandbox: &Sandbox) -> PathBuf {
    sandbox.install("orig-askpass", ORIG_ASKPASS_EXE);
    sandbox.bin_dir().join("orig-askpass")
}

pub fn has_variable(sandbox: &Sandbox, name: &str) -> bool {
    let prefix = format!("{name}=");
    let env = sandbox.record_list("env");
    env.iter().any(|line| line.starts_with(&prefix))
}

/// A connecting fake-ssh left its `argv` record.
pub fn connecting_ssh_started(sandbox: &Sandbox) -> bool {
    sandbox.records_dir().join("argv").exists()
}

pub fn g_count(sandbox: &Sandbox) -> usize {
    invocations(sandbox).iter().filter(|l| *l == "G").count()
}

/// The `K=V` lines of the variables a command was given (the sandbox clears the rest), sorted;
/// the harness's own record of the clearing is not one of them (it is removed at the start).
pub fn env_lines(cmd: &Command) -> Vec<String> {
    let mut lines: Vec<String> = cmd
        .get_envs()
        .filter(|(k, _)| *k != crate::common::op_guard::CLEARED_MARKER)
        .map(|(k, v)| format!("{}={}", k.to_string_lossy(), v.unwrap().to_string_lossy()))
        .collect();
    lines.sort();
    lines
}

/// Runs `cmd` with the null device as stdin and returns its output and the PID of the started
/// process; fails the test like `runner::run` when it does not finish.
pub fn run_with_pid(cmd: &mut Command) -> (Output, u32) {
    cmd.process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = crate::common::guarded(cmd).spawn().unwrap();
    let pid = child.id();
    let output = wait_for(child, TEST_TIMEOUT).unwrap_or_else(|t| fail(&t));
    (output, pid)
}
