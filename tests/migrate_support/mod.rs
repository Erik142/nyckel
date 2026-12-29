//! Helpers shared by the `migrate*` test crates (each declares `mod migrate_support`).
#![allow(dead_code, reason = "each migrate test crate uses a different subset")]

use std::process::{Child, Output, Stdio};

use crate::common::fake_store::StoreConfig;
use crate::common::pty::{WAIT, poll_until};
use crate::common::{self, FakeStore, Sandbox, stderr_of, stdout_of};

/// Store operations that touch a secret or change the store.
const SECRET_OPERATIONS: [&str; 6] = [
    "read",
    "write",
    "delete",
    "old-read",
    "old-write",
    "old-delete",
];

/// An empty store whose old service is filled by the caller.
pub fn empty(store: &FakeStore) -> StoreConfig<'_> {
    store.configure().without_router()
}

/// Exit status, stdout and stderr of a run.
pub fn result_of(output: &Output) -> (Option<i32>, String, String) {
    (output.status.code(), stdout_of(output), stderr_of(output))
}

pub fn ended(code: i32, stdout: &str, stderr: &str) -> (Option<i32>, String, String) {
    (Some(code), stdout.to_owned(), stderr.to_owned())
}

pub fn old(entries: &[(&str, &str)]) -> Vec<(String, String)> {
    let owned = |(name, secret): &(&str, &str)| (name.to_string(), secret.to_string());
    entries.iter().map(owned).collect()
}

pub fn secret_operations(store: &FakeStore, entries: &[&str]) -> u64 {
    let of = |entry: &&str| -> u64 {
        SECRET_OPERATIONS
            .iter()
            .map(|o| store.count(o, entry))
            .sum()
    };
    entries.iter().map(of).sum()
}

/// Starts nyckel with `args` and waits until it blocks in `read` (as in `FakeStore::count`) of
/// `entry`; the caller has configured that fault.
pub fn blocked_in_a_read(sandbox: &Sandbox, args: &[&str], read: &str, entry: &str) -> Child {
    let mut cmd = sandbox.nyckel(args);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = common::guarded(&mut cmd).spawn().expect("spawn nyckel");
    let store = sandbox.fake_store();
    let reading = poll_until(WAIT, || store.count(read, entry) == 1);
    assert!(reading, "the read of {entry} never started");
    child
}

pub fn send(child: &Child, signal: libc::c_int) {
    // SAFETY: kill takes a PID, here of our own unreaped child, and a signal number.
    let sent = unsafe { libc::kill(child.id() as libc::pid_t, signal) };
    assert_eq!(sent, 0, "kill failed");
}

pub fn finish(child: Child) -> Output {
    common::runner::wait_for(child, WAIT).unwrap_or_else(|t| common::runner::fail(&t))
}
