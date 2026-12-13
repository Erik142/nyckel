//! Stand-in for the signal guard, which the 1Password code in `backend` calls when it starts
//! `op read` (each test crate that includes `backend` includes this file as `process_guard`);
//! these crates never read from 1Password.

use std::process::{Child, Command};

#[path = "../../src/process_guard/reap.rs"]
mod reap;
pub use reap::{POLL_STEP, REAP_WAIT};

/// Held by the tests of `backend::onepassword`, as the real guard's tests do.
#[cfg(test)]
pub static CHILD_PID_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn spawn_watched(command: &mut Command) -> std::io::Result<(Child, ())> {
    command.spawn().map(|child| (child, ()))
}
