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

/// Starts only a program inside the temporary directory (the stand-in scripts of the
/// `backend::onepassword` unit tests). Anything else, such as an `op` found on the real `PATH`,
/// is refused, so a native test crate can never start a real `op` (NFR-20, NFR-21).
pub fn spawn_watched(command: &mut Command) -> std::io::Result<(Child, ())> {
    let program = std::path::Path::new(command.get_program()).canonicalize()?;
    let temp = std::env::temp_dir().canonicalize()?;
    if !program.starts_with(&temp) {
        return Err(std::io::Error::other(format!(
            "native test crates start no program outside {}: {}",
            temp.display(),
            program.display()
        )));
    }
    command.spawn().map(|child| (child, ()))
}
