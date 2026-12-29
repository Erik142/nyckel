//! Stand-in for the signal guard, which the 1Password code in `backend` calls when it starts
//! `op read` (each test crate that includes `backend` includes this file as `process_guard`);
//! these crates never read from 1Password. The secret buffer of `migrate` is plain memory here.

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

pub const LINE_CAPACITY: usize = 1024;

/// The part of the real buffer that `migrate` uses, without the registration for signals.
pub struct ProtectedLine {
    bytes: [u8; LINE_CAPACITY],
    len: usize,
}

impl ProtectedLine {
    pub fn new() -> std::io::Result<Self> {
        Ok(Self {
            bytes: [0; LINE_CAPACITY],
            len: 0,
        })
    }

    pub fn spare(&mut self) -> &mut [u8] {
        &mut self.bytes[self.len..]
    }

    pub fn advance(&mut self, count: usize) {
        self.len += count;
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}
