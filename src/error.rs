//! Exit codes (BR-09) and the `ssh-pass: ` diagnostic format.

use std::io::Write;
use std::process::ExitCode;

/// Exit codes that ssh-pass determines itself (BR-09). Only codes with a caller are listed.
pub mod code {
    pub const FAILURE: u8 = 1;
    pub const USAGE: u8 = 2;
    pub const NOT_EXECUTABLE: u8 = 126;
    pub const NOT_FOUND: u8 = 127;
}

/// A failure that ends the process: exit code plus a one-line diagnostic.
/// The message must never contain a secret (FR-46).
#[derive(Debug, PartialEq, Eq)]
pub struct Failure {
    pub code: u8,
    pub message: String,
}

impl Failure {
    pub fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// Writes `ssh-pass: <message>` to stderr (BR-09) and returns the exit status.
    pub fn report(self) -> ExitCode {
        // A closed stderr must not change the exit status, so the write result is dropped.
        let _ = writeln!(std::io::stderr(), "ssh-pass: {}", self.message);
        ExitCode::from(self.code)
    }
}
