//! Exit codes (BR-09) and the `nyckel: ` diagnostic format.

use std::io::Write;
use std::process::ExitCode;

use crate::backend::{Backend, BackendError, EntryName};

/// Exit codes that nyckel determines itself (BR-09). Only codes with a caller are listed.
pub mod code {
    pub const FAILURE: u8 = 1;
    pub const USAGE: u8 = 2;
    pub const ENTRY_NOT_FOUND: u8 = 3;
    /// Backend locked and not unlocked, or access denied (E-10).
    pub const BACKEND_LOCKED: u8 = 4;
    pub const BACKEND_UNAVAILABLE: u8 = 5;
    /// `ssh` missing, version unrecognised or too old, or `ssh -V` timed out.
    pub const SSH_UNUSABLE: u8 = 6;
    pub const ENTRY_EXISTS: u8 = 7;
    /// `fill`: the stored secret cannot be typed (E-103).
    pub const SECRET_NOT_TYPEABLE: u8 = 8;
    /// No entry for the destination (E-52) or no rule names the generic-mode entry (E-58).
    pub const NO_ENTRY_FOR_DESTINATION: u8 = 9;
    /// Config file error (BR-28, E-55 to E-57).
    pub const CONFIG_ERROR: u8 = 10;
    /// `ssh -G` failed or timed out (BR-27 d, E-53, E-54).
    pub const DESTINATION_FAILED: u8 = 11;
    /// `fill`: the target pane cannot take the secret (E-97).
    pub const PANE_REFUSED: u8 = 12;
    pub const NOT_EXECUTABLE: u8 = 126;
    pub const NOT_FOUND: u8 = 127;
}

/// Appended to "not found" when the old service still holds the entry (BR-53).
const MIGRATE_HINT: &str = "; it is still stored under the old name ssh-pass: run 'nyckel migrate'";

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

    /// A failure with the generic exit status 1 (`code::FAILURE`).
    pub fn general(message: impl Into<String>) -> Self {
        Self::new(code::FAILURE, message)
    }

    /// Adds the hint of BR-53 to a "not found" failure when `old` holds `entry` (FR-257). Only
    /// then is `old` asked, with one existence check (FR-258); a failed check adds nothing.
    pub fn with_migrate_hint(mut self, entry: &EntryName, old: &dyn Backend) -> Self {
        if self.code == code::ENTRY_NOT_FOUND && old.exists(entry) == Ok(true) {
            self.message.push_str(MIGRATE_HINT);
        }
        self
    }

    /// Writes `nyckel: <message>` to stderr (BR-09) and returns the exit status.
    pub fn report(self) -> ExitCode {
        // A closed stderr must not change the exit status, so the write result is dropped.
        let _ = writeln!(std::io::stderr(), "nyckel: {}", self.message);
        ExitCode::from(self.code)
    }
}

/// Exit status per backend failure class (BR-09). The message is the error's own text, which
/// names the backend for `Unavailable` and never holds a secret.
impl From<&BackendError> for Failure {
    fn from(error: &BackendError) -> Self {
        let status = match error {
            BackendError::NotFound => code::ENTRY_NOT_FOUND,
            BackendError::Exists => code::ENTRY_EXISTS,
            BackendError::Locked | BackendError::AccessDenied => code::BACKEND_LOCKED,
            BackendError::Unavailable(_) => code::BACKEND_UNAVAILABLE,
        };
        Self::new(status, error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_errors_map_to_their_exit_codes() {
        let cases = [
            (BackendError::NotFound, 3),
            (BackendError::Exists, 7),
            (BackendError::Locked, 4),
            (BackendError::AccessDenied, 4),
            (BackendError::Unavailable("no bus".into()), 5),
        ];
        for (error, expected) in cases {
            assert_eq!(Failure::from(&error).code, expected, "{error}");
        }
    }

    #[test]
    fn unavailable_message_carries_the_cause() {
        let failure = Failure::from(&BackendError::Unavailable("no bus".into()));

        assert_eq!(failure.message, "backend unavailable: no bus");
    }
}
