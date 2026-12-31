//! How askpass ends without a release: a prompt that it hands on, with the stderr line before it,
//! the debug line about it and the exit status after it, or a failure. `crate::delegate` asks the
//! question.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Write};

use super::Log;
use crate::classify::Hint;
use crate::delegate::{Request, delegate, usable_original};
use crate::display::text_one_line;
use crate::error::Failure;

/// The stderr line of FR-145, FR-146 or BR-75; a closed stderr changes nothing.
pub fn write_notice(line: &str) {
    drop(writeln!(io::stderr(), "nyckel: {line}"));
}

pub fn delegate_prompt(request: &Request<'_>, out: &mut File, log: Log<'_>) -> Result<(), Failure> {
    let status = delegate(request, out).map_err(|failure| logged_exit(failure, log))?;
    log(delegation_action(request.orig_askpass, request.hint));
    relay(status)
}

/// Ends the process with the original askpass program's status when it is not 0 (FR-51). The
/// status is relayed silently (BR-09), which a `Failure` cannot do because it always writes a
/// diagnostic. Nothing is buffered on our side, so exiting here loses no output.
pub(super) fn relay(status: u8) -> Result<(), Failure> {
    match status {
        0 => Ok(()),
        other => std::process::exit(i32::from(other)),
    }
}

/// The debug line for the delegation that `delegate` performs (BR-35 b item 6).
pub(super) fn delegation_action(orig_askpass: Option<&OsStr>, hint: Hint) -> &'static str {
    let original = usable_original(orig_askpass).is_some();
    match (original, hint) {
        (true, _) => "action: delegate: original askpass",
        (false, Hint::Notify) => "action: notify: terminal",
        (false, _) => "action: delegate: terminal",
    }
}

/// The `action:` line of a failure (BR-35 b item 6).
pub fn log_exit(failure: &Failure, log: Log<'_>) {
    log(&format!(
        "action: exit {}: {}",
        failure.code,
        text_one_line(&failure.message)
    ));
}

pub fn logged_exit(failure: Failure, log: Log<'_>) -> Failure {
    log_exit(&failure, log);
    failure
}
