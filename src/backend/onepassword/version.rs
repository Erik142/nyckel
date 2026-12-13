//! The `op --version` check of BR-45 b: `op` runs in its own process group under a 5 s deadline
//! and must report version 2.0.0 or later.

use std::fmt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::time::Duration;

use super::child::{OnFull, Outcome, Target, drive, kill_and_reap};
use super::{command, failure_cause, first_line, quoted};

/// The version check timeout (BR-45 b).
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
/// Test-backend builds only: milliseconds that replace `VERSION_TIMEOUT`. A variable of its own,
/// so that scaling the read timeout of a test never shortens the pre-flight check of the same run.
#[cfg(feature = "test-backend")]
const TEST_VERSION_TIMEOUT_VARIABLE: &str = "SSH_PASS_TEST_OP_VERSION_TIMEOUT_MS";
/// Bytes of `op --version` stdout that are read (BR-45 b).
const VERSION_OUTPUT_LIMIT: usize = 4096;
/// The oldest `op` major version that passes the version check (A-60).
const MIN_MAJOR: u32 = 2;

/// Why `op --version` did not pass (BR-45 b); the text is the cause after
/// `1Password unavailable: `.
#[derive(Debug, PartialEq, Eq)]
pub struct Unavailable(pub String);

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// BR-45 b: runs `op --version` (own process group, 5 s) and accepts version 2.0.0 or later.
/// Returns the first line of its output in display form, for the debug line of BR-35 a 7a.
pub fn check_version(op: &Path) -> Result<String, Unavailable> {
    check_version_within(op, version_timeout())
}

/// `VERSION_TIMEOUT`, except that a `test-backend` build takes a scaled value from
/// `SSH_PASS_TEST_OP_VERSION_TIMEOUT_MS`.
fn version_timeout() -> Duration {
    #[cfg(feature = "test-backend")]
    if let Some(millis) = std::env::var(TEST_VERSION_TIMEOUT_VARIABLE)
        .ok()
        .and_then(|text| text.parse().ok())
    {
        return Duration::from_millis(millis);
    }
    VERSION_TIMEOUT
}

fn check_version_within(op: &Path, timeout: Duration) -> Result<String, Unavailable> {
    let mut child = command(op, &["--version"])
        .process_group(0)
        .spawn()
        .map_err(|e| Unavailable(format!("cannot run op: {e}")))?;
    let mut stdout = [0u8; VERSION_OUTPUT_LIMIT];
    let driven = drive(&mut child, &mut stdout, OnFull::Discard, timeout)
        .inspect_err(|_| kill_and_reap(&mut child, Target::Group))
        .map_err(|e| Unavailable(format!("op --version failed: {e}")))?;
    match driven.outcome {
        Outcome::Exited(status) if status.success() => judge_version(&stdout[..driven.stdout_len]),
        Outcome::Exited(status) => Err(Unavailable(format!(
            "op --version failed: {}",
            failure_cause(status, &driven.stderr)
        ))),
        Outcome::TimedOut => {
            kill_and_reap(&mut child, Target::Group);
            Err(Unavailable("op --version timed out".to_owned()))
        }
        // `OnFull::Discard` never reports `TooLarge`; the arm keeps the match exhaustive.
        Outcome::TooLarge => {
            kill_and_reap(&mut child, Target::Group);
            Err(Unavailable("op --version printed too much".to_owned()))
        }
    }
}

/// The first line of `op --version` starts with `<major>.<minor>.<patch>`, major >= 2.
fn judge_version(stdout: &[u8]) -> Result<String, Unavailable> {
    let line = first_line(stdout);
    let Some((major, minor, patch)) = parse_version(line) else {
        return Err(Unavailable(format!(
            "unrecognised op version '{}'",
            quoted(line)
        )));
    };
    if major < MIN_MAJOR {
        return Err(Unavailable(format!(
            "op {major}.{minor}.{patch} is older than {MIN_MAJOR}.0.0"
        )));
    }
    Ok(quoted(line))
}

/// `^[0-9]+\.[0-9]+\.[0-9]+` (DN-17); whatever follows is ignored.
fn parse_version(line: &[u8]) -> Option<(u32, u32, u32)> {
    let mut rest = line;
    let mut numbers = [0u32; 3];
    for (i, number) in numbers.iter_mut().enumerate() {
        if i > 0 {
            rest = rest.strip_prefix(b".")?;
        }
        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        *number = std::str::from_utf8(&rest[..digits]).ok()?.parse().ok()?;
        rest = &rest[digits..];
    }
    Some((numbers[0], numbers[1], numbers[2]))
}

#[cfg(test)]
mod tests;
