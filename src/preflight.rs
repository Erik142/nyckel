//! Wrapper pre-flight (BR-14 steps 2 and 3): the OpenSSH version check (FR-07, BR-08) and the
//! entry-existence check (FR-08). Nothing here reads a secret.

use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::backend::{Backend, EntryName};
use crate::error::{Failure, code};
use crate::selfpath::is_executable_file;

mod plan;
mod probe;

pub use plan::Plan;
pub(crate) use probe::kill_group;
use probe::{ProbeError, probe};

/// How long `ssh -V` may run before it is killed (E-08).
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest part of an unrecognised `ssh -V` line quoted in a diagnostic (E-06).
const QUOTE_LIMIT: usize = 120;
const VERSION_PREFIX: &str = "OpenSSH_";

/// OpenSSH `<major>.<minor>`; the derived order compares major first, numerically (BR-08).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    major: u32,
    minor: u32,
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// The `ssh` executable that passed the version check, and the version it reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshCheck {
    pub path: PathBuf,
    pub version: Version,
}

const MIN_VERSION: Version = Version { major: 8, minor: 4 };

/// Step 2 of BR-14: finds `ssh` in `path_var` and checks its version. Returns the executable
/// that passed, so the wrapper can exec that very file (SC-09).
pub fn check_ssh(path_var: Option<&OsStr>) -> Result<SshCheck, Failure> {
    let ssh = find_ssh(path_var).ok_or_else(|| {
        Failure::new(
            code::SSH_UNUSABLE,
            "ssh: not found in PATH (OpenSSH 8.4 or newer is required)",
        )
    })?;
    let version = verify_ssh_version(&ssh, PROBE_TIMEOUT)?;
    Ok(SshCheck { path: ssh, version })
}

/// Runs the plain-wrapper pre-flight in BR-14 order (steps 2 and 5) and returns the `ssh`
/// executable that passed the version check.
pub fn run(
    entry: &EntryName,
    backend: &dyn Backend,
    path_var: Option<&OsStr>,
) -> Result<PathBuf, Failure> {
    let ssh = check_ssh(path_var)?;
    check_entry_exists(entry, backend)?;
    Ok(ssh.path)
}

/// First `ssh` in `path_var` that is a regular file with an execute bit, as `execvp` would
/// pick it. (Not `selfpath`'s lookup: that one returns canonical paths.)
fn find_ssh(path_var: Option<&OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path_var?)
        .map(|dir| dir.join("ssh"))
        .find(|candidate| is_executable_file(candidate))
}

/// Step 5 of BR-14, including the unlock request of a locked backend (FR-08).
pub fn check_entry_exists(entry: &EntryName, backend: &dyn Backend) -> Result<(), Failure> {
    match backend.exists(entry) {
        Ok(true) => Ok(()),
        Ok(false) => Err(Failure::new(
            code::ENTRY_NOT_FOUND,
            format!("entry '{entry}' not found"),
        )),
        Err(error) => Err(Failure::from(&error)),
    }
}

fn verify_ssh_version(ssh: &Path, timeout: Duration) -> Result<Version, Failure> {
    let mut command = Command::new(ssh);
    command.arg("-V");
    match probe(command, timeout) {
        Ok(text) => check_version(&text),
        Err(error) => Err(probe_failure(ssh, timeout, &error)),
    }
}

fn probe_failure(ssh: &Path, timeout: Duration, error: &ProbeError) -> Failure {
    let message = match error {
        ProbeError::Spawn(e) => format!("cannot run {} -V: {e}", ssh.display()),
        ProbeError::Thread(e) => format!("cannot start a thread to run {} -V: {e}", ssh.display()),
        ProbeError::TimedOut => format!(
            "{} -V timed out after {} s",
            ssh.display(),
            timeout.as_secs()
        ),
    };
    Failure::new(code::SSH_UNUSABLE, message)
}

fn check_version(output: &str) -> Result<Version, Failure> {
    let Some(found) = parse_version(output) else {
        return Err(Failure::new(
            code::SSH_UNUSABLE,
            format!(
                "cannot determine the OpenSSH version, ssh -V printed: \"{}\"",
                first_line(output)
            ),
        ));
    };
    if found < MIN_VERSION {
        return Err(Failure::new(
            code::SSH_UNUSABLE,
            format!(
                "found OpenSSH {}.{}, but {}.{} or newer is required",
                found.major, found.minor, MIN_VERSION.major, MIN_VERSION.minor
            ),
        ));
    }
    Ok(found)
}

/// First `OpenSSH_<major>.<minor>` in `text` (BR-08).
fn parse_version(text: &str) -> Option<Version> {
    text.match_indices(VERSION_PREFIX)
        .find_map(|(at, _)| parse_major_minor(&text[at + VERSION_PREFIX.len()..]))
}

fn parse_major_minor(text: &str) -> Option<Version> {
    let (major, rest) = split_number(text)?;
    let (minor, _) = split_number(rest.strip_prefix('.')?)?;
    Some(Version { major, minor })
}

/// Leading decimal digits of `text` as a number, and the rest.
fn split_number(text: &str) -> Option<(u32, &str)> {
    let end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    Some((text[..end].parse().ok()?, &text[end..]))
}

fn first_line(text: &str) -> String {
    let line = text.lines().map(str::trim).find(|l| !l.is_empty());
    line.unwrap_or("").chars().take(QUOTE_LIMIT).collect()
}

#[cfg(test)]
mod tests;
