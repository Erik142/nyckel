//! Wrapper pre-flight (BR-14 steps 2 and 3): the OpenSSH version check (FR-07, BR-08) and the
//! entry-existence check (FR-08). Nothing here reads a secret.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use crate::backend::{Backend, EntryName};
use crate::error::{Failure, code};

/// How long `ssh -V` may run before it is killed (E-08).
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
/// After the kill, how long to wait for the probe to be reaped.
const REAP_GRACE: Duration = Duration::from_secs(1);
/// `ssh -V` prints one short line; anything beyond this is not read.
const PROBE_READ_LIMIT: u64 = 4096;
/// Longest part of an unrecognised `ssh -V` line quoted in a diagnostic (E-06).
const QUOTE_LIMIT: usize = 120;
const VERSION_PREFIX: &str = "OpenSSH_";

/// OpenSSH `<major>.<minor>`; the derived order compares major first, numerically (BR-08).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Version {
    major: u32,
    minor: u32,
}

const MIN_VERSION: Version = Version { major: 8, minor: 4 };

/// Runs the pre-flight in BR-14 order and returns the `ssh` executable that passed the version
/// check, so the wrapper can exec that very file (SC-09).
pub fn run(
    entry: &EntryName,
    backend: &dyn Backend,
    path_var: Option<&OsStr>,
) -> Result<PathBuf, Failure> {
    let ssh = find_ssh(path_var).ok_or_else(|| {
        Failure::new(
            code::SSH_UNUSABLE,
            "ssh: not found in PATH (OpenSSH 8.4 or newer is required)",
        )
    })?;
    verify_ssh_version(&ssh, PROBE_TIMEOUT)?;
    check_entry_exists(entry, backend)?;
    Ok(ssh)
}

/// First `ssh` in `path_var` that is a regular file with an execute bit, as `execvp` would
/// pick it. (`selfpath` has a private copy of this lookup for BR-17; it returns canonical
/// paths and is not reusable here.)
fn find_ssh(path_var: Option<&OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path_var?)
        .map(|dir| dir.join("ssh"))
        .find(|candidate| {
            fs::metadata(candidate)
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
}

fn check_entry_exists(entry: &EntryName, backend: &dyn Backend) -> Result<(), Failure> {
    match backend.exists(entry) {
        Ok(true) => Ok(()),
        Ok(false) => Err(Failure::new(
            code::ENTRY_NOT_FOUND,
            format!("entry '{entry}' not found"),
        )),
        Err(error) => Err(Failure::from(&error)),
    }
}

fn verify_ssh_version(ssh: &Path, timeout: Duration) -> Result<(), Failure> {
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

fn check_version(output: &str) -> Result<(), Failure> {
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
    Ok(())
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

#[derive(Debug)]
enum ProbeError {
    Spawn(io::Error),
    /// The thread that reads the probe's output could not be started.
    Thread(io::Error),
    TimedOut,
}

/// Runs `command` and returns its combined stdout and stderr. A command that has not finished
/// after `timeout` is killed together with its process group and reaped.
fn probe(mut command: Command, timeout: Duration) -> Result<String, ProbeError> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Own group, so a probe that forked cannot outlive the kill.
        .process_group(0)
        .spawn()
        .map_err(ProbeError::Spawn)?;
    let pid = child.id();
    let (sender, receiver) = mpsc::channel();
    // A thread, because reading the pipes blocks for as long as the probe runs.
    let reader = thread::Builder::new()
        .name("ssh-version-probe".to_owned())
        .spawn(move || drop(sender.send(collect_and_reap(&mut child))));
    if let Err(error) = reader {
        // The child moved into the closure and is gone with it; stop the probe itself.
        kill_group(pid);
        return Err(ProbeError::Thread(error));
    }
    match receiver.recv_timeout(timeout) {
        Ok(text) => Ok(text),
        Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
            kill_group(pid);
            // The killed probe closes its pipes, so the thread finishes and reaps it.
            drop(receiver.recv_timeout(REAP_GRACE));
            Err(ProbeError::TimedOut)
        }
    }
}

fn collect_and_reap(child: &mut Child) -> String {
    let mut text = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        drop(stdout.take(PROBE_READ_LIMIT).read_to_end(&mut text));
    }
    if let Some(stderr) = child.stderr.take() {
        drop(stderr.take(PROBE_READ_LIMIT).read_to_end(&mut text));
    }
    drop(child.wait());
    String::from_utf8_lossy(&text).into_owned()
}

fn kill_group(pid: u32) {
    let Ok(group) = libc::pid_t::try_from(pid) else {
        return;
    };
    // SAFETY: kill takes two integers and touches no memory; a negative PID names the process
    // group that `process_group(0)` made the probe the leader of.
    unsafe { libc::kill(-group, libc::SIGKILL) };
}

#[cfg(test)]
mod tests;
