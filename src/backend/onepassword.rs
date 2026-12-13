//! The 1Password backend (BR-42 to BR-47, DN-17). Not a `Backend`: a 1Password entry is
//! read-only and the askpass path selects this module by the form of the entry name (BR-44).
//! ssh-pass runs `op` in two ways only, `op --version` (FR-217) and
//! `op read --no-newline <reference>` (FR-221), and never keeps the secret in its own buffers.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use zeroize::Zeroize;

use crate::display::display_one_line;
use crate::process_guard::spawn_watched;
use child::{Driven, OnFull, Outcome, Target, drive, kill_and_reap};

mod child;
mod reference;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod version_tests;
#[cfg(test)]
mod zeroing_tests;

pub use reference::{InvalidReference, is_reference, validate as validate_reference};

/// The `backend:` value of the report for a 1Password entry (BR-36 item 7).
#[allow(
    dead_code,
    reason = "test crates include this module without the report"
)]
pub const LABEL: &str = "1Password";

/// The read timeout, counted from the start of the `op read` child (BR-46 e, A-62).
pub const READ_TIMEOUT: Duration = Duration::from_secs(60);
/// Test-backend builds only: milliseconds that replace `READ_TIMEOUT`, so that no test waits
/// 60 s. The name starts with `SSH_PASS_`, which BR-47 keeps from every `op` child.
#[cfg(feature = "test-backend")]
#[allow(dead_code, reason = "test crates include this module without askpass")]
const TEST_TIMEOUT_VARIABLE: &str = "SSH_PASS_TEST_OP_TIMEOUT_MS";
/// The version check timeout (BR-45 b).
#[allow(
    dead_code,
    reason = "test crates include this module without the wrapper pre-flight"
)]
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
/// Test-backend builds only: milliseconds that replace `VERSION_TIMEOUT`. A variable of its own,
/// so that scaling the read timeout of a test never shortens the pre-flight check of the same run.
#[cfg(feature = "test-backend")]
#[allow(
    dead_code,
    reason = "test crates include this module without the wrapper pre-flight"
)]
const TEST_VERSION_TIMEOUT_VARIABLE: &str = "SSH_PASS_TEST_OP_VERSION_TIMEOUT_MS";
/// Bytes of `op --version` stdout that are read (BR-45 b).
const VERSION_OUTPUT_LIMIT: usize = 4096;
/// Quoted child text is cut at this many raw bytes before it is shown (BR-45 b, BR-46 f).
const QUOTE_LIMIT: usize = 200;
/// Longest valid secret in bytes (BR-07).
const MAX_SECRET_LEN: usize = 1023;
/// The oldest `op` major version that passes the version check (A-60).
const MIN_MAJOR: u32 = 2;

/// The timeout of an `op read` (BR-46 e): `READ_TIMEOUT`, except that a `test-backend` build
/// takes a scaled value from `SSH_PASS_TEST_OP_TIMEOUT_MS`. The abort reason keeps saying 60 s.
#[allow(
    dead_code,
    reason = "test crates include this module without the askpass code that calls it"
)]
pub fn read_timeout() -> Duration {
    #[cfg(feature = "test-backend")]
    if let Some(millis) = std::env::var(TEST_TIMEOUT_VARIABLE)
        .ok()
        .and_then(|text| text.parse().ok())
    {
        return Duration::from_millis(millis);
    }
    READ_TIMEOUT
}

/// The first `op` file on `path_var`: a regular file named `op`, executable or not. Askpass
/// uses it as it is, because a file that cannot be run fails at the start (BR-46 a).
pub fn find_op(path_var: Option<&OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path_var?)
        .map(|dir| dir.join("op"))
        .find(|candidate| std::fs::metadata(candidate).is_ok_and(|meta| meta.is_file()))
}

/// Why `locate_op` found no usable `op` (BR-45 a). The text is the cause shown after
/// `1Password unavailable: `.
#[derive(Debug, PartialEq, Eq)]
pub enum LookupError {
    NotFound,
    NotExecutable(PathBuf),
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("op not found"),
            Self::NotExecutable(path) => {
                write!(f, "op is not executable: {}", path.display())
            }
        }
    }
}

/// BR-45 a: `find_op`, plus the execute bit that askpass does not check.
pub fn locate_op(path_var: Option<&OsStr>) -> Result<PathBuf, LookupError> {
    let path = find_op(path_var).ok_or(LookupError::NotFound)?;
    let executable = std::fs::metadata(&path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0);
    if executable {
        Ok(path)
    } else {
        Err(LookupError::NotExecutable(path))
    }
}

/// BR-47: the environment of the ssh-pass process without `SSH_ASKPASS`, `SSH_ASKPASS_REQUIRE`
/// and every `SSH_PASS_*` variable. `OP_*` and everything else stay, and nothing is added.
pub fn child_environment(
    vars: impl Iterator<Item = (OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    let removed = |name: &OsStr| {
        let name = name.as_bytes();
        name == b"SSH_ASKPASS" || name == b"SSH_ASKPASS_REQUIRE" || name.starts_with(b"SSH_PASS_")
    };
    vars.filter(|(name, _)| !removed(name)).collect()
}

/// An `op` child with the setup of BR-45 b and BR-46 b: filtered environment, stdin
/// `/dev/null`, stdout and stderr on pipes. The standard library opens its own descriptors
/// close-on-exec, so no other descriptor of ssh-pass reaches it.
fn command(op: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(op);
    command
        .args(args)
        .env_clear()
        .envs(child_environment(std::env::vars_os()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// Why a 1Password read gave no secret. `Display` is the abort reason of BR-46 f; no text
/// holds a byte of the child's stdout.
#[derive(Debug)]
pub enum ReadError {
    NotFound,
    Start(io::Error),
    TimedOut,
    InvalidSecret,
    Failed(String),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("1Password unavailable: op not found"),
            Self::Start(e) => write!(f, "1Password unavailable: cannot run op: {e}"),
            Self::TimedOut => write!(
                f,
                "1Password read timed out after {} s",
                READ_TIMEOUT.as_secs()
            ),
            Self::InvalidSecret => f.write_str("invalid secret from 1Password"),
            Self::Failed(cause) => write!(f, "1Password read failed: {cause}"),
        }
    }
}

impl std::error::Error for ReadError {}

/// What `read_into` runs: `op` (the file that `find_op` returned), the reference it reads and
/// the deadline.
pub struct ReadSpec<'a> {
    pub op: &'a Path,
    pub reference: &'a str,
    pub timeout: Duration,
}

/// BR-46: runs `op read --no-newline <reference>` and leaves the secret, without its one
/// trailing LF, at the start of `buffer`; returns its length. stdout goes straight into
/// `buffer`, which the caller registers with the signal handler; this function zeroes it on
/// every error, and no stdout byte is part of an error. At most `buffer.len()` bytes of output
/// are accepted (1024 for the askpass answer buffer, FR-225). `log` receives the debug lines
/// of BR-35 b item 5a once the child has ended, after a failed and after a successful read.
pub fn read_into(
    buffer: &mut [u8],
    spec: &ReadSpec<'_>,
    log: &dyn Fn(&str),
) -> Result<usize, ReadError> {
    let result = run_read(buffer, spec, log);
    if result.is_err() {
        buffer.zeroize();
    }
    result
}

fn run_read(
    buffer: &mut [u8],
    spec: &ReadSpec<'_>,
    log: &dyn Fn(&str),
) -> Result<usize, ReadError> {
    let started = Instant::now();
    let args = ["read", "--no-newline", spec.reference];
    let (mut child, _watch) = spawn_watched(&mut command(spec.op, &args)).map_err(|e| {
        log(&format!(
            "1Password: cannot run {}: {e}",
            display_one_line(spec.op.as_os_str())
        ));
        ReadError::Start(e)
    })?;
    let driven = drive(&mut child, buffer, OnFull::Stop, spec.timeout)
        .inspect_err(|_| kill_and_reap(&mut child, Target::Process))
        .map_err(|e| ReadError::Failed(format!("cannot read the output of op: {e}")))?;
    if matches!(driven.outcome, Outcome::TimedOut | Outcome::TooLarge) {
        kill_and_reap(&mut child, Target::Process);
    }
    log_end(log, spec.op, &driven, started.elapsed());
    match driven.outcome {
        Outcome::TimedOut => Err(ReadError::TimedOut),
        Outcome::TooLarge => Err(ReadError::InvalidSecret),
        Outcome::Exited(status) if !status.success() => {
            Err(ReadError::Failed(failure_cause(status, &driven.stderr)))
        }
        Outcome::Exited(_) => accept(&mut buffer[..driven.stdout_len]),
    }
}

/// BR-46 d: removes one trailing LF from `output`, checks BR-07 and returns the length kept.
fn accept(output: &mut [u8]) -> Result<usize, ReadError> {
    let mut len = output.len();
    if output.last() == Some(&b'\n') {
        len -= 1;
        output[len] = 0;
    }
    // BR-07: 1 to 1023 bytes without NUL, CR or LF.
    let valid = (1..=MAX_SECRET_LEN).contains(&len)
        && !output[..len].iter().any(|b| matches!(b, 0 | b'\r' | b'\n'));
    if valid {
        Ok(len)
    } else {
        Err(ReadError::InvalidSecret)
    }
}

/// The cause of a failed child (BR-46 f, BR-45 b): the first stderr line when not empty, else
/// the exit status or the signal.
fn failure_cause(status: ExitStatus, stderr: &[u8]) -> String {
    let first = first_line(stderr);
    if first.is_empty() {
        status_text(status)
    } else {
        quoted(first)
    }
}

fn status_text(status: ExitStatus) -> String {
    match (status.code(), status.signal()) {
        (Some(code), _) => format!("exit status {code}"),
        (None, Some(signal)) => format!("killed by signal {signal}"),
        (None, None) => "unknown status".to_owned(),
    }
}

fn first_line(bytes: &[u8]) -> &[u8] {
    bytes.split(|b| *b == b'\n').next().unwrap_or_default()
}

/// BR-35 b item 5a: how the child ended, then the first line of its stderr when stderr is not
/// empty. Never a byte of stdout (FR-163). A child that ssh-pass killed because stdout was too
/// long ended by SIGKILL.
fn log_end(log: &dyn Fn(&str), op: &Path, driven: &Driven, elapsed: Duration) {
    let ms = elapsed.as_millis();
    let ended = match &driven.outcome {
        Outcome::Exited(status) => format!("{} after {ms} ms", status_text(*status)),
        Outcome::TooLarge => format!("killed by signal {} after {ms} ms", libc::SIGKILL),
        Outcome::TimedOut => format!("timed out after {} s", READ_TIMEOUT.as_secs()),
    };
    log(&format!(
        "1Password: {}: {ended}",
        display_one_line(op.as_os_str())
    ));
    if !driven.stderr.is_empty() {
        log(&format!(
            "1Password: stderr: {}",
            quoted(first_line(&driven.stderr))
        ));
    }
}

/// Child text in a message: cut at 200 raw bytes first, then shown in display form (BR-21).
fn quoted(raw: &[u8]) -> String {
    display_one_line(OsStr::from_bytes(&raw[..raw.len().min(QUOTE_LIMIT)]))
}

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
#[allow(
    dead_code,
    reason = "test crates include this module without the wrapper pre-flight"
)]
pub fn check_version(op: &Path) -> Result<String, Unavailable> {
    check_version_within(op, version_timeout())
}

/// `VERSION_TIMEOUT`, except that a `test-backend` build takes a scaled value from
/// `SSH_PASS_TEST_OP_VERSION_TIMEOUT_MS`.
#[allow(
    dead_code,
    reason = "test crates include this module without the wrapper pre-flight"
)]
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
        Outcome::TimedOut | Outcome::TooLarge => {
            kill_and_reap(&mut child, Target::Group);
            Err(Unavailable("op --version timed out".to_owned()))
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
