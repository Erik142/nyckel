//! Test double for the 1Password CLI `op` (NFR-20). Tests install it as `op` in the sandbox's
//! `bin/`; the real `op` is never started by a test. It never opens a socket, a keychain or a
//! vault: the "items" are the rows of a test-owned file.
//!
//! Every invocation is classified by `argv[1..]`: `version` for exactly `--version`, `read` for
//! exactly `read --no-newline <reference>`, `other` for anything else (the suite-wide audit of
//! FR-240 asserts that no `other` is ever logged). It appends the kind as one line to
//! `invocations` in `FAKE_OP_RECORD_DIR` (required) and records, with the suffix `_<kind>` and
//! from the second invocation of that kind on `_<kind>.<n>`: `argv_<kind>` and `env_<kind>`
//! (NUL-terminated lists, `FAKE_OP_*` variables left out because the table holds the secret's
//! file name only), `pid_<kind>`, `sid_<kind>` (session ID, A-64), `fds_<kind>` (what the
//! descriptors 0, 1 and 2 are: `null`, `pipe`, ...) and `open_fds_<kind>` (every open
//! descriptor above 2, one number per line; empty when there is none).
//!
//! Knobs (environment):
//! - `FAKE_OP_RECORD_DIR`: where the records go.
//! - `FAKE_OP_TABLE_FILE`: the items, one row per line: `<reference> TAB <value>`. A missing
//!   file means the single row `op://Infra/router/password` = `op-canary-4b1d9e`. The value
//!   goes to stdout as it is, without LF, like `op read --no-newline`. A reference that is
//!   not in the table gets an `[ERROR]` line on stderr and exit status 1.
//! - `FAKE_OP_APPEND_LF=1`: write one LF after the value (an `op` that ignores
//!   `--no-newline`, C-24).
//! - `FAKE_OP_VERSION`: first line of the `--version` output (default `2.41.1`).
//!
//! Knobs of the `read` kind only (all optional; checked in this order):
//! - `FAKE_OP_READ_WAIT`: path of a file; waits (polling) until it exists, before anything else.
//!   This and the other waits for a file fail after 60 s, so a failed test leaves no orphan.
//! - `FAKE_OP_READ_STDERR_BIG=1`: writes 1 MiB to stderr first (more than any pipe holds).
//! - `FAKE_OP_READ_STDERR`: text written to stderr first, verbatim.
//! - `FAKE_OP_READ_SLEEP_MS`: sleeps this long before the output.
//! - `FAKE_OP_READ_KILL=1`: kills itself with SIGKILL, without output.
//! - `FAKE_OP_READ_EXIT=<n>`: exits with status `n`, without output.
//! - `FAKE_OP_READ_BIG=1`: writes 2 MiB of `a` instead of the value.
//! - `FAKE_OP_READ_LINGER=1`: with `FAKE_OP_READ_BIG`, ignores a closed pipe and then sleeps 120 s,
//!   so only a SIGKILL from the reader ends it.
//! - `FAKE_OP_READ_RAW_FILE`: path of a file whose bytes replace the value, verbatim.
//! - `FAKE_OP_READ_HOLD=1`: after the output, starts a `sleep` that inherits stdout (and nothing
//!   else), records its PID in `holder_pid`, and exits 0: stdout never reaches end of file.
//!
//! Knobs for the signal tests (SC-185; one self-contained block, `hold_midway`):
//! - `FAKE_OP_READ_PARTIAL_WAIT`: path of a file; after the value has been written to stdout
//!   and flushed (no end of file) and the reader has taken it all out of the pipe, records
//!   `read_partial` and waits until the file exists. When the reader has not drained the pipe
//!   within 5 s the process fails with "the reader did not drain the pipe".
//!
//! Knobs of the `version` kind only (all optional; the same order as the `read` knobs):
//! - `FAKE_OP_VERSION_NO_LF=1`: no LF after `FAKE_OP_VERSION` (an output with no first line end).
//! - `FAKE_OP_VERSION_WAIT`: path of a file; waits (polling) until it exists, before anything else.
//! - `FAKE_OP_VERSION_STDERR`: text written to stderr first, verbatim.
//! - `FAKE_OP_VERSION_SLEEP_MS`: sleeps this long before the output.
//! - `FAKE_OP_VERSION_KILL=1`: kills itself with SIGKILL, without output.
//! - `FAKE_OP_VERSION_EXIT=<n>`: exits with status `n`, without output.
//!
//! After the output the record `version_end` holds `done` (missing when killed before); a reader
//! that has gone does not stop it from getting there.
//!
//! After the output the record `read_end` holds `done`; it is missing when the process was
//! killed or its write failed.
//!

#[path = "support.rs"]
mod support;

use std::env;
use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use support::env_flag;

const DEFAULT_REFERENCE: &str = "op://Infra/router/password";
const DEFAULT_VALUE: &str = "op-canary-4b1d9e";
const DEFAULT_VERSION: &str = "2.41.1";
/// Descriptors above 2 are looked for up to this number.
const FD_PROBE_LIMIT: libc::c_int = 256;

enum Kind {
    Version,
    Read(OsString),
    Other,
}

impl Kind {
    fn of(args: &[OsString]) -> Self {
        match args {
            [a] if a == "--version" => Self::Version,
            [a, b, reference] if a == "read" && b == "--no-newline" => {
                Self::Read(reference.clone())
            }
            _ => Self::Other,
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::Read(_) => "read",
            Self::Other => "other",
        }
    }
}

fn failed(what: &'static str) -> impl Fn(std::io::Error) -> String {
    move |e| format!("cannot {what}: {e}")
}

/// Appends the kind to `invocations` and returns how many of that kind the log now holds.
fn log_invocation(dir: &Path, kind: &str) -> Result<usize, String> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("invocations"))
        .map_err(failed("log the invocation"))?;
    writeln!(file, "{kind}").map_err(failed("log the invocation"))?;
    let log = std::fs::read_to_string(dir.join("invocations"))
        .map_err(failed("read the invocation log"))?;
    Ok(log.lines().filter(|line| *line == kind).count())
}

fn open_fds_above_2() -> String {
    (3..FD_PROBE_LIMIT)
        // SAFETY: F_GETFD only asks whether the descriptor is open; no memory is involved.
        .filter(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } != -1)
        .map(|fd| format!("{fd}\n"))
        .collect()
}

fn record(dir: &Path, kind: &str, count: usize) -> Result<(), String> {
    let suffix = format!("_{kind}{}", support::record_suffix(count));
    let write = |name: &str, content: String| {
        support::write_record(dir, &format!("{name}{suffix}"), content)
            .map_err(failed("record the invocation"))
    };
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    support::write_record(
        dir,
        &format!("argv{suffix}"),
        support::join_nul(args.iter().map(|a| a.as_bytes())),
    )
    .map_err(failed("record the invocation"))?;
    let vars: Vec<Vec<u8>> = env::vars_os()
        .filter(|(name, _)| !name.as_bytes().starts_with(b"FAKE_OP_"))
        .map(|(k, v)| [k.as_bytes(), b"=", v.as_bytes()].concat())
        .collect();
    support::write_record(
        dir,
        &format!("env{suffix}"),
        support::join_nul(vars.iter().map(Vec::as_slice)),
    )
    .map_err(failed("record the invocation"))?;
    write("pid", std::process::id().to_string())?;
    // SAFETY: getsid(0) reads the caller's own session ID and takes no pointers.
    write("sid", unsafe { libc::getsid(0) }.to_string())?;
    write("fds", support::fd_kinds())?;
    write("open_fds", open_fds_above_2())
}

/// The value of `reference` in the table file, or the built-in default row.
fn lookup(reference: &OsString) -> Result<Option<Vec<u8>>, String> {
    let Some(file) = env::var_os("FAKE_OP_TABLE_FILE").filter(|f| Path::new(f).exists()) else {
        let known = reference.as_bytes() == DEFAULT_REFERENCE.as_bytes();
        return Ok(known.then(|| DEFAULT_VALUE.as_bytes().to_vec()));
    };
    let table = std::fs::read(file).map_err(failed("read the table"))?;
    Ok(table.split(|b| *b == b'\n').find_map(|row| {
        let (key, value) = row.split_at(row.iter().position(|b| *b == b'\t')?);
        (key == reference.as_bytes()).then(|| value[1..].to_vec())
    }))
}

const BIG_STDERR: usize = 1 << 20;
const BIG_STDOUT: usize = 2 << 20;
const POLL_MS: u64 = 5;
/// Longer than the test runner's 30 s limit, so it only ends a fake that a failed test left.
const GO_PATIENCE: std::time::Duration = std::time::Duration::from_secs(60);

/// Waits until the file `go` exists.
fn wait_for_go(go: &OsStr) -> Result<(), String> {
    let deadline = std::time::Instant::now() + GO_PATIENCE;
    while !Path::new(go).exists() {
        if std::time::Instant::now() >= deadline {
            return Err("the go file did not appear".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(POLL_MS));
    }
    Ok(())
}

/// The bytes `read` writes to stdout: the knob's file, 2 MiB, or the table value.
fn read_output(reference: &OsString) -> Result<Vec<u8>, String> {
    if let Some(file) = env::var_os("FAKE_OP_READ_RAW_FILE") {
        return std::fs::read(file).map_err(failed("read the raw output"));
    }
    if env_flag("FAKE_OP_READ_BIG") {
        return Ok(vec![b'a'; BIG_STDOUT]);
    }
    let Some(mut value) = lookup(reference)? else {
        eprintln!(
            "[ERROR] fake-op: no item for {}",
            reference.to_string_lossy()
        );
        std::process::exit(1);
    };
    if env_flag("FAKE_OP_APPEND_LF") {
        value.push(b'\n');
    }
    Ok(value)
}

/// What happens before any output: waiting, stderr text, sleeping, dying.
fn read_prelude() -> Result<(), String> {
    if let Some(go) = env::var_os("FAKE_OP_READ_WAIT") {
        wait_for_go(&go)?;
    }
    let mut stderr = std::io::stderr();
    if env_flag("FAKE_OP_READ_STDERR_BIG") {
        stderr
            .write_all(&vec![b'e'; BIG_STDERR])
            .map_err(failed("write stderr"))?;
    }
    if let Some(text) = env::var_os("FAKE_OP_READ_STDERR") {
        stderr
            .write_all(text.as_bytes())
            .map_err(failed("write stderr"))?;
    }
    if let Some(ms) = env::var("FAKE_OP_READ_SLEEP_MS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
    if env_flag("FAKE_OP_READ_KILL") {
        // SAFETY: raising a signal on the own process takes no pointers.
        unsafe { libc::raise(libc::SIGKILL) };
    }
    if let Some(code) = env::var("FAKE_OP_READ_EXIT")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        std::process::exit(code);
    }
    Ok(())
}

/// Starts the process that keeps stdout open after this one has exited (SC-184, A-78).
fn start_holder(dir: &Path) -> Result<(), String> {
    let holder = std::process::Command::new("/bin/sleep")
        .arg("100")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(failed("start the holder"))?;
    support::write_record(dir, "holder_pid", holder.id().to_string())
        .map_err(failed("record the holder"))
}

/// Bytes written to stdout that its reader has not taken yet (a pipe's FIONREAD on Linux, the
/// size of the file behind stdout elsewhere).
fn unread_on_stdout() -> usize {
    #[cfg(target_os = "linux")]
    {
        let mut count: libc::c_int = 0;
        // SAFETY: FIONREAD stores one int through the pointer.
        unsafe { libc::ioctl(1, libc::FIONREAD, &mut count) };
        usize::try_from(count).unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: an all-zero `stat` is valid; `fstat` fills it in.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `stat` is a valid out-pointer.
        unsafe { libc::fstat(1, &mut stat) };
        usize::try_from(stat.st_size).unwrap_or(0)
    }
}

fn wait_until_drained() -> Result<(), String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while unread_on_stdout() > 0 {
        if std::time::Instant::now() >= deadline {
            return Err("the reader did not drain the pipe".into());
        }
        std::thread::sleep(std::time::Duration::from_millis(POLL_MS));
    }
    Ok(())
}

/// Signal-test block: gives a reader that is killed midway a secret in its buffer. Does nothing
/// without `FAKE_OP_READ_PARTIAL_WAIT`.
fn hold_midway(dir: &Path, value: &[u8]) -> Result<(), String> {
    let Some(go) = env::var_os("FAKE_OP_READ_PARTIAL_WAIT") else {
        return Ok(());
    };
    let mut stdout = std::io::stdout();
    stdout
        .write_all(value)
        .and_then(|()| stdout.flush())
        .map_err(failed("write the value"))?;
    wait_until_drained()?;
    support::write_record(dir, "read_partial", "1").map_err(failed("record the hold"))?;
    wait_for_go(&go)
}

fn read(dir: &Path, reference: &OsString) -> Result<(), String> {
    read_prelude()?;
    let value = read_output(reference)?;
    hold_midway(dir, &value)?;
    let mut stdout = std::io::stdout();
    // The write error of a reader that has gone is kept for later: with LINGER the process
    // goes on regardless (Rust ignores SIGPIPE), so only a SIGKILL can end it.
    let written = stdout.write_all(&value).and_then(|()| stdout.flush());
    if env_flag("FAKE_OP_READ_LINGER") {
        std::thread::sleep(std::time::Duration::from_secs(120));
    }
    written.map_err(failed("write the value"))?;
    if env_flag("FAKE_OP_READ_HOLD") {
        start_holder(dir)?;
    }
    support::write_record(dir, "read_end", "done").map_err(failed("record the end"))
}

/// What happens before the version output: waiting, stderr text, sleeping, dying.
fn version_prelude() -> Result<(), String> {
    if let Some(go) = env::var_os("FAKE_OP_VERSION_WAIT") {
        wait_for_go(&go)?;
    }
    if let Some(text) = env::var_os("FAKE_OP_VERSION_STDERR") {
        let _ = std::io::stderr().write_all(text.as_bytes());
    }
    if let Some(ms) = env::var("FAKE_OP_VERSION_SLEEP_MS")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
    if env_flag("FAKE_OP_VERSION_KILL") {
        // SAFETY: raising a signal on the own process takes no pointers.
        unsafe { libc::raise(libc::SIGKILL) };
    }
    if let Some(code) = env::var("FAKE_OP_VERSION_EXIT")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        std::process::exit(code);
    }
    Ok(())
}

fn version(dir: &Path) -> Result<(), String> {
    version_prelude()?;
    let mut text = env::var("FAKE_OP_VERSION").unwrap_or_else(|_| DEFAULT_VERSION.into());
    if !env_flag("FAKE_OP_VERSION_NO_LF") {
        text.push('\n');
    }
    // A reader that has gone (a killed ssh-pass, SC-204) is no error: the process still ends
    // by itself and records that it did.
    let mut stdout = std::io::stdout();
    let _ = stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush());
    support::write_record(dir, "version_end", "done").map_err(failed("record the end"))
}

fn run() -> Result<(), String> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let dir = env::var_os("FAKE_OP_RECORD_DIR").ok_or("FAKE_OP_RECORD_DIR is not set")?;
    let dir = Path::new(&dir);
    let kind = Kind::of(&args);
    let count = log_invocation(dir, kind.name())?;
    record(dir, kind.name(), count)?;
    match kind {
        Kind::Version => version(dir),
        Kind::Read(reference) => read(dir, &reference),
        Kind::Other => Err("unexpected arguments".into()),
    }
}

fn main() {
    if let Err(message) = run() {
        eprintln!("fake-op: {message}");
        std::process::exit(1);
    }
}
