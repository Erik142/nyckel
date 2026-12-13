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

#[path = "support.rs"]
mod support;

use std::env;
use std::ffi::OsString;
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

fn read(reference: &OsString) -> Result<(), String> {
    let Some(mut value) = lookup(reference)? else {
        eprintln!(
            "[ERROR] 2026/12/13 10:00:00 \"{}\" isn't an item in any vault",
            reference.to_string_lossy()
        );
        std::process::exit(1);
    };
    if env_flag("FAKE_OP_APPEND_LF") {
        value.push(b'\n');
    }
    std::io::stdout()
        .write_all(&value)
        .map_err(failed("write the value"))
}

fn run() -> Result<(), String> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let dir = env::var_os("FAKE_OP_RECORD_DIR").ok_or("FAKE_OP_RECORD_DIR is not set")?;
    let dir = Path::new(&dir);
    let kind = Kind::of(&args);
    let count = log_invocation(dir, kind.name())?;
    record(dir, kind.name(), count)?;
    match kind {
        Kind::Version => {
            let version = env::var("FAKE_OP_VERSION").unwrap_or_else(|_| DEFAULT_VERSION.into());
            println!("{version}");
            Ok(())
        }
        Kind::Read(reference) => read(&reference),
        Kind::Other => Err("unexpected arguments".into()),
    }
}

fn main() {
    if let Err(message) = run() {
        eprintln!("fake-op: {message}");
        std::process::exit(1);
    }
}
