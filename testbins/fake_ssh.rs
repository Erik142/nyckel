//! Test double for OpenSSH `ssh` (minimal; extended by the test-infrastructure task).
//!
//! Compiled, not a script, because BR-04 reads the executable path. Tests copy it to a
//! temporary directory as `ssh`.
//!
//! Configuration through the environment:
//! - `FAKE_SSH_VERSION`: text written to stderr for `-V`.
//! - `FAKE_SSH_RECORD_DIR`: directory that receives `argv`, `env`, `pid`, `askpass_stdout`,
//!   `askpass_status` and `answer` (argv and env are NUL-separated).
//! - `FAKE_SSH_PROMPT`: when set, runs `$SSH_ASKPASS` once with this prompt, reading the
//!   output as C-07 describes.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};

const DEFAULT_VERSION: &str = "OpenSSH_10.6p1, OpenSSL 4.1.0 23 Oct 2026";
/// ssh reads at most this many bytes of askpass output (C-07).
const ASKPASS_READ_LIMIT: u64 = 1023;

/// What ssh does with askpass output (C-07): raw bytes, exit status, and the answer it uses.
struct AskpassRun {
    raw_stdout: Vec<u8>,
    status: ExitStatus,
}

impl AskpassRun {
    /// Answer cut at the first CR or LF; empty when askpass failed or was killed.
    fn answer(&self) -> &[u8] {
        if !self.status.success() {
            return &[];
        }
        let end = self
            .raw_stdout
            .iter()
            .position(|b| matches!(b, b'\r' | b'\n'));
        &self.raw_stdout[..end.unwrap_or(self.raw_stdout.len())]
    }

    fn status_text(&self) -> String {
        match (self.status.code(), self.status.signal()) {
            (Some(code), _) => format!("exit {code}"),
            (None, Some(signal)) => format!("signal {signal}"),
            (None, None) => "unknown".into(),
        }
    }
}

fn run_askpass(askpass: &OsString, prompt: &str) -> std::io::Result<AskpassRun> {
    let mut child = Command::new(askpass)
        .arg(prompt)
        .stdout(Stdio::piped())
        .spawn()?;
    let mut raw_stdout = Vec::new();
    let mut pipe = child.stdout.take().expect("stdout was requested as piped");
    pipe.by_ref()
        .take(ASKPASS_READ_LIMIT)
        .read_to_end(&mut raw_stdout)?;
    drop(pipe);
    let status = child.wait()?;
    Ok(AskpassRun { raw_stdout, status })
}

fn join_nul<'a>(items: impl Iterator<Item = &'a [u8]>) -> Vec<u8> {
    items
        .flat_map(|item| item.iter().copied().chain([0]))
        .collect()
}

fn record_invocation(dir: &Path) -> std::io::Result<()> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    fs::write(
        dir.join("argv"),
        join_nul(args.iter().map(|a| a.as_bytes())),
    )?;
    let vars: Vec<Vec<u8>> = env::vars_os()
        .map(|(k, v)| [k.as_bytes(), b"=", v.as_bytes()].concat())
        .collect();
    fs::write(dir.join("env"), join_nul(vars.iter().map(Vec::as_slice)))?;
    fs::write(dir.join("pid"), std::process::id().to_string())
}

fn record_askpass(dir: &Path, run: &AskpassRun) -> std::io::Result<()> {
    fs::write(dir.join("askpass_stdout"), &run.raw_stdout)?;
    fs::write(dir.join("askpass_status"), run.status_text())?;
    fs::write(dir.join("answer"), run.answer())
}

fn run() -> Result<(), String> {
    if env::args_os().nth(1).is_some_and(|a| a == "-V") && env::args_os().count() == 2 {
        let version = env::var("FAKE_SSH_VERSION").unwrap_or_else(|_| DEFAULT_VERSION.into());
        eprintln!("{version}");
        return Ok(());
    }
    let dir = env::var_os("FAKE_SSH_RECORD_DIR").ok_or("FAKE_SSH_RECORD_DIR is not set")?;
    let dir = Path::new(&dir);
    record_invocation(dir).map_err(|e| format!("cannot record invocation: {e}"))?;
    let Ok(prompt) = env::var("FAKE_SSH_PROMPT") else {
        return Ok(());
    };
    let askpass = env::var_os("SSH_ASKPASS").ok_or("SSH_ASKPASS is not set")?;
    let run = run_askpass(&askpass, &prompt).map_err(|e| format!("askpass failed to run: {e}"))?;
    record_askpass(dir, &run).map_err(|e| format!("cannot record askpass result: {e}"))
}

fn main() {
    if let Err(message) = run() {
        eprintln!("fake-ssh: {message}");
        std::process::exit(1);
    }
}
