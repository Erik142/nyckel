//! Test double for `scp`: records argv and environment, then starts `ssh` found through `PATH`
//! (normally fake-ssh) and waits for it. Tests install it as `scp`.
//!
//! - `FAKE_SCP_RECORD_DIR` (required): receives `argv`, `env`, `pid`, `start`, `exe`,
//!   `ancestors` (same formats as fake-ssh) and `ssh_status`.
//! - The `ssh` child runs with arguments `-x fake-host`; its own configuration (record
//!   directory, prompts) comes from the inherited `FAKE_SSH_*` variables.
//!
//! Exit status: that of `ssh`, or 1 on a fixture error.

#[path = "support.rs"]
mod support;

use std::env;
use std::path::Path;
use std::process::Command;

fn run() -> Result<i32, String> {
    let dir = env::var_os("FAKE_SCP_RECORD_DIR").ok_or("FAKE_SCP_RECORD_DIR is not set")?;
    let dir = Path::new(&dir);
    support::record_argv_and_env(dir).map_err(|e| format!("cannot record invocation: {e}"))?;
    support::record_process(dir).map_err(|e| format!("cannot record process: {e}"))?;
    let status = Command::new("ssh")
        .args(["-x", "fake-host"])
        .status()
        .map_err(|e| format!("cannot start ssh: {e}"))?;
    let code = status.code().unwrap_or(1);
    support::write_record(dir, "ssh_status", code.to_string())
        .map_err(|e| format!("cannot record ssh status: {e}"))?;
    Ok(code)
}

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(message) => {
            eprintln!("fake-scp: {message}");
            std::process::exit(1);
        }
    }
}
