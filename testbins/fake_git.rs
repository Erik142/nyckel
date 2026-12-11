//! Test double for `git`: records argv and environment, then runs `$SSH_ASKPASS` directly
//! (as git does for credentials) with one prompt and records the result. Tests install it as
//! `git`.
//!
//! - `FAKE_GIT_RECORD_DIR` (required): receives `argv`, `env`, `pid`, `start`, `exe`,
//!   `ancestors` and the askpass result (`askpass_stdout`, `askpass_status`, `answer`).
//! - `FAKE_GIT_PROMPT`: the prompt (default `Password for 'https://user@host': `).
//! - `FAKE_GIT_PROMPT_VAR`: value of `SSH_ASKPASS_PROMPT` for the run (removed when unset).
//!
//! Exit status 0 after a completed askpass run whatever its status; 1 on a fixture error.

#[path = "support.rs"]
mod support;

use std::env;
use std::path::Path;

const DEFAULT_PROMPT: &str = "Password for 'https://user@host': ";

fn run() -> Result<(), String> {
    let dir = env::var_os("FAKE_GIT_RECORD_DIR").ok_or("FAKE_GIT_RECORD_DIR is not set")?;
    let dir = Path::new(&dir);
    support::record_argv_and_env(dir).map_err(|e| format!("cannot record invocation: {e}"))?;
    support::record_process(dir).map_err(|e| format!("cannot record process: {e}"))?;
    let askpass = env::var_os("SSH_ASKPASS").ok_or("SSH_ASKPASS is not set")?;
    let prompt = env::var("FAKE_GIT_PROMPT").unwrap_or_else(|_| DEFAULT_PROMPT.into());
    let prompt_var = env::var("FAKE_GIT_PROMPT_VAR").ok();
    let child = support::spawn_askpass(&askpass, &prompt, prompt_var.as_deref())
        .map_err(|e| format!("askpass failed to start: {e}"))?;
    let run = support::finish_askpass(child).map_err(|e| format!("askpass failed: {e}"))?;
    run.record(dir, 1)
        .map_err(|e| format!("cannot record askpass result: {e}"))
}

fn main() {
    if let Err(message) = run() {
        eprintln!("fake-git: {message}");
        std::process::exit(1);
    }
}
