//! Test double for the operator's original askpass program: records argv[1] and
//! `SSH_ASKPASS_PROMPT`, prints `orig-answer` + LF and exits.
//!
//! - `FAKE_ORIG_ASKPASS_RECORD_DIR` (required): receives `argv1` (the prompt; empty when no
//!   argument) and `prompt_var` (value of `SSH_ASKPASS_PROMPT`, or `unset`).
//! - `FAKE_ORIG_ASKPASS_STATUS`: exit status (default 0).
//!
//! Without a record directory it exits 99 so that a misconfigured test cannot pass silently.

use std::io::Write;
use std::path::Path;

const ANSWER: &[u8] = b"orig-answer\n";

fn record(dir: &Path) -> std::io::Result<()> {
    let prompt = std::env::args_os().nth(1).unwrap_or_default();
    std::fs::write(dir.join("argv1"), prompt.as_encoded_bytes())?;
    let var = std::env::var_os("SSH_ASKPASS_PROMPT").unwrap_or_else(|| "unset".into());
    std::fs::write(dir.join("prompt_var"), var.as_encoded_bytes())
}

fn main() {
    let Some(dir) = std::env::var_os("FAKE_ORIG_ASKPASS_RECORD_DIR") else {
        eprintln!("orig-askpass: FAKE_ORIG_ASKPASS_RECORD_DIR is not set");
        std::process::exit(99);
    };
    if let Err(e) = record(Path::new(&dir)) {
        eprintln!("orig-askpass: cannot record: {e}");
        std::process::exit(99);
    }
    let _ = std::io::stdout().write_all(ANSWER);
    let status = std::env::var("FAKE_ORIG_ASKPASS_STATUS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    std::process::exit(status);
}
