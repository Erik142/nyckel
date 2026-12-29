//! Single-write delivery under `strace` (DN-06, FR-66; Linux only, needs `strace`):
//! a 1023-byte secret leaves askpass as exactly one `write(<fd>, ..., 1024)`. Askpass writes
//! through a duplicate of standard output (descriptor 3 or higher), so the descriptor number is
//! not part of the check.
//!
//! Run with `cargo test --features test-backend --test strace_write -- --ignored`.
#![cfg(all(feature = "test-backend", target_os = "linux"))]

mod common;
#[path = "release/support.rs"]
mod support;

use std::fs;

use common::{Sandbox, ssh_pass_exe};
use support::{PASSWORD_PROMPT, install_orig_askpass};

#[test]
#[ignore = "needs strace and permission to ptrace children"]
fn secret_and_lf_are_one_write_of_1024_bytes() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .entry("long", &"a".repeat(1023))
        .save();
    let orig = install_orig_askpass(&sandbox);
    // `-ff` writes one file per process: in a shared file a call that another process interrupts is
    // split into an "unfinished" and a "resumed" line.
    let traces = tempfile::tempdir().unwrap();
    let mut cmd = sandbox.command("strace");
    cmd.args(["-ff", "-qq", "-e", "trace=write", "-s", "0", "-o"])
        .arg(traces.path().join("strace"))
        .arg(ssh_pass_exe())
        .args(["--pass", "long", "admin@10.0.0.1"])
        .env("FAKE_SSH_PROMPTS", PASSWORD_PROMPT)
        .env("SSH_ASKPASS", orig);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    let log: String = fs::read_dir(traces.path())
        .unwrap()
        .map(|file| fs::read_to_string(file.unwrap().path()).unwrap())
        .collect();
    let writes: Vec<&str> = log.lines().filter(|l| is_full_line_write(l)).collect();
    assert_eq!(writes.len(), 1, "{writes:?}");
}

/// True for a trace line `write(<fd>, <buffer>, 1024) = 1024`: the whole 1023-byte secret plus LF
/// written to any descriptor in one call. strace pads the result to a column, and shows the buffer
/// as an address when it may not read the memory of the process (ssh-pass forbids that).
fn is_full_line_write(line: &str) -> bool {
    let words: Vec<&str> = line.split_whitespace().collect();
    let [call, _buffer, "1024)", "=", "1024"] = words[..] else {
        return false;
    };
    let fd = call
        .strip_prefix("write(")
        .and_then(|rest| rest.strip_suffix(','));
    fd.is_some_and(|fd| fd.parse::<u32>().is_ok())
}

#[test]
fn trace_lines_of_the_full_write_match_for_any_descriptor_and_padding() {
    for line in [
        r#"write(3, ""..., 1024) = 1024"#,
        r#"write(1, ""..., 1024)                   = 1024"#,
        r#"write(12, 0xaaaaeb71e060, 1024)         = 1024"#,
    ] {
        assert!(is_full_line_write(line), "{line}");
    }
}

#[test]
fn other_trace_lines_do_not_match() {
    for line in [
        r#"write(2, ""..., 40)                     = 40"#,
        r#"write(3, ""..., 1024)                   = 512"#,
        r#"write(3, ""..., 1023)                   = 1023"#,
        r#"write(3, ""..., 1024 <unfinished ...>"#,
        r#"read(3, ""..., 1024)                    = 1024"#,
        r#"write(x, ""..., 1024)                   = 1024"#,
        r#"+++ exited with 0 +++"#,
    ] {
        assert!(!is_full_line_write(line), "{line}");
    }
}
