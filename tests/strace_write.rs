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
    let trace = sandbox.home_dir().join("strace.out");
    let mut cmd = sandbox.command("strace");
    cmd.args(["-f", "-qq", "-e", "trace=write", "-s", "0", "-o"])
        .arg(&trace)
        .arg(ssh_pass_exe())
        .args(["--pass", "long", "admin@10.0.0.1"])
        .env("FAKE_SSH_PROMPTS", PASSWORD_PROMPT)
        .env("SSH_ASKPASS", orig);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    let log = fs::read_to_string(&trace).unwrap();
    let writes: Vec<&str> = log.lines().filter(|l| is_full_line_write(l)).collect();
    assert_eq!(writes.len(), 1, "{writes:?}");
}

/// True for a trace line `[<pid> ]write(<fd>, ..., 1024) = 1024`: the whole 1023-byte secret
/// plus LF written to any descriptor in one call. `-f` prefixes each line with the PID.
fn is_full_line_write(line: &str) -> bool {
    let call = line.split_once(' ').map_or(line, |(first, rest)| {
        if first.bytes().all(|b| b.is_ascii_digit()) {
            rest
        } else {
            line
        }
    });
    let Some(args) = call.strip_prefix("write(") else {
        return false;
    };
    let fd_len = args.bytes().take_while(u8::is_ascii_digit).count();
    fd_len > 0 && args[fd_len..].starts_with(", ") && args.ends_with(", 1024) = 1024")
}

#[test]
fn trace_lines_of_the_full_write_match_for_any_descriptor_with_or_without_pid() {
    for line in [
        r#"4242 write(3, ""..., 1024) = 1024"#,
        r#"write(1, ""..., 1024) = 1024"#,
        r#"7 write(12, "aaaa"..., 1024) = 1024"#,
    ] {
        assert!(is_full_line_write(line), "{line}");
    }
}

#[test]
fn other_trace_lines_do_not_match() {
    for line in [
        r#"4242 write(2, ""..., 40) = 40"#,
        r#"4242 write(3, ""..., 1024) = 512"#,
        r#"4242 read(3, ""..., 1024) = 1024"#,
        r#"4242 write(x, ""..., 1024) = 1024"#,
        r#"4242 +++ exited with 0 +++"#,
    ] {
        assert!(!is_full_line_write(line), "{line}");
    }
}
