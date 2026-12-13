//! `add`, `set` and `rm` refuse 1Password references; `ls` and `--version` never start `op`
//! (SC-194, SC-195, SC-200; FR-236 to FR-239, FR-241; E-80).
#![cfg(feature = "test-backend")]

mod common;

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::process::{Output, Stdio};
use std::time::Duration;

use common::pty::Pty;
use common::{Sandbox, run, run_with_stdin, stderr_of, stdout_of};

const REASON: &str = "ssh-pass: 1Password entries are read-only; manage them in 1Password\nUsage:";

/// Runs `ssh-pass <args>` with stdin on a pipe holding "pw\n". Returns the output and the
/// test's own read end of that pipe, to show afterwards that nothing was consumed.
fn run_with_kept_stdin(sandbox: &Sandbox, args: &[&str]) -> (Output, File) {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two descriptors pipe(2) writes.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0, "pipe");
    // SAFETY: pipe(2) returned two fresh descriptors that nothing else owns.
    let (kept, mut writer) = unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) };
    writer.write_all(b"pw\n").unwrap();
    let mut cmd = sandbox.ssh_pass(args);
    let output = common::guarded(&mut cmd)
        .stdin(Stdio::from(kept.try_clone().unwrap()))
        .output()
        .expect("run ssh-pass");
    (output, kept)
}

// SC-194, E-80
#[test]
fn add_set_rm_refuse_a_reference_before_any_backend_op_prompt_or_input() {
    let references = [
        "op://Infra/router/password",
        "op://Infra/router",
        "op://",
        "op://Infra/ router/password?attribute=otp",
    ];
    for verb in ["add", "set", "rm"] {
        for reference in references {
            let sandbox = Sandbox::new();
            let context = format!("{verb} {reference}");

            let (output, mut kept) = run_with_kept_stdin(&sandbox, &[verb, reference]);

            let stderr = stderr_of(&output);
            assert_eq!(output.status.code(), Some(2), "{context}: {stderr}");
            assert!(stderr.starts_with(REASON), "{context}: {stderr}");
            assert!(output.stdout.is_empty(), "{context}");
            assert_eq!(sandbox.op_invocations(), Vec::<String>::new(), "{context}");
            assert_eq!(sandbox.fake_store().total_operations(), 0, "{context}");
            let mut left = [0u8; 3];
            kept.read_exact(&mut left)
                .expect("pipe still holds the input");
            assert_eq!(&left, b"pw\n", "stdin was consumed: {context}");
        }
    }
}

// SC-194 (pty row): no prompt reaches the terminal
#[test]
fn set_of_a_reference_under_a_terminal_exits_2_without_a_prompt() {
    let sandbox = Sandbox::new();
    let mut pty = Pty::spawn(&mut sandbox.ssh_pass(&["set", "op://Infra/router/password"]));

    let status = pty
        .wait_exit(Duration::from_secs(10))
        .expect("process exits");

    let shown = pty.output();
    assert_eq!(status.code(), Some(2), "{shown:?}");
    // The terminal turns LF into CR LF, so compare the reason line only.
    let reason_line = REASON.trim_end_matches("\nUsage:");
    assert!(shown.starts_with(reason_line), "{shown:?}");
    assert!(shown.contains("Usage:"), "{shown:?}");
    assert!(!shown.contains("Secret for"), "{shown:?}");
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

// SC-194: a native name still takes the native path
#[test]
fn add_of_a_native_name_still_stores() {
    let sandbox = Sandbox::new();

    let output = run_with_stdin(&mut sandbox.ssh_pass(&["add", "sw1"]), b"pw1\n");

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(
        sandbox.fake_store().secret_of("sw1").as_deref(),
        Some("pw1")
    );
}

// SC-195, FR-239
#[test]
fn ls_lists_native_entries_only_and_never_starts_op() {
    let sandbox = Sandbox::new();
    sandbox.op_table(&[("op://Infra/router/password", "x")]);
    sandbox.write_config(
        "default = \"op://Private/fallback/password\"\n\
         [[host]]\nmatch = \"admin@h\"\nentry = \"op://Infra/router/password\"\n",
    );

    let output = run(&mut sandbox.ssh_pass(&["ls"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(stdout_of(&output), "router\n");
    assert_eq!(sandbox.op_invocations(), Vec::<String>::new());
}

// SC-200, FR-241
#[test]
fn version_flags_print_the_0_3_0_line_and_never_start_op() {
    for flag in ["--version", "-V"] {
        let sandbox = Sandbox::new();

        let output = run(&mut sandbox.ssh_pass(&[flag]));

        assert_eq!(output.status.code(), Some(0), "{flag}");
        assert_eq!(stdout_of(&output), "ssh-pass 0.3.0\n", "{flag}");
        assert!(output.stderr.is_empty(), "{flag}");
        assert_eq!(sandbox.op_invocations(), Vec::<String>::new(), "{flag}");
    }
}
