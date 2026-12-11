//! Wrapper pre-flight: OpenSSH version check, entry existence, backend state, exec failures
//! and exit-status pass-through (SC-20 to SC-26, SC-88).
#![cfg(feature = "test-backend")]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Output;
use std::time::{Duration, Instant};

use common::{Sandbox, StoreMode};

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn run_wrapper(sandbox: &Sandbox, args: &[&str], version: Option<&str>) -> Output {
    let mut cmd = sandbox.ssh_pass(args);
    if let Some(text) = version {
        cmd.env("FAKE_SSH_VERSION", text);
    }
    sandbox.run(&mut cmd)
}

fn target_started(sandbox: &Sandbox) -> bool {
    sandbox.records_dir().join("argv").exists()
}

fn assert_refused_before_backend(sandbox: &Sandbox, output: &Output, text: &[&str]) {
    let stderr = stderr_of(output);
    assert_eq!(output.status.code(), Some(6), "{stderr}");
    assert!(stderr.starts_with("ssh-pass: "), "{stderr}");
    for needle in text {
        assert!(stderr.contains(needle), "{needle:?} missing in {stderr}");
    }
    assert_eq!(sandbox.fake_store().total_operations(), 0);
    assert!(!target_started(sandbox));
}

#[test]
fn sc20_ssh_not_on_path_is_exit_6() {
    let sandbox = Sandbox::new();
    fs::remove_file(sandbox.bin_dir().join("ssh")).unwrap();
    let mut cmd = sandbox.ssh_pass(&["--pass", "router", "h"]);
    cmd.env("PATH", sandbox.bin_dir());

    let output = sandbox.run(&mut cmd);

    assert_refused_before_backend(&sandbox, &output, &["ssh", "not found"]);
}

#[test]
fn sc20_version_below_minimum_is_exit_6_naming_both_versions() {
    let sandbox = Sandbox::new();

    let output = run_wrapper(
        &sandbox,
        &["--pass", "router", "h"],
        Some("OpenSSH_8.3p1, OpenSSL 1.1.1w"),
    );

    assert_refused_before_backend(&sandbox, &output, &["8.3", "8.4"]);
}

#[test]
fn sc20_accepted_versions_start_the_target() {
    let versions = [
        "OpenSSH_8.4p1, OpenSSL 1.1.1w",
        "OpenSSH_10.0p2, OpenSSL 3.0.0",
        "OpenSSH_9.9p2, LibreSSL 3.3.6",
    ];
    for version in versions {
        let sandbox = Sandbox::new();

        let output = run_wrapper(&sandbox, &["--pass", "router", "h"], Some(version));

        assert_eq!(
            output.status.code(),
            Some(0),
            "{version}: {}",
            stderr_of(&output)
        );
        assert!(target_started(&sandbox), "{version}");
    }
}

#[test]
fn sc20_unrecognised_client_is_exit_6_quoting_its_output() {
    let sandbox = Sandbox::new();

    let output = run_wrapper(
        &sandbox,
        &["--pass", "router", "h"],
        Some("dropbear v2022.83"),
    );

    assert_refused_before_backend(&sandbox, &output, &["dropbear"]);
}

/// Waits up to 3 s for `pid` to be gone or a zombie (an orphan waits for init to reap it).
fn is_dead_soon(pid: i32) -> bool {
    for _ in 0..30 {
        let state = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .unwrap();
        let state = String::from_utf8_lossy(&state.stdout);
        if state.trim().is_empty() || state.trim().starts_with('Z') {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

#[test]
fn sc20_version_probe_that_hangs_is_killed_after_five_seconds() {
    let sandbox = Sandbox::new();
    sandbox.install_script(
        "ssh",
        r#"sleep 30 & echo $! > "$FAKE_SSH_RECORD_DIR/grandchild_pid"
echo $$ > "$FAKE_SSH_RECORD_DIR/probe_pid"; wait"#,
    );
    let started = Instant::now();

    let output = run_wrapper(&sandbox, &["--pass", "router", "h"], None);

    assert!(
        started.elapsed() < Duration::from_secs(6),
        "{:?}",
        started.elapsed()
    );
    assert_refused_before_backend(&sandbox, &output, &["timed out"]);
    for record in ["probe_pid", "grandchild_pid"] {
        let pid: i32 = String::from_utf8(sandbox.record(record))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(is_dead_soon(pid), "{record} {pid} still running");
    }
}

#[test]
fn sc21_missing_entry_is_exit_3_naming_it_and_starts_nothing() {
    let sandbox = Sandbox::new();

    let output = run_wrapper(&sandbox, &["--pass", "nosuch", "h"], None);

    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(3), "{stderr}");
    assert!(
        stderr.starts_with("ssh-pass: ") && stderr.contains("nosuch"),
        "{stderr}"
    );
    assert!(!target_started(&sandbox));
}

#[test]
fn sc22_preflight_checks_existence_once_and_never_reads() {
    let sandbox = Sandbox::new();

    let output = run_wrapper(&sandbox, &["--pass", "router", "h"], None);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let store = sandbox.fake_store();
    assert_eq!(store.count("exists", "router"), 1);
    assert_eq!(store.count("read", "router"), 0);
}

#[test]
fn sc23_locked_backend_that_unlocks_starts_the_target() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .mode(StoreMode::LockedUnlockSucceeds)
        .save();

    let output = run_wrapper(&sandbox, &["--pass", "router", "h"], None);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.fake_store().count("unlock", "router"), 1);
    assert!(target_started(&sandbox));
}

#[test]
fn sc23_cancelled_unlock_is_exit_4_and_starts_nothing() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .mode(StoreMode::LockedUnlockCancelled)
        .save();

    let output = run_wrapper(&sandbox, &["--pass", "router", "h"], None);

    assert_eq!(output.status.code(), Some(4), "{}", stderr_of(&output));
    assert!(stderr_of(&output).starts_with("ssh-pass: "));
    assert_eq!(sandbox.fake_store().count("unlock", "router"), 1);
    assert!(!target_started(&sandbox));
}

#[test]
fn sc23_unavailable_backend_is_exit_5_naming_the_backend() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .mode(StoreMode::Unavailable)
        .save();

    let output = run_wrapper(&sandbox, &["--pass", "router", "h"], None);

    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(5), "{stderr}");
    assert!(
        stderr.starts_with("ssh-pass: ") && stderr.contains("backend"),
        "{stderr}"
    );
    assert!(!target_started(&sandbox));
}

#[test]
fn sc24_unknown_target_is_exit_127() {
    let sandbox = Sandbox::new();

    let output = run_wrapper(&sandbox, &["--pass", "router", "--", "no-such-cmd"], None);

    assert_eq!(output.status.code(), Some(127));
    assert!(stderr_of(&output).contains("ssh-pass: no-such-cmd: not found"));
}

#[test]
fn sc25_target_without_execute_permission_is_exit_126() {
    let sandbox = Sandbox::new();
    let tool = sandbox.bin_dir().join("tool");
    fs::write(&tool, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o644)).unwrap();

    let output = run_wrapper(&sandbox, &["--pass", "router", "--", "tool"], None);

    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(126), "{stderr}");
    assert!(
        stderr.starts_with("ssh-pass: ") && stderr.contains("tool"),
        "{stderr}"
    );
}

#[test]
fn sc26_target_exit_status_passes_through_after_one_askpass_run() {
    let sandbox = Sandbox::new();
    // fake-ssh has no exit-status setting, so a script plays ssh: probe answer, one askpass
    // call, then status 255.
    sandbox.install_script(
        "ssh",
        r#"if [ "$1" = -V ]; then echo OpenSSH_9.9p1 >&2; exit 0; fi
out=$("$SSH_ASKPASS" "admin@h's password: " 2>/dev/null)
echo $? > "$FAKE_SSH_RECORD_DIR/askpass_status"
printf '%s' "$out" | wc -c > "$FAKE_SSH_RECORD_DIR/askpass_bytes"
exit 255"#,
    );

    let output = run_wrapper(&sandbox, &["--pass", "router", "h"], None);

    assert_eq!(output.status.code(), Some(255), "{}", stderr_of(&output));
    // Only the byte count of askpass's answer is recorded: the secret must stay out of records.
    let bytes: usize = String::from_utf8(sandbox.record("askpass_bytes"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_eq!(
        bytes,
        "canary-7f3a9c".len(),
        "command substitution drops the LF"
    );
    assert_eq!(sandbox.record("askpass_status"), b"0\n");
    assert_eq!(sandbox.fake_store().count("read", "router"), 1);
}

#[test]
fn sc88_only_the_named_entry_is_read_and_only_it_is_named_in_the_environment() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .entry("other", "other-secret")
        .save();
    let mut cmd = sandbox.ssh_pass(&["--pass", "router", "h"]);
    cmd.env("FAKE_SSH_PROMPT", "admin@h's password: ");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let store = sandbox.fake_store();
    assert_eq!(store.count("read", "router"), 1);
    assert_eq!(store.count("read", "other"), 0);
    let env = sandbox.record_list("env");
    assert!(env.contains(&"SSH_PASS_ENTRY=router".to_owned()));
    assert!(
        env.iter()
            .all(|line| line.split_once('=').is_none_or(|(_, v)| v != "other")),
        "entry name `other` leaked into the environment"
    );
}
