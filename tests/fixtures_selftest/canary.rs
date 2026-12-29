//! Canary guard (SC-66): what it finds, what it ignores, and that it never prints the secret.

use std::fs;
use std::path::Path;

use crate::common::canary::{ScanTargets, findings};
use crate::common::{CANARY, OP_CANARY, Sandbox};

// --- canary guard ---

fn plant(path: &Path, content: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

/// Plants the canary at `path` (relative to the sandbox root), expects exactly one finding
/// naming that file, and removes the evidence so the sandbox's own guard passes.
fn assert_found_at(sandbox: &Sandbox, relative: &str, content: &[u8]) {
    let path = sandbox.bin_dir().parent().unwrap().join(relative);
    plant(&path, content);

    let found = sandbox.canary_findings();

    assert_eq!(found, [format!("file {}", path.display())], "{relative}");
    fs::remove_file(path).unwrap();
}

#[test]
fn canary_guard_finds_the_canary_in_home_tmp_xdg_and_recorded_argv_and_env() {
    let sandbox = Sandbox::new();
    let embedded = [b"\0\x01 before ".as_slice(), CANARY.as_bytes(), b" after\0"].concat();

    assert_found_at(&sandbox, "home/.ssh/config", &embedded);
    assert_found_at(&sandbox, "tmp/ssh-pass-501/record", CANARY.as_bytes());
    assert_found_at(&sandbox, "xdg/ssh-pass/1234-5", CANARY.as_bytes());
    assert_found_at(&sandbox, "config/ssh-pass/config.toml", CANARY.as_bytes());
    assert_found_at(&sandbox, "records/argv", CANARY.as_bytes());
    assert_found_at(&sandbox, "records/env", CANARY.as_bytes());
    assert_found_at(&sandbox, "records/scp/argv", CANARY.as_bytes());
}

#[test]
fn canary_guard_finds_the_secret_of_the_fake_op_too() {
    let sandbox = Sandbox::new();

    assert_found_at(&sandbox, "home/op-leak", OP_CANARY.as_bytes());
}

#[test]
fn canary_guard_ignores_records_that_hold_the_released_secret_by_design() {
    let sandbox = Sandbox::new();
    for name in ["askpass_stdout", "answer", "answer.2", "askpass_stdout.2"] {
        plant(&sandbox.records_dir().join(name), CANARY.as_bytes());
    }

    assert_eq!(sandbox.canary_findings(), Vec::<String>::new());
}

#[test]
fn canary_guard_skips_a_fifo_instead_of_blocking_on_it() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let sandbox = Sandbox::new();
    let fifo = sandbox.config_path();
    fs::create_dir_all(fifo.parent().unwrap()).unwrap();
    let c_path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: c_path is a valid NUL-terminated string that outlives the call.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    plant(&sandbox.home_dir().join("leak"), CANARY.as_bytes());

    // Opening a FIFO without a writer would block here; the guard must skip it and still
    // report the regular file next to it.
    let found = sandbox.canary_findings();

    let leak = sandbox.home_dir().join("leak");
    assert_eq!(found, [format!("file {}", leak.display())]);
    fs::remove_file(leak).unwrap();
    fs::remove_file(fifo).unwrap();
}

#[test]
fn canary_guard_ignores_a_near_miss() {
    let sandbox = Sandbox::new();
    plant(
        &sandbox.home_dir().join("notes"),
        b"canary-7f3a9 and canary-7f3a9d",
    );

    assert_eq!(sandbox.canary_findings(), Vec::<String>::new());
}

#[test]
fn canary_guard_skips_the_state_file_and_its_lock_go_and_tmp_siblings() {
    let sandbox = Sandbox::new();
    let state = sandbox.home_dir().join("state");
    for suffix in ["", ".lock", ".go", ".tmp"] {
        plant(
            Path::new(&format!("{}{suffix}", state.display())),
            CANARY.as_bytes(),
        );
    }
    let targets = ScanTargets {
        dirs: vec![sandbox.home_dir()],
        records: sandbox.records_dir(),
        stderr: &[],
        state_file: state.clone(),
    };

    assert_eq!(findings(&targets), Vec::<String>::new());
    plant(&sandbox.home_dir().join("state.other"), CANARY.as_bytes());
    assert_eq!(
        findings(&targets).len(),
        1,
        "only the state file family is exempt"
    );
    // Remove the evidence so the sandbox's own guard passes.
    for suffix in ["", ".lock", ".go", ".tmp", ".other"] {
        fs::remove_file(format!("{}{suffix}", state.display())).unwrap();
    }
}

#[test]
fn canary_guard_scans_captured_stderr() {
    let sandbox = Sandbox::new();
    let stderr = [b"clean".to_vec(), format!("oops {CANARY}\n").into_bytes()];
    let targets = ScanTargets {
        dirs: Vec::new(),
        records: sandbox.records_dir(),
        stderr: &stderr,
        state_file: sandbox.state_file(),
    };

    assert_eq!(findings(&targets), ["stderr of run #2"]);
}

#[test]
fn canary_guard_never_prints_the_secret_in_its_report() {
    let sandbox = Sandbox::new();
    plant(&sandbox.home_dir().join("leak"), CANARY.as_bytes());

    let report = sandbox.canary_findings().join("\n");

    assert!(!report.contains(CANARY), "{report}");
    fs::remove_file(sandbox.home_dir().join("leak")).unwrap();
}

#[test]
#[should_panic(expected = "canary leaked into: file")]
fn sandbox_drop_fails_the_test_when_the_canary_was_left_behind() {
    let sandbox = Sandbox::new();
    plant(&sandbox.home_dir().join("leak"), CANARY.as_bytes());

    drop(sandbox);
}

#[test]
fn sandbox_run_keeps_stderr_so_that_a_canary_on_stderr_is_caught() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command("/bin/sh");
    cmd.args(["-c", &format!("echo {CANARY} >&2")]);
    sandbox.run(&mut cmd);

    let result =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sandbox.assert_no_canary()));

    let payload = result.expect_err("the canary on stderr must be caught");
    assert_eq!(
        payload.downcast_ref::<String>().map(String::as_str),
        Some("canary leaked into: stderr of run #1")
    );
    // The log of the run is part of the sandbox; leak it so its Drop guard does not fail
    // this test a second time.
    std::mem::forget(sandbox);
}
