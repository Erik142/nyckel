//! Harness self-test: no test `PATH` reaches a real `op` (SC-201; NFR-20, NFR-21) and no test
//! starts a build that could reach the operator's keychain (SC-205; NFR-25).
//!
//! These tests never start a real `op`: the "outside" directories are temporary directories
//! that hold a plain file named `op`, and the commands that must not start are `touch` calls
//! whose marker file would prove a start.
#![cfg(feature = "test-backend")]

mod common;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::Command;

use common::executable::copy_executable;
use common::op_guard::{
    assert_refused_outside, assert_startable, check_other_ssh_pass, check_path,
    check_test_backend_build, clear_env, path_values, resolved_against,
};
use common::{FAKE_OP_EXE, SSH_RUNNER_EXE, Sandbox, run};
use tempfile::TempDir;

/// A directory outside any sandbox that holds a file named `op`.
fn outside_dir_with_op() -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("op"), b"not a real op").unwrap();
    dir
}

/// The message of the panic with which the harness must refuse to start `cmd`.
fn refusal(cmd: &mut Command) -> String {
    let result = catch_unwind(AssertUnwindSafe(|| run(cmd)));
    *result.expect_err("started").downcast::<String>().unwrap()
}

fn touch_marker(sandbox: &Sandbox) -> (Command, PathBuf) {
    let marker = sandbox.home_dir().join("started");
    let mut cmd = Command::new("/usr/bin/touch");
    cmd.arg(&marker);
    (cmd, marker)
}

// SC-201 row 1
#[test]
fn the_sandbox_path_is_accepted_and_op_resolves_to_the_fake() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command("/usr/bin/true");

    let output = run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        fs::read(sandbox.bin_dir().join("op")).unwrap(),
        fs::read(FAKE_OP_EXE).unwrap()
    );
    let path = cmd
        .get_envs()
        .find(|(k, _)| *k == "PATH")
        .unwrap()
        .1
        .unwrap();
    assert!(path.to_string_lossy().ends_with(":/usr/bin:/bin"));
}

#[test]
fn the_sandbox_can_have_no_op_at_all() {
    let sandbox = Sandbox::new();

    sandbox.remove_op();

    assert!(!sandbox.bin_dir().join("op").exists());
    assert_eq!(
        run(&mut sandbox.command("/usr/bin/true")).status.code(),
        Some(0)
    );
}

// SC-201 row 2
#[test]
fn a_directory_outside_the_sandbox_that_holds_op_fails_the_test_before_the_start() {
    let sandbox = Sandbox::new();
    let outside = outside_dir_with_op();
    let (mut cmd, marker) = touch_marker(&sandbox);
    cmd.env(
        "PATH",
        format!("{}:/usr/bin:/bin", outside.path().display()),
    );

    assert_refused_outside(&refusal(&mut cmd), outside.path());

    assert!(!marker.exists(), "the command was started");
}

// SC-201 row 3
#[test]
fn a_set_path_argument_of_ssh_runner_is_checked_before_the_runner_starts() {
    let sandbox = Sandbox::new();
    let outside = outside_dir_with_op();
    let mut cmd = sandbox.command(SSH_RUNNER_EXE);
    cmd.arg("--set")
        .arg(format!("PATH={}", outside.path().display()))
        .arg("x");

    assert_refused_outside(&refusal(&mut cmd), outside.path());
}

// SC-201 row 4
#[test]
fn a_direct_command_env_path_is_checked_before_the_start() {
    let sandbox = Sandbox::new();
    let outside = outside_dir_with_op();
    let (mut cmd, marker) = touch_marker(&sandbox);
    cmd.env("PATH", outside.path());

    assert_refused_outside(&refusal(&mut cmd), outside.path());

    assert!(!marker.exists());
}

// SC-201 row 5
#[test]
fn a_set_path_argument_inside_the_sandbox_that_holds_a_test_op_is_accepted() {
    let sandbox = Sandbox::new();
    let dir = sandbox.home_dir().join("own-bin");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("op"), b"a test file").unwrap();
    sandbox.install_script("ssh", "exit 0");
    copy_executable(sandbox.bin_dir().join("ssh"), dir.join("ssh"));
    let mut cmd = sandbox.command(SSH_RUNNER_EXE);
    cmd.arg("--set")
        .arg(format!("PATH={}", dir.display()))
        .arg("x");

    let output = run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn a_symbolic_link_into_the_sandbox_that_points_out_of_it_is_refused() {
    let sandbox = Sandbox::new();
    let outside = outside_dir_with_op();
    let link = sandbox.home_dir().join("link");
    std::os::unix::fs::symlink(outside.path(), &link).unwrap();

    let result = check_path(
        link.as_os_str(),
        &[fs::canonicalize(sandbox.home_dir()).unwrap()],
    );

    assert_refused_outside(&result.unwrap_err(), &link);
}

#[test]
fn a_path_without_any_op_is_accepted_whatever_it_holds() {
    let dir = tempfile::tempdir().unwrap();

    assert_eq!(check_path(dir.path().as_os_str(), &[]), Ok(()));
    assert_eq!(
        check_path(Path::new("/usr/bin:/bin").as_os_str(), &[]),
        Ok(())
    );
}

#[test]
fn without_a_sandbox_no_directory_that_holds_op_is_accepted() {
    let outside = outside_dir_with_op();

    let result = check_path(outside.path().as_os_str(), &[]);

    assert_refused_outside(&result.unwrap_err(), outside.path());
}

// Smoke test: follows the host (refused exactly when Homebrew holds an `op`, only looked up).
#[test]
fn smoke_homebrews_directory_is_refused_exactly_when_it_holds_an_op() {
    let result = check_path(Path::new("/opt/homebrew/bin").as_os_str(), &[]);

    let holds_op = fs::symlink_metadata("/opt/homebrew/bin/op").is_ok();
    assert_eq!(result.is_err(), holds_op);
}

// SC-205 row 3
#[test]
fn the_executable_under_test_holds_the_fake_backend_selector() {
    assert_eq!(
        check_test_backend_build(Path::new(common::ssh_pass_exe())),
        Ok(())
    );
}

// SC-205 row 3, negative
#[test]
fn an_executable_without_the_selector_is_not_a_test_backend_build() {
    let dir = tempfile::tempdir().unwrap();
    let plain = dir.path().join("plain");
    fs::write(&plain, b"just an ordinary program").unwrap();

    let reason = check_test_backend_build(&plain).unwrap_err();

    assert!(reason.contains("not a test-backend build"), "{reason}");
    let missing = check_test_backend_build(&dir.path().join("missing"));
    assert!(missing.unwrap_err().contains("cannot read"));
}

// SC-205 row 4
#[test]
fn the_sandbox_names_its_own_state_file_for_the_fake_backend() {
    let sandbox = Sandbox::new();
    let cmd = sandbox.ssh_pass(&["--help"]);

    let selected = cmd
        .get_envs()
        .find(|(k, _)| *k == "SSH_PASS_TEST_BACKEND")
        .and_then(|(_, v)| v)
        .map(PathBuf::from);

    assert_eq!(selected, Some(sandbox.state_file()));
}

// B1: a command without an explicit PATH inherits the test process's PATH.
#[test]
fn a_command_without_a_path_is_checked_with_the_inherited_one() {
    let inherited = OsString::from("/opt/homebrew/bin:/usr/bin");
    let inheriting = Command::new("/usr/bin/true");
    let mut cleared = Command::new("/usr/bin/true");
    clear_env(&mut cleared);
    let mut removed = Command::new("/usr/bin/true");
    removed.env_remove("PATH");
    let mut cleared_with_path = Command::new("/usr/bin/true");
    clear_env(&mut cleared_with_path).env("PATH", "/usr/bin");
    let mut later_path = Command::new("/usr/bin/true");
    clear_env(&mut later_path)
        .env("PATH", "/usr/bin")
        .env("PATH", "/bin");

    assert_eq!(
        path_values(&inheriting, Some(&inherited)),
        std::slice::from_ref(&inherited)
    );
    assert_eq!(
        path_values(&cleared, Some(&inherited)),
        Vec::<OsString>::new()
    );
    assert_eq!(
        path_values(&removed, Some(&inherited)),
        Vec::<OsString>::new()
    );
    assert_eq!(
        path_values(&cleared_with_path, Some(&inherited)),
        ["/usr/bin"]
    );
    assert_eq!(path_values(&later_path, Some(&inherited)), ["/bin"]);
}

#[test]
fn an_inherited_path_that_holds_a_real_looking_op_is_refused() {
    let outside = outside_dir_with_op();
    let cmd = Command::new("/usr/bin/true");

    let values = path_values(&cmd, Some(outside.path().as_os_str()));

    assert!(values.iter().any(|v| check_path(v, &[]).is_err()));
}

// B3: the op file itself is resolved, not only its directory.
#[test]
fn an_op_that_links_out_of_the_sandbox_or_nowhere_is_refused() {
    let sandbox = Sandbox::new();
    let outside = outside_dir_with_op();
    let roots = [fs::canonicalize(sandbox.home_dir()).unwrap()];
    let bin = |name: &str| {
        let dir = sandbox.home_dir().join(name);
        fs::create_dir(&dir).unwrap();
        dir
    };
    let (out, dangling, inside) = (bin("out"), bin("dangling"), bin("inside"));
    std::os::unix::fs::symlink(outside.path().join("op"), out.join("op")).unwrap();
    std::os::unix::fs::symlink(sandbox.home_dir().join("missing"), dangling.join("op")).unwrap();
    fs::write(sandbox.home_dir().join("target"), "x").unwrap();
    std::os::unix::fs::symlink(sandbox.home_dir().join("target"), inside.join("op")).unwrap();

    assert!(check_path(out.as_os_str(), &roots).is_err());
    assert!(check_path(dangling.as_os_str(), &roots).is_err());
    assert_eq!(check_path(inside.as_os_str(), &roots), Ok(()));
}

// B3: another ssh-pass executable (a release build) needs a cleared environment.
#[test]
fn another_ssh_pass_executable_must_start_with_a_cleared_environment() {
    let mut inheriting = Command::new("/some/release/ssh-pass");
    inheriting.arg("x");
    let mut cleared = Command::new("/some/release/ssh-pass");
    clear_env(&mut cleared);

    assert!(
        check_other_ssh_pass(&inheriting)
            .unwrap_err()
            .contains("env_clear")
    );
    assert_eq!(check_other_ssh_pass(&cleared), Ok(()));
    assert_eq!(check_other_ssh_pass(&Command::new("/usr/bin/true")), Ok(()));
}

// F6a: "cleared" is recorded by `clear_env`, not read from the Debug text; a bare `env_clear`
// is not trusted, and the record never reaches the child.
#[test]
fn only_the_guarded_clear_counts_as_a_cleared_environment() {
    let mut bare = Command::new("/some/release/ssh-pass");
    bare.env_clear();
    let mut recorded = Command::new("/some/release/ssh-pass");
    clear_env(&mut recorded);

    assert!(check_other_ssh_pass(&bare).is_err());
    assert_eq!(check_other_ssh_pass(&recorded), Ok(()));
}

#[test]
fn the_clear_record_is_not_passed_to_the_child() {
    let mut cmd = Command::new("/usr/bin/env");
    clear_env(&mut cmd);

    let output = run(&mut cmd);

    assert_eq!(String::from_utf8_lossy(&output.stdout), "");
}

// B2: structural check. A raw start must go through `common::guarded` (or `run`/`Pty`), except
// in the files below, which start system tools only (`pgrep`, `ps`, `cargo`) or have their own
// harness. Entries are paths relative to `tests/`, matched exactly; an entry ending in `/` covers
// that directory.
const RAW_START_ALLOWED: [&str; 15] = [
    "op_guard_selftest.rs",
    "common/pty.rs",            // `Pty::spawn` calls the guard itself
    "common/runner.rs",         // the guarded runner's own spawn
    "common/executable.rs",     // cp and sh with env_clear and a system PATH
    "common/keychain_guard.rs", // native tests, NFR-24
    "common/secret_service_session.rs",
    "common/process_guard_standin.rs", // starts only programs inside the temporary directory
    "native_keychain.rs",
    "native_secret_service.rs",
    "destination.rs",       // pgrep
    "wrapper_preflight.rs", // ps
    "abort/support.rs",     // pgrep
    "release/support.rs",   // pgrep
    "skeleton.rs",          // cargo build
    "procinfo_args.rs",     // env_clear and a system PATH
];

fn unguarded_starts(file: &Path) -> Vec<String> {
    let lines: Vec<String> = fs::read_to_string(file)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let raw = |l: &str| {
        [".status()", ".output()", ".spawn()"]
            .iter()
            .any(|c| l.contains(c))
    };
    let guarded = |l: &String| l.contains("guarded(");
    (0..lines.len())
        .filter(|&i| {
            raw(&lines[i]) && !lines[i].contains("pty") && !lines[i].trim_start().starts_with("//")
        })
        .filter(|&i| !lines[i.saturating_sub(6)..=i].iter().any(guarded))
        .map(|i| format!("{}:{}", file.display(), i + 1))
        .collect()
}

#[test]
fn every_raw_process_start_in_the_tests_is_guarded_or_allowlisted() {
    let mut unguarded = Vec::new();
    let tests_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    for file in rust_files(&tests_dir) {
        let rel = file.strip_prefix(&tests_dir).unwrap().to_string_lossy();
        let allowed =
            |entry: &&str| rel == *entry || (entry.ends_with('/') && rel.starts_with(*entry));
        if !RAW_START_ALLOWED.iter().any(allowed) {
            unguarded.extend(unguarded_starts(&file));
        }
    }

    assert_eq!(unguarded, Vec::<String>::new());
}

fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            files.extend(rust_files(&path));
        } else if path.extension().is_some_and(|e| e == "rs") {
            files.push(path);
        }
    }
    files
}

// A-81: an empty or relative element is checked against the working directory of the started
// process too, not only against the test process's.
#[test]
fn a_relative_path_element_is_checked_against_the_commands_working_directory() {
    let outside = outside_dir_with_op();
    let base = outside.path();

    assert_eq!(
        resolved_against(OsStr::new(".::sub:/usr/bin"), base),
        std::env::join_paths([
            base.join("."),
            base.to_path_buf(),
            base.join("sub"),
            "/usr/bin".into()
        ])
        .unwrap()
    );
    let mut cmd = Command::new("/usr/bin/true");
    clear_env(&mut cmd).env("PATH", ".").current_dir(base);
    let refused = catch_unwind(AssertUnwindSafe(|| assert_startable(&mut cmd)));

    let reason = *refused.expect_err("started").downcast::<String>().unwrap();
    assert!(reason.contains("not inside the test sandbox"), "{reason}");
}
