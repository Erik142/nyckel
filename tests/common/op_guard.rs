//! Safety guard of the test harness (NFR-20, NFR-21, NFR-25; SC-201, SC-205).
//!
//! The real `op` lives at `/opt/homebrew/bin/op` on the development Mac. A test process must
//! never reach it, so every `PATH` that a test gives to a process is checked before the process
//! starts: a directory on it that holds an entry named `op` must lie inside the test's own
//! sandbox. The check is a plain file system lookup; it never executes anything. A second check
//! confirms that the `ssh-pass` under test is a `test-backend` build, which is the only build
//! that can run without the operator's keychain.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

/// The text only a `test-backend` build holds: the name of the variable that selects the fake
/// backend (NFR-05).
const FAKE_BACKEND_SELECTOR: &str = "SSH_PASS_TEST_BACKEND";

/// Sandboxes alive in this test run. Process-wide, not per thread: a test may start its
/// commands from helper threads. A sandbox is removed when its test ends, so a `PATH` into a
/// finished test's directory is refused; one into a concurrent test's sandbox is not (that
/// directory is private to the other test and holds no real `op` either).
static SANDBOX_ROOTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

fn roots() -> MutexGuard<'static, Vec<PathBuf>> {
    SANDBOX_ROOTS.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn register_sandbox(root: &Path) {
    let root = fs::canonicalize(root).expect("canonical sandbox root");
    roots().push(root);
}

pub fn unregister_sandbox(root: &Path) {
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    roots().retain(|r| *r != root);
}

/// NFR-21: every directory of `path` that holds an entry named `op` has that `op` inside one of
/// `roots`, after every symbolic link on the way is resolved. A link `op` that points out of
/// the sandbox (to the real `op`) and a dangling link are refused.
pub fn check_path(path: &OsStr, roots: &[PathBuf]) -> Result<(), String> {
    for dir in std::env::split_paths(path) {
        // An empty element means the working directory.
        let dir = if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir
        };
        let op = dir.join("op");
        if fs::symlink_metadata(&op).is_err() {
            continue;
        }
        let inside =
            fs::canonicalize(&op).is_ok_and(|real| roots.iter().any(|root| real.starts_with(root)));
        if !inside {
            return Err(format!(
                "PATH holds {} with an entry named op that is not inside the test sandbox (NFR-21)",
                dir.display()
            ));
        }
    }
    Ok(())
}

/// `path` with every empty or relative element made absolute against `dir`, as a process
/// whose working directory is `dir` would resolve it.
pub fn resolved_against(path: &OsStr, dir: &Path) -> OsString {
    let resolved = std::env::split_paths(path).map(|element| {
        if element.as_os_str().is_empty() {
            dir.to_path_buf()
        } else {
            dir.join(element)
        }
    });
    std::env::join_paths(resolved).expect("no element holds a colon")
}

/// The refusal names `dir` as holding an `op` outside the sandbox (NFR-21).
pub fn assert_refused_outside(reason: &str, dir: &Path) {
    assert!(reason.contains("not inside the test sandbox"), "{reason}");
    assert!(reason.contains(&dir.display().to_string()), "{reason}");
}

/// Variable that `clear_env` sets and `assert_startable` removes again before the start. std has
/// no getter for `env_clear`, so the harness records "cleared" in the command's own explicit
/// environment, which `Command::get_envs` does expose; the child never sees it.
pub const CLEARED_MARKER: &str = "SSH_PASS_HARNESS_ENV_CLEARED";

/// `env_clear` that the guard can see. Every harness builder that clears the environment calls
/// this; a bare `env_clear` is not recognised, so the guard stays on the safe side. The record is
/// consumed by the first guarded start (removing a variable from a cleared environment drops its
/// entry), so a `Command` started a second time must be cleared again with `clear_env`.
pub fn clear_env(cmd: &mut Command) -> &mut Command {
    cmd.env_clear().env(CLEARED_MARKER, "1")
}

/// Whether `clear_env` was called on `cmd` and no guarded start has consumed the record yet.
fn is_cleared(cmd: &Command) -> bool {
    cmd.get_envs().any(|(name, _)| name == CLEARED_MARKER)
}

/// Every `PATH` value the started process would see or be given (NFR-21): its own explicit
/// `PATH`; else, unless the environment is cleared or `PATH` removed, the `inherited` one of
/// the test process; and a `--set PATH=<value>` argument pair (the form `ssh-runner` takes).
pub fn path_values(cmd: &Command, inherited: Option<&OsStr>) -> Vec<OsString> {
    let args: Vec<&OsStr> = cmd.get_args().collect();
    let from_args = args
        .windows(2)
        .filter(|pair| pair[0] == "--set")
        .filter_map(|pair| pair[1].as_bytes().strip_prefix(b"PATH="))
        .map(|value| OsStr::from_bytes(value).to_owned());
    let explicit = cmd.get_envs().find(|(name, _)| *name == "PATH");
    let own = match explicit {
        Some((_, value)) => value.map(OsStr::to_owned),
        None if is_cleared(cmd) => None,
        None => inherited.map(OsStr::to_owned),
    };
    own.into_iter().chain(from_args).collect()
}

/// NFR-25: an `ssh-pass` other than the test build (for example a release build) may only be
/// started with a cleared environment, so it cannot find a keychain through `HOME` or the
/// session; the fake-backend selector is checked separately for the test build.
pub fn check_other_ssh_pass(cmd: &Command) -> Result<(), String> {
    let program = Path::new(cmd.get_program());
    let is_ssh_pass = program.file_name().is_some_and(|name| name == "ssh-pass");
    if is_ssh_pass && program != Path::new(super::ssh_pass_exe()) && !is_cleared(cmd) {
        return Err(format!(
            "{} is not the test build and must start with env_clear (NFR-25)",
            program.display()
        ));
    }
    Ok(())
}

/// NFR-25: `exe` holds the fake backend's selector, so it is a `test-backend` build.
pub fn check_test_backend_build(exe: &Path) -> Result<(), String> {
    let bytes = fs::read(exe).map_err(|e| format!("cannot read {}: {e}", exe.display()))?;
    let found = bytes
        .windows(FAKE_BACKEND_SELECTOR.len())
        .any(|window| window == FAKE_BACKEND_SELECTOR.as_bytes());
    if found {
        Ok(())
    } else {
        Err(format!(
            "{} is not a test-backend build; it could reach the real keychain (NFR-25)",
            exe.display()
        ))
    }
}

/// Fails the test when `path`, a `PATH` value about to be used, can reach an `op` outside the
/// sandboxes of this test (NFR-21).
pub fn assert_path(path: &OsStr) {
    let live_roots = roots().clone();
    if let Err(reason) = check_path(path, &live_roots) {
        panic!("{reason}");
    }
}

/// Fails the test, before anything is started, when `cmd` could reach a real `op` or the
/// operator's keychain. Call it at the moment of the start, so a later `.env("PATH", ..)` counts.
pub fn assert_startable(cmd: &mut Command) {
    check_startable(cmd);
    // On a cleared environment this removal leaves nothing behind for the child.
    if is_cleared(cmd) {
        cmd.env_remove(CLEARED_MARKER);
    }
}

fn check_startable(cmd: &Command) {
    let inherited = std::env::var_os("PATH");
    for value in path_values(cmd, inherited.as_deref()) {
        assert_path(&value);
        // `check_path` resolves an empty or relative element against the test process's
        // working directory; the started process resolves it against its own.
        if let Some(dir) = cmd.get_current_dir() {
            assert_path(&resolved_against(&value, dir));
        }
    }
    if let Err(reason) = check_other_ssh_pass(cmd) {
        panic!("{reason}");
    }
    if cmd.get_program() == super::ssh_pass_exe() {
        assert_ssh_pass_is_test_build();
    }
}

/// NFR-25, checked once per test run: the executable under test is a `test-backend` build.
pub fn assert_ssh_pass_is_test_build() {
    static CONFIRMED: OnceLock<Result<(), String>> = OnceLock::new();
    let confirmed =
        CONFIRMED.get_or_init(|| check_test_backend_build(Path::new(super::ssh_pass_exe())));
    if let Err(reason) = confirmed {
        panic!("{reason}");
    }
}
