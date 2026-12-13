//! Native Linux Secret Service tests (SC-65, SC-87, SC-99, E-11). CI only: they need a session such as
//! `dbus-run-session -- bash -c 'printf "" | gnome-keyring-daemon --unlock --components=secrets
//! && cargo test --features test-backend --test native_secret_service -- --ignored'`.
//! Backend-level tests plus the CLI assertions of SC-65, SC-87 and SC-99 (the built `ssh-pass` binary).
//!
//! The collection-state scenarios run in one ordered test because the locked scenario leaves
//! the shared collection locked and must come last.
#![cfg(target_os = "linux")]
#![allow(
    dead_code,
    reason = "the backend module is shared whole with the binary"
)]

// The package is a binary crate, so the backend is compiled into this test crate directly.
#[path = "../src/backend/mod.rs"]
mod backend;
#[path = "../src/display.rs"]
mod display;
/// Stand-in for the signal guard, which the 1Password code in `backend` calls when it starts
/// `op read`; these crates never read from 1Password.
#[allow(dead_code, reason = "the backend module is shared whole")]
mod process_guard {
    pub fn spawn_watched(
        command: &mut std::process::Command,
    ) -> std::io::Result<(std::process::Child, ())> {
        command.spawn().map(|child| (child, ()))
    }
}
#[allow(
    dead_code,
    reason = "only part of the shared runner is used by this test crate"
)]
#[path = "common/runner.rs"]
mod runner;
#[path = "../src/secret.rs"]
mod secret;
#[path = "common/secret_service_session.rs"]
mod session;

use std::ffi::OsStr;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, mpsc};
use std::time::Duration;

use backend::{Backend, BackendError, EntryName, WriteMode, WriteRequest};
use secret::Secret;

const NO_BUS_CHILD_VAR: &str = "SSH_PASS_TEST_NO_BUS_CHILD";
const NO_BUS_ADDRESS: &str = "unix:path=/nonexistent/ssh-pass-test-bus";
const LOCKED_CALL_TIMEOUT: Duration = Duration::from_secs(60);

fn entry(name: &str) -> EntryName {
    EntryName::parse(OsStr::new(name)).expect("valid entry name")
}

fn write(backend: &dyn Backend, name: &str, pw: &str, mode: WriteMode) -> Result<(), BackendError> {
    let entry = entry(name);
    let secret = Secret::new(pw.as_bytes().to_vec());
    let label = format!("ssh-pass: {name}");
    backend.write(&WriteRequest {
        entry: &entry,
        secret: secret.as_bytes(),
        mode,
        label: &label,
    })
}

/// Runs the built `ssh-pass` in this session, against the real provider.
fn ssh_pass(args: &[&str], stdin: &[u8], timeout: Duration) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ssh-pass"));
    cmd.args(args)
        .env_remove("SSH_PASS_TEST_BACKEND")
        .env_remove("SSH_PASS_ENTRY");
    runner::run_for(&mut cmd, stdin, timeout).expect("ssh-pass finished within the timeout")
}

fn read_text(backend: &dyn Backend, name: &str) -> Result<Vec<u8>, BackendError> {
    backend.read(&entry(name)).map(|s| s.as_bytes().to_vec())
}

/// SC-65 at backend level: create, label, read, replace, list, delete, foreign item untouched.
fn round_trip_leaves_foreign_item_alone() {
    let backend = backend::open();
    session::create_foreign_item("it-test-1");

    write(&*backend, "it-test-1", "pw", WriteMode::CreateOnly).unwrap();

    assert_eq!(
        session::ssh_pass_labels("it-test-1"),
        ["ssh-pass: it-test-1"]
    );
    assert_eq!(read_text(&*backend, "it-test-1"), Ok(b"pw".to_vec()));
    write(&*backend, "it-test-1", "pw2", WriteMode::Replace).unwrap();
    assert_eq!(read_text(&*backend, "it-test-1"), Ok(b"pw2".to_vec()));
    let listed = backend.list().unwrap();
    assert_eq!(listed.iter().filter(|n| *n == "it-test-1").count(), 1);
    assert_eq!(session::ssh_pass_labels("it-test-1").len(), 1);
    assert_eq!(backend.exists(&entry("it-test-1")), Ok(true));
    backend.delete(&entry("it-test-1")).unwrap();
    assert_eq!(backend.exists(&entry("it-test-1")), Ok(false));
    assert!(session::foreign_item_exists("it-test-1"));
    session::delete_foreign_item("it-test-1");
}

/// SC-65 through the CLI: set, ls, rm; the foreign item with the same account stays.
fn cli_round_trip_leaves_foreign_item_alone() {
    let timeout = runner::TEST_TIMEOUT;
    session::create_foreign_item("it-test-5");

    let set = ssh_pass(&["set", "it-test-5"], b"pw\n", timeout);

    assert_eq!(set.status.code(), Some(0), "{:?}", set.stderr);
    assert_eq!(
        session::ssh_pass_labels("it-test-5"),
        ["ssh-pass: it-test-5"]
    );
    let ls = ssh_pass(&["ls"], b"", timeout);
    assert_eq!(ls.status.code(), Some(0), "{:?}", ls.stderr);
    let listing = String::from_utf8(ls.stdout).unwrap();
    assert_eq!(listing.lines().filter(|l| *l == "it-test-5").count(), 1);
    let rm = ssh_pass(&["rm", "it-test-5"], b"", timeout);
    assert_eq!(rm.status.code(), Some(0), "{:?}", rm.stderr);
    assert!(session::ssh_pass_labels("it-test-5").is_empty());
    assert!(session::foreign_item_exists("it-test-5"));
    session::delete_foreign_item("it-test-5");
}

/// FR-42, BR-01: an item with another service attribute is invisible to every operation.
fn foreign_item_is_invisible() {
    let backend = backend::open();
    session::create_foreign_item("it-test-3");

    assert_eq!(backend.exists(&entry("it-test-3")), Ok(false));
    assert_eq!(
        read_text(&*backend, "it-test-3"),
        Err(BackendError::NotFound)
    );
    assert_eq!(
        backend.delete(&entry("it-test-3")),
        Err(BackendError::NotFound)
    );
    assert!(!backend.list().unwrap().contains(&"it-test-3".to_owned()));
    assert!(session::foreign_item_exists("it-test-3"));
    session::delete_foreign_item("it-test-3");
}

fn create_only_refuses_existing_entry() {
    let backend = backend::open();
    write(&*backend, "it-test-4", "first", WriteMode::CreateOnly).unwrap();

    let again = write(&*backend, "it-test-4", "second", WriteMode::CreateOnly);

    assert_eq!(again, Err(BackendError::Exists));
    assert_eq!(read_text(&*backend, "it-test-4"), Ok(b"first".to_vec()));
    assert_eq!(session::ssh_pass_labels("it-test-4").len(), 1);
    backend.delete(&entry("it-test-4")).unwrap();
}

fn missing_entry_is_not_found() {
    let backend = backend::open();
    assert_eq!(
        read_text(&*backend, "it-test-absent"),
        Err(BackendError::NotFound)
    );
    assert_eq!(
        backend.delete(&entry("it-test-absent")),
        Err(BackendError::NotFound)
    );
    assert_eq!(backend.exists(&entry("it-test-absent")), Ok(false));
}

/// SC-99, FR-79, E-41, DN-09: eight `add` calls for one entry start together. At most one stores
/// its secret (exit 0), every other one exits 7, and at most one item of the entry exists.
fn concurrent_add_stores_at_most_one_secret() {
    const CALLERS: usize = 8;
    let start = Arc::new(Barrier::new(CALLERS));
    let callers: Vec<_> = (1..=CALLERS)
        .map(|n| {
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                start.wait();
                let password = format!("pw{n}\n");
                ssh_pass(
                    &["add", "race-1"],
                    password.as_bytes(),
                    runner::TEST_TIMEOUT,
                )
                .status
                .code()
            })
        })
        .collect();
    let codes: Vec<_> = callers.into_iter().map(|c| c.join().unwrap()).collect();

    let winners: Vec<usize> = (1..=CALLERS).filter(|n| codes[n - 1] == Some(0)).collect();
    assert!(winners.len() <= 1, "more than one add stored: {codes:?}");
    assert!(
        codes.iter().all(|c| matches!(c, Some(0 | 7))),
        "unexpected status: {codes:?}"
    );
    let items = session::ssh_pass_labels("race-1").len();
    assert_eq!(items, winners.len(), "items of race-1 after {codes:?}");
    match winners.first() {
        Some(n) => assert_eq!(
            read_text(backend::open().as_ref(), "race-1").unwrap(),
            format!("pw{n}").into_bytes()
        ),
        None => {
            let retry = ssh_pass(&["add", "race-1"], b"pw9\n", runner::TEST_TIMEOUT);
            assert_eq!(retry.status.code(), Some(0), "{:?}", retry.stderr);
        }
    }
    let rm = ssh_pass(&["rm", "race-1"], b"", runner::TEST_TIMEOUT);
    assert_eq!(rm.status.code(), Some(0), "{:?}", rm.stderr);
}

/// SC-87, FR-65, E-10, A-17: a locked collection ends as `Locked` once the unlock prompt is
/// dismissed. Leaves the collection locked, so it runs last.
fn locked_collection_without_prompter_is_locked() {
    session::lock_default_collection();
    let stop = Arc::new(AtomicBool::new(false));
    let dismisser = session::spawn_prompt_dismisser(Arc::clone(&stop));
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(backend::open().list()).expect("send result"));

    let outcome = rx.recv_timeout(LOCKED_CALL_TIMEOUT);

    stop.store(true, Ordering::Relaxed);
    dismisser.join().expect("dismisser thread");
    assert_eq!(
        outcome.expect("list returned within the timeout"),
        Err(BackendError::Locked)
    );
}

/// SC-87 through the CLI, A-17 included: the collection is still locked by the previous step.
fn locked_collection_cli_ls_exits_4() {
    let stop = Arc::new(AtomicBool::new(false));
    let dismisser = session::spawn_prompt_dismisser(Arc::clone(&stop));

    let ls = ssh_pass(&["ls"], b"", LOCKED_CALL_TIMEOUT);

    stop.store(true, Ordering::Relaxed);
    dismisser.join().expect("dismisser thread");
    assert_eq!(ls.status.code(), Some(4), "{:?}", ls.stderr);
    assert!(ls.stderr.starts_with(b"ssh-pass: "), "{:?}", ls.stderr);
}

#[test]
#[ignore = "needs a Secret Service session; CI only (SSH_PASS_NATIVE_TESTS=1)"]
fn secret_service_backend_against_real_provider() {
    session::require_native_guard();
    round_trip_leaves_foreign_item_alone();
    cli_round_trip_leaves_foreign_item_alone();
    foreign_item_is_invisible();
    create_only_refuses_existing_entry();
    missing_entry_is_not_found();
    concurrent_add_stores_at_most_one_secret();
    locked_collection_without_prompter_is_locked();
    locked_collection_cli_ls_exits_4();
}

/// E-11: an unreachable session bus maps to `Unavailable`. The bus address is changed in a
/// child process because mutating the environment of a running test process is unsound.
#[test]
#[ignore = "needs SSH_PASS_NATIVE_TESTS=1; CI only"]
fn unreachable_session_bus_is_unavailable() {
    session::require_native_guard();
    if std::env::var_os(NO_BUS_CHILD_VAR).is_some() {
        let result = backend::open().exists(&entry("it-test-nobus"));
        assert!(
            matches!(result, Err(BackendError::Unavailable(_))),
            "{result:?}"
        );
        return;
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "unreachable_session_bus_is_unavailable",
            "--ignored",
        ])
        .env(NO_BUS_CHILD_VAR, "1")
        .env("DBUS_SESSION_BUS_ADDRESS", NO_BUS_ADDRESS)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "child with unreachable bus failed: {status}"
    );
}
