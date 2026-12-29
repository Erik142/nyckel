//! Native Linux Secret Service tests (SC-65, SC-87, SC-99, SC-267, SC-277, E-11). CI only: they need a session such as
//! `dbus-run-session -- bash -c 'printf "" | gnome-keyring-daemon --unlock --components=secrets
//! && cargo test --features test-backend --test native_secret_service -- --ignored'`.
//! Backend-level tests plus the CLI assertions of SC-65, SC-87 and SC-99 (the built `nyckel` binary).
//!
//! The collection-state scenarios run in one ordered test because the locked scenario leaves
//! the shared collection locked and must come last. The tests of `migrate` are separate; with
//! `--test-threads=1` the harness runs tests in the order of their names, so they come before it.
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
#[allow(dead_code, reason = "the backend module is shared whole")]
#[path = "common/process_guard_standin.rs"]
mod process_guard;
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
use std::sync::{Arc, Barrier, mpsc};
use std::time::Duration;

use backend::{Backend, BackendError, Deletion, EntryName, WriteMode, WriteRequest};
use secret::Secret;

const NO_BUS_CHILD_VAR: &str = "NYCKEL_TEST_NO_BUS_CHILD";
const NO_BUS_ADDRESS: &str = "unix:path=/nonexistent/nyckel-test-bus";
/// The service of the entries that `migrate` copies.
const OLD_SERVICE: &str = "ssh-pass";
const LOCKED_CALL_TIMEOUT: Duration = Duration::from_secs(60);

fn entry(name: &str) -> EntryName {
    EntryName::parse(OsStr::new(name)).expect("valid entry name")
}

fn write(backend: &dyn Backend, name: &str, pw: &str, mode: WriteMode) -> Result<(), BackendError> {
    let entry = entry(name);
    let secret = Secret::new(pw.as_bytes().to_vec());
    let label = format!("nyckel: {name}");
    backend.write(&WriteRequest {
        entry: &entry,
        secret: secret.as_bytes(),
        mode,
        label: &label,
    })
}

/// Runs the built `nyckel` in this session, against the real provider.
fn nyckel(args: &[&str], stdin: &[u8], timeout: Duration) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nyckel"));
    cmd.args(args)
        .env_remove("NYCKEL_TEST_BACKEND")
        .env_remove("NYCKEL_ENTRY");
    runner::run_for(&mut cmd, stdin, timeout).expect("nyckel finished within the timeout")
}

fn read_text(backend: &dyn Backend, name: &str) -> Result<Vec<u8>, BackendError> {
    backend.read(&entry(name)).map(|s| s.as_bytes().to_vec())
}

/// SC-65 at backend level: create, label, read, replace, list, delete, foreign item untouched.
fn round_trip_leaves_foreign_item_alone() {
    let backend = backend::open();
    session::create_foreign_item("it-test-1");

    write(&*backend, "it-test-1", "pw", WriteMode::CreateOnly).unwrap();

    assert_eq!(session::nyckel_labels("it-test-1"), ["nyckel: it-test-1"]);
    assert_eq!(read_text(&*backend, "it-test-1"), Ok(b"pw".to_vec()));
    write(&*backend, "it-test-1", "pw2", WriteMode::Replace).unwrap();
    assert_eq!(read_text(&*backend, "it-test-1"), Ok(b"pw2".to_vec()));
    let listed = backend.list().unwrap();
    assert_eq!(listed.iter().filter(|n| *n == "it-test-1").count(), 1);
    assert_eq!(session::nyckel_labels("it-test-1").len(), 1);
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

    let set = nyckel(&["set", "it-test-5"], b"pw\n", timeout);

    assert_eq!(set.status.code(), Some(0), "{:?}", set.stderr);
    assert_eq!(session::nyckel_labels("it-test-5"), ["nyckel: it-test-5"]);
    let ls = nyckel(&["ls"], b"", timeout);
    assert_eq!(ls.status.code(), Some(0), "{:?}", ls.stderr);
    let listing = String::from_utf8(ls.stdout).unwrap();
    assert_eq!(listing.lines().filter(|l| *l == "it-test-5").count(), 1);
    let rm = nyckel(&["rm", "it-test-5"], b"", timeout);
    assert_eq!(rm.status.code(), Some(0), "{:?}", rm.stderr);
    assert!(session::nyckel_labels("it-test-5").is_empty());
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
    assert_eq!(session::nyckel_labels("it-test-4").len(), 1);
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
                nyckel(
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
    let items = session::nyckel_labels("race-1").len();
    assert_eq!(items, winners.len(), "items of race-1 after {codes:?}");
    match winners.first() {
        Some(n) => assert_eq!(
            read_text(backend::open().as_ref(), "race-1").unwrap(),
            format!("pw{n}").into_bytes()
        ),
        None => {
            let retry = nyckel(&["add", "race-1"], b"pw9\n", runner::TEST_TIMEOUT);
            assert_eq!(retry.status.code(), Some(0), "{:?}", retry.stderr);
        }
    }
    let rm = nyckel(&["rm", "race-1"], b"", runner::TEST_TIMEOUT);
    assert_eq!(rm.status.code(), Some(0), "{:?}", rm.stderr);
}

/// SC-87, FR-65, E-10, A-17: a locked collection ends as `Locked` once the unlock prompt is
/// cancelled. Leaves the collection locked, so it runs last.
fn locked_collection_without_prompter_is_locked() {
    session::lock_default_collection();
    let _prompter = session::CancellingPrompter::start();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(backend::open().list()).expect("send result"));

    let outcome = rx.recv_timeout(LOCKED_CALL_TIMEOUT);

    assert_eq!(
        outcome.expect("list returned within the timeout"),
        Err(BackendError::Locked)
    );
}

/// SC-87 through the CLI, A-17 included: the collection is still locked by the previous step.
fn locked_collection_cli_ls_exits_4() {
    let _prompter = session::CancellingPrompter::start();

    let ls = nyckel(&["ls"], b"", LOCKED_CALL_TIMEOUT);

    assert_eq!(ls.status.code(), Some(4), "{:?}", ls.stderr);
    assert!(ls.stderr.starts_with(b"nyckel: "), "{:?}", ls.stderr);
}

/// Exit status, stdout and stderr of the built `nyckel`.
fn result_of(args: &[&str]) -> (Option<i32>, String, String) {
    let output = nyckel(args, b"", runner::TEST_TIMEOUT);
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    (
        output.status.code(),
        text(&output.stdout),
        text(&output.stderr),
    )
}

fn ended(code: i32, stdout: &str, stderr: &str) -> (Option<i32>, String, String) {
    (Some(code), stdout.to_owned(), stderr.to_owned())
}

// SC-267
#[test]
#[ignore = "needs a Secret Service session; CI only (NYCKEL_NATIVE_TESTS=1)"]
fn migrate_copies_and_deletes_in_the_real_store() {
    session::require_native_guard();
    // NUL, CR, LF and a byte that is not UTF-8.
    let entries: [(&str, &[u8]); 2] = [
        ("it-mig-1", b"\x61\x00\x0D\x0A\xFF\x62"),
        ("it-mig-2", b"pw"),
    ];
    for (name, secret) in entries {
        session::add_item(OLD_SERVICE, name, secret);
    }
    session::create_foreign_item("it-mig-1");

    let copied = result_of(&["migrate"]);

    let stdout = "it-mig-1: copied\nit-mig-2: copied\n";
    assert_eq!(copied, ended(0, stdout, ""));
    for (name, secret) in entries {
        assert_eq!(session::secrets_of("nyckel", name), [secret], "{name}");
        assert_eq!(session::nyckel_labels(name), [format!("nyckel: {name}")]);
        assert_eq!(session::secrets_of(OLD_SERVICE, name), [secret], "{name}");
    }

    let deleted = result_of(&["migrate", "--delete-old"]);

    let stdout = "it-mig-1: already in nyckel, old entry deleted\n\
                  it-mig-2: already in nyckel, old entry deleted\n";
    assert_eq!(deleted, ended(0, stdout, ""));
    for (name, secret) in entries {
        assert_eq!(session::secrets_of("nyckel", name), [secret], "{name}");
        assert!(session::secrets_of(OLD_SERVICE, name).is_empty(), "{name}");
        session::delete_items("nyckel", name);
    }
    let foreign = session::secrets_of("other", "it-mig-1");
    assert_eq!(foreign, [b"foreign-pw"]);
    session::delete_foreign_item("it-mig-1");
}

// SC-277
#[test]
#[ignore = "needs a Secret Service session; CI only (NYCKEL_NATIVE_TESTS=1)"]
fn delete_old_keeps_several_items_of_one_name_in_the_real_store() {
    session::require_native_guard();
    session::add_item(OLD_SERVICE, "it-twin", b"one");
    session::add_item(OLD_SERVICE, "it-twin", b"two");

    let result = result_of(&["migrate", "--delete-old"]);

    let stderr = "nyckel: entry 'it-twin': more than one old item has this name; \
                  old entries kept\n";
    assert_eq!(result, ended(1, "it-twin: copied\n", stderr));
    let kept = session::secrets_of(OLD_SERVICE, "it-twin");
    assert_eq!(kept, [b"one", b"two"]);
    // The check of the backend itself, without the listing that `migrate` makes first.
    let old = backend::open_old();
    let deletion = old.delete_single(&entry("it-twin"));
    assert_eq!(deletion, Ok(Deletion::SeveralItems));
    assert_eq!(session::secrets_of(OLD_SERVICE, "it-twin"), kept);
    session::delete_items(OLD_SERVICE, "it-twin");
    session::delete_items("nyckel", "it-twin");
}

#[test]
#[ignore = "needs a Secret Service session; CI only (NYCKEL_NATIVE_TESTS=1)"]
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
#[ignore = "needs NYCKEL_NATIVE_TESTS=1; CI only"]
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
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "unreachable_session_bus_is_unavailable",
            "--ignored",
        ])
        .env(NO_BUS_CHILD_VAR, "1")
        .env("DBUS_SESSION_BUS_ADDRESS", NO_BUS_ADDRESS)
        .output()
        .unwrap();
    // The count too: a filter that matches no test also exits with success.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "child with unreachable bus failed: {}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}
