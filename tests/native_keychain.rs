//! Native macOS Keychain backend tests (SC-64, SC-86 at backend level, SC-267; FR-38..42).
//!
//! Every test is `#[ignore]` and runs only on a CI macOS runner:
//! `NYCKEL_NATIVE_TESTS=1 cargo test --features test-backend --test native_keychain -- --ignored`
//! Each test enters a `KeychainGuard`, which makes a temporary keychain the default one and
//! restores the previous default and search list afterwards. Never run these on a machine
//! whose keychain setup matters. The guard's own tests (fake `security`) run without `--ignored`.
//!
//! The package is a binary crate, so the backend is compiled into this test through `#[path]`
//! and used through its public entry `backend::open()`, exactly as `main` does.
//! The CLI assertions of SC-64 and SC-86 run the built `nyckel` against the same keychain.
//! SC-267 runs the entry code of `migrate` in this process instead: macOS shows a dialog when a
//! program reads an item that another program stored, and nobody answers it on a CI runner.
#![cfg(target_os = "macos")]

#[allow(
    dead_code,
    reason = "only part of the modules is used by this test crate"
)]
#[path = "../src/secret.rs"]
mod secret;

#[allow(
    dead_code,
    reason = "the backend module is shared whole with the binary"
)]
#[path = "../src/backend/mod.rs"]
mod backend;
#[allow(
    dead_code,
    reason = "only part of the modules is used by this test crate"
)]
#[path = "../src/display.rs"]
mod display;
#[allow(
    dead_code,
    reason = "only part of the modules is used by this test crate"
)]
#[path = "../src/error.rs"]
mod error;
#[path = "../src/migrate/entries.rs"]
mod migrate_entries;
/// Stands in for the module of `add` and `set`, of which `migrate_entries` uses the label only.
mod mgmt {
    pub fn label(entry: &crate::backend::EntryName) -> String {
        format!("nyckel: {entry}")
    }
}
#[allow(
    dead_code,
    reason = "only part of the shared helpers is used by this test crate"
)]
#[path = "common/executable.rs"]
mod executable;
#[path = "common/keychain_guard.rs"]
mod keychain_guard;
#[allow(dead_code, reason = "the backend module is shared whole")]
#[path = "common/process_guard_standin.rs"]
mod process_guard;

#[allow(
    dead_code,
    reason = "only part of the shared runner is used by this test crate"
)]
#[path = "common/runner.rs"]
mod runner;

use std::cell::RefCell;
use std::sync::{Mutex, PoisonError};

use backend::{Backend, BackendError, EntryName, WriteMode, WriteRequest};
use keychain_guard::KeychainGuard;
use migrate_entries::Entries;
use secret::Secret;
use security_framework::os::macos::keychain::SecKeychain;

/// The service of the entries that `migrate` copies.
const OLD_SERVICE: &str = "ssh-pass";

/// A guarded native backend: the default keychain is the temporary one while this lives.
struct Fixture {
    guard: KeychainGuard,
    backend: Box<dyn Backend>,
}

impl Fixture {
    fn new() -> Self {
        assert!(
            std::env::var_os("NYCKEL_TEST_BACKEND").is_none(),
            "NYCKEL_TEST_BACKEND would select the fake backend"
        );
        let guard = KeychainGuard::enter().expect("enter keychain guard (NYCKEL_NATIVE_TESTS=1)");
        // A panic here drops `guard`, which restores the previous default and search list.
        assert_in_process_default_is(guard.keychain_path());
        Self {
            guard,
            backend: backend::open(),
        }
    }

    fn keychain(&self) -> &str {
        self.guard.keychain_path().to_str().unwrap()
    }

    /// Output of `security find-generic-password` (attributes only) for service/account.
    fn find(&self, service: &str, account: &str) -> Result<String, keychain_guard::GuardError> {
        let keychain = self.keychain().to_owned();
        self.guard.security(&[
            "find-generic-password",
            "-s",
            service,
            "-a",
            account,
            &keychain,
        ])
    }

    fn add_foreign(&self, service: &str, account: &str) {
        let keychain = self.keychain().to_owned();
        self.guard
            .security(&[
                "add-generic-password",
                "-s",
                service,
                "-a",
                account,
                "-w",
                "foreign-pw",
                &keychain,
            ])
            .expect("add foreign item");
    }

    fn write(&self, name: &str, secret: &str, mode: WriteMode) -> Result<(), BackendError> {
        let entry = entry(name);
        let secret = Secret::new(secret.as_bytes().to_vec());
        let label = format!("nyckel: {name}");
        self.backend.write(&WriteRequest {
            entry: &entry,
            secret: secret.as_bytes(),
            mode,
            label: &label,
        })
    }

    fn read(&self, name: &str) -> Result<Vec<u8>, BackendError> {
        self.backend
            .read(&entry(name))
            .map(|s| s.as_bytes().to_vec())
    }
}

// Declared here because `security-framework` does not wrap `SecKeychainGetPath`.
unsafe extern "C" {
    fn SecKeychainGetPath(
        keychain: *mut std::ffi::c_void,
        io_path_length: *mut u32,
        path_name: *mut std::ffi::c_char,
    ) -> i32;
}

/// Fails unless the default keychain as this process resolves it (not as `security` reports
/// it) is `expected`. Catches a default that was cached before the guard switched it.
fn assert_in_process_default_is(expected: &std::path::Path) {
    use core_foundation::base::TCFType;
    let keychain = SecKeychain::default().expect("resolve default keychain");
    let mut buf = vec![0u8; 4096];
    let mut len = u32::try_from(buf.len()).unwrap();
    // SAFETY: `keychain` is a valid SecKeychainRef for the call; `buf` is writable for `len`
    // bytes and the callee sets `len` to the number of bytes it wrote.
    let code = unsafe {
        SecKeychainGetPath(
            keychain.as_concrete_TypeRef().cast(),
            &raw mut len,
            buf.as_mut_ptr().cast(),
        )
    };
    assert_eq!(code, 0, "SecKeychainGetPath failed");
    buf.truncate(len as usize);
    let actual = std::path::PathBuf::from(String::from_utf8(buf).expect("utf-8 keychain path"));
    let resolve = |p: &std::path::Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.into());
    assert_eq!(
        resolve(&actual),
        resolve(expected),
        "in-process default keychain is not the temporary one"
    );
}

fn entry(name: &str) -> EntryName {
    EntryName::parse(std::ffi::OsStr::new(name)).expect("valid entry name")
}

/// The Security framework caches the default keychain for the life of a process, so a second test
/// in the same process would still use the keychain of the first one. Runs the test `name` in a
/// new process and returns true; returns false in that new process, where the test body runs.
fn rerun_in_own_process(name: &str) -> bool {
    const CHILD_VAR: &str = "NYCKEL_TEST_KEYCHAIN_CHILD";
    // The tests change the default keychain of the user, so only one may run at a time.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    if std::env::var_os(CHILD_VAR).is_some() {
        return false;
    }
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--ignored", "--nocapture"])
        .env(CHILD_VAR, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{name} failed in its own process: {}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    true
}

/// Runs the built `nyckel` against the real keychain: the fake backend and the askpass
/// variable are removed from its environment. The temporary keychain is the default one for
/// the child too, because the guard switched it for the user session.
fn nyckel(args: &[&str], stdin: &[u8]) -> std::process::Output {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_nyckel"));
    cmd.args(args)
        .env_remove("NYCKEL_TEST_BACKEND")
        .env_remove("NYCKEL_ENTRY");
    runner::run_with_stdin(&mut cmd, stdin)
}

#[test]
#[ignore = "native: needs a macOS CI runner and NYCKEL_NATIVE_TESTS=1"]
fn create_read_replace_delete_round_trip() {
    if rerun_in_own_process("create_read_replace_delete_round_trip") {
        return;
    }
    let fx = Fixture::new();

    fx.write("it-test-1", "first", WriteMode::CreateOnly)
        .unwrap();
    assert_eq!(fx.read("it-test-1").unwrap(), b"first");
    fx.write("it-test-1", "second", WriteMode::Replace).unwrap();
    assert_eq!(fx.read("it-test-1").unwrap(), b"second");
    assert_eq!(fx.backend.exists(&entry("it-test-1")), Ok(true));
    fx.backend.delete(&entry("it-test-1")).unwrap();

    assert_eq!(fx.backend.exists(&entry("it-test-1")), Ok(false));
    assert_eq!(fx.read("it-test-1"), Err(BackendError::NotFound));
}

#[test]
#[ignore = "native: needs a macOS CI runner and NYCKEL_NATIVE_TESTS=1"]
fn stored_item_has_service_account_and_label() {
    if rerun_in_own_process("stored_item_has_service_account_and_label") {
        return;
    }
    let fx = Fixture::new();

    fx.write("it-test-1", "pw", WriteMode::CreateOnly).unwrap();

    let attributes = fx.find("nyckel", "it-test-1").unwrap();
    assert!(
        attributes.contains(r#"0x00000007 <blob>="nyckel: it-test-1""#),
        "{attributes}"
    );
    assert!(
        attributes.contains(r#""svce"<blob>="nyckel""#),
        "{attributes}"
    );
    assert!(
        attributes.contains(r#""acct"<blob>="it-test-1""#),
        "{attributes}"
    );
}

#[test]
#[ignore = "native: needs a macOS CI runner and NYCKEL_NATIVE_TESTS=1"]
fn replace_refreshes_label_and_creates_a_missing_item() {
    if rerun_in_own_process("replace_refreshes_label_and_creates_a_missing_item") {
        return;
    }
    let fx = Fixture::new();

    fx.write("fresh", "pw", WriteMode::Replace).unwrap();

    assert_eq!(fx.read("fresh").unwrap(), b"pw");
    assert!(
        fx.find("nyckel", "fresh")
            .unwrap()
            .contains("nyckel: fresh")
    );
}

#[test]
#[ignore = "native: needs a macOS CI runner and NYCKEL_NATIVE_TESTS=1"]
fn create_only_on_an_existing_entry_is_exists_and_keeps_the_secret() {
    if rerun_in_own_process("create_only_on_an_existing_entry_is_exists_and_keeps_the_secret") {
        return;
    }
    let fx = Fixture::new();
    fx.write("it-test-1", "original", WriteMode::CreateOnly)
        .unwrap();

    let result = fx.write("it-test-1", "other", WriteMode::CreateOnly);

    assert_eq!(result, Err(BackendError::Exists));
    assert_eq!(fx.read("it-test-1").unwrap(), b"original");
}

#[test]
#[ignore = "native: needs a macOS CI runner and NYCKEL_NATIVE_TESTS=1"]
fn missing_entry_is_not_found_for_read_and_delete() {
    if rerun_in_own_process("missing_entry_is_not_found_for_read_and_delete") {
        return;
    }
    let fx = Fixture::new();

    assert_eq!(fx.read("nope"), Err(BackendError::NotFound));
    assert_eq!(
        fx.backend.delete(&entry("nope")),
        Err(BackendError::NotFound)
    );
    assert_eq!(fx.backend.exists(&entry("nope")), Ok(false));
}

#[test]
#[ignore = "native: needs a macOS CI runner and NYCKEL_NATIVE_TESTS=1"]
fn list_is_empty_for_a_keychain_without_nyckel_items() {
    if rerun_in_own_process("list_is_empty_for_a_keychain_without_nyckel_items") {
        return;
    }
    let fx = Fixture::new();
    fx.add_foreign("other", "it-test-1");

    assert_eq!(fx.backend.list(), Ok(Vec::new()));
}

#[test]
#[ignore = "native: needs a macOS CI runner and NYCKEL_NATIVE_TESTS=1"]
fn foreign_items_are_never_listed_read_or_deleted() {
    if rerun_in_own_process("foreign_items_are_never_listed_read_or_deleted") {
        return;
    }
    let fx = Fixture::new();
    fx.add_foreign("other", "it-test-1");
    fx.add_foreign("other", "foreign-only");
    fx.write("it-test-1", "pw", WriteMode::CreateOnly).unwrap();

    assert_eq!(fx.backend.list(), Ok(vec!["it-test-1".to_owned()]));
    assert_eq!(fx.read("foreign-only"), Err(BackendError::NotFound));
    assert_eq!(
        fx.backend.delete(&entry("foreign-only")),
        Err(BackendError::NotFound)
    );
    fx.backend.delete(&entry("it-test-1")).unwrap();

    assert!(
        fx.find("other", "it-test-1").is_ok(),
        "foreign item was removed"
    );
    assert!(
        fx.find("other", "foreign-only").is_ok(),
        "foreign item was removed"
    );
    assert!(
        fx.find("nyckel", "it-test-1").is_err(),
        "nyckel item remained"
    );
}

#[test]
#[ignore = "native: needs a macOS CI runner and NYCKEL_NATIVE_TESTS=1"]
fn entries_that_differ_only_in_case_are_distinct() {
    if rerun_in_own_process("entries_that_differ_only_in_case_are_distinct") {
        return;
    }
    let fx = Fixture::new();
    fx.write("Router", "upper", WriteMode::CreateOnly).unwrap();
    fx.write("router", "lower", WriteMode::CreateOnly).unwrap();

    assert_eq!(fx.read("Router").unwrap(), b"upper");
    assert_eq!(fx.read("router").unwrap(), b"lower");
    assert_eq!(
        fx.backend.list(),
        Ok(vec!["Router".to_owned(), "router".to_owned()])
    );
}

#[test]
#[ignore = "native: needs a macOS CI runner and NYCKEL_NATIVE_TESTS=1"]
fn locked_keychain_without_interaction_is_locked_for_every_operation() {
    if rerun_in_own_process("locked_keychain_without_interaction_is_locked_for_every_operation") {
        return;
    }
    let fx = Fixture::new();
    fx.write("it-test-2", "pw", WriteMode::CreateOnly).unwrap();
    fx.guard.lock().unwrap();
    // Keeps the system from showing its unlock dialog, as in a session without a GUI.
    let _no_dialog = SecKeychain::disable_user_interaction().unwrap();

    assert_eq!(fx.backend.list(), Err(BackendError::Locked));
    assert_eq!(fx.read("it-test-2"), Err(BackendError::Locked));
    assert_eq!(
        fx.backend.exists(&entry("it-test-2")),
        Err(BackendError::Locked)
    );
    assert_eq!(
        fx.write("x", "pw", WriteMode::CreateOnly),
        Err(BackendError::Locked)
    );
    assert_eq!(
        fx.backend.delete(&entry("it-test-2")),
        Err(BackendError::Locked)
    );
}

/// SC-64 through the CLI: set, ls, rm against the temporary keychain, foreign item untouched.
#[test]
#[ignore = "native: needs a macOS CI runner and NYCKEL_NATIVE_TESTS=1"]
fn cli_set_ls_rm_round_trip_leaves_foreign_item_alone() {
    if rerun_in_own_process("cli_set_ls_rm_round_trip_leaves_foreign_item_alone") {
        return;
    }
    let fx = Fixture::new();
    fx.add_foreign("other", "it-test-1");

    let set = nyckel(&["set", "it-test-1"], b"pw\n");

    assert_eq!(set.status.code(), Some(0), "{:?}", set.stderr);
    let attributes = fx.find("nyckel", "it-test-1").unwrap();
    assert!(
        attributes.contains(r#"0x00000007 <blob>="nyckel: it-test-1""#),
        "{attributes}"
    );
    let ls = nyckel(&["ls"], b"");
    assert_eq!(ls.status.code(), Some(0), "{:?}", ls.stderr);
    let listing = String::from_utf8(ls.stdout).unwrap();
    assert_eq!(listing.lines().filter(|l| *l == "it-test-1").count(), 1);
    let rm = nyckel(&["rm", "it-test-1"], b"");
    assert_eq!(rm.status.code(), Some(0), "{:?}", rm.stderr);
    assert!(fx.find("nyckel", "it-test-1").is_err(), "item remained");
    assert!(
        fx.find("other", "it-test-1").is_ok(),
        "foreign item removed"
    );
}

/// SC-86 through the CLI: a locked keychain and no GUI session give exit 4. In a GUI session macOS
/// shows its unlock dialog instead; native.yml starts the tests in a session without one.
#[test]
#[ignore = "native: needs a macOS CI runner and NYCKEL_NATIVE_TESTS=1"]
fn cli_ls_on_a_locked_keychain_exits_4() {
    if rerun_in_own_process("cli_ls_on_a_locked_keychain_exits_4") {
        return;
    }
    let fx = Fixture::new();
    fx.write("it-test-2", "pw", WriteMode::CreateOnly).unwrap();
    fx.guard.lock().unwrap();

    let ls = nyckel(&["ls"], b"");

    assert_eq!(ls.status.code(), Some(4), "{:?}", ls.stderr);
    assert!(ls.stderr.starts_with(b"nyckel: "), "{:?}", ls.stderr);
}

/// Migrates every old entry of the default keychain; returns whether all succeeded, and stdout.
fn migrate(old: &dyn Backend, delete_old: bool) -> (bool, String) {
    let stdout = RefCell::new(String::new());
    let entries = Entries {
        current: &*backend::open(),
        old,
        delete_old,
    };
    let complete = entries.migrate_all(&|line| {
        stdout.borrow_mut().push_str(line);
        Ok(())
    });
    (complete.expect("the keychain works"), stdout.into_inner())
}

fn store_old(old: &dyn Backend, name: &str, secret: &[u8]) {
    old.write(&WriteRequest {
        entry: &entry(name),
        secret,
        mode: WriteMode::CreateOnly,
        label: &format!("{OLD_SERVICE}: {name}"),
    })
    .expect("store an old item");
}

/// SC-267: the bytes, service, account and label of the copies, then the deletion.
#[test]
#[ignore = "native: needs a macOS CI runner and NYCKEL_NATIVE_TESTS=1"]
fn migrate_copies_and_deletes_in_the_real_store() {
    if rerun_in_own_process("migrate_copies_and_deletes_in_the_real_store") {
        return;
    }
    // NUL, CR, LF and a byte that is not UTF-8.
    let entries: [(&str, &[u8]); 2] = [
        ("it-mig-1", b"\x61\x00\x0D\x0A\xFF\x62"),
        ("it-mig-2", b"pw"),
    ];
    let fx = Fixture::new();
    let old = backend::open_old();
    for (name, secret) in entries {
        store_old(&*old, name, secret);
        fx.find(OLD_SERVICE, name).expect("it has the old service");
    }
    fx.add_foreign("other", "it-mig-1");
    let foreign = fx.find("other", "it-mig-1").unwrap();

    let copied = migrate(&*old, false);

    let stdout = "it-mig-1: copied\nit-mig-2: copied\n";
    assert_eq!(copied, (true, stdout.to_owned()));
    for (name, secret) in entries {
        assert_eq!(fx.read(name).as_deref(), Ok(secret), "{name}");
        let attributes = fx.find("nyckel", name).unwrap();
        let label = format!(r#"0x00000007 <blob>="nyckel: {name}""#);
        assert!(attributes.contains(&label), "{attributes}");
        let kept = old.read(&entry(name)).expect("the old item is kept");
        assert_eq!(kept.as_bytes(), secret, "{name}");
    }

    let deleted = migrate(&*old, true);

    let stdout = "it-mig-1: already in nyckel, old entry deleted\n\
                  it-mig-2: already in nyckel, old entry deleted\n";
    assert_eq!(deleted, (true, stdout.to_owned()));
    for (name, secret) in entries {
        assert_eq!(fx.read(name).as_deref(), Ok(secret), "{name}");
        assert!(fx.find(OLD_SERVICE, name).is_err(), "{name} remained");
    }
    assert_eq!(fx.find("other", "it-mig-1").unwrap(), foreign);
}
