use std::ffi::OsStr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use super::*;

fn entry(name: &str) -> EntryName {
    EntryName::parse(OsStr::new(name)).unwrap()
}

fn backend_with(dir: &tempfile::TempDir, content: &[u8]) -> FakeBackend {
    let path = dir.path().join("state");
    fs::write(&path, content).unwrap();
    FakeBackend::new(path, Service::Current)
}

fn count_of(backend: &FakeBackend, op: &str, entry: &str) -> u64 {
    let raw = fs::read_to_string(&backend.state_file).unwrap();
    let wanted = format!("!count\t{op}\t{entry}\t");
    raw.lines()
        .find_map(|l| l.strip_prefix(&wanted))
        .map_or(0, |n| n.parse().unwrap())
}

fn write_request<'a>(name: &'a EntryName, secret: &'a Secret, mode: WriteMode) -> WriteRequest<'a> {
    WriteRequest {
        entry: name,
        secret: secret.as_bytes(),
        mode,
        label: "nyckel: x",
    }
}

#[test]
fn missing_state_file_is_preloaded_with_router_canary() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeBackend::new(dir.path().join("absent"), Service::Current);

    assert_eq!(
        backend.read(&entry("router")).unwrap().as_bytes(),
        b"canary-7f3a9c"
    );
}

#[test]
fn exists_distinguishes_present_and_absent_entries() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend_with(&dir, b"a\tone\nb\ttwo\n");

    assert_eq!(backend.exists(&entry("b")), Ok(true));
    assert_eq!(backend.exists(&entry("c")), Ok(false));
}

#[test]
fn read_of_missing_entry_is_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend_with(&dir, b"a\tone\n");

    assert_eq!(
        backend.read(&entry("b")).err(),
        Some(BackendError::NotFound)
    );
}

#[test]
fn read_keeps_tabs_inside_the_secret_and_does_not_match_name_prefixes() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend_with(&dir, b"ab\twrong\na\tx\ty\n");

    assert_eq!(backend.read(&entry("a")).unwrap().as_bytes(), b"x\ty");
}

#[test]
fn unreadable_state_file_is_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    fs::create_dir(&state).unwrap();

    let result = FakeBackend::new(state, Service::Current).exists(&entry("a"));

    assert!(matches!(result, Err(BackendError::Unavailable(_))));
}

#[test]
fn write_create_only_rejects_existing_entry_and_keeps_its_secret() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend_with(&dir, b"a\told\n");
    let name = entry("a");
    let new = Secret::new(b"new".to_vec());

    let result = backend.write(&write_request(&name, &new, WriteMode::CreateOnly));

    assert_eq!(result, Err(BackendError::Exists));
    assert_eq!(backend.read(&name).unwrap().as_bytes(), b"old");
}

#[test]
fn write_replace_overwrites_and_stores_the_label() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend_with(&dir, b"a\told\n");
    let name = entry("a");
    let new = Secret::new(b"new".to_vec());

    backend
        .write(&write_request(&name, &new, WriteMode::Replace))
        .unwrap();

    assert_eq!(backend.read(&name).unwrap().as_bytes(), b"new");
    let raw = fs::read_to_string(&backend.state_file).unwrap();
    assert!(raw.contains("!label\ta\tnyckel: x\n"), "{raw}");
}

#[test]
fn delete_removes_the_entry_and_reports_missing_ones() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend_with(&dir, b"a\tone\n");

    assert_eq!(backend.delete(&entry("a")), Ok(()));
    assert_eq!(backend.delete(&entry("a")), Err(BackendError::NotFound));
    assert_eq!(backend.exists(&entry("a")), Ok(false));
}

#[test]
fn list_returns_only_nyckel_entries_not_foreign_items() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend_with(
        &dir,
        b"a\tone\n!foreign\tother\tit-test-1\tsecret\nb\ttwo\n",
    );

    assert_eq!(backend.list(), Ok(vec!["a".to_owned(), "b".to_owned()]));
    assert!(
        fs::read_to_string(&backend.state_file)
            .unwrap()
            .contains("!foreign\tother\tit-test-1\tsecret\n")
    );
}

#[test]
fn each_service_sees_and_counts_its_own_entries_only() {
    let dir = tempfile::tempdir().unwrap();
    let current = backend_with(&dir, b"a\tnew\n!old\ta\told\n!old\tb\ttwo\ttabs\n");
    let old = FakeBackend::new(current.state_file.clone(), Service::Old);

    assert_eq!(current.list(), Ok(vec!["a".to_owned()]));
    assert_eq!(old.list(), Ok(vec!["a".to_owned(), "b".to_owned()]));
    assert_eq!(current.read(&entry("a")).unwrap().as_bytes(), b"new");
    assert_eq!(old.read(&entry("a")).unwrap().as_bytes(), b"old");
    assert_eq!(old.read(&entry("b")).unwrap().as_bytes(), b"two\ttabs");
    assert_eq!(current.exists(&entry("b")), Ok(false));
    assert_eq!(count_of(&current, "read", "a"), 1);
    assert_eq!(count_of(&current, "old-read", "a"), 1);
    assert_eq!(count_of(&current, "exists", "b"), 1);
    assert_eq!(count_of(&current, "old-exists", "b"), 0);
}

#[test]
fn a_fault_hits_only_the_named_operation_entry_and_service() {
    let dir = tempfile::tempdir().unwrap();
    let state = b"!fault\told-read\ta\tdenied\na\tnew\n!old\ta\told\n!old\tb\ttwo\n";
    let current = backend_with(&dir, state);
    let old = FakeBackend::new(current.state_file.clone(), Service::Old);

    for _ in 0..2 {
        let denied = old.read(&entry("a")).err();
        assert_eq!(denied, Some(BackendError::AccessDenied));
    }
    assert_eq!(old.exists(&entry("a")), Ok(true));
    assert_eq!(old.read(&entry("b")).unwrap().as_bytes(), b"two");
    assert_eq!(current.read(&entry("a")).unwrap().as_bytes(), b"new");
}

#[test]
fn the_store_changes_its_mode_after_the_given_number_of_operations() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend_with(&dir, b"!after\t2\tlocked\na\tone\n");

    assert_eq!(backend.exists(&entry("a")), Ok(true));
    assert_eq!(backend.exists(&entry("a")), Ok(true));
    assert_eq!(backend.exists(&entry("a")), Err(BackendError::Locked));
    assert_eq!(backend.list(), Err(BackendError::Locked));
}

#[test]
fn operations_are_counted_per_entry_even_when_they_fail() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend_with(&dir, b"a\tone\n");

    let _ = backend.read(&entry("a"));
    let _ = backend.read(&entry("a"));
    let _ = backend.read(&entry("missing"));
    let _ = backend.exists(&entry("a"));
    let _ = backend.list();

    assert_eq!(count_of(&backend, "read", "a"), 2);
    assert_eq!(count_of(&backend, "read", "missing"), 1);
    assert_eq!(count_of(&backend, "exists", "a"), 1);
    assert_eq!(count_of(&backend, "list", "*"), 1);
    assert_eq!(count_of(&backend, "write", "a"), 0);
}

#[test]
fn locked_store_that_unlocks_counts_one_unlock_then_stays_unlocked() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend_with(&dir, b"!mode\tlocked-unlock-succeeds\na\tone\n");

    assert_eq!(backend.read(&entry("a")).unwrap().as_bytes(), b"one");
    assert_eq!(backend.read(&entry("a")).unwrap().as_bytes(), b"one");

    assert_eq!(count_of(&backend, "unlock", "a"), 1);
}

#[test]
fn locked_store_with_cancelled_unlock_denies_every_operation() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend_with(&dir, b"!mode\tlocked-unlock-cancelled\na\tone\n");

    assert_eq!(
        backend.read(&entry("a")).err(),
        Some(BackendError::AccessDenied)
    );
    assert_eq!(backend.exists(&entry("a")), Err(BackendError::AccessDenied));
    assert_eq!(count_of(&backend, "unlock", "a"), 2);
}

#[test]
fn unavailable_store_fails_every_operation_with_a_cause() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend_with(&dir, b"!mode\tunavailable\na\tone\n");

    let error = backend.list().unwrap_err();

    assert_eq!(
        error,
        BackendError::Unavailable("fake backend: unavailable".into())
    );
}

#[test]
fn read_blocks_until_the_go_file_exists() {
    let dir = tempfile::tempdir().unwrap();
    let backend = backend_with(&dir, b"!block-read\na\tone\n");
    let go = sibling(&backend.state_file, ".go");
    let released = AtomicBool::new(false);

    let (secret, was_released) = thread::scope(|scope| {
        let reader = scope.spawn(|| {
            let secret = backend.read(&entry("a")).unwrap();
            // Read before the flag is set would mean it did not wait for the go file.
            (secret, released.load(Ordering::SeqCst))
        });
        // The counter is bumped before the read starts to wait.
        let started = poll_until(Duration::from_secs(10), || {
            count_of(&backend, "read", "a") == 1
        });
        assert!(started, "read never started");
        released.store(true, Ordering::SeqCst);
        fs::write(go, b"").unwrap();
        reader.join().unwrap()
    });

    assert_eq!(secret.as_bytes(), b"one");
    assert!(was_released, "read returned before the go file existed");
}

/// Calls `condition` every 10 ms until it holds; false after `timeout`.
fn poll_until(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    while !condition() && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    condition()
}

#[test]
fn counters_stay_exact_across_concurrent_processes_sharing_one_state_file() {
    // The test binary re-runs itself as the worker, so the processes are real.
    const WORKERS: u64 = 4;
    const READS: u64 = 25;
    if let Some(state) = std::env::var_os("FAKE_BACKEND_WORKER_STATE") {
        let backend = FakeBackend::new(state.into(), Service::Current);
        (0..READS).for_each(|_| drop(backend.read(&entry("a"))));
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let backend = backend_with(&dir, b"a\tone\n");
    let exe = std::env::current_exe().unwrap();
    let children: Vec<_> = (0..WORKERS)
        .map(|_| {
            Command::new(&exe)
                .args(["--exact", "backend::fake::tests::counters_stay_exact_across_concurrent_processes_sharing_one_state_file"])
                .env("FAKE_BACKEND_WORKER_STATE", &backend.state_file)
                .stdout(Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();
    for mut child in children {
        assert!(child.wait().unwrap().success());
    }

    assert_eq!(count_of(&backend, "read", "a"), WORKERS * READS);
}
