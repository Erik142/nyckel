use std::cell::Cell;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use tempfile::TempDir;

use super::delegation::{delegation_action, relay};
use super::*;
use crate::backend::WriteRequest;
use crate::procinfo::{self, BootId};

const CANARY: &[u8] = b"canary-7f3a9c";

/// Backend double: `read` yields what `outcome` builds and counts its calls. `at_read` runs
/// first, so a test can look at the world while the read is in progress.
struct Stub {
    outcome: Box<dyn Fn() -> Result<Secret, BackendError>>,
    reads: Cell<u32>,
    at_read: Box<dyn Fn()>,
}

impl Stub {
    fn answering(bytes: &'static [u8]) -> Self {
        Self::failing_with(move || Ok(Secret::new(bytes.to_vec())))
    }

    fn failing_with(outcome: impl Fn() -> Result<Secret, BackendError> + 'static) -> Self {
        Self {
            outcome: Box::new(outcome),
            reads: Cell::new(0),
            at_read: Box::new(|| {}),
        }
    }
}

impl Backend for Stub {
    fn exists(&self, _: &EntryName) -> Result<bool, BackendError> {
        unreachable!("askpass must not call exists")
    }
    fn read(&self, _: &EntryName) -> Result<Secret, BackendError> {
        (self.at_read)();
        self.reads.set(self.reads.get() + 1);
        (self.outcome)()
    }
    fn write(&self, _: &WriteRequest<'_>) -> Result<(), BackendError> {
        unreachable!()
    }
    fn delete(&self, _: &EntryName) -> Result<(), BackendError> {
        unreachable!()
    }
    fn list(&self) -> Result<Vec<String>, BackendError> {
        unreachable!()
    }
    fn label(&self) -> &'static str {
        "stub"
    }
}

/// Writer that counts calls, to prove the answer is delivered in one write.
#[derive(Default)]
struct Calls {
    chunks: Vec<Vec<u8>>,
}

impl Write for Calls {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.chunks.push(buf.to_vec());
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writer that always fails, like a closed pipe (EPIPE).
struct ClosedPipe;

impl Write for ClosedPipe {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::BrokenPipe.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A requester (this test process), a store in a temporary directory and the directory.
struct World {
    _tmp: TempDir,
    dir: PathBuf,
    requester: Requester,
    records: RecordStore,
}

fn world() -> World {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("records");
    let pid = libc::pid_t::try_from(std::process::id()).unwrap();
    let start = procinfo::start_time(pid).unwrap();
    World {
        records: RecordStore::at(dir.clone(), Some(BootId::new("boot-a".into()))),
        requester: Requester::without_handle(pid, start),
        dir,
        _tmp: tmp,
    }
}

impl World {
    fn run(&self, backend: &Stub, entry: &str, out: &mut impl Write) -> Result<(), ReleaseError> {
        Release {
            requester: &self.requester,
            records: &self.records,
            backend,
            lookup_failure: None,
            log: &|_| {},
        }
        .run(OsStr::new(entry), out)
    }

    fn record_count(&self) -> usize {
        fs::read_dir(&self.dir).map_or(0, Iterator::count)
    }
}

#[test]
fn release_writes_secret_and_one_lf_in_one_write() {
    let world = world();
    let mut out = Calls::default();

    world
        .run(&Stub::answering(CANARY), "router", &mut out)
        .unwrap();

    assert_eq!(out.chunks, [b"canary-7f3a9c\n".to_vec()]);
}

#[test]
fn longest_valid_secret_is_one_write_of_1024_bytes() {
    let world = world();
    let mut out = Calls::default();
    let secret = &[b'a'; 1023];

    world
        .run(&Stub::answering(secret), "router", &mut out)
        .unwrap();

    assert_eq!(out.chunks.len(), 1);
    assert_eq!(out.chunks[0].len(), 1024);
    assert!(out.chunks[0][..1023].iter().all(|b| *b == b'a'));
    assert_eq!(out.chunks[0][1023], b'\n');
}

#[test]
fn multibyte_secret_of_exactly_1023_bytes_is_released_whole_with_its_lf() {
    let world = world();
    let mut out = Calls::default();
    let secret = "\u{20ac}".repeat(341);
    assert_eq!(secret.len(), 1023);
    let stored = secret.clone().into_bytes();

    world
        .run(
            &Stub::failing_with(move || Ok(Secret::new(stored.clone()))),
            "router",
            &mut out,
        )
        .unwrap();

    assert_eq!(out.chunks, [format!("{secret}\n").into_bytes()]);
}

#[test]
fn multibyte_secret_crossing_the_1023_byte_limit_is_refused_not_cut_mid_character() {
    // 1021 bytes, then a 3-byte character that would end at byte 1024.
    let secret = format!("{}\u{20ac}", "a".repeat(1021));
    assert_eq!(secret.len(), 1024);

    let result = stage(&Secret::new(secret.into_bytes()));

    assert!(
        matches!(&result, Err(ReleaseError::Abort(r)) if r == "stored secret has an invalid length"),
        "multibyte secret of 1024 bytes"
    );
}

#[test]
fn record_exists_while_the_backend_read_runs() {
    let world = world();
    let dir = world.dir.clone();
    let mut backend = Stub::answering(CANARY);
    backend.at_read = Box::new(move || {
        let names: Vec<_> = fs::read_dir(&dir).unwrap().flatten().collect();
        assert_eq!(names.len(), 1, "exactly one record while reading");
        let content = fs::read(names[0].path()).unwrap();
        assert!(!content.windows(CANARY.len()).any(|w| w == CANARY));
    });

    world
        .run(&backend, "router", &mut Calls::default())
        .unwrap();

    assert_eq!(backend.reads.get(), 1);
}

#[test]
fn second_release_for_the_same_process_aborts_without_reading() {
    let world = world();
    let backend = Stub::answering(CANARY);
    world
        .run(&backend, "router", &mut Calls::default())
        .unwrap();
    let mut out = Calls::default();

    let second = world.run(&backend, "router", &mut out);

    assert_eq!(
        second,
        Err(abort("password requested again by the same ssh process"))
    );
    assert_eq!(backend.reads.get(), 1, "the second prompt read nothing");
    assert!(out.chunks.is_empty());
}

#[test]
fn backend_failures_abort_with_the_reason_of_their_class() {
    type Case = (fn() -> BackendError, &'static str);
    let cases: [Case; 4] = [
        (|| BackendError::NotFound, "entry not found"),
        (|| BackendError::Locked, "backend locked or access denied"),
        (
            || BackendError::AccessDenied,
            "backend locked or access denied",
        ),
        (
            || BackendError::Unavailable("no bus".into()),
            "backend unavailable: no bus",
        ),
    ];
    for (error, reason) in cases {
        let world = world();
        let mut out = Calls::default();

        let result = world.run(
            &Stub::failing_with(move || Err(error())),
            "router",
            &mut out,
        );

        assert_eq!(result, Err(abort(reason)));
        assert!(out.chunks.is_empty(), "{reason}");
    }
}

#[test]
fn invalid_entry_aborts_before_a_record_or_a_read() {
    let world = world();
    let backend = Stub::answering(CANARY);

    let result = world.run(&backend, "bad name", &mut Calls::default());

    assert_eq!(result, Err(abort("invalid entry name")));
    assert_eq!(backend.reads.get(), 0);
    assert_eq!(world.record_count(), 0);
}

#[test]
fn unusable_record_directory_aborts_without_reading() {
    let world = world();
    fs::create_dir(&world.dir).unwrap();
    fs::set_permissions(&world.dir, fs::Permissions::from_mode(0o777)).unwrap();
    let backend = Stub::answering(CANARY);

    let result = world.run(&backend, "router", &mut Calls::default());

    let Err(ReleaseError::Abort(reason)) = result else {
        panic!("expected an abort, got {result:?}");
    };
    assert!(reason.starts_with("cannot record attempt: "), "{reason}");
    assert_eq!(backend.reads.get(), 0);
}

#[test]
fn closed_stdout_fails_with_status_1_and_no_secret_in_the_message() {
    let world = world();

    let result = world.run(&Stub::answering(CANARY), "router", &mut ClosedPipe);

    let Err(ReleaseError::Failed(failure)) = result else {
        panic!("expected a delivery failure, got {result:?}");
    };
    assert_eq!(failure.code, 1);
    assert!(
        failure
            .message
            .starts_with("cannot write the answer to stdout")
    );
    assert!(!failure.message.contains("canary"));
}

#[test]
fn staged_answer_is_the_secret_and_an_lf_in_a_protected_buffer() {
    let line = stage(&Secret::new(CANARY.to_vec())).unwrap();

    assert_eq!(line.as_bytes(), b"canary-7f3a9c\n");
}

#[test]
fn secret_that_breaks_the_length_rule_is_refused_not_truncated() {
    for len in [0, 1024, 5000] {
        let result = stage(&Secret::new(vec![b'a'; len]));

        assert!(
            matches!(&result, Err(ReleaseError::Abort(r)) if r == "stored secret has an invalid length"),
            "length {len}"
        );
    }
}

#[test]
fn relayed_status_zero_is_success_and_nothing_else_is_reported_by_us() {
    assert_eq!(relay(0), Ok(()));
}

fn bound(requester: Requester) -> Decision {
    Decision::Bound(Bound {
        requester,
        lookup_failure: None,
    })
}

fn not_bound() -> Decision {
    Decision::Delegate { notice: None }
}

fn hardening_failure() -> io::Result<()> {
    Err(io::Error::other("prctl refused"))
}

// SC-100
#[test]
fn failed_hardening_on_a_bound_prompt_aborts_instead_of_exiting() {
    let world = world();
    let pid = world.requester.pid;

    let route = route(hardening_failure(), bound(world.requester));

    let Route::Abort(requester, reason) = route else {
        panic!("expected an abort, got {route:?}");
    };
    assert_eq!(requester.pid, pid);
    assert_eq!(reason, "cannot disable core dumps: prctl refused");
}

// SC-100
#[test]
fn failed_hardening_on_a_delegated_prompt_exits_1_without_asking() {
    let route = route(hardening_failure(), not_bound());

    let Route::Fail(failure) = route else {
        panic!("expected a failure, got {route:?}");
    };
    assert_eq!(failure.code, 1);
    assert_eq!(failure.message, "cannot disable core dumps: prctl refused");
}

#[test]
fn successful_hardening_keeps_the_binding_decision() {
    let world = world();

    assert!(matches!(
        route(Ok(()), bound(world.requester)),
        Route::Release(_)
    ));
    assert!(matches!(route(Ok(()), not_bound()), Route::Delegate(None)));
}

// SC-100
#[test]
fn hardening_failure_is_neither_a_release_nor_a_delegation() {
    let world = world();

    let bound = route(hardening_failure(), bound(world.requester));
    let unbound = route(hardening_failure(), not_bound());

    assert!(matches!(bound, Route::Abort(..)), "{bound:?}");
    assert!(matches!(unbound, Route::Fail(_)), "{unbound:?}");
}

#[test]
fn failed_handler_setup_aborts_without_a_record_a_read_or_an_answer() {
    // E-45, FR-88
    let world = world();
    let backend = Stub::answering(CANARY);
    let guard = Err(io::Error::other("sigaction refused"));

    let result = release_guarded(
        &guard,
        &Release {
            requester: &world.requester,
            records: &world.records,
            backend: &backend,
            lookup_failure: None,
            log: &|_| {},
        },
        OsStr::new("router"),
        &mut Calls::default(),
    );

    assert_eq!(
        result,
        Err(abort(
            "cannot install the signal handlers: sigaction refused"
        ))
    );
    assert_eq!(backend.reads.get(), 0);
    assert_eq!(world.record_count(), 0);
}

#[test]
fn delegation_is_logged_by_what_delegate_will_do() {
    let own = std::env::current_exe().unwrap();
    let usable = Some(OsStr::new("/opt/operator/askpass"));
    let cases: [(Option<&OsStr>, Hint, &str); 6] = [
        (usable, Hint::Absent, "action: delegate: original askpass"),
        (usable, Hint::Notify, "action: delegate: original askpass"),
        (None, Hint::Absent, "action: delegate: terminal"),
        (
            Some(OsStr::new("")),
            Hint::Absent,
            "action: delegate: terminal",
        ),
        (
            Some(own.as_os_str()),
            Hint::Absent,
            "action: delegate: terminal",
        ),
        (None, Hint::Notify, "action: notify: terminal"),
    ];
    for (orig, hint, wanted) in cases {
        assert_eq!(delegation_action(orig, hint), wanted, "{orig:?} {hint:?}");
    }
}
