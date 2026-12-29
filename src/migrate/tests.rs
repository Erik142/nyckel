use std::cell::RefCell;
use std::ffi::OsStr;
use std::io::Write;
use std::os::fd::{AsRawFd, IntoRawFd};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use super::entries::Problem;
use super::*;
use crate::backend::{BackendError, EntryName, WriteRequest};
use crate::secret::Secret;

const SECRET: &[u8] = b"old-secret";

/// A locked store that notes its listing; reads and writes work, for the test of one copy.
struct Stub<'a> {
    steps: &'a RefCell<Vec<&'static str>>,
    on_write: fn(&[u8]),
}

impl Backend for Stub<'_> {
    fn exists(&self, _: &EntryName) -> Result<bool, BackendError> {
        Ok(false)
    }

    fn read(&self, _: &EntryName) -> Result<Secret, BackendError> {
        Ok(Secret::new(SECRET.to_vec()))
    }

    fn write(&self, request: &WriteRequest<'_>) -> Result<(), BackendError> {
        (self.on_write)(request.secret);
        Ok(())
    }

    fn delete(&self, _: &EntryName) -> Result<(), BackendError> {
        unreachable!("migrate deleted an entry")
    }

    fn list(&self) -> Result<Vec<String>, BackendError> {
        self.steps.borrow_mut().push("list");
        Err(BackendError::Locked)
    }

    fn label(&self) -> &'static str {
        "stub"
    }
}

/// Runs the protected part with steps that note themselves and fail on request; returns the
/// result and the steps that ran.
fn steps_with(
    harden_fails: bool,
    install_fails: bool,
) -> (Result<ExitCode, Failure>, Vec<&'static str>) {
    let steps = RefCell::new(Vec::new());
    let step = |name, fails: bool| {
        steps.borrow_mut().push(name);
        if fails {
            return Err(io::Error::other("refused"));
        }
        Ok(())
    };
    let stub = Stub {
        steps: &steps,
        on_write: |_| (),
    };
    let result = Migration::new(&stub, &stub, false).run_protected(
        || step("harden", harden_fails),
        || {
            step("install", install_fails)?;
            SignalGuard::install(process_guard::SIGINT_STATUS)
        },
    );
    (result, steps.into_inner())
}

// SC-265: E-89
#[test]
fn failed_hardening_or_handler_setup_ends_migrate_before_any_store_access() {
    let (result, steps) = steps_with(false, false);
    assert_eq!(result.err(), Some(Failure::new(4, "backend locked")));
    assert_eq!(steps, ["harden", "install", "list"]);

    let (result, steps) = steps_with(true, false);
    let expected = Failure::general("cannot disable core dumps: refused");
    assert_eq!(result.err(), Some(expected));
    assert_eq!(steps, ["harden"]);

    let (result, steps) = steps_with(false, true);
    let expected = Failure::general("cannot install the signal handlers: refused");
    assert_eq!(result.err(), Some(expected));
    assert_eq!(steps, ["harden", "install"]);
}

#[test]
fn only_errors_of_the_whole_store_end_the_run() {
    let entry = |text: &str| Problem::Entry(text.to_owned());
    let rows = [
        // A refused keychain dialog (E-83).
        (BackendError::AccessDenied, entry("access denied")),
        (BackendError::NotFound, entry("entry not found")),
        (BackendError::Exists, entry("entry already exists")),
        (
            BackendError::Locked,
            Problem::Stop(Failure::new(4, "backend locked")),
        ),
        (
            BackendError::Unavailable("no bus".into()),
            Problem::Stop(Failure::new(5, "backend unavailable: no bus")),
        ),
    ];
    for (error, expected) in rows {
        assert_eq!(Problem::from(error), expected);
    }
}

const CHILD_VAR: &str = "NYCKEL_TEST_MIGRATE_SIGNAL_CHILD";
const ZEROED: &str = "the buffer is zeroed";

/// Makes the next write to stderr block, and returns the read end that unblocks it. The signal
/// handler writes its notice after it has zeroed the buffers, so it stops there.
fn block_stderr() -> io::PipeReader {
    let (reader, writer) = io::pipe().expect("pipe");
    let fd = writer.into_raw_fd();
    let chunk = [0u8; 512];
    // SAFETY: `fd` is an open pipe end that is never closed; `chunk` is valid for its length.
    unsafe {
        libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK);
        while libc::write(fd, chunk.as_ptr().cast(), chunk.len()) > 0 {}
        while libc::write(fd, chunk.as_ptr().cast(), 1) > 0 {}
        libc::fcntl(fd, libc::F_SETFL, 0);
        assert!(libc::dup2(fd, libc::STDERR_FILENO) >= 0);
    }
    reader
}

/// A store write that gets a SIGTERM while it runs. A second thread watches the buffer of the
/// secret, tells on stdout when it is zero and lets the handler go on.
fn write_interrupted_by_sigterm(secret: &[u8]) {
    assert_eq!(secret, SECRET);
    let (address, len) = (secret.as_ptr() as usize, secret.len());
    let stderr = block_stderr();
    thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        // SAFETY: the writing thread is stopped in the signal handler, so the buffer stays alive;
        // the handler changes it with volatile writes.
        let zeroed =
            || unsafe { (0..len).all(|i| (address as *const u8).add(i).read_volatile() == 0) };
        while !zeroed() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        let text = if zeroed() {
            ZEROED
        } else {
            "the secret is still there"
        };
        // Not `println!`, which the test harness may capture. The LF flushes the line before the
        // handler ends the process.
        writeln!(io::stdout(), "{text}").expect("write to stdout");
        let mut sink = [0u8; 4096];
        // SAFETY: `sink` is valid for its length and the read end is open.
        while unsafe { libc::read(stderr.as_raw_fd(), sink.as_mut_ptr().cast(), sink.len()) } > 0 {}
    });
    // SAFETY: raising a signal that the guard handles.
    unsafe { libc::raise(libc::SIGTERM) };
}

// SC-275: FR-268, BR-56. The test binary runs itself: the copy allocates, which a forked child
// must not do.
#[test]
fn a_signal_during_the_copy_zeroes_the_secret() {
    if std::env::var_os(CHILD_VAR).is_some() {
        let steps = RefCell::new(Vec::new());
        let stub = Stub {
            steps: &steps,
            on_write: write_interrupted_by_sigterm,
        };
        // SAFETY: SIG_DFL is valid; an inherited "ignore" would keep the handler away.
        unsafe { libc::signal(libc::SIGTERM, libc::SIG_DFL) };
        let _guard = SignalGuard::install(process_guard::SIGINT_STATUS).expect("install");
        let entry = EntryName::parse_native(OsStr::new("a")).expect("valid entry name");
        let result = Migration::new(&stub, &stub, false).entries.copy(&entry);
        unreachable!("the copy went on after SIGTERM: {:?}", result.err());
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "--nocapture",
            "migrate::tests::a_signal_during_the_copy_zeroes_the_secret",
        ])
        .env(CHILD_VAR, "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(143), "{stdout}");
    assert_eq!(output.status.signal(), None);
    assert!(stdout.contains(ZEROED), "{stdout}");
}
