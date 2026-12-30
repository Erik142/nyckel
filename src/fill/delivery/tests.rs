use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::process_guard::{ProtectedLine, SIGINT_STATUS, SignalGuard};
use crate::test_support::{ZEROED, report_zeroing};

#[allow(
    dead_code,
    clippy::duplicate_mod,
    reason = "only `write_script` is used here; other tests include the file too"
)]
#[path = "../../../tests/common/executable.rs"]
mod executable;

#[test]
fn the_reader_command_escapes_for_the_shell_and_for_tmux() {
    let command = reader_command(Path::new("/a b/c'd/#{x}/%H/$HOME/##[y]"));

    assert_eq!(
        command,
        r"exec /bin/cat '/a b/c'\''d/##''{x}/%%H/$HOME/##''##''[y]'"
    );
}

#[test]
fn the_fifo_and_its_directory_are_private_and_removed_on_drop() {
    let fifo = Fifo::create().unwrap();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;

    assert_eq!(mode(&fifo.dir), 0o700);
    assert_eq!(mode(&fifo.path()), 0o600);

    let dir = fifo.dir.clone();
    drop(fifo);
    assert!(!dir.exists());
}

// FR-289
#[test]
fn a_reader_that_waits_for_a_writer_ends_when_the_fifo_is_removed() {
    let fifo = Fifo::create().unwrap();
    let mut command = std::process::Command::new("/bin/cat");
    let mut reader = command.arg(fifo.path()).spawn().unwrap();
    // Time to start and to wait in its open. If that is too short, the test proves less, but
    // does not fail.
    std::thread::sleep(Duration::from_millis(300));

    drop(fifo);

    let limit = Instant::now() + Duration::from_secs(10);
    while reader.try_wait().unwrap().is_none() && Instant::now() < limit {
        pause();
    }
    let ended = reader.try_wait().unwrap().is_some();
    reader.kill().unwrap();
    reader.wait().unwrap();
    assert!(ended, "the reader still waits");
}

// NFR-28
#[test]
fn a_reader_is_not_used_after_the_deadline() {
    let fifo = Fifo::create().unwrap();
    let _reader = fifo.open(OpenOptions::new().read(true)).unwrap();

    let result = fifo.open_writer(Instant::now());

    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
}

#[test]
fn a_fifo_without_a_reader_is_given_up_at_the_deadline() {
    let fifo = Fifo::create().unwrap();

    let result = fifo.open_writer(Instant::now());

    assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ENXIO));
}

// E-105
#[test]
fn a_failed_write_is_reported_as_incomplete() {
    let (reader, writer) = io::pipe().unwrap();
    drop(reader);
    let tmux = Tmux::with_program("/nonexistent/tmux".into());
    let pane = PaneId::parse(OsStr::new("%1")).unwrap();

    let result = write_and_wait(&tmux, &pane, File::from(OwnedFd::from(writer)), b"x");

    let reason = "cannot write to the pane: Broken pipe (os error 32)";
    assert_eq!(result, Err(incomplete(reason)));
}

/// Runs `step` while a SIGTERM waits in this thread, and takes the signal away again.
fn with_a_waiting_signal<T>(step: impl FnOnce() -> T) -> T {
    // One at a time: on macOS the `sigwait` of one thread can take the signal of another, which
    // then ends the test process.
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    let deferred = defer_signals();
    // SAFETY: SIGTERM is blocked in this thread, so `raise` only makes it wait and `sigwait`
    // takes it; the pointers are valid for the calls.
    unsafe {
        libc::raise(libc::SIGTERM);
        let result = step();
        let (mut set, mut taken): (libc::sigset_t, _) = (std::mem::zeroed(), 0);
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        assert_eq!(libc::sigwait(&set, &mut taken), 0);
        drop(deferred);
        result
    }
}

// E-107: the reader can come at the same moment as the signal.
#[test]
fn nothing_is_written_once_a_signal_waits() {
    let (mut reader, writer) = io::pipe().unwrap();
    let writer = File::from(OwnedFd::from(writer));
    let deadline = Instant::now() + STEP_LIMIT;

    let result = with_a_waiting_signal(|| write_all(writer, b"secret", deadline));

    let mut written = Vec::new();
    io::Read::read_to_end(&mut reader, &mut written).unwrap();
    assert_eq!(written, b"");
    assert_eq!(result.unwrap_err().to_string(), "ended by a signal");
}

#[test]
fn a_waiting_signal_ends_the_wait_for_a_reader() {
    let fifo = Fifo::create().unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);

    let result = with_a_waiting_signal(|| fifo.open_writer(deadline));

    assert_eq!(result.unwrap_err().to_string(), "ended by a signal");
}

/// Set for the child process of the test below: the directory with its `tmux`.
const CHILD_VAR: &str = "NYCKEL_TEST_FILL_SIGNAL_CHILD";
/// Runs a reader of the FIFO, which notes what it gets, and says for ever that the pane has a
/// pipe.
const TMUX: &str = r#"case "$2:$8" in
    if-shell:*"pipe-pane -I"*)
        fifo=${8#*"exec /bin/cat '"}
        /bin/cat "${fifo%??}" > "${0%/*}/got" 2>&1 &
        ;;
    display-message:*) echo '%1 1';;
esac"#;

/// Types until a SIGTERM ends the process. Another thread gets the signal, as one of the
/// D-Bus client could.
fn type_until_sigterm(tmux: PathBuf) {
    // SAFETY: SIG_DFL is valid; an inherited "ignore" would keep the handler away.
    unsafe { libc::signal(libc::SIGTERM, libc::SIG_DFL) };
    let _guard = SignalGuard::install(SIGINT_STATUS).unwrap();
    let mut line = ProtectedLine::new().unwrap();
    line.spare()[..6].copy_from_slice(b"secret");
    line.advance(6);
    report_zeroing(line.as_bytes());
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(500));
        // SAFETY: raising a signal that the guard handles.
        unsafe { libc::raise(libc::SIGTERM) };
    });
    let pane = PaneId::parse(OsStr::new("%1")).unwrap();
    let start_by = Instant::now() + START_LIMIT;
    let result = type_into(&Tmux::with_program(tmux), &pane, line.as_bytes(), start_by);
    unreachable!("the typing went on after SIGTERM: {result:?}");
}

// SC-314: FR-288. The test binary runs itself, as for SC-275.
#[test]
fn a_signal_while_typing_zeroes_the_secret() {
    if let Some(dir) = std::env::var_os(CHILD_VAR) {
        type_until_sigterm(PathBuf::from(dir).join("tmux"));
    }
    let (programs, temporary) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    executable::write_script(programs.path().join("tmux"), TMUX);
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture"])
        .arg("fill::delivery::tests::a_signal_while_typing_zeroes_the_secret")
        .env(CHILD_VAR, programs.path())
        .env_remove("XDG_RUNTIME_DIR")
        .env("TMPDIR", temporary.path())
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(143), "{stdout}");
    assert!(stdout.contains(ZEROED), "{stdout}");
    let got = fs::read(programs.path().join("got")).unwrap_or_default();
    assert_eq!(got, b"secret", "the signal came before the typing");
    let left = fs::read_dir(temporary.path()).unwrap().count();
    assert_eq!(left, 0, "a FIFO is left");
}
