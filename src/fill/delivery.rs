//! Typing into a pane (BR-63): `pipe-pane -I` runs `/bin/cat` on a FIFO, and what is written to
//! the FIFO arrives as input of that pane. The secret is thus in no argument, tmux buffer or
//! regular file; only the path of the FIFO is in the command.

use std::ffi::{CString, OsStr, OsString};
use std::fmt::Display;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::tmux::{HAS_PIPE, PaneId, PipeState, Tmux};
use crate::error::Failure;
use crate::process_guard::{defer_signals, signal_waits};

/// How long after the start of the second check of the pane typing may start (NFR-28).
pub const START_LIMIT: Duration = Duration::from_secs(2);
/// How long to wait for the end of the typing (E-105), and for tmux to end the pipe afterwards.
const STEP_LIMIT: Duration = Duration::from_secs(2);
const POLL_STEP: Duration = Duration::from_millis(10);
/// How long a removed FIFO stays open, so that a reader that waited in its open gets through.
const WAKE_TIME: Duration = Duration::from_millis(50);

fn pause() {
    std::thread::sleep(POLL_STEP);
}

/// The failure of a step before the typing (E-104).
pub fn nothing_typed(reason: impl Display) -> Failure {
    Failure::general(format!("{reason}; nothing was typed"))
}

/// The failure of a step after the first byte may have been typed (E-105).
fn incomplete(reason: impl Display) -> Failure {
    let text = "the password may be incomplete in the pane";
    Failure::general(format!("{reason}; {text}"))
}

/// Types `bytes` into `pane` and returns when tmux has taken all of them. Types nothing when
/// that cannot start before `start_by`.
pub fn type_into(
    tmux: &Tmux,
    pane: &PaneId,
    bytes: &[u8],
    start_by: Instant,
) -> Result<(), Failure> {
    // Declared first, so dropped last: the FIFO and the pipe are gone when the handler runs
    // (FR-289). Every wait below ends early once a signal is there.
    let _deferred = defer_signals();
    let fifo = Fifo::create().map_err(|e| nothing_typed(format!("cannot make a FIFO: {e}")))?;
    let owner = fifo.name();
    let opened = tmux
        .until(start_by)
        .pipe_into(pane, &owner, &reader_command(&fifo.path()));
    let typed = match opened {
        // The pipe is that of another program, or of another `fill`: it stays.
        Ok(false) => return Err(pane.refused(HAS_PIPE)),
        opened => opened
            .map_err(|failure| nothing_typed(failure.message))
            .and_then(|_| open_writer(&fifo, start_by))
            .and_then(|writer| write_and_wait(tmux, pane, writer, bytes)),
    };
    if typed.is_err() {
        // Also after a failed opening: tmux can have opened the pipe without an answer in time.
        // The failure to report is the first one.
        let tmux = tmux.until(Instant::now() + STEP_LIMIT);
        let _ = tmux.close_pipe(pane, &owner);
    }
    typed
}

/// Opens the end of `fifo` that nyckel writes to.
fn open_writer(fifo: &Fifo, deadline: Instant) -> Result<File, Failure> {
    fifo.open_writer(deadline)
        .map_err(|e| nothing_typed(format!("the pipe to the pane did not open: {e}")))
}

/// Writes `bytes` and waits until the pipe of `pane` has ended.
fn write_and_wait(tmux: &Tmux, pane: &PaneId, writer: File, bytes: &[u8]) -> Result<(), Failure> {
    // `write_all` closes the FIFO, which ends the reader and with it the pipe of the pane.
    write_all(writer, bytes, Instant::now() + STEP_LIMIT)
        .map_err(|e| incomplete(format!("cannot write to the pane: {e}")))?;
    let deadline = Instant::now() + STEP_LIMIT;
    let tmux = tmux.until(deadline);
    loop {
        match tmux.pipe_state(pane).map_err(|f| incomplete(f.message))? {
            PipeState::Ended => return Ok(()),
            PipeState::PaneGone => return Err(incomplete("the pane has closed")),
            PipeState::Open => {}
        }
        fail_on_signal().map_err(incomplete)?;
        pause();
        // Checked here, so that no call starts without time to answer.
        if Instant::now() >= deadline {
            return Err(incomplete("the pipe to the pane did not end"));
        }
    }
}

/// The shell command that reads the FIFO. tmux expands `%` as in strftime and `#` as a format
/// before the shell sees it, so both are doubled. The `''` after a `#` changes nothing for the
/// shell, but keeps `#[` apart: tmux leaves the `#` of `##[` doubled.
fn reader_command(fifo: &Path) -> OsString {
    let mut command = b"exec /bin/cat '".to_vec();
    for &byte in fifo.as_os_str().as_bytes() {
        match byte {
            b'\'' => command.extend_from_slice(br"'\''"),
            b'#' => command.extend_from_slice(b"##''"),
            b'%' => command.extend_from_slice(b"%%"),
            _ => command.push(byte),
        }
    }
    command.push(b'\'');
    OsString::from_vec(command)
}

/// Writes `bytes` through the one opening of the FIFO and closes it.
/// Writes nothing more once a signal waits.
fn write_all(mut writer: File, mut bytes: &[u8], deadline: Instant) -> io::Result<()> {
    let retry = |e: &io::Error| {
        let temporary = [io::ErrorKind::WouldBlock, io::ErrorKind::Interrupted];
        temporary.contains(&e.kind()) && Instant::now() < deadline
    };
    while !bytes.is_empty() {
        fail_on_signal()?;
        match writer.write(bytes) {
            Err(e) if retry(&e) => pause(),
            written => bytes = &bytes[written?..],
        }
    }
    Ok(())
}

/// The error is not `Interrupted`, which `write_all` tries again. Nobody sees it: the handler ends
/// the process when `type_into` returns.
fn fail_on_signal() -> io::Result<()> {
    if signal_waits() {
        return Err(io::Error::other("ended by a signal"));
    }
    Ok(())
}

/// A FIFO of mode 0600 in its own directory of mode 0700; dropping it removes both.
struct Fifo {
    dir: PathBuf,
}

impl Fifo {
    fn create() -> io::Result<Self> {
        let dir = make_private_dir(&runtime_dir())?;
        let fifo = Self { dir };
        let path = CString::new(fifo.path().into_os_string().into_vec())?;
        // SAFETY: `path` is a valid C string for the call.
        if unsafe { libc::mkfifo(path.as_ptr(), 0o600) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fifo)
    }

    /// The name of the directory, which no other FIFO has at the same time.
    fn name(&self) -> String {
        let name = self.dir.file_name().unwrap_or_default();
        name.to_string_lossy().into_owned()
    }

    fn path(&self) -> PathBuf {
        self.dir.join("pipe")
    }

    /// Opens one end without waiting for the other one. Opening the writing end gives ENXIO
    /// while there is no reader.
    fn open(&self, end: &mut OpenOptions) -> io::Result<File> {
        end.custom_flags(libc::O_NONBLOCK).open(self.path())
    }

    /// Opens the FIFO for writing once a reader has it open; fails when none has by `deadline`,
    /// or when the deadline is over by then.
    fn open_writer(&self, deadline: Instant) -> io::Result<File> {
        let no_reader = |e: &io::Error| e.raw_os_error() == Some(libc::ENXIO);
        loop {
            fail_on_signal()?;
            let opened = self.open(OpenOptions::new().write(true));
            let in_time = Instant::now() < deadline;
            match opened {
                Err(e) if no_reader(&e) && in_time => pause(),
                Ok(_) if !in_time => return Err(io::ErrorKind::TimedOut.into()),
                opened => return opened,
            }
        }
    }
}

impl Drop for Fifo {
    fn drop(&mut self) {
        // A reader that still waits for a writer would wait for ever once the name is gone. So
        // both ends are open while the name goes: every reader gets through its open, and then
        // the end of the input. The reading end comes first, because the writing end needs one.
        let reader = self.open(OpenOptions::new().read(true));
        let writer = self.open(OpenOptions::new().write(true));
        // Nothing useful can be done when one of them is gone or cannot be removed.
        let _ = fs::remove_file(self.path());
        let _ = fs::remove_dir(&self.dir);
        // A reader that wakes only after both ends are closed again waits on: give it time.
        std::thread::sleep(WAKE_TIME);
        drop((reader, writer));
    }
}

/// `$XDG_RUNTIME_DIR`, else `$TMPDIR`, else `/tmp`. A relative value is passed over: the reader
/// runs in another working directory.
fn runtime_dir() -> PathBuf {
    ["XDG_RUNTIME_DIR", "TMPDIR"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .find(|dir| dir.is_absolute())
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

/// A new directory of mode 0700 with an unpredictable name in `parent`.
fn make_private_dir(parent: &Path) -> io::Result<PathBuf> {
    let template = parent.join("nyckel-fill-XXXXXX").into_os_string();
    let mut template = CString::new(template.into_vec())?.into_bytes_with_nul();
    // SAFETY: `template` is a writable, NUL-terminated buffer; mkdtemp changes the X in place.
    if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
        return Err(io::Error::last_os_error());
    }
    template.pop();
    Ok(PathBuf::from(OsStr::from_bytes(&template)))
}

#[cfg(test)]
mod tests;
