//! The controlling terminal: writing a prompt and reading one answer line with echo off or on.
//! Echo is restored on every exit path, including a signal (FR-71, through `process_guard`).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Stdio;
use std::thread::sleep;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::process_guard::{self, EchoWatch, POLL_STEP, ProtectedLine, TerminalWatch};

/// So long after the last key the operator has stopped typing (FR-304).
const QUIET_TIME: Duration = Duration::from_millis(500);

/// Terminal echo while an answer is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Echo {
    Off,
    On,
}

#[derive(Debug)]
pub enum ReadError {
    /// End of input before a line end (Ctrl-D on an empty line, hang-up).
    EndOfInput,
    /// More bytes than ssh accepts from askpass (C-07).
    TooLong,
    Io(io::Error),
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EndOfInput => write!(f, "end of input while reading the answer"),
            Self::TooLong => write!(f, "the answer is longer than 1023 bytes"),
            Self::Io(e) => write!(f, "cannot read the answer: {e}"),
        }
    }
}

/// Echo, and line editing where asked for, switched off on a terminal; the original state returns
/// on drop.
pub struct EchoOff {
    fd: RawFd,
    original: libc::termios,
    _watch: EchoWatch,
}

impl EchoOff {
    /// `flags` are of `c_lflag`: `ECHO` or `ICANON`, which the signal handler restores.
    fn disable(fd: RawFd, flags: libc::tcflag_t) -> io::Result<Self> {
        let original = get_attributes(fd)?;
        let mut quiet = original;
        quiet.c_lflag &= !flags;
        // Registered before the change: a signal between the two steps then restores echo
        // (FR-71). Restoring an unchanged flag is harmless, so no window is left.
        let _watch = process_guard::watch_echo(fd, original.c_lflag);
        set_attributes(fd, &quiet)?;
        Ok(Self {
            fd,
            original,
            _watch,
        })
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // Nothing useful can be done when the terminal has gone away.
        let _ = set_attributes(self.fd, &self.original);
    }
}

fn get_attributes(fd: RawFd) -> io::Result<libc::termios> {
    // SAFETY: all-zero is a valid `termios`; `tcgetattr` fills it in.
    let mut termios: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `termios` is a valid out-pointer.
    if unsafe { libc::tcgetattr(fd, &mut termios) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(termios)
}

fn set_attributes(fd: RawFd, termios: &libc::termios) -> io::Result<()> {
    // SAFETY: `termios` is a valid in-pointer. TCSANOW keeps input that is already typed.
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, termios) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The two flags that decide whether a terminal shows what is typed (BR-61).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputFlags {
    /// `ICANON`: the terminal, not the program, handles the line.
    pub canonical: bool,
    pub echo: bool,
}

/// Reads the flags of the terminal at `path`, which another program uses. `O_NOCTTY` keeps it
/// from becoming the controlling terminal of nyckel, `O_NONBLOCK` the open from waiting.
pub fn input_flags(path: &Path) -> io::Result<InputFlags> {
    let terminal = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
        .open(path)?;
    let flags = get_attributes(terminal.as_raw_fd())?.c_lflag;
    Ok(InputFlags {
        canonical: flags & libc::ICANON != 0,
        echo: flags & libc::ECHO != 0,
    })
}

/// The size of a terminal in characters; a terminal without one has 0 by 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Size {
    pub columns: usize,
    pub lines: usize,
}

pub struct Tty {
    file: File,
}

impl Tty {
    /// Opens `/dev/tty` for reading and writing; fails without a controlling terminal (E-22).
    pub fn open() -> io::Result<Self> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map(Self::from_file)
    }

    pub fn from_file(file: File) -> Self {
        Self { file }
    }

    pub fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.file.write_all(bytes)
    }

    /// Switches echo off for `Echo::Off`. Do this before the prompt is shown, so nothing
    /// typed right after the prompt appears is echoed.
    pub fn quiet(&self, echo: Echo) -> io::Result<Option<EchoOff>> {
        match echo {
            Echo::On => Ok(None),
            Echo::Off => EchoOff::disable(self.file.as_raw_fd(), libc::ECHO).map(Some),
        }
    }

    /// Drops what was typed but not read yet, so that it cannot answer a question that the
    /// operator has not seen.
    pub fn discard_typed_input(&self) -> io::Result<()> {
        // SAFETY: tcflush takes no pointers; the descriptor is open.
        if unsafe { libc::tcflush(self.file.as_raw_fd(), libc::TCIFLUSH) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// `discard_typed_input` for an operator who may be in the middle of a word: when something was
    /// typed, it goes on until no key has come for `QUIET_TIME`. Nothing of it is shown. Ends early
    /// when `is_wanted` no longer holds.
    pub fn discard_typing(&self, is_wanted: &dyn Fn() -> bool) -> io::Result<()> {
        let fd = self.file.as_raw_fd();
        // In the background this stops nyckel until the operator brings it to the front, so the
        // state kept next is not that of the shell. It changes nothing and keeps what was typed.
        // SAFETY: tcflow takes no pointers; the descriptor is open.
        if unsafe { libc::tcflow(fd, libc::TCOON) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // Without line editing, a line that is not complete yet counts as typed too.
        let _off = EchoOff::disable(fd, libc::ECHO | libc::ICANON)?;
        let mut last_key = None;
        while is_wanted() && !self.is_quiet(&mut last_key)? {
            sleep(POLL_STEP);
        }
        Ok(())
    }

    /// Discards what is typed by now. True when that is nothing, and `last_key` is long ago.
    fn is_quiet(&self, last_key: &mut Option<Instant>) -> io::Result<bool> {
        if self.has_typed_input()? {
            self.discard_typed_input()?;
            *last_key = Some(Instant::now());
            return Ok(false);
        }
        Ok(last_key.is_none_or(|key| key.elapsed() >= QUIET_TIME))
    }

    /// Not `poll`, which does not support `/dev/tty` on macOS.
    fn has_typed_input(&self) -> io::Result<bool> {
        let mut count: libc::c_int = 0;
        // SAFETY: the descriptor is open and `count` is a valid out-pointer.
        if unsafe { libc::ioctl(self.file.as_raw_fd(), libc::FIONREAD, &mut count) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(count > 0)
    }

    pub fn size(&self) -> io::Result<Size> {
        // SAFETY: all-zero is a valid `winsize`; `ioctl` fills it in.
        let mut size: libc::winsize = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open and `size` is a valid out-pointer.
        if unsafe { libc::ioctl(self.file.as_raw_fd(), libc::TIOCGWINSZ, &mut size) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Size {
            columns: size.ws_col.into(),
            lines: size.ws_row.into(),
        })
    }

    /// Keeps the state of the terminal, before another program changes it, for
    /// `process_guard::restore_terminal`. The terminal has to stay open as long as the watch.
    pub fn watch(&self) -> io::Result<TerminalWatch> {
        let fd = self.file.as_raw_fd();
        Ok(process_guard::watch_terminal(fd, get_attributes(fd)?))
    }

    pub fn read_line(&mut self, line: &mut ProtectedLine) -> Result<(), ReadError> {
        read_answer(&mut self.file, line)
    }

    /// Like `read_line`, but the line may fill the whole buffer (1024 bytes, so a CR can follow
    /// 1023 secret bytes) and the caller learns whether an LF ended it. The caller applies
    /// the length limit and strips the CR of a CR LF ending.
    pub fn read_line_with_end(&mut self, line: &mut ProtectedLine) -> Result<LineEnd, ReadError> {
        read_to_lf(&mut self.file, line)
    }
}

/// For a program that shows its questions on the terminal.
impl From<Tty> for Stdio {
    fn from(tty: Tty) -> Self {
        tty.file.into()
    }
}

/// How a line ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineEnd {
    Lf,
    /// End of input after at least one byte, with no LF.
    EndOfInput,
}

/// Reads one line into `line` without its LF, at most 1023 bytes. Stops at the line end, so a
/// typed-ahead next line stays in the terminal's queue.
fn read_answer(reader: &mut impl Read, line: &mut ProtectedLine) -> Result<(), ReadError> {
    read_to_lf(reader, line)?;
    // The last byte of the capacity is reserved for the LF of the answer (`finish_with_lf`).
    if line.remaining() < 1 {
        return Err(ReadError::TooLong);
    }
    Ok(())
}

/// Reads one byte into the next free slot of `line`, or into a scratch byte (zeroed on drop)
/// when the buffer is full. Returns the read result and the byte.
fn read_byte(reader: &mut impl Read, line: &mut ProtectedLine) -> (io::Result<usize>, u8) {
    let mut overflow = Zeroizing::new([0u8; 1]);
    let target = if line.remaining() == 0 {
        &mut overflow[..]
    } else {
        &mut line.spare()[..1]
    };
    (reader.read(target), target[0])
}

/// Reads and drops the rest of the typed line up to its LF or the end of input, so the tail of
/// a refused answer is not left in the terminal's queue for the shell to run. `line` is full
/// here, so every byte goes through the zeroed scratch byte of `read_byte`. A read error ends
/// the drain: the refusal is reported either way.
fn discard_rest_of_line(reader: &mut impl Read, line: &mut ProtectedLine) {
    loop {
        match read_byte(reader, line) {
            (Ok(0), _) => return,
            (Ok(_), b'\n') => return,
            (Ok(_), _) => {}
            (Err(e), _) if e.kind() == io::ErrorKind::Interrupted => {}
            (Err(_), _) => return,
        }
    }
}

/// Reads up to the first LF, which is not stored, into the whole capacity of `line`. The line is
/// read one byte at a time straight into the protected buffer, so no copy of the answer exists
/// elsewhere; a byte that does not fit goes through a scratch byte that is zeroed again.
fn read_to_lf(reader: &mut impl Read, line: &mut ProtectedLine) -> Result<LineEnd, ReadError> {
    loop {
        let (result, byte) = read_byte(reader, line);
        match result {
            Ok(0) if line.as_bytes().is_empty() => return Err(ReadError::EndOfInput),
            Ok(0) => return Ok(LineEnd::EndOfInput),
            Ok(_) if byte == b'\n' => return Ok(LineEnd::Lf),
            Ok(_) if line.remaining() == 0 => {
                discard_rest_of_line(reader, line);
                return Err(ReadError::TooLong);
            }
            Ok(_) => line.advance(1),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(ReadError::Io(e)),
        }
    }
}

#[cfg(test)]
pub mod test_support;
#[cfg(test)]
mod tests;
