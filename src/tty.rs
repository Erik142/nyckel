//! The controlling terminal: writing a prompt and reading one answer line with echo off or on.
//! Echo is restored on every exit path, including a signal (FR-71, through `process_guard`).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};

use zeroize::Zeroizing;

use crate::process_guard::{self, EchoWatch, ProtectedLine};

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

/// Echo switched off on a terminal; the original state returns on drop.
pub struct EchoOff {
    fd: RawFd,
    original: libc::termios,
    _watch: EchoWatch,
}

impl EchoOff {
    fn disable(fd: RawFd) -> io::Result<Self> {
        let original = get_attributes(fd)?;
        let mut quiet = original;
        quiet.c_lflag &= !libc::ECHO;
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
            Echo::Off => EchoOff::disable(self.file.as_raw_fd()).map(Some),
        }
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
mod tests {
    use std::os::fd::FromRawFd;

    use super::*;

    /// A pseudo-terminal pair: `Tty` on the slave side, the master to type and to look at.
    struct Pair {
        tty: Tty,
        master: File,
    }

    fn pair() -> Pair {
        let (mut master, mut slave) = (0, 0);
        // SAFETY: valid out-pointers; null name, termios and winsize are allowed.
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty");
        // SAFETY: openpty returned two fresh descriptors that nothing else owns.
        let (master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
        Pair {
            tty: Tty::from_file(slave),
            master,
        }
    }

    impl Pair {
        fn type_ahead(&mut self, input: &[u8]) {
            self.master.write_all(input).expect("type");
        }

        fn echo_on(&self) -> bool {
            let termios = get_attributes(self.tty.file.as_raw_fd()).expect("tcgetattr");
            termios.c_lflag & libc::ECHO != 0
        }

        /// Everything the terminal has produced for the master side so far.
        fn echoed(&mut self) -> Vec<u8> {
            set_nonblocking(&self.master);
            let mut out = Vec::new();
            let _ = self.master.read_to_end(&mut out);
            out
        }
    }

    fn set_nonblocking(file: &File) {
        // SAFETY: plain fcntl calls on an open descriptor.
        unsafe {
            let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    #[test]
    fn echo_off_hides_the_typed_answer_and_restores_echo_afterwards() {
        let mut pair = pair();
        let mut line = ProtectedLine::new().expect("slot");

        let echo = pair.tty.quiet(Echo::Off).expect("quiet");
        assert!(!pair.echo_on());
        pair.type_ahead(b"pp\n");
        pair.tty.read_line(&mut line).expect("read");
        drop(echo);

        assert_eq!(line.as_bytes(), b"pp");
        assert!(pair.echo_on());
        assert!(!String::from_utf8_lossy(&pair.echoed()).contains("pp"));
    }

    #[test]
    fn echo_on_shows_the_typed_answer() {
        let mut pair = pair();
        pair.type_ahead(b"yes\n");
        let mut line = ProtectedLine::new().expect("slot");

        assert!(pair.tty.quiet(Echo::On).expect("quiet").is_none());
        pair.tty.read_line(&mut line).expect("read");

        assert_eq!(line.as_bytes(), b"yes");
        assert!(String::from_utf8_lossy(&pair.echoed()).contains("yes"));
    }

    #[test]
    fn typed_ahead_second_line_stays_queued() {
        let mut pair = pair();
        pair.type_ahead(b"one\ntwo\n");
        let (mut first, mut second) = (
            ProtectedLine::new().expect("slot"),
            ProtectedLine::new().expect("slot"),
        );

        pair.tty.read_line(&mut first).expect("first");
        pair.tty.read_line(&mut second).expect("second");

        assert_eq!(
            (first.as_bytes(), second.as_bytes()),
            (&b"one"[..], &b"two"[..])
        );
    }

    #[test]
    fn empty_line_is_an_empty_answer() {
        let mut pair = pair();
        pair.type_ahead(b"\n");
        let mut line = ProtectedLine::new().expect("slot");

        pair.tty.read_line(&mut line).expect("read");

        assert!(line.as_bytes().is_empty());
    }

    #[test]
    fn end_of_input_on_an_empty_line_is_an_error() {
        let mut pair = pair();
        pair.type_ahead(&[0x04]);
        let mut line = ProtectedLine::new().expect("slot");

        let error = pair.tty.read_line(&mut line).unwrap_err();

        assert!(matches!(error, ReadError::EndOfInput), "{error}");
    }

    #[test]
    fn answer_of_1023_bytes_is_accepted_and_gets_its_lf_in_the_same_buffer() {
        let mut input = vec![b'a'; 1023];
        input.push(b'\n');
        let mut line = ProtectedLine::new().expect("slot");

        read_answer(&mut input.as_slice(), &mut line).expect("1023 bytes");

        assert_eq!(line.as_bytes().len(), 1023);
        assert_eq!(line.finish_with_lf().len(), 1024);
    }

    #[test]
    fn answer_of_1024_bytes_is_refused() {
        let mut input = vec![b'a'; 1024];
        input.push(b'\n');
        let mut line = ProtectedLine::new().expect("slot");

        let error = read_answer(&mut input.as_slice(), &mut line).unwrap_err();

        assert!(matches!(error, ReadError::TooLong), "{error}");
    }

    #[test]
    fn echo_is_restored_when_the_read_fails() {
        let mut pair = pair();
        pair.type_ahead(&[0x04]);
        let mut line = ProtectedLine::new().expect("slot");

        let echo = pair.tty.quiet(Echo::Off).expect("quiet");
        let result = pair.tty.read_line(&mut line);
        drop(echo);

        assert!(result.is_err());
        assert!(pair.echo_on());
    }

    #[test]
    fn with_end_accepts_a_full_buffer_followed_by_lf() {
        let mut input = vec![b'a'; 1023];
        input.extend_from_slice(b"\r\n");
        let mut line = ProtectedLine::new().expect("slot");

        let end = read_to_lf(&mut input.as_slice(), &mut line).expect("read");

        assert_eq!(end, LineEnd::Lf);
        assert_eq!(line.as_bytes().len(), 1024);
        assert_eq!(line.as_bytes()[1023], b'\r');
    }

    #[test]
    fn with_end_refuses_more_than_the_capacity_before_the_lf() {
        let mut input = vec![b'a'; 1023];
        input.extend_from_slice(b"\r\r\n");
        let mut line = ProtectedLine::new().expect("slot");

        let error = read_to_lf(&mut input.as_slice(), &mut line).unwrap_err();

        assert!(matches!(error, ReadError::TooLong), "{error}");
    }

    #[test]
    fn refused_answer_drops_the_tail_of_the_line_but_not_the_next_line() {
        let mut input = vec![b'a'; 1100];
        input.extend_from_slice(b"\nnext\n");
        let mut reader = input.as_slice();
        let mut line = ProtectedLine::new().expect("slot");

        let error = read_answer(&mut reader, &mut line).unwrap_err();

        assert!(matches!(error, ReadError::TooLong), "{error}");
        assert_eq!(reader, b"next\n");
    }

    #[test]
    fn refused_answer_that_ends_at_end_of_input_stops_the_drain() {
        let mut line = ProtectedLine::new().expect("slot");

        let error = read_answer(&mut vec![b'a'; 1100].as_slice(), &mut line).unwrap_err();

        assert!(matches!(error, ReadError::TooLong), "{error}");
    }

    /// Linux only: a macOS terminal holds at most 1024 bytes of a canonical line and drops the
    /// rest, so a longer line cannot be typed into it at all.
    #[cfg(target_os = "linux")]
    #[test]
    fn typed_line_of_1100_bytes_is_refused_and_nothing_is_left_in_the_terminal_queue() {
        let mut pair = pair();
        let mut typed = vec![b'a'; 1100];
        typed.push(b'\n');
        pair.type_ahead(&typed);
        let mut line = ProtectedLine::new().expect("slot");

        let error = pair.tty.read_line(&mut line).unwrap_err();

        assert!(matches!(error, ReadError::TooLong), "{error}");
        set_nonblocking(&pair.tty.file);
        let leftover = pair.tty.file.read(&mut [0u8; 16]);
        assert_eq!(
            leftover.unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "input was left in the queue"
        );
    }

    #[test]
    fn with_end_reports_end_of_input_without_lf() {
        let mut line = ProtectedLine::new().expect("slot");

        let end = read_to_lf(&mut &b"pw\r"[..], &mut line).expect("read");

        assert_eq!(end, LineEnd::EndOfInput);
        assert_eq!(line.as_bytes(), b"pw\r");
    }
}
