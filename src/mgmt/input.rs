//! The secret of `add` and `set`: two echo-less answers on a terminal (FR-35, FR-63) or one
//! line from a pipe (FR-36, FR-64), validated against BR-07. Every byte is read straight into
//! a `ProtectedLine`, so the signal guard can zero it (FR-47, FR-70).

use std::fs::File;
use std::io::{self, IsTerminal};
use std::os::fd::AsFd;

use crate::backend::EntryName;
use crate::error::{Failure, code};
use crate::process_guard::ProtectedLine;
use crate::secret::Secret;
use crate::tty::{Echo, ReadError, Tty};

/// Exit status for an invalid secret: BR-07, differing answers, end of input (BR-09).
const INVALID_SECRET: u8 = 8;

fn invalid(message: impl Into<String>) -> Failure {
    Failure::new(INVALID_SECRET, message)
}

fn failure(message: impl Into<String>) -> Failure {
    Failure::new(code::FAILURE, message)
}

/// Reads the secret from the terminal when stdin is one, else from the pipe.
pub fn read_secret(entry: &EntryName) -> Result<Secret, Failure> {
    if io::stdin().is_terminal() {
        from_terminal(entry)
    } else {
        from_pipe()
    }
}

fn new_line() -> Result<ProtectedLine, Failure> {
    ProtectedLine::new().map_err(|e| failure(e.to_string()))
}

fn from_terminal(entry: &EntryName) -> Result<Secret, Failure> {
    let mut tty = Tty::open().map_err(|e| failure(format!("cannot open /dev/tty: {e}")))?;
    let (mut first, mut second) = (new_line()?, new_line()?);
    // Echo is off before the first prompt appears and comes back on drop, on every path.
    let _echo = tty
        .quiet(Echo::Off)
        .map_err(|e| failure(format!("cannot turn off the terminal echo: {e}")))?;
    ask(&mut tty, &format!("Secret for {entry}: "), &mut first)?;
    ask(&mut tty, "Repeat secret: ", &mut second)?;
    if first.as_bytes() != second.as_bytes() {
        return Err(invalid("the two answers differ"));
    }
    secret_from(&first)
}

fn ask(tty: &mut Tty, prompt: &str, line: &mut ProtectedLine) -> Result<(), Failure> {
    let terminal_error = |e: io::Error| failure(format!("cannot write to /dev/tty: {e}"));
    tty.write_all(prompt.as_bytes()).map_err(terminal_error)?;
    tty.read_line(line).map_err(read_failure)?;
    // The operator's Enter was not echoed; end the prompt line for them.
    tty.write_all(b"\n").map_err(terminal_error)
}

fn from_pipe() -> Result<Secret, Failure> {
    // An unbuffered duplicate of stdin: std's `Stdin` would keep a copy of the line.
    let stdin = io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| failure(format!("cannot open stdin: {e}")))?;
    let mut line = new_line()?;
    // `Tty` is only the byte-wise line reader here; nothing is written and echo is untouched.
    Tty::from_file(File::from(stdin))
        .read_line(&mut line)
        .map_err(read_failure)?;
    secret_from(&line)
}

fn read_failure(error: ReadError) -> Failure {
    match error {
        ReadError::EndOfInput => invalid("end of input before a secret"),
        ReadError::TooLong => invalid("the secret is longer than 1023 bytes"),
        ReadError::Io(e) => failure(format!("cannot read the secret: {e}")),
    }
}

/// Applies FR-64 and BR-07 to a line read without its LF. The 1023-byte limit is enforced by
/// the buffer capacity while reading (`ReadError::TooLong`).
fn secret_from(line: &ProtectedLine) -> Result<Secret, Failure> {
    let bytes = line.as_bytes();
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    if bytes.is_empty() {
        return Err(invalid("the secret is empty"));
    }
    if bytes.iter().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
        return Err(invalid("the secret contains a NUL, CR or LF byte"));
    }
    Ok(Secret::new(bytes.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line_of(bytes: &[u8]) -> ProtectedLine {
        let mut line = ProtectedLine::new().expect("slot");
        line.spare()[..bytes.len()].copy_from_slice(bytes);
        line.advance(bytes.len());
        line
    }

    fn outcome(bytes: &[u8]) -> Result<Vec<u8>, (u8, String)> {
        secret_from(&line_of(bytes))
            .map(|s| s.as_bytes().to_vec())
            .map_err(|f| (f.code, f.message))
    }

    #[test]
    fn plain_line_is_the_secret() {
        assert_eq!(outcome(b"pw1"), Ok(b"pw1".to_vec()));
    }

    #[test]
    fn one_cr_before_the_line_end_is_removed() {
        assert_eq!(outcome(b"pw1\r"), Ok(b"pw1".to_vec()));
    }

    #[test]
    fn only_one_trailing_cr_is_removed() {
        let (status, _) = outcome(b"pw1\r\r").unwrap_err();

        assert_eq!(status, INVALID_SECRET);
    }

    #[test]
    fn single_character_and_maximum_length_are_valid() {
        assert_eq!(outcome(b"a"), Ok(b"a".to_vec()));
        assert_eq!(outcome(&[b'a'; 1023]), Ok(vec![b'a'; 1023]));
    }

    #[test]
    fn empty_line_and_lone_cr_are_invalid() {
        for raw in [&b""[..], b"\r"] {
            assert_eq!(outcome(raw), Err((8, "the secret is empty".to_owned())));
        }
    }

    #[test]
    fn nul_and_inner_cr_are_invalid() {
        for raw in [&b"a\0b"[..], b"a\rb", b"\0"] {
            let (status, message) = outcome(raw).unwrap_err();

            assert_eq!(status, INVALID_SECRET, "{raw:?}");
            assert_eq!(message, "the secret contains a NUL, CR or LF byte");
        }
    }

    #[test]
    fn read_errors_map_to_exit_8_except_io() {
        assert_eq!(read_failure(ReadError::EndOfInput).code, INVALID_SECRET);
        assert_eq!(read_failure(ReadError::TooLong).code, INVALID_SECRET);
        let io_failure = read_failure(ReadError::Io(io::ErrorKind::BrokenPipe.into()));
        assert_eq!(io_failure.code, code::FAILURE);
    }
}
