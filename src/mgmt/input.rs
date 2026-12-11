//! The secret of `add` and `set`: two echo-less answers on a terminal (FR-35, FR-63) or one
//! line from a pipe (FR-36, FR-64), validated against BR-07. Every byte is read straight into
//! a `ProtectedLine`, so the signal guard can zero it (FR-47, FR-70).

use std::fs::File;
use std::io::{self, IsTerminal};
use std::os::fd::AsFd;

use crate::backend::EntryName;
use crate::error::Failure;
use crate::process_guard::ProtectedLine;
use crate::tty::{Echo, LineEnd, ReadError, Tty};

/// Exit status for an invalid secret: BR-07, differing answers, end of input (BR-09).
const INVALID_SECRET: u8 = 8;

/// Longest valid secret in bytes (BR-07).
const MAX_SECRET_LEN: usize = 1023;

fn invalid(message: impl Into<String>) -> Failure {
    Failure::new(INVALID_SECRET, message)
}

/// A validated secret that still lives in its signal-registered `ProtectedLine`: the first
/// `len` bytes of the line (the CR of a CR LF ending is not part of it).
pub struct Answer {
    line: ProtectedLine,
    len: usize,
}

impl Answer {
    pub fn as_bytes(&self) -> &[u8] {
        &self.line.as_bytes()[..self.len]
    }
}

/// Reads the secret from the terminal when stdin is one, else from the pipe.
pub fn read_secret(entry: &EntryName) -> Result<Answer, Failure> {
    if io::stdin().is_terminal() {
        from_terminal(entry)
    } else {
        from_pipe()
    }
}

fn new_line() -> Result<ProtectedLine, Failure> {
    ProtectedLine::new().map_err(|e| Failure::general(e.to_string()))
}

fn from_terminal(entry: &EntryName) -> Result<Answer, Failure> {
    let mut tty =
        Tty::open().map_err(|e| Failure::general(format!("cannot open /dev/tty: {e}")))?;
    let (mut first, mut second) = (new_line()?, new_line()?);
    // Echo is off before the first prompt appears and comes back on drop, on every path.
    let _echo = tty
        .quiet(Echo::Off)
        .map_err(|e| Failure::general(format!("cannot turn off the terminal echo: {e}")))?;
    let end = ask(&mut tty, &format!("Secret for {entry}: "), &mut first)?;
    ask(&mut tty, "Repeat secret: ", &mut second)?;
    if first.as_bytes() != second.as_bytes() {
        return Err(invalid("the two answers differ"));
    }
    secret_from(first, end)
}

fn ask(tty: &mut Tty, prompt: &str, line: &mut ProtectedLine) -> Result<LineEnd, Failure> {
    let terminal_error = |e: io::Error| Failure::general(format!("cannot write to /dev/tty: {e}"));
    tty.write_all(prompt.as_bytes()).map_err(terminal_error)?;
    let end = tty.read_line_with_end(line).map_err(read_failure)?;
    // The operator's Enter was not echoed; end the prompt line for them.
    tty.write_all(b"\n").map_err(terminal_error)?;
    Ok(end)
}

fn from_pipe() -> Result<Answer, Failure> {
    // An unbuffered duplicate of stdin: std's `Stdin` would keep a copy of the line.
    let stdin = io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| Failure::general(format!("cannot open stdin: {e}")))?;
    let mut line = new_line()?;
    // `Tty` is only the byte-wise line reader here; nothing is written and echo is untouched.
    let end = Tty::from_file(File::from(stdin))
        .read_line_with_end(&mut line)
        .map_err(read_failure)?;
    secret_from(line, end)
}

fn read_failure(error: ReadError) -> Failure {
    match error {
        ReadError::EndOfInput => invalid("end of input before a secret"),
        ReadError::TooLong => invalid("the secret is longer than 1023 bytes"),
        ReadError::Io(e) => Failure::general(format!("cannot read the secret: {e}")),
    }
}

/// Applies FR-64 and BR-07 to a line read without its LF. FR-64 removes one CR only when it
/// directly precedes the LF, so a CR at the end of input stays and is then refused.
fn secret_from(line: ProtectedLine, end: LineEnd) -> Result<Answer, Failure> {
    let bytes = line.as_bytes();
    let bytes = match end {
        LineEnd::Lf => bytes.strip_suffix(b"\r").unwrap_or(bytes),
        LineEnd::EndOfInput => bytes,
    };
    if bytes.is_empty() {
        return Err(invalid("the secret is empty"));
    }
    if bytes.len() > MAX_SECRET_LEN {
        return Err(invalid("the secret is longer than 1023 bytes"));
    }
    if bytes.iter().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
        return Err(invalid("the secret contains a NUL, CR or LF byte"));
    }
    let len = bytes.len();
    Ok(Answer { line, len })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::code;

    fn line_of(bytes: &[u8]) -> ProtectedLine {
        let mut line = ProtectedLine::new().expect("slot");
        line.spare()[..bytes.len()].copy_from_slice(bytes);
        line.advance(bytes.len());
        line
    }

    fn outcome(bytes: &[u8]) -> Result<Vec<u8>, (u8, String)> {
        outcome_ended(bytes, LineEnd::Lf)
    }

    fn outcome_ended(bytes: &[u8], end: LineEnd) -> Result<Vec<u8>, (u8, String)> {
        secret_from(line_of(bytes), end)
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
    fn cr_at_the_end_of_input_is_not_removed_and_is_refused() {
        let (status, message) = outcome_ended(b"pw\r", LineEnd::EndOfInput).unwrap_err();

        assert_eq!(status, INVALID_SECRET);
        assert_eq!(message, "the secret contains a NUL, CR or LF byte");
    }

    #[test]
    fn crlf_after_1023_bytes_is_a_valid_secret() {
        let raw = [vec![b'a'; 1023], b"\r".to_vec()].concat();

        assert_eq!(outcome(&raw), Ok(vec![b'a'; 1023]));
    }

    #[test]
    fn multibyte_secret_of_exactly_1023_bytes_is_valid() {
        let secret = "\u{20ac}".repeat(341);
        assert_eq!(secret.len(), 1023);

        assert_eq!(outcome(secret.as_bytes()), Ok(secret.into_bytes()));
    }

    #[test]
    fn multibyte_secret_whose_last_character_crosses_the_1023_byte_limit_is_refused() {
        // 1021 bytes, then a 3-byte character that would end at byte 1024.
        let secret = format!("{}\u{20ac}", "a".repeat(1021));
        assert_eq!(secret.len(), 1024);

        assert_eq!(
            outcome(secret.as_bytes()),
            Err((8, "the secret is longer than 1023 bytes".to_owned()))
        );
    }

    #[test]
    fn secrets_over_1023_bytes_are_refused() {
        let (status, _) = outcome(&[b'a'; 1024]).unwrap_err();

        assert_eq!(status, INVALID_SECRET);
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
