//! Arguments of another process (BR-33, DN-11): `/proc/<pid>/cmdline` on Linux, `sysctl`
//! `KERN_PROCARGS2` on macOS. The parsers are pure and take bytes, so they are unit-tested on
//! every host; the operating-system query lives in `linux.rs` and `macos.rs`.
//! A result is the argument list or the cause string the host check prints (BR-32 d); never a
//! guess. Arguments are `OsString`: they need not be valid UTF-8.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::os::unix::ffi::OsStringExt;

use super::{Pid, os};

/// Upper bound on the bytes read for one argument list. On macOS the buffer is `KERN_ARGMAX`
/// (1 MiB) at most; the kernel truncates a larger answer and the parse then fails. On Linux the
/// total can exceed this bound and is rejected. Both fail closed, never an unbounded allocation.
pub(super) const MAX_ARGS_BYTES: usize = 4 * 1024 * 1024;

/// Why the arguments of a process are unreadable; `Display` is the cause string of BR-32 d.
#[derive(Debug, PartialEq, Eq)]
pub enum ArgsError {
    /// The query failed or returned data that does not parse.
    Read(String),
    /// After the read, the parent of ssh-pass is no longer the process that was read.
    Gone,
}

impl fmt::Display for ArgsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(cause) => write!(f, "cannot read the arguments: {cause}"),
            Self::Gone => f.write_str("ssh process is gone"),
        }
    }
}

type Parser = fn(&[u8]) -> Option<Vec<OsString>>;

/// The parser for the bytes that `os::raw_args` returns on this platform.
#[cfg(target_os = "linux")]
const PARSER: Parser = parse_cmdline;
#[cfg(target_os = "macos")]
const PARSER: Parser = parse_procargs2;

/// Arguments of `pid`, valid only while `pid` is still the parent of this process (BR-33).
#[allow(dead_code, reason = "called by the host check of the binding task")]
pub fn read_args(pid: Pid) -> Result<Vec<OsString>, ArgsError> {
    read_args_with(pid, || {
        Pid::try_from(std::os::unix::process::parent_id()).unwrap_or(0)
    })
}

/// `read_args` with the parent PID source injected; it is asked after the read.
fn read_args_with(pid: Pid, parent: impl FnOnce() -> Pid) -> Result<Vec<OsString>, ArgsError> {
    let args = query_args(pid)?;
    check_parent(pid, parent()).map(|()| args)
}

/// The operating-system query alone, without the parent check (for a child that is not ours).
pub fn query_args(pid: Pid) -> Result<Vec<OsString>, ArgsError> {
    decode(os::raw_args(pid), PARSER)
}

fn decode(raw: io::Result<Vec<u8>>, parse: Parser) -> Result<Vec<OsString>, ArgsError> {
    let bytes = raw.map_err(|e| ArgsError::Read(e.to_string()))?;
    parse(&bytes).ok_or_else(|| ArgsError::Read("unexpected argument data".to_owned()))
}

/// A parent that changed means R exited and ssh-pass was re-parented, so the data may be stale.
fn check_parent(pid: Pid, parent_after: Pid) -> Result<(), ArgsError> {
    if parent_after == pid {
        Ok(())
    } else {
        Err(ArgsError::Gone)
    }
}

/// Linux (DN-11): NUL-terminated arguments until end of file; empty means no memory (zombie).
#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_cmdline(bytes: &[u8]) -> Option<Vec<OsString>> {
    let body = bytes.strip_suffix(&[0])?;
    Some(body.split(|&b| b == 0).map(to_os).collect())
}

/// macOS (DN-11): `int` argc, executable path, NUL padding, argc NUL-terminated strings, then
/// the environment. Fewer than argc strings, or argc below one, is unreadable.
#[cfg(any(target_os = "macos", test))]
pub(super) fn parse_procargs2(bytes: &[u8]) -> Option<Vec<OsString>> {
    let (head, rest) = bytes.split_first_chunk::<4>()?;
    let argc = usize::try_from(i32::from_ne_bytes(*head))
        .ok()
        .filter(|&n| n > 0)?;
    let after_path = &rest[rest.iter().position(|&b| b == 0)?..];
    // argv[0] of ssh is never empty, so the first non-NUL byte after the path starts it.
    let mut remaining = &after_path[after_path.iter().position(|&b| b != 0)?..];
    let mut args = Vec::new();
    for _ in 0..argc {
        let end = remaining.iter().position(|&b| b == 0)?;
        args.push(to_os(&remaining[..end]));
        remaining = &remaining[end + 1..];
    }
    Some(args)
}

fn to_os(bytes: &[u8]) -> OsString {
    OsString::from_vec(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strs(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    /// The SC-140 pipeline with an injected query result and parent PID after the read.
    fn run(raw: io::Result<Vec<u8>>, parse: Parser, ppid: Pid) -> Result<Vec<OsString>, ArgsError> {
        let args = decode(raw, parse)?;
        check_parent(41, ppid).map(|()| args)
    }

    fn procargs(argc: i32, tail: &[u8]) -> Vec<u8> {
        let mut buf = argc.to_ne_bytes().to_vec();
        buf.extend_from_slice(tail);
        buf
    }

    fn unexpected() -> ArgsError {
        ArgsError::Read("unexpected argument data".to_owned())
    }

    #[test]
    fn linux_cmdline_splits_at_nul() {
        let got = run(
            Ok([b"ssh\0-p\0".as_slice(), b"2222\0h\0"].concat()),
            parse_cmdline,
            41,
        );
        assert_eq!(got, Ok(strs(&["ssh", "-p", "2222", "h"])));
    }

    #[test]
    fn linux_cmdline_keeps_an_empty_argument() {
        let got = run(Ok(b"ssh\0\0h\0".to_vec()), parse_cmdline, 41);
        assert_eq!(got, Ok(strs(&["ssh", "", "h"])));
    }

    #[test]
    fn linux_cmdline_empty_is_unreadable() {
        assert_eq!(run(Ok(Vec::new()), parse_cmdline, 41), Err(unexpected()));
    }

    #[test]
    fn linux_cmdline_without_final_nul_is_unreadable() {
        assert_eq!(parse_cmdline(b"ssh\0h"), None);
        assert_eq!(parse_cmdline(b"ssh"), None);
    }

    #[test]
    fn linux_cmdline_preserves_non_utf8_bytes() {
        let got = parse_cmdline(b"ssh\0\xff\xfe\0").expect("parses");
        assert_eq!(got[1].as_encoded_bytes(), b"\xff\xfe");
    }

    #[test]
    fn macos_buffer_with_padding_and_environment_parses() {
        let buf = procargs(3, b"/usr/bin/ssh\0\0\0ssh\0\0h\0HOME=/x\0");
        assert_eq!(
            run(Ok(buf), parse_procargs2, 41),
            Ok(strs(&["ssh", "", "h"]))
        );
    }

    #[test]
    fn macos_buffer_with_fewer_strings_than_argc_is_unreadable() {
        let buf = procargs(3, b"/usr/bin/ssh\0\0\0ssh\0-p\0");
        assert_eq!(run(Ok(buf), parse_procargs2, 41), Err(unexpected()));
    }

    #[test]
    fn macos_malformed_buffers_are_unreadable_without_panic() {
        let cases: [Vec<u8>; 9] = [
            Vec::new(),
            vec![3, 0, 0],
            procargs(0, b"/bin/ssh\0\0ssh\0"),
            procargs(-1, b"/bin/ssh\0\0ssh\0"),
            procargs(1, b""),
            procargs(1, b"/bin/ssh"),
            procargs(1, b"/bin/ssh\0\0\0"),
            procargs(2, b"/bin/ssh\0\0ssh\0h"),
            procargs(i32::MAX, b"/s\0\0a\0"),
        ];
        for case in &cases {
            assert_eq!(parse_procargs2(case), None, "case {case:?}");
        }
    }

    #[test]
    fn macos_arguments_keep_non_utf8_bytes() {
        let buf = procargs(2, b"/bin/ssh\0ssh\0\xff\x80\0");
        let got = parse_procargs2(&buf).expect("parses");
        assert_eq!(got[1].as_encoded_bytes(), b"\xff\x80");
    }

    #[test]
    fn query_error_is_unreadable_with_the_os_error_in_the_cause() {
        let err = io::Error::from_raw_os_error(libc::EINVAL);
        let expected = format!("cannot read the arguments: {err}");
        let got = run(Err(err), parse_cmdline, 41).expect_err("unreadable");
        assert_eq!(got.to_string(), expected);
        assert!(matches!(got, ArgsError::Read(_)));
    }

    fn own_pid() -> Pid {
        Pid::try_from(std::process::id()).expect("pid fits pid_t")
    }

    #[test]
    fn composed_read_returns_the_arguments_while_the_parent_matches() {
        let args = read_args_with(own_pid(), own_pid).expect("own arguments readable");
        assert!(!args.is_empty());
    }

    #[test]
    fn composed_read_reports_gone_when_the_parent_differs_after_the_read() {
        let got = read_args_with(own_pid(), || 1);
        assert_eq!(got, Err(ArgsError::Gone));
    }

    #[test]
    fn changed_parent_after_the_read_means_the_process_is_gone() {
        let got = run(Ok(b"ssh\0h\0".to_vec()), parse_cmdline, 1);
        assert_eq!(got, Err(ArgsError::Gone));
        assert_eq!(ArgsError::Gone.to_string(), "ssh process is gone");
    }
}
