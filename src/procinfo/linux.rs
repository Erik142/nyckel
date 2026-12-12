//! Linux sources (DN-01, DN-02, DN-03): `/proc/<pid>/stat`, `/proc/<pid>/exe` and
//! `/proc/sys/kernel/random/boot_id`. The parsers are pure and unit-tested on every host;
//! only the thin `/proc` readers are Linux-only.

use super::{Pid, Unreadable};

/// Fields of `/proc/<pid>/stat` that ssh-pass needs.
#[derive(Debug, PartialEq, Eq)]
struct Stat {
    ppid: Pid,
    start_time: u64,
}

/// Positions of field 4 (`ppid`) and field 22 (`starttime`) in the text after the last `)`,
/// whose first token is field 3 (`state`).
const PPID_INDEX: usize = 1;
const START_TIME_INDEX: usize = 19;

/// Field 2 (the command name) may contain spaces and parentheses, so fields are counted after
/// the last `)` of the line (DN-01).
/// Works on bytes because the command name need not be valid UTF-8.
fn parse_stat(bytes: &[u8]) -> Result<Stat, Unreadable> {
    let close = bytes.iter().rposition(|&b| b == b')').ok_or(Unreadable)?;
    let fields: Vec<&[u8]> = bytes[close + 1..]
        .split(u8::is_ascii_whitespace)
        .filter(|field| !field.is_empty())
        .collect();
    Ok(Stat {
        ppid: parse_field(&fields, PPID_INDEX)?,
        start_time: parse_field(&fields, START_TIME_INDEX)?,
    })
}

fn parse_field<T: std::str::FromStr>(fields: &[&[u8]], index: usize) -> Result<T, Unreadable> {
    let text = std::str::from_utf8(fields.get(index).ok_or(Unreadable)?).map_err(|_| Unreadable)?;
    text.parse().map_err(|_| Unreadable)
}

/// Removes exactly one trailing ` (deleted)` marker (BR-16).
fn strip_deleted(path: &[u8]) -> &[u8] {
    path.strip_suffix(b" (deleted)").unwrap_or(path)
}

/// The boot ID without its trailing LF (DN-03).
fn parse_boot_id(text: &str) -> Result<String, Unreadable> {
    let id = text.strip_suffix('\n').unwrap_or(text);
    if id.is_empty() {
        return Err(Unreadable);
    }
    Ok(id.to_owned())
}

#[cfg(target_os = "linux")]
mod proc_fs {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;

    use super::{Pid, Unreadable, parse_boot_id, parse_stat, strip_deleted};
    use crate::procinfo::args::MAX_ARGS_BYTES;
    use crate::procinfo::{BootId, StartLookup, StartTime, means_gone};

    fn read_stat(pid: Pid) -> Result<super::Stat, Unreadable> {
        let text = std::fs::read(format!("/proc/{pid}/stat")).map_err(|_| Unreadable)?;
        parse_stat(&text)
    }

    pub(in crate::procinfo) fn start_time(pid: Pid) -> Result<StartTime, Unreadable> {
        read_stat(pid).map(|stat| StartTime::new(stat.start_time.to_string()))
    }

    pub(in crate::procinfo) fn start_lookup(pid: Pid) -> StartLookup {
        match std::fs::read(format!("/proc/{pid}/stat")) {
            Ok(text) => parse_stat(&text).map_or(StartLookup::Unknown, |stat| {
                StartLookup::Found(StartTime::new(stat.start_time.to_string()))
            }),
            Err(e) if means_gone(e.raw_os_error()) => StartLookup::Gone,
            Err(_) => StartLookup::Unknown,
        }
    }

    pub(in crate::procinfo) fn parent_pid(pid: Pid) -> Result<Pid, Unreadable> {
        read_stat(pid).map(|stat| stat.ppid)
    }

    pub(in crate::procinfo) fn executable_path(pid: Pid) -> Result<PathBuf, Unreadable> {
        // EACCES for a non-dumpable process lands here as `Unreadable` (BR-16).
        let target = std::fs::read_link(format!("/proc/{pid}/exe")).map_err(|_| Unreadable)?;
        let bytes = strip_deleted(target.as_os_str().as_bytes());
        Ok(PathBuf::from(OsStr::from_bytes(bytes)))
    }

    /// `/proc/<pid>/cmdline` until end of file, at most `MAX_ARGS_BYTES`; more is an error.
    pub(in crate::procinfo) fn raw_args(pid: Pid) -> std::io::Result<Vec<u8>> {
        use std::io::Read;

        let limit = MAX_ARGS_BYTES as u64 + 1;
        let mut bytes = Vec::new();
        std::fs::File::open(format!("/proc/{pid}/cmdline"))?
            .take(limit)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_ARGS_BYTES {
            return Err(std::io::Error::other("argument list exceeds the size cap"));
        }
        Ok(bytes)
    }

    pub(in crate::procinfo) fn boot_id() -> Result<BootId, Unreadable> {
        let text =
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| Unreadable)?;
        parse_boot_id(&text).map(BootId::new)
    }
}

#[cfg(target_os = "linux")]
pub(super) use proc_fs::{
    boot_id, executable_path, parent_pid, raw_args, start_lookup, start_time,
};

#[cfg(test)]
mod tests {
    use super::*;

    /// Fields 3 to 24: `state`, `ppid` (field 4) = 77 and `starttime` (field 22) = 123456.
    const TAIL: &str = "S 77 5 5 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 123456 1000 200";

    fn stat_line(comm: &str) -> String {
        format!("42 ({comm}) {TAIL}\n")
    }

    #[test]
    fn stat_commands_with_spaces_and_parentheses_parse() {
        for comm in ["sh", "a b", "a) b (c", ")", "(", "x) S 1 2 3 (y", "a  b"] {
            assert_eq!(
                parse_stat(stat_line(comm).as_bytes()),
                Ok(Stat {
                    ppid: 77,
                    start_time: 123_456
                }),
                "comm {comm:?}"
            );
        }
    }

    #[test]
    fn stat_with_non_utf8_command_name_parses() {
        let mut line = b"42 (\xff\xfe) ".to_vec();
        line.extend_from_slice(TAIL.as_bytes());
        assert_eq!(
            parse_stat(&line),
            Ok(Stat {
                ppid: 77,
                start_time: 123_456
            })
        );
    }

    #[test]
    fn stat_without_parenthesis_is_unreadable() {
        assert_eq!(parse_stat(b"42 sh S 77"), Err(Unreadable));
    }

    #[test]
    fn stat_with_too_few_fields_is_unreadable() {
        assert_eq!(parse_stat(b"42 (sh) S 77 5"), Err(Unreadable));
        assert_eq!(parse_stat(b""), Err(Unreadable));
    }

    #[test]
    fn stat_with_non_numeric_values_is_unreadable() {
        let bad_start = "42 (sh) S 77 5 5 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 abc 1";
        let bad_ppid = "42 (sh) S x 5 5 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 9 1";
        assert_eq!(parse_stat(bad_start.as_bytes()), Err(Unreadable));
        assert_eq!(parse_stat(bad_ppid.as_bytes()), Err(Unreadable));
    }

    #[test]
    fn deleted_marker_is_removed_once() {
        assert_eq!(strip_deleted(b"/usr/bin/ssh (deleted)"), b"/usr/bin/ssh");
        assert_eq!(
            strip_deleted(b"/tmp/x (deleted) (deleted)"),
            b"/tmp/x (deleted)"
        );
        assert_eq!(strip_deleted(b"/usr/bin/ssh"), b"/usr/bin/ssh");
        assert_eq!(strip_deleted(b"/tmp/a (deleted)b"), b"/tmp/a (deleted)b");
    }

    #[test]
    fn boot_id_loses_one_trailing_newline() {
        let id = "6f1c2d3e-0000-4000-8000-123456789abc";
        assert_eq!(parse_boot_id(&format!("{id}\n")).as_deref(), Ok(id));
        assert_eq!(parse_boot_id(id).as_deref(), Ok(id));
        assert_eq!(parse_boot_id("\n"), Err(Unreadable));
        assert_eq!(parse_boot_id(""), Err(Unreadable));
    }
}
