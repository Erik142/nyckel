//! Helpers shared by the test executables (each includes this file with `#[path]`; a bin target
//! cannot share a module any other way). Test-only code; it must not use `src/`, so that a
//! fixture never depends on the product code it verifies.
//!
//! Process information (start time, executable path, parent PID) is a second, independent
//! implementation of the design notes DN-01 and DN-02.
#![allow(dead_code, reason = "every test executable uses a different subset")]

use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};

/// ssh reads at most this many bytes of askpass output (C-07).
pub const ASKPASS_READ_LIMIT: u64 = 1023;
/// Longest chain of ancestors that `ancestors` follows.
const MAX_ANCESTORS: usize = 64;

pub fn env_flag(name: &str) -> bool {
    env::var_os(name).is_some_and(|v| !v.is_empty() && v != "0")
}

/// A test may read a record as soon as it exists, so it appears complete: written under a
/// temporary name, then renamed. The temporary name starts with `name`, so the canary scan treats
/// it like the record, and holds the PID, so processes sharing a directory do not collide.
pub fn write_record(dir: &Path, name: &str, content: impl AsRef<[u8]>) -> io::Result<()> {
    let temporary = dir.join(format!("{name}.{}.tmp", std::process::id()));
    fs::write(&temporary, content)?;
    fs::rename(&temporary, dir.join(name))
}

/// What each of the descriptors 0, 1 and 2 is, one `<fd> <kind>` line each: `null` (the null
/// device), `tty`, `pipe`, `file`, `socket`, `other` or `closed`.
pub fn fd_kinds() -> String {
    use std::io::IsTerminal;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let null_device = fs::metadata("/dev/null").map(|m| m.rdev()).ok();
    let kind = |fd: u32| {
        let Ok(meta) = fs::metadata(format!("/dev/fd/{fd}")) else {
            return "closed";
        };
        let file_type = meta.file_type();
        let terminal = match fd {
            0 => io::stdin().is_terminal(),
            1 => io::stdout().is_terminal(),
            _ => io::stderr().is_terminal(),
        };
        if file_type.is_char_device() && Some(meta.rdev()) == null_device {
            "null"
        } else if terminal {
            "tty"
        } else if file_type.is_fifo() {
            "pipe"
        } else if file_type.is_file() {
            "file"
        } else if file_type.is_socket() {
            "socket"
        } else {
            "other"
        }
    };
    (0..3).map(|fd| format!("{fd} {}\n", kind(fd))).collect()
}

/// Items separated and terminated by NUL, so values may hold any other byte.
pub fn join_nul<'a>(items: impl Iterator<Item = &'a [u8]>) -> Vec<u8> {
    items
        .flat_map(|item| item.iter().copied().chain([0]))
        .collect()
}

/// What `-Q` (and `-G -Q`) answers.
pub const QUERY_ANSWER: &str = "aes128-ctr\n";

/// Records argv (without argv[0]) and the environment as NUL-terminated lists.
pub fn record_argv_and_env(dir: &Path) -> io::Result<()> {
    record_argv_and_env_as(dir, "")
}

/// Like `record_argv_and_env`, with `suffix` appended to the names `argv` and `env`.
pub fn record_argv_and_env_as(dir: &Path, suffix: &str) -> io::Result<()> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    write_record(
        dir,
        &format!("argv{suffix}"),
        join_nul(args.iter().map(|a| a.as_bytes())),
    )?;
    let vars: Vec<Vec<u8>> = env::vars_os()
        .map(|(k, v)| [k.as_bytes(), b"=", v.as_bytes()].concat())
        .collect();
    write_record(
        dir,
        &format!("env{suffix}"),
        join_nul(vars.iter().map(Vec::as_slice)),
    )
}

/// Records PID, start time, executable path and the ancestor PIDs (parent first, comma
/// separated). A value that cannot be read is recorded as `unreadable: <reason>`.
pub fn record_process(dir: &Path) -> io::Result<()> {
    let pid = std::process::id();
    write_record(dir, "pid", pid.to_string())?;
    let or_reason = |r: io::Result<String>| r.unwrap_or_else(|e| format!("unreadable: {e}"));
    write_record(dir, "start", or_reason(start_time(pid)))?;
    write_record(dir, "exe", or_reason(exe_path(pid)))?;
    // SAFETY: getsid(0) reads the caller's own session ID and takes no pointers.
    write_record(dir, "sid", unsafe { libc::getsid(0) }.to_string())?;
    let chain: Vec<String> = ancestors(pid).iter().map(u32::to_string).collect();
    write_record(dir, "ancestors", chain.join(","))
}

/// Result of one askpass run as ssh sees it (C-07): raw bytes read, exit status.
pub struct AskpassRun {
    pub raw_stdout: Vec<u8>,
    pub status: ExitStatus,
}

impl AskpassRun {
    /// Answer cut at the first CR or LF; empty when askpass failed or was killed.
    pub fn answer(&self) -> &[u8] {
        if !self.status.success() {
            return &[];
        }
        let end = self
            .raw_stdout
            .iter()
            .position(|b| matches!(b, b'\r' | b'\n'));
        &self.raw_stdout[..end.unwrap_or(self.raw_stdout.len())]
    }

    pub fn status_text(&self) -> String {
        match (self.status.code(), self.status.signal()) {
            (Some(code), _) => format!("exit {code}"),
            (None, Some(signal)) => format!("signal {signal}"),
            (None, None) => "unknown".into(),
        }
    }

    /// Records the run under `askpass_stdout`, `askpass_status` and `answer`, each with the
    /// suffix `.<index>` from the second run on.
    pub fn record(&self, dir: &Path, index: usize) -> io::Result<()> {
        let suffix = record_suffix(index);
        write_record(dir, &format!("askpass_stdout{suffix}"), &self.raw_stdout)?;
        write_record(dir, &format!("askpass_status{suffix}"), self.status_text())?;
        write_record(dir, &format!("answer{suffix}"), self.answer())
    }
}

/// File name suffix of the `index`-th run: none for the first, `.<index>` from the second on.
pub fn record_suffix(index: usize) -> String {
    if index == 1 {
        String::new()
    } else {
        format!(".{index}")
    }
}

/// Starts askpass with `prompt` as argv[1]. `prompt_var` is the value of `SSH_ASKPASS_PROMPT`;
/// `None` removes the variable.
pub fn spawn_askpass(
    askpass: &OsString,
    prompt: &str,
    prompt_var: Option<&str>,
) -> io::Result<Child> {
    let mut command = Command::new(askpass);
    command.arg(prompt).stdout(Stdio::piped());
    match prompt_var {
        Some(value) => command.env("SSH_ASKPASS_PROMPT", value),
        None => command.env_remove("SSH_ASKPASS_PROMPT"),
    };
    command.spawn()
}

/// Reads like ssh (C-07): at most 1023 bytes until end of file, then closes the pipe. The wait
/// for askpass to exit is separate, so a caller can record the bytes before it.
pub fn read_askpass_stdout(child: &mut Child) -> io::Result<Vec<u8>> {
    let mut raw_stdout = Vec::new();
    let mut pipe = child.stdout.take().expect("stdout was requested as piped");
    pipe.by_ref()
        .take(ASKPASS_READ_LIMIT)
        .read_to_end(&mut raw_stdout)?;
    Ok(raw_stdout)
}

/// `read_askpass_stdout`, then waits for the exit.
pub fn finish_askpass(mut child: Child) -> io::Result<AskpassRun> {
    let raw_stdout = read_askpass_stdout(&mut child)?;
    let status = child.wait()?;
    Ok(AskpassRun { raw_stdout, status })
}

/// Closes the pipe before reading anything, writes the record `pipe_closed`, then waits: askpass
/// sees a closed stdout.
pub fn finish_askpass_pipe_closed(mut child: Child, dir: &Path) -> io::Result<AskpassRun> {
    drop(child.stdout.take());
    write_record(dir, "pipe_closed", "")?;
    let status = child.wait()?;
    Ok(AskpassRun {
        raw_stdout: Vec::new(),
        status,
    })
}

/// PIDs of the ancestors of `pid`, parent first, up to (and excluding) PID 0.
pub fn ancestors(pid: u32) -> Vec<u32> {
    let mut chain = Vec::new();
    let mut current = pid;
    while chain.len() < MAX_ANCESTORS {
        match parent_pid(current) {
            Ok(parent) if parent != 0 => {
                chain.push(parent);
                current = parent;
            }
            _ => break,
        }
    }
    chain
}

#[cfg(target_os = "macos")]
mod os {
    use std::io;
    use std::mem::{size_of, zeroed};

    fn bsd_info(pid: u32) -> io::Result<libc::proc_bsdinfo> {
        // SAFETY: `proc_bsdinfo` is a plain C struct for which all-zero bytes are valid.
        let mut info: libc::proc_bsdinfo = unsafe { zeroed() };
        let size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: the buffer is `size` bytes long and lives for the whole call.
        let written = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&raw mut info).cast(),
                size,
            )
        };
        if written == size {
            Ok(info)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn start_time(pid: u32) -> io::Result<String> {
        let info = bsd_info(pid)?;
        Ok(format!(
            "{}.{:06}",
            info.pbi_start_tvsec, info.pbi_start_tvusec
        ))
    }

    pub fn parent_pid(pid: u32) -> io::Result<u32> {
        bsd_info(pid).map(|info| info.pbi_ppid)
    }

    pub fn exe_path(pid: u32) -> io::Result<String> {
        let mut buf = vec![0u8; 4096];
        // SAFETY: the buffer is `buf.len()` bytes long and lives for the whole call.
        let len = unsafe { libc::proc_pidpath(pid as libc::c_int, buf.as_mut_ptr().cast(), 4096) };
        if len <= 0 {
            return Err(io::Error::last_os_error());
        }
        buf.truncate(len as usize);
        String::from_utf8(buf).map_err(io::Error::other)
    }
}

#[cfg(target_os = "linux")]
mod os {
    use std::fs;
    use std::io;

    /// Fields of `/proc/<pid>/stat` from field 3 on, counted after the last `)` because the
    /// command name (field 2) may contain spaces and parentheses.
    fn stat_fields_after_comm(pid: u32) -> io::Result<Vec<String>> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let rest = stat
            .rfind(')')
            .map(|i| &stat[i + 1..])
            .ok_or_else(|| io::Error::other("no ')' in stat"))?;
        Ok(rest.split_whitespace().map(str::to_owned).collect())
    }

    fn field(pid: u32, number: usize) -> io::Result<String> {
        stat_fields_after_comm(pid)?
            .into_iter()
            .nth(number - 3)
            .ok_or_else(|| io::Error::other("short stat"))
    }

    pub fn start_time(pid: u32) -> io::Result<String> {
        field(pid, 22)
    }

    pub fn parent_pid(pid: u32) -> io::Result<u32> {
        field(pid, 4)?.parse().map_err(io::Error::other)
    }

    /// Raw link target, including a ` (deleted)` marker when the file was unlinked.
    pub fn exe_path(pid: u32) -> io::Result<String> {
        let target = fs::read_link(format!("/proc/{pid}/exe"))?;
        Ok(target.to_string_lossy().into_owned())
    }
}

pub use os::{exe_path, parent_pid, start_time};
