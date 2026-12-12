//! Destination of an ssh invocation, resolved through `ssh -G` (BR-27, DN-13).
//!
//! The child gets stdin on `/dev/null`; stdout and stderr are pipes polled together, so a full
//! pipe never blocks it. Stdout keeps at most 1 MiB + 1 byte and stderr the first 4 KiB; the
//! rest is read and dropped. At the 5 s deadline the child's process group is killed and reaped.

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::display::text_one_line;
use crate::error::{Failure, code};
use crate::preflight::kill_group;

/// Largest `ssh -G` output that is accepted (BR-27 c).
const MAX_OUTPUT: usize = 1 << 20;
/// Longest part of the child's stderr that is kept (DN-13).
const STDERR_LIMIT: usize = 4096;
/// How long `ssh -G` may run (BR-27 d).
const DEADLINE: Duration = Duration::from_secs(5);
/// Poll interval while only the exit of the child is awaited.
const EXIT_POLL: Duration = Duration::from_millis(5);
const READ_CHUNK: usize = 8192;

/// The user and host name that `ssh -G` reports (C-17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub user: String,
    pub hostname: String,
}

/// Display form of BR-21 h; user and hostname are free of C0 controls and DEL (BR-27 c) but can
/// still hold C1 controls.
impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}@{}",
            text_one_line(&self.user),
            text_one_line(&self.hostname)
        )
    }
}

/// Runs `<ssh> -G <ssh_args>` (BR-27 a, b) and reads the destination. The failure is exit
/// status 11 with the cause of BR-27 d (E-53).
pub fn resolve(ssh: &Path, ssh_args: &[OsString]) -> Result<Destination, Failure> {
    resolve_within(ssh, ssh_args, DEADLINE)
}

fn resolve_within(
    ssh: &Path,
    ssh_args: &[OsString],
    limit: Duration,
) -> Result<Destination, Failure> {
    let mut command = Command::new(ssh);
    command.arg("-G").args(ssh_args);
    let output = run(command, limit).map_err(|cause| failure(&cause))?;
    destination_from(&output).map_err(|cause| failure(&cause))
}

fn failure(cause: &str) -> Failure {
    Failure::new(
        code::DESTINATION_FAILED,
        format!(
            "cannot resolve the destination with ssh -G: {}",
            text_one_line(cause)
        ),
    )
}

/// What the child left behind.
struct Output {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// The destination, or the cause of BR-27 d in its priority order (`timed out` and the start
/// failure are decided earlier, by `run`).
fn destination_from(output: &Output) -> Result<Destination, String> {
    if output.stdout.len() > MAX_OUTPUT {
        return Err("output too large".to_owned());
    }
    if !output.status.success() {
        return Err(exit_cause(output.status, &output.stderr));
    }
    parse_output(&output.stdout).map_err(str::to_owned)
}

/// Starts `command` in its own process group with stdin on `/dev/null` and collects its output
/// until it exits or `limit` passes. The child is reaped on every path.
fn run(mut command: Command, limit: Duration) -> Result<Output, String> {
    let deadline = Instant::now() + limit;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Own group, so a child that forked cannot outlive the kill.
        .process_group(0)
        .spawn()
        .map_err(|e| e.to_string())?;
    let result = collect(&mut child, deadline);
    if result.is_err() {
        kill_group(child.id());
        drop(child.wait());
    }
    result
}

/// One pipe of the child: the open read end (until end of file) and what was kept of it.
struct Pipe {
    file: Option<File>,
    kept: Vec<u8>,
    limit: usize,
}

impl Pipe {
    fn new(fd: impl Into<OwnedFd>, limit: usize) -> Self {
        Self {
            file: Some(File::from(fd.into())),
            kept: Vec::new(),
            limit,
        }
    }

    /// One read of what is available; end of file closes the pipe. Bytes beyond the limit are
    /// read and dropped, so the child never blocks on a full pipe.
    fn pump(&mut self) -> io::Result<()> {
        let Some(file) = self.file.as_mut() else {
            return Ok(());
        };
        let mut chunk = [0_u8; READ_CHUNK];
        match file.read(&mut chunk) {
            Ok(0) => self.file = None,
            Ok(n) => {
                let room = self.limit - self.kept.len();
                self.kept.extend_from_slice(&chunk[..n.min(room)]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }
}

fn collect(child: &mut Child, deadline: Instant) -> Result<Output, String> {
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        return Err("no output pipes".to_owned());
    };
    let mut pipes = [
        Pipe::new(stdout, MAX_OUTPUT + 1),
        Pipe::new(stderr, STDERR_LIMIT),
    ];
    loop {
        let left = deadline
            .checked_duration_since(Instant::now())
            .ok_or("timed out")?;
        if pipes.iter().any(|pipe| pipe.file.is_some()) {
            wait_readable(&mut pipes, left).map_err(|e| e.to_string())?;
        } else if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            let [out, err] = pipes;
            return Ok(Output {
                status,
                stdout: out.kept,
                stderr: err.kept,
            });
        } else {
            thread::sleep(left.min(EXIT_POLL));
        }
    }
}

/// Waits up to `left` until an open pipe has data or has reached end of file, then reads each
/// pipe that is ready once.
fn wait_readable(pipes: &mut [Pipe], left: Duration) -> io::Result<()> {
    let mut fds: Vec<libc::pollfd> = pipes
        .iter()
        .map(|pipe| libc::pollfd {
            // A closed pipe has fd -1, which poll ignores.
            fd: pipe.file.as_ref().map_or(-1, AsRawFd::as_raw_fd),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let millis = i32::try_from(left.as_millis().saturating_add(1)).unwrap_or(i32::MAX);
    let count = libc::nfds_t::try_from(fds.len()).unwrap_or_default();
    // SAFETY: `fds` is a live slice of `count` initialised pollfd structs for the whole call.
    let ready = unsafe { libc::poll(fds.as_mut_ptr(), count, millis) };
    if ready < 0 {
        let error = io::Error::last_os_error();
        return if error.kind() == io::ErrorKind::Interrupted {
            Ok(())
        } else {
            Err(error)
        };
    }
    for (pipe, polled) in pipes.iter_mut().zip(&fds) {
        if polled.revents != 0 {
            pipe.pump()?;
        }
    }
    Ok(())
}

/// First line of stderr if there is one, else the exit status (BR-27 d).
fn exit_cause(status: ExitStatus, stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    if let Some(line) = text.lines().find(|l| !l.is_empty()) {
        return line.to_owned();
    }
    match (status.code(), status.signal()) {
        (Some(code), _) => format!("exit status {code}"),
        (None, Some(signal)) => format!("killed by signal {signal}"),
        (None, None) => "exit status unknown".to_owned(),
    }
}

/// BR-27 c: exactly one `user ` line and one `hostname ` line, both values non-empty and free of
/// control characters. The error is the cause text of BR-27 d.
fn parse_output(stdout: &[u8]) -> Result<Destination, &'static str> {
    let text = std::str::from_utf8(stdout).map_err(|_| "ambiguous output")?;
    let values =
        |key: &str| -> Vec<&str> { text.lines().filter_map(|l| l.strip_prefix(key)).collect() };
    let (users, hosts) = (values("user "), values("hostname "));
    let has_control = |v: &&str| v.chars().any(|c| c < ' ' || c == '\u{7f}');
    if users.len() > 1 || hosts.len() > 1 || users.iter().chain(&hosts).any(has_control) {
        return Err("ambiguous output");
    }
    match (users.first(), hosts.first()) {
        (Some(user), Some(hostname)) if !user.is_empty() && !hostname.is_empty() => {
            Ok(Destination {
                user: (*user).to_owned(),
                hostname: (*hostname).to_owned(),
            })
        }
        _ => Err("no user or hostname"),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt;

    use super::*;

    fn shell(script: &str, limit: Duration) -> Result<Output, String> {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        run(command, limit)
    }

    fn exited(code: i32) -> ExitStatus {
        ExitStatus::from_raw(code << 8)
    }

    #[test]
    fn user_and_hostname_lines_give_the_destination() {
        let out = b"host h\nuser admin\nhostname 10.0.0.1\nport 22\n";

        let destination = parse_output(out).unwrap();

        assert_eq!(destination.to_string(), "admin@10.0.0.1");
    }

    #[test]
    fn a_missing_or_empty_line_is_no_user_or_hostname() {
        for out in [
            &b"hostname h\n"[..],
            b"user u\n",
            b"user \nhostname h\n",
            b"",
        ] {
            assert_eq!(parse_output(out), Err("no user or hostname"), "{out:?}");
        }
    }

    #[test]
    fn repeated_lines_and_control_characters_are_ambiguous() {
        let cases = [
            &b"user a\nuser b\nhostname h\n"[..],
            b"user a\nhostname h\nhostname i\n",
            b"user a\nhostname h\x07\n",
            b"user a\x7f\nhostname h\n",
        ];
        for out in cases {
            assert_eq!(parse_output(out), Err("ambiguous output"), "{out:?}");
        }
    }

    #[test]
    fn oversized_output_is_refused_before_the_exit_status_is_looked_at() {
        let output = Output {
            status: exited(1),
            stdout: vec![b'x'; MAX_OUTPUT + 1],
            stderr: b"bad option\n".to_vec(),
        };

        assert_eq!(
            destination_from(&output),
            Err("output too large".to_owned())
        );
    }

    #[test]
    fn exit_cause_prefers_the_first_stderr_line() {
        assert_eq!(exit_cause(exited(1), b"\nbad option\nmore\n"), "bad option");
        assert_eq!(exit_cause(exited(1), b""), "exit status 1");
        assert_eq!(
            exit_cause(ExitStatus::from_raw(9), b""),
            "killed by signal 9"
        );
    }

    #[test]
    fn destination_display_shows_c1_controls_visibly() {
        let destination = Destination {
            user: "a\u{9b}b".to_owned(),
            hostname: "h".to_owned(),
        };

        assert_eq!(destination.to_string(), "a?b@h");
    }

    #[test]
    fn the_cause_is_shown_in_display_form() {
        let failure = failure("x\u{1b}[2Jy");

        assert_eq!(
            failure.message,
            "cannot resolve the destination with ssh -G: x^[[2Jy"
        );
    }

    #[test]
    fn a_missing_ssh_is_exit_11_with_the_os_error() {
        let failure = resolve(Path::new("/nonexistent/ssh"), &[]).unwrap_err();

        assert_eq!(failure.code, code::DESTINATION_FAILED);
        assert!(
            failure
                .message
                .starts_with("cannot resolve the destination with ssh -G: "),
            "{}",
            failure.message
        );
    }

    #[test]
    fn stdout_and_stderr_are_collected_with_the_status() {
        let output = shell("echo out; echo err >&2; exit 3", Duration::from_secs(10)).unwrap();

        assert_eq!(output.stdout, b"out\n");
        assert_eq!(output.stderr, b"err\n");
        assert_eq!(output.status.code(), Some(3));
    }

    #[test]
    fn stdin_is_the_null_device() {
        // `cat` returns at once only if stdin is at end of file.
        let output = shell("cat; echo done", Duration::from_secs(10)).unwrap();

        assert_eq!(output.stdout, b"done\n");
    }

    #[test]
    fn output_beyond_the_limits_is_drained_and_dropped() {
        // 3 MiB on stdout and 64 KiB on stderr would block a child that nobody reads.
        let script = "head -c 3145728 /dev/zero; head -c 65536 /dev/zero >&2";

        let output = shell(script, Duration::from_secs(20)).unwrap();

        assert_eq!(output.stdout.len(), MAX_OUTPUT + 1);
        assert_eq!(output.stderr.len(), STDERR_LIMIT);
    }

    #[test]
    fn a_child_that_outlives_the_deadline_is_killed_and_reaped() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let script = format!("echo $$ > '{}'; sleep 30", pid_file.display());
        let started = Instant::now();

        let result = shell(&script, Duration::from_millis(300));

        assert_eq!(result.err().as_deref(), Some("timed out"));
        assert!(started.elapsed() < Duration::from_secs(10));
        let pid: libc::pid_t = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // SAFETY: signal 0 only checks that the process exists; no memory is touched.
        assert_ne!(unsafe { libc::kill(pid, 0) }, 0, "child {pid} still runs");
    }
}
