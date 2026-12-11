//! Process runner with a timeout (spec: every scenario runs under 30 s). The child leads its
//! own process group; on timeout the whole group is killed, so no grandchild survives a failed
//! test, and the test fails instead of hanging.

use std::io::Write;
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

pub const TEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The process did not finish in time; its process group has been killed.
#[derive(Debug, PartialEq, Eq)]
pub struct TimedOut {
    pub pid: u32,
    pub after: Duration,
}

/// Runs `cmd` with `stdin_bytes` on stdin (then end of file) and collects its output.
/// Returns `TimedOut` after `timeout`, having killed the process group.
pub fn run_for(
    cmd: &mut Command,
    stdin_bytes: &[u8],
    timeout: Duration,
) -> Result<Output, TimedOut> {
    let mut child = cmd
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot spawn {:?}: {e}", cmd.get_program()));
    let pid = child.id();
    let mut stdin = child.stdin.take().expect("stdin was requested as piped");
    let input = stdin_bytes.to_vec();
    // A thread, so a child that never reads cannot block the runner; EPIPE is expected then.
    thread::spawn(move || drop(stdin.write_all(&input)));
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || drop(tx.send(child.wait_with_output())));
    match rx.recv_timeout(timeout) {
        Ok(output) => Ok(output.expect("wait for child")),
        Err(_) => {
            kill_group(pid);
            Err(TimedOut {
                pid,
                after: timeout,
            })
        }
    }
}

/// SIGKILLs the process group led by `pid`.
pub fn kill_group(pid: u32) {
    // SAFETY: kill with a negative PID signals a process group; no memory is involved.
    unsafe { libc::kill(-(pid as libc::pid_t), libc::SIGKILL) };
}

/// Runs to completion with empty stdin; fails the test after 30 s.
pub fn run(cmd: &mut Command) -> Output {
    run_with_stdin(cmd, b"")
}

/// Like `run`, with `stdin_bytes` on stdin.
pub fn run_with_stdin(cmd: &mut Command, stdin_bytes: &[u8]) -> Output {
    run_for(cmd, stdin_bytes, TEST_TIMEOUT).unwrap_or_else(|t| {
        panic!(
            "process {} still running after {:?}; killed its group",
            t.pid, t.after
        )
    })
}
