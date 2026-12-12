//! The `ssh -V` probe: runs a command with a deadline and returns what it printed.

use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;

/// After the kill, how long to wait for the probe to be reaped.
const REAP_GRACE: Duration = Duration::from_secs(1);
/// `ssh -V` prints one short line; anything beyond this is not read.
const PROBE_READ_LIMIT: u64 = 4096;

#[derive(Debug)]
pub(super) enum ProbeError {
    Spawn(io::Error),
    /// The thread that reads the probe's output could not be started.
    Thread(io::Error),
    TimedOut,
}

/// Runs `command` and returns its combined stdout and stderr. A command that has not finished
/// after `timeout` is killed together with its process group and reaped.
pub(super) fn probe(mut command: Command, timeout: Duration) -> Result<String, ProbeError> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Own group, so a probe that forked cannot outlive the kill.
        .process_group(0)
        .spawn()
        .map_err(ProbeError::Spawn)?;
    let pid = child.id();
    let (sender, receiver) = mpsc::channel();
    // A thread, because reading the pipes blocks for as long as the probe runs.
    let reader = thread::Builder::new()
        .name("ssh-version-probe".to_owned())
        .spawn(move || drop(sender.send(collect_and_reap(&mut child))));
    if let Err(error) = reader {
        // The child moved into the closure and is gone with it; stop the probe itself.
        kill_group(pid);
        return Err(ProbeError::Thread(error));
    }
    match receiver.recv_timeout(timeout) {
        Ok(text) => Ok(text),
        Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
            kill_group(pid);
            // The killed probe closes its pipes, so the thread finishes and reaps it.
            drop(receiver.recv_timeout(REAP_GRACE));
            Err(ProbeError::TimedOut)
        }
    }
}

fn collect_and_reap(child: &mut Child) -> String {
    let mut text = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        drop(stdout.take(PROBE_READ_LIMIT).read_to_end(&mut text));
    }
    if let Some(stderr) = child.stderr.take() {
        drop(stderr.take(PROBE_READ_LIMIT).read_to_end(&mut text));
    }
    drop(child.wait());
    String::from_utf8_lossy(&text).into_owned()
}

pub(crate) fn kill_group(pid: u32) {
    let Ok(group) = libc::pid_t::try_from(pid) else {
        return;
    };
    // SAFETY: kill takes two integers and touches no memory; a negative PID names the process
    // group that `process_group(0)` made the probe the leader of.
    unsafe { libc::kill(-group, libc::SIGKILL) };
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Instant;

    use super::*;

    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    fn process_exists(pid: libc::pid_t) -> bool {
        // SAFETY: signal 0 only checks that the process exists; no memory is touched.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    /// Polls `condition` every 20 ms until it holds; false if `limit` passes first.
    fn eventually(limit: Duration, mut condition: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + limit;
        while !condition() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        condition()
    }

    fn read_pid(file: &Path) -> libc::pid_t {
        std::fs::read_to_string(file)
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    #[test]
    fn probe_returns_stdout_and_stderr_combined() {
        let text = probe(shell("echo out; echo err >&2"), Duration::from_secs(10)).unwrap();

        assert_eq!(text, "out\nerr\n");
    }

    #[test]
    fn probe_kills_a_command_that_outlives_the_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        let script = format!("echo $$ > '{}'; sleep 30", pid_file.display());

        let result = probe(shell(&script), Duration::from_secs(1));

        assert!(matches!(result, Err(ProbeError::TimedOut)), "{result:?}");
        let pid = read_pid(&pid_file);
        assert!(
            eventually(Duration::from_secs(10), || !process_exists(pid)),
            "probe process {pid} is still running after the timeout"
        );
    }

    #[test]
    fn probe_of_a_missing_program_is_a_spawn_error() {
        let result = probe(Command::new("/nonexistent/ssh"), Duration::from_secs(1));

        assert!(matches!(result, Err(ProbeError::Spawn(_))), "{result:?}");
    }
}
