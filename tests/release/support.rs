//! Helpers shared by the `release_*` test crates (each includes this file with `#[path]`).
//! Builders for the two ways a fake ssh asks for a password (through the wrapper, or started
//! directly and binding itself), and for watching the release-record directory.
#![allow(dead_code, reason = "each release test crate uses a different subset")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::common::{ORIG_ASKPASS_EXE, Sandbox, guarded, ssh_pass_exe};

pub const PASSWORD_PROMPT: &str = "admin@10.0.0.1's password: ";
pub const ORIG_ANSWER: &[u8] = b"orig-answer\n";
const POLL: Duration = Duration::from_millis(10);
const PATIENCE: Duration = Duration::from_secs(20);

/// Installs `orig-askpass` and returns its path.
pub fn install_orig_askpass(sandbox: &Sandbox) -> PathBuf {
    sandbox.install("orig-askpass", ORIG_ASKPASS_EXE);
    sandbox.bin_dir().join("orig-askpass")
}

/// Plain wrapper mode: `ssh-pass --pass <entry> admin@10.0.0.1`; fake-ssh asks `prompts`
/// (LF separated, see `FAKE_SSH_PROMPTS`). The operator's askpass is `orig-askpass`.
pub fn wrapper(sandbox: &Sandbox, entry: &str, prompts: &str) -> Command {
    let orig = install_orig_askpass(sandbox);
    let mut cmd = sandbox.ssh_pass(&["--pass", entry, "admin@10.0.0.1"]);
    cmd.env("FAKE_SSH_PROMPTS", prompts)
        .env("SSH_ASKPASS", orig);
    cmd
}

/// Generic mode: `ssh-pass --pass router -- <program> <args>` with the same environment as
/// `wrapper`, and the catch-all config of the entry `router` (every destination maps to it).
pub fn generic(sandbox: &Sandbox, prompts: &str, command: &[&str]) -> Command {
    let orig = install_orig_askpass(sandbox);
    sandbox.catch_all_config("router");
    let mut args = vec!["--pass", "router", "--"];
    args.extend_from_slice(command);
    let mut cmd = sandbox.ssh_pass(&args);
    cmd.env("FAKE_SSH_PROMPTS", prompts)
        .env("SSH_ASKPASS", orig);
    cmd
}

/// The environment of a fake ssh started without the wrapper: ssh-pass as `SSH_ASKPASS`,
/// `orig-askpass` behind it, the entry, and the prompts to ask.
pub fn askpass_env(sandbox: &Sandbox, cmd: &mut Command, prompts: &str) {
    let orig = install_orig_askpass(sandbox);
    cmd.env("SSH_ASKPASS", ssh_pass_exe())
        .env("SSH_PASS_ORIG_ASKPASS", orig)
        .env("SSH_PASS_ENTRY", "router")
        .env("FAKE_SSH_PROMPTS", prompts);
}

/// A fake ssh named `program` (a file in `bin/`) started without the wrapper. It makes itself
/// the wrapper (`FAKE_SSH_SELF_BIND`).
pub fn self_bound(sandbox: &Sandbox, program: &str, prompts: &str) -> Command {
    let mut cmd = sandbox.command(sandbox.bin_dir().join(program));
    cmd.arg("admin@10.0.0.1").env("FAKE_SSH_SELF_BIND", "1");
    askpass_env(sandbox, &mut cmd, prompts);
    cmd
}

/// Gives the process started from `cmd` (and so every process below it) the default action for
/// the four handled signals, whatever the test runner inherited. A runner started in the
/// background has SIGINT and SIGQUIT ignored, and ssh-pass leaves an ignored signal alone.
pub fn default_dispositions(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure calls `signal`, which is async-signal-safe, and nothing else.
    unsafe {
        cmd.pre_exec(|| {
            for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM, libc::SIGQUIT] {
                libc::signal(signal, libc::SIG_DFL);
            }
            Ok(())
        });
    }
}

/// Keeps descriptors that the test runner inherited (GitHub's runner leaks some) out of the process
/// started from `cmd`. The real ssh closes them when it starts.
#[allow(
    dead_code,
    reason = "only part of the helpers is used by each test crate"
)]
pub fn without_inherited_descriptors(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure calls `fcntl`, which is async-signal-safe, and nothing else. A descriptor
    // that is not open only makes it fail.
    unsafe {
        cmd.pre_exec(|| {
            for fd in 3..1024 {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            Ok(())
        });
    }
}

/// Names of the release records.
pub fn record_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// Waits for a child that the test started itself, because `Sandbox::run` would replace the
/// streams under test. For runs that write little: a piped output is read after the exit.
pub fn finish_bounded(cmd: &mut Command) -> Output {
    let mut child = guarded(cmd).spawn().expect("start the process");
    let deadline = Instant::now() + PATIENCE;
    while child.try_wait().expect("wait for the process").is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("the process did not end");
        }
        thread::sleep(POLL);
    }
    child.wait_with_output().expect("collect the output")
}

/// Polls `condition` until it holds; fails the test after 20 s.
pub fn wait_until(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(POLL);
    }
}

/// Runs `action` on another thread once `path` exists. For observing a process that is held
/// at a known point while the main thread waits for it to finish.
pub fn when_exists<T: Send + 'static>(
    path: PathBuf,
    action: impl FnOnce() -> T + Send + 'static,
) -> JoinHandle<T> {
    thread::spawn(move || {
        wait_until(&path.display().to_string(), || path.exists());
        action()
    })
}

/// Waits for the first release record in `dir`, then runs `action` with its path. ssh-pass creates
/// the file and then writes it, so a record that is still empty is not there yet.
pub fn when_record_exists<T: Send + 'static>(
    dir: PathBuf,
    action: impl FnOnce(PathBuf) -> T + Send + 'static,
) -> JoinHandle<T> {
    thread::spawn(move || {
        let written = || {
            let path = dir.join(record_names(&dir).first()?);
            (fs::metadata(&path).ok()?.len() > 0).then_some(path)
        };
        wait_until("a written release record", || written().is_some());
        action(written().expect("the record stays while the backend read is held"))
    })
}

/// PID of the only child of `parent` (the askpass process of a fake ssh).
pub fn only_child_of(parent: u32) -> u32 {
    let out = Command::new("pgrep")
        .args(["-P", &parent.to_string()])
        .output()
        .expect("run pgrep");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut pids = text.split_whitespace();
    let pid = pids
        .next()
        .unwrap_or_else(|| panic!("no child of {parent}"));
    assert!(pids.next().is_none(), "more than one child of {parent}");
    pid.parse().expect("pgrep prints PIDs")
}

/// Contents of a text record of the fake ssh (`pid`, `start`, ...) as a trimmed string.
pub fn text_record(sandbox: &Sandbox, name: &str) -> String {
    String::from_utf8(sandbox.record(name)).expect("UTF-8 record")
}
