//! Minimal shared test support (extended by the test-infrastructure task): a sandbox with a
//! fake `ssh` first in `PATH`, a fake-backend state file and a timeout-guarded runner.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use tempfile::TempDir;

pub const CANARY: &str = "canary-7f3a9c";
const TEST_TIMEOUT: Duration = Duration::from_secs(30);

pub fn ssh_pass_exe() -> &'static str {
    env!("CARGO_BIN_EXE_ssh-pass")
}

/// One test's private directories: `bin/` (holds `ssh`), `records/` (fake-ssh output) and the
/// fake-backend state file location. The backend state file is absent, which selects the
/// preloaded state (entry `router` = canary).
pub struct Sandbox {
    root: TempDir,
}

impl Sandbox {
    pub fn new() -> Self {
        let root = tempfile::tempdir().expect("create sandbox");
        fs::create_dir(root.path().join("bin")).unwrap();
        fs::create_dir(root.path().join("records")).unwrap();
        let sandbox = Self { root };
        fs::copy(
            env!("CARGO_BIN_EXE_fake-ssh"),
            sandbox.bin_dir().join("ssh"),
        )
        .unwrap();
        sandbox
    }

    pub fn bin_dir(&self) -> PathBuf {
        self.root.path().join("bin")
    }

    pub fn records_dir(&self) -> PathBuf {
        self.root.path().join("records")
    }

    /// Installs an executable shell script named `name` into `bin/`.
    pub fn install_script(&self, name: &str, body: &str) {
        let path = self.bin_dir().join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// `ssh-pass` with a clean environment: fake `ssh` first in `PATH`, fake backend selected.
    pub fn ssh_pass(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(ssh_pass_exe());
        cmd.args(args)
            .env_clear()
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.bin_dir().display()),
            )
            .env("SSH_PASS_TEST_BACKEND", self.root.path().join("state"))
            .env("FAKE_SSH_RECORD_DIR", self.records_dir());
        cmd
    }

    pub fn record(&self, name: &str) -> Vec<u8> {
        read_record(&self.records_dir(), name)
    }

    /// A NUL-separated record (argv, env) as strings.
    pub fn record_list(&self, name: &str) -> Vec<String> {
        let raw = self.record(name);
        let mut items: Vec<String> = raw
            .split(|b| *b == 0)
            .map(|item| String::from_utf8_lossy(item).into_owned())
            .collect();
        items.pop(); // every item is NUL-terminated, so the last split piece is empty
        items
    }
}

fn read_record(dir: &Path, name: &str) -> Vec<u8> {
    fs::read(dir.join(name)).unwrap_or_else(|e| panic!("record `{name}` missing: {e}"))
}

/// Runs the command to completion; kills it and fails the test after 30 s.
pub fn run(cmd: &mut Command) -> Output {
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let pid = child.id();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(TEST_TIMEOUT) {
        Ok(output) => output.expect("wait for child"),
        Err(_) => {
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status();
            panic!("process {pid} still running after {TEST_TIMEOUT:?}");
        }
    }
}
