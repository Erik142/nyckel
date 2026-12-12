//! One E2E test's private world: HOME, TMPDIR, XDG_RUNTIME_DIR and the fake backend state
//! file in a temporary directory, the real `ssh` from `PATH`, and the canary guard at the end.

use std::cell::RefCell;
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard, PoisonError};

use tempfile::TempDir;

use super::log::SshdLog;
use super::{E2eEnv, Server};
use crate::common::canary::{self, ScanTargets};
use crate::common::{FakeStore, run, ssh_pass_exe};

/// The servers' logs are shared, so two tests must not run against them at once.
static ONE_TEST_AT_A_TIME: Mutex<()> = Mutex::new(());

pub struct World {
    pub env: E2eEnv,
    root: TempDir,
    stderr_log: RefCell<Vec<Vec<u8>>>,
    _serial: MutexGuard<'static, ()>,
}

impl World {
    pub fn new(env: &E2eEnv) -> Self {
        let serial = ONE_TEST_AT_A_TIME
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let world = Self {
            env: env.clone(),
            root: tempfile::tempdir().expect("create E2E sandbox"),
            stderr_log: RefCell::new(Vec::new()),
            _serial: serial,
        };
        for dir in ["home", "tmp", "xdg", "config"] {
            fs::create_dir(world.path(dir)).unwrap();
        }
        world
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    pub fn tmp_dir(&self) -> PathBuf {
        self.path("tmp")
    }

    pub fn store(&self) -> FakeStore {
        FakeStore::new(&self.path("state"))
    }

    pub fn log(&self, server: Server) -> SshdLog {
        SshdLog::mark(&self.env, server)
    }

    /// Writes an executable shell script into the sandbox and returns its path.
    pub fn script(&self, name: &str, body: &str) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// `ssh-pass --pass <entry> -F <config> <tail>`: plain wrapper mode.
    pub fn wrapper(&self, entry: &str, tail: &[&str]) -> Command {
        let config = self.env.ssh_config.to_string_lossy().into_owned();
        let mut cmd = Command::new(ssh_pass_exe());
        cmd.args(["--pass", entry, "-F", &config]).args(tail);
        self.apply_env(&mut cmd);
        cmd
    }

    /// `ssh-pass --pass <entry> -- <program> -F <config> <tail>`: generic mode, with the
    /// catch-all config file of `entry` (every destination maps to it).
    pub fn generic(&self, entry: &str, program: &str, tail: &[&str]) -> Command {
        self.catch_all_config(entry);
        let config = self.env.ssh_config.to_string_lossy().into_owned();
        let mut cmd = Command::new(ssh_pass_exe());
        cmd.args(["--pass", entry, "--", program, "-F", &config])
            .args(tail);
        self.apply_env(&mut cmd);
        cmd
    }

    /// `ssh-pass -F <config> <tail>`: mapping mode, the entry comes from the config file.
    pub fn mapping(&self, tail: &[&str]) -> Command {
        let config = self.env.ssh_config.to_string_lossy().into_owned();
        let mut cmd = Command::new(ssh_pass_exe());
        cmd.args(["-F", &config]).args(tail);
        self.apply_env(&mut cmd);
        cmd
    }

    /// `ssh-pass explain -F <ssh_config> <tail>`; `ssh_config` defaults to the E2E one.
    pub fn explain(&self, ssh_config: Option<&Path>, tail: &[&str]) -> Command {
        let config = ssh_config.unwrap_or(&self.env.ssh_config);
        let mut cmd = Command::new(ssh_pass_exe());
        cmd.arg("explain").arg("-F").arg(config).args(tail);
        self.apply_env(&mut cmd);
        cmd
    }

    /// Writes an OpenSSH client config file into the sandbox and returns its path.
    pub fn ssh_config_file(&self, text: &str) -> PathBuf {
        let path = self.path("ssh_config_custom");
        fs::write(&path, text).unwrap();
        path
    }

    /// Writes the config file of ssh-pass: one rule, `match = "*"`, mode 0600.
    pub fn catch_all_config(&self, entry: &str) {
        self.write_config(&format!("[[host]]\nmatch = \"*\"\nentry = \"{entry}\"\n"));
    }

    /// Where the config file of ssh-pass lives in this world (`<P>` in the scenarios).
    pub fn config_file(&self) -> PathBuf {
        self.path("config").join("ssh-pass").join("config.toml")
    }

    /// `ssh-pass --ssh -F <ssh_config> <tail>`: pass-through, no entry and no host check.
    pub fn pass_through(&self, tail: &[&str]) -> Command {
        let mut cmd = Command::new(ssh_pass_exe());
        cmd.args(["--ssh", "-F"])
            .arg(&self.env.ssh_config)
            .args(tail);
        self.apply_env(&mut cmd);
        cmd
    }

    /// Writes the config file of ssh-pass (mode 0600), replacing any earlier one.
    pub fn write_config(&self, text: &str) {
        let file = self.config_file();
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, text).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// The real `ssh` on its own (no ssh-pass), one password try, with the E2E config.
    pub fn plain_ssh(&self, tail: &[&str]) -> Command {
        let mut cmd = Command::new("ssh");
        cmd.arg("-F")
            .arg(&self.env.ssh_config)
            .args(["-o", "NumberOfPasswordPrompts=1"])
            .args(tail);
        self.apply_env(&mut cmd);
        cmd
    }

    /// Runs `cmd` (30 s limit) and keeps its stderr for the canary guard.
    pub fn run(&self, cmd: &mut Command) -> Output {
        let output = run(cmd);
        self.stderr_log.borrow_mut().push(output.stderr.clone());
        output
    }

    /// Environment: the caller's `PATH` (so the client under test is found), the sandbox
    /// directories and the fake backend. Nothing else is inherited, in particular no agent.
    fn apply_env(&self, cmd: &mut Command) {
        let path = env::var_os("PATH").expect("PATH is set");
        cmd.env_clear()
            .env("PATH", path)
            .env("HOME", self.path("home"))
            .env("TMPDIR", self.path("tmp"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("SSH_PASS_TEST_BACKEND", self.path("state"));
        if cfg!(target_os = "linux") {
            cmd.env("XDG_RUNTIME_DIR", self.path("xdg"));
        }
    }

    fn assert_no_canary(&self) {
        let stderr = self.stderr_log.borrow();
        canary::assert_clean(&ScanTargets {
            dirs: vec![
                self.path("home"),
                self.path("tmp"),
                self.path("xdg"),
                self.path("config"),
            ],
            records: self.path("no-records"),
            stderr: &stderr,
            state_file: self.path("state"),
        });
    }
}

impl Drop for World {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.assert_no_canary();
        }
    }
}
