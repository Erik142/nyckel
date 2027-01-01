//! One E2E test's private world: HOME, TMPDIR, XDG_RUNTIME_DIR and the fake backend state
//! file in a temporary directory, the real `ssh` from `PATH`, and the canary guard at the end.

use std::cell::RefCell;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard, PoisonError};

use tempfile::TempDir;

use super::log::SshdLog;
use super::{E2eEnv, Server, find_in_path};
use crate::common::canary::{self, ScanTargets};
use crate::common::executable::{copy_executable, write_script};
use crate::common::{FAKE_OP_EXE, FakeStore, nyckel_exe, op_audit, op_guard, run};

/// The OpenSSH programs the scenarios start; each is linked into the world's `bin/` when the
/// caller's `PATH` has it.
const CLIENT_PROGRAMS: [&str; 2] = ["ssh", "scp"];

/// The servers' logs are shared, so two tests must not run against them at once.
static ONE_TEST_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Links the client programs found on the caller's `PATH` into `bin` (NFR-12, NFR-20), in the place
/// of a fake with the same name.
pub fn link_client_programs(bin: &Path) {
    let found = CLIENT_PROGRAMS
        .iter()
        .filter_map(|name| find_in_path(name).map(|real| (bin.join(name), real)));
    for (link, real) in found {
        if link.exists() {
            fs::remove_file(&link).expect("remove the fake");
        }
        symlink(real, link).expect("link the client program");
    }
}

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
        for dir in ["bin", "home", "tmp", "xdg", "config", "op-records"] {
            fs::create_dir(world.path(dir)).unwrap();
        }
        op_guard::register_sandbox(world.root.path());
        link_client_programs(&world.path("bin"));
        world
    }

    /// Installs the fake `op` into this world's `bin/` (SC-202): `op` resolves to it and
    /// serves `rows` (`(reference, value)`). Without this call `op` resolves to nothing.
    pub fn install_fake_op(&self, rows: &[(&str, &str)]) {
        copy_executable(FAKE_OP_EXE, self.path("bin").join("op"));
        let table: String = rows.iter().map(|(r, v)| format!("{r}\t{v}\n")).collect();
        fs::write(self.path("optable"), table).unwrap();
    }

    /// The kinds the fake `op` logged (`version`, `read`, `other`), in order.
    pub fn op_invocations(&self) -> Vec<String> {
        fs::read_to_string(self.path("op-records").join("invocations"))
            .map(|log| log.lines().map(str::to_owned).collect())
            .unwrap_or_default()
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
        write_script(&path, body);
        path
    }

    /// `nyckel --pass <entry> -F <config> <tail>`: plain wrapper mode.
    pub fn wrapper(&self, entry: &str, tail: &[&str]) -> Command {
        let config = self.env.ssh_config.to_string_lossy().into_owned();
        let mut cmd = Command::new(nyckel_exe());
        cmd.args(["--pass", entry, "-F", &config]).args(tail);
        self.apply_env(&mut cmd);
        cmd
    }

    /// `nyckel --pass <entry> -- <program> -F <config> <tail>`: generic mode, with the
    /// catch-all config file of `entry` (every destination maps to it).
    pub fn generic(&self, entry: &str, program: &str, tail: &[&str]) -> Command {
        self.catch_all_config(entry);
        let config = self.env.ssh_config.to_string_lossy().into_owned();
        let mut cmd = Command::new(nyckel_exe());
        cmd.args(["--pass", entry, "--", program, "-F", &config])
            .args(tail);
        self.apply_env(&mut cmd);
        cmd
    }

    /// `nyckel -F <config> <tail>`: mapping mode, the entry comes from the config file.
    pub fn mapping(&self, tail: &[&str]) -> Command {
        let config = self.env.ssh_config.to_string_lossy().into_owned();
        let mut cmd = Command::new(nyckel_exe());
        cmd.args(["-F", &config]).args(tail);
        self.apply_env(&mut cmd);
        cmd
    }

    /// `nyckel explain -F <ssh_config> <tail>`; `ssh_config` defaults to the E2E one.
    pub fn explain(&self, ssh_config: Option<&Path>, tail: &[&str]) -> Command {
        let config = ssh_config.unwrap_or(&self.env.ssh_config);
        let mut cmd = Command::new(nyckel_exe());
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

    /// Writes the config file of nyckel: one rule, `match = "*"`, mode 0600.
    pub fn catch_all_config(&self, entry: &str) {
        self.write_config(&format!("[[host]]\nmatch = \"*\"\nentry = \"{entry}\"\n"));
    }

    /// Where the config file of nyckel lives in this world (`<P>` in the scenarios).
    pub fn config_file(&self) -> PathBuf {
        self.path("config").join("nyckel").join("config.toml")
    }

    /// `nyckel --ssh -F <ssh_config> <tail>`: pass-through, no entry and no host check.
    pub fn pass_through(&self, tail: &[&str]) -> Command {
        let mut cmd = Command::new(nyckel_exe());
        cmd.args(["--ssh", "-F"])
            .arg(&self.env.ssh_config)
            .args(tail);
        self.apply_env(&mut cmd);
        cmd
    }

    /// Writes the config file of nyckel (mode 0600), replacing any earlier one.
    pub fn write_config(&self, text: &str) {
        let file = self.config_file();
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, text).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// The real `ssh` on its own (no nyckel), one password try, with the E2E config.
    pub fn plain_ssh(&self, tail: &[&str]) -> Command {
        let mut cmd = Command::new(self.path("bin").join("ssh"));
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

    /// Environment, after clearing the inherited one: `PATH` is the world's own `bin/` (the
    /// linked client programs and, when installed, the fake `op`) and the system directories
    /// that hold no `op`; the sandbox directories and the fake backend. Nothing else is
    /// inherited, in particular no agent. The `PATH` is checked like every other (NFR-21).
    fn apply_env(&self, cmd: &mut Command) {
        let path = format!("{}:/usr/bin:/bin", self.path("bin").display());
        op_guard::assert_path(OsStr::new(&path));
        op_guard::clear_env(cmd)
            .env("PATH", path)
            .env("HOME", self.path("home"))
            .env("TMPDIR", self.path("tmp"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("NYCKEL_TEST_BACKEND", self.path("state"))
            .env("FAKE_OP_RECORD_DIR", self.path("op-records"))
            .env("FAKE_OP_TABLE_FILE", self.path("optable"));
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
        op_guard::unregister_sandbox(self.root.path());
        if !std::thread::panicking() {
            op_audit::assert_allowed(&self.path("op-records"));
            self.assert_no_canary();
        }
    }
}
