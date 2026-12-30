//! Shared test support: a sandbox with fake executables first in `PATH`, a fake-backend state
//! file, a timeout-guarded runner, a pty harness, the canary guard and the safety guard
//! (`op_guard`: no test `PATH` reaches a real `op`, and nyckel under test is a fake-backend
//! build).
//!
//! Every `Sandbox` runs the canary guard when it is dropped, so each test that uses it is
//! checked for secret leaks (SC-66) without calling anything.
#![allow(
    dead_code,
    reason = "each test crate uses a different subset of the shared support"
)]

pub mod canary;
pub mod executable;
pub mod fake_store;
pub mod op_audit;
pub mod op_guard;
pub mod pty;
pub mod runner;
pub mod tmux;

use std::cell::RefCell;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

#[allow(unused_imports, reason = "each test crate uses a different subset")]
pub use fake_store::{FakeStore, StoreMode};
#[allow(unused_imports, reason = "each test crate uses a different subset")]
pub use runner::TimedOut;

pub const CANARY: &str = "canary-7f3a9c";
/// The old name of the project: the old service and the directory of the old config file.
pub const OLD_NAME: &str = "ssh-pass";
/// The secret that the fake `op` serves for `op://Infra/router/password` (SC-180).
pub const OP_CANARY: &str = "op-canary-4b1d9e";

/// Test knobs of nyckel for `ssh -V` with `ssh -G`, and for `op --version`.
pub const SSH_LIMIT: &str = "NYCKEL_TEST_SSH_TIMEOUT_MS";
pub const OP_VERSION_LIMIT: &str = "NYCKEL_TEST_OP_VERSION_TIMEOUT_MS";
/// The limit in tests that are not about it: the product's 5 s can pass on a loaded machine
/// before the program has even started. Less than the 30 s of the runner, so that a program that
/// hangs still ends with the message of nyckel.
const WIDE_LIMIT_MS: &str = "20000";

pub fn nyckel_exe() -> &'static str {
    env!("CARGO_BIN_EXE_nyckel")
}

pub const FAKE_SSH_EXE: &str = env!("CARGO_BIN_EXE_fake-ssh");
pub const CHAIN_EXE: &str = env!("CARGO_BIN_EXE_chain");
pub const SSH_RUNNER_EXE: &str = env!("CARGO_BIN_EXE_ssh-runner");
pub const ORIG_ASKPASS_EXE: &str = env!("CARGO_BIN_EXE_orig-askpass");
pub const FAKE_OP_EXE: &str = env!("CARGO_BIN_EXE_fake-op");

/// The guard (NFR-21, NFR-25) applied to `cmd` right before a direct `.status()`, `.output()`
/// or `.spawn()`: `common::guarded(&mut cmd).status()`. Prefer `run` where its stdin and
/// timeout handling fit.
pub fn guarded(cmd: &mut Command) -> &mut Command {
    op_guard::assert_startable(cmd);
    cmd
}

/// `runner::run`, after the safety guard (NFR-21, NFR-25) has accepted `cmd`.
pub fn run(cmd: &mut Command) -> Output {
    op_guard::assert_startable(cmd);
    runner::run(cmd)
}

/// `runner::run_with_stdin`, after the safety guard.
pub fn run_with_stdin(cmd: &mut Command, stdin_bytes: &[u8]) -> Output {
    op_guard::assert_startable(cmd);
    runner::run_with_stdin(cmd, stdin_bytes)
}

/// `runner::run_for`, after the safety guard.
pub fn run_for(
    cmd: &mut Command,
    stdin_bytes: &[u8],
    timeout: std::time::Duration,
) -> Result<Output, TimedOut> {
    op_guard::assert_startable(cmd);
    runner::run_for(cmd, stdin_bytes, timeout)
}

/// The test executables every sandbox installs, and the file name each gets in `bin/`.
const FAKES: [(&str, &str); 5] = [
    ("op", FAKE_OP_EXE),
    ("ssh", FAKE_SSH_EXE),
    ("ssh-runner", SSH_RUNNER_EXE),
    ("scp", env!("CARGO_BIN_EXE_fake-scp")),
    ("git", env!("CARGO_BIN_EXE_fake-git")),
];

/// One test's private directories under a temporary root:
/// - `bin/`: first in `PATH`; holds fake `ssh`, `scp`, `git`, `op` and `ssh-runner`; `PATH` is
///   `bin/:/usr/bin:/bin`, which holds no real `op` (NFR-20);
/// - `records/`: fake-ssh output, with `scp/`, `git/`, `orig/`, `child/` and `op/` for the others;
/// - `home/`, `tmp/`, `xdg/`, `config/`: `HOME`, `TMPDIR`, `XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`;
/// - `state`: the fake-backend state file (absent = preloaded `router` entry);
/// - `optable`: the items of the fake `op` (absent = the one default item, `op_table`).
pub struct Sandbox {
    root: TempDir,
    stderr_log: RefCell<Vec<Vec<u8>>>,
}

impl Sandbox {
    pub fn new() -> Self {
        let sandbox = Self {
            root: tempfile::tempdir().expect("create sandbox"),
            stderr_log: RefCell::new(Vec::new()),
        };
        for dir in ["bin", "home", "tmp", "xdg", "config"] {
            fs::create_dir(sandbox.path(dir)).unwrap();
        }
        op_guard::register_sandbox(sandbox.root.path());
        for sub in ["", "scp", "git", "orig", "child", "op"] {
            fs::create_dir_all(sandbox.records_dir().join(sub)).unwrap();
        }
        for (name, exe) in FAKES {
            sandbox.install(name, exe);
        }
        sandbox
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    pub fn bin_dir(&self) -> PathBuf {
        self.path("bin")
    }

    pub fn records_dir(&self) -> PathBuf {
        self.path("records")
    }

    pub fn home_dir(&self) -> PathBuf {
        self.path("home")
    }

    /// The config file of nyckel inside the sandbox (`XDG_CONFIG_HOME` points at `config/`).
    pub fn config_path(&self) -> PathBuf {
        self.path("config").join("nyckel").join("config.toml")
    }

    /// Writes the config file with mode 0600 (BR-28 b accepts it).
    pub fn write_config(&self, text: &str) {
        self.write_config_mode(text, 0o600);
    }

    /// Writes the config file with the given permission bits (for the checks of BR-28 b).
    pub fn write_config_mode(&self, text: &str, mode: u32) {
        let path = self.config_path();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A config file whose only rule matches every destination and names `entry`.
    pub fn catch_all_config(&self, entry: &str) {
        self.write_config(&format!("[[host]]\nmatch = \"*\"\nentry = \"{entry}\"\n"));
    }

    pub fn state_file(&self) -> PathBuf {
        self.path("state")
    }

    /// Where the fake `op` records its invocations (`invocations`, `argv_read`, ...).
    pub fn op_records_dir(&self) -> PathBuf {
        self.records_dir().join("op")
    }

    /// The items of the fake `op`: one `(reference, value)` row each. Kept outside the scanned
    /// directories, like the fake-backend state file, because it holds secrets.
    pub fn op_table(&self, rows: &[(&str, &str)]) {
        let text: String = rows.iter().map(|(r, v)| format!("{r}\t{v}\n")).collect();
        fs::write(self.path("optable"), text).unwrap();
    }

    /// Removes the fake `op` from `bin/`: `op` then resolves to nothing (SC-183 row).
    pub fn remove_op(&self) {
        fs::remove_file(self.bin_dir().join("op")).unwrap();
    }

    /// The kinds the fake `op` logged, one per invocation, in order (`version`, `read`,
    /// `other`); empty when it never ran.
    pub fn op_invocations(&self) -> Vec<String> {
        fs::read_to_string(self.op_records_dir().join("invocations"))
            .map(|log| log.lines().map(str::to_owned).collect())
            .unwrap_or_default()
    }

    /// A NUL-separated record of the fake `op` (`argv_read`, `env_version`, ...) as strings.
    pub fn op_record_list(&self, name: &str) -> Vec<String> {
        split_nul(&read_record(&self.op_records_dir(), name))
    }

    pub fn fake_store(&self) -> FakeStore {
        FakeStore::new(&self.state_file())
    }

    /// Copies the executable at `source` into `bin/` as `name` (for example `ssh2`, `notssh`,
    /// `chain`, `orig-askpass`).
    pub fn install(&self, name: &str, source: &str) {
        executable::copy_executable(source, self.bin_dir().join(name));
    }

    /// Installs an executable shell script named `name` into `bin/`.
    pub fn install_script(&self, name: &str, body: &str) {
        executable::write_script(self.bin_dir().join(name), body);
    }

    /// Where release records live (DN-04): `$XDG_RUNTIME_DIR/nyckel` on Linux,
    /// `$TMPDIR/nyckel-<uid>` on macOS. The sandbox sets only the variable that applies.
    pub fn release_record_dir(&self) -> PathBuf {
        if cfg!(target_os = "linux") {
            return self.path("xdg").join("nyckel");
        }
        // SAFETY: getuid cannot fail and takes no arguments.
        let uid = unsafe { libc::getuid() };
        self.path("tmp").join(format!("nyckel-{uid}"))
    }

    /// Environment builder: clears the environment, then sets a `PATH` with `bin/` first,
    /// `HOME`, `TMPDIR` (and `XDG_RUNTIME_DIR` on Linux), the fake backend, wide time limits for
    /// the version checks and `ssh -G`, and the record directories of the fake executables.
    pub fn apply_env(&self, cmd: &mut Command) {
        let path = format!("{}:/usr/bin:/bin", self.bin_dir().display());
        // The default PATH is checked like every other one (SC-201).
        op_guard::assert_path(OsStr::new(&path));
        op_guard::clear_env(cmd)
            .env("PATH", path)
            .env("HOME", self.home_dir())
            .env("TMPDIR", self.path("tmp"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("NYCKEL_TEST_BACKEND", self.state_file())
            .env(SSH_LIMIT, WIDE_LIMIT_MS)
            .env(OP_VERSION_LIMIT, WIDE_LIMIT_MS)
            .env("FAKE_OP_RECORD_DIR", self.op_records_dir())
            .env("FAKE_OP_TABLE_FILE", self.path("optable"))
            .env("FAKE_SSH_RECORD_DIR", self.records_dir())
            .env(
                "FAKE_SSH_CHILD_RECORD_DIR",
                self.records_dir().join("child"),
            )
            .env("FAKE_SCP_RECORD_DIR", self.records_dir().join("scp"))
            .env("FAKE_GIT_RECORD_DIR", self.records_dir().join("git"))
            .env(
                "FAKE_ORIG_ASKPASS_RECORD_DIR",
                self.records_dir().join("orig"),
            );
        if cfg!(target_os = "linux") {
            cmd.env("XDG_RUNTIME_DIR", self.path("xdg"));
        }
    }

    /// Gives `cmd` the product's own 5 s for `ssh -V`, `ssh -G` and `op --version`: for the
    /// tests of these limits.
    pub fn use_standard_limits(cmd: &mut Command) {
        cmd.env_remove(SSH_LIMIT).env_remove(OP_VERSION_LIMIT);
    }

    /// `program` with the sandbox environment.
    pub fn command(&self, program: impl AsRef<OsStr>) -> Command {
        let mut cmd = Command::new(program);
        self.apply_env(&mut cmd);
        cmd
    }

    /// `nyckel` with the sandbox environment.
    pub fn nyckel(&self, args: &[&str]) -> Command {
        let mut cmd = self.command(nyckel_exe());
        cmd.args(args);
        cmd
    }

    /// Like `run`, and keeps the stderr for the canary guard.
    pub fn run(&self, cmd: &mut Command) -> Output {
        let output = run(cmd);
        self.stderr_log.borrow_mut().push(output.stderr.clone());
        output
    }

    pub fn record(&self, name: &str) -> Vec<u8> {
        read_record(&self.records_dir(), name)
    }

    /// A record in a subdirectory of `records/` (`scp`, `git`, `orig`, `child`).
    pub fn record_in(&self, sub: &str, name: &str) -> Vec<u8> {
        read_record(&self.records_dir().join(sub), name)
    }

    /// A NUL-separated record (argv, env) as strings.
    pub fn record_list(&self, name: &str) -> Vec<String> {
        split_nul(&self.record(name))
    }

    pub fn record_list_in(&self, sub: &str, name: &str) -> Vec<String> {
        split_nul(&self.record_in(sub, name))
    }

    /// Runs the canary guard now; it also runs when the sandbox is dropped.
    pub fn assert_no_canary(&self) {
        canary::assert_clean(&self.scan_targets(&self.stderr_log.borrow()));
    }

    pub fn canary_findings(&self) -> Vec<String> {
        canary::findings(&self.scan_targets(&self.stderr_log.borrow()))
    }

    fn scan_targets<'a>(&'a self, stderr: &'a [Vec<u8>]) -> canary::ScanTargets<'a> {
        canary::ScanTargets {
            dirs: vec![
                self.path("home"),
                self.path("tmp"),
                self.path("xdg"),
                self.path("config"),
            ],
            records: self.records_dir(),
            stderr,
            state_file: self.state_file(),
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // A test that already failed reports its own failure; do not mask it.
        op_guard::unregister_sandbox(self.root.path());
        if !std::thread::panicking() {
            op_audit::assert_allowed(&self.op_records_dir());
            self.assert_no_canary();
        }
    }
}

fn split_nul(raw: &[u8]) -> Vec<String> {
    let mut items: Vec<String> = raw
        .split(|b| *b == 0)
        .map(|item| String::from_utf8_lossy(item).into_owned())
        .collect();
    items.pop(); // every item is NUL-terminated, so the last split piece is empty
    items
}

fn read_record(dir: &Path, name: &str) -> Vec<u8> {
    fs::read(dir.join(name)).unwrap_or_else(|e| panic!("record `{name}` missing: {e}"))
}

/// The captured stderr of `output`, lossily decoded.
pub fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The captured stdout of `output`, lossily decoded.
pub fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The lines fake-ssh logged to the `invocations` record (`V`, `G`, ...); empty when it ran
/// no ssh at all.
pub fn invocations(sandbox: &Sandbox) -> Vec<String> {
    String::from_utf8(sandbox.record("invocations"))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}
