//! Live check of the argument reader (BR-33, DN-11, V2-R3): the real operating-system query
//! (read-only `sysctl` on macOS, `/proc/<pid>/cmdline` on Linux) against a running `fake-ssh`
//! child. No mocks; the parser cases of SC-140 are unit tests in `src/procinfo/args.rs`.

// The package is a binary crate, so procinfo is compiled into this test crate directly.
#[allow(dead_code, reason = "the module is shared whole with the binary")]
#[path = "../src/procinfo/mod.rs"]
mod procinfo;

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use procinfo::args::{ArgsError, query_args};

/// Kills and reaps the child even when an assertion fails.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// An askpass program that outlives the test body, so `fake-ssh` stays alive waiting for it.
fn slow_askpass(dir: &Path) -> PathBuf {
    let path = dir.join("slow-askpass");
    std::fs::write(&path, "#!/bin/sh\nexec sleep 5\n").expect("write askpass");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// `fake-ssh` records `argv` once it runs, so the file proves the `exec` has happened and the
/// kernel reports the final arguments.
fn spawn_fake_ssh(record_dir: &Path, args: &[&str]) -> Running {
    let child = Command::new(env!("CARGO_BIN_EXE_fake-ssh"))
        .args(args)
        .env("FAKE_SSH_RECORD_DIR", record_dir)
        .env("FAKE_SSH_PROMPT", "hold")
        .env("SSH_ASKPASS", slow_askpass(record_dir))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn fake-ssh");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !record_dir.join("argv").exists() {
        assert!(Instant::now() < deadline, "fake-ssh did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    Running(child)
}

fn pid_of(child: &Running) -> procinfo::Pid {
    procinfo::Pid::try_from(child.0.id()).expect("pid fits pid_t")
}

#[test]
fn live_read_returns_the_arguments_of_a_running_child() {
    let dir = tempfile::tempdir().expect("tempdir");
    let child = spawn_fake_ssh(dir.path(), &["-p", "2222", "admin@h", "", "a b"]);

    let args = query_args(pid_of(&child)).expect("arguments readable");

    let expected: Vec<OsString> = ["-p", "2222", "admin@h", "", "a b"]
        .iter()
        .map(OsString::from)
        .collect();
    assert_eq!(args.len(), expected.len() + 1, "argv[0] plus the arguments");
    assert_eq!(args[1..], expected[..]);
}

#[test]
fn live_read_of_a_missing_process_is_unreadable() {
    // pid_t::MAX is above every kernel's pid limit.
    let err = query_args(procinfo::Pid::MAX).expect_err("no such process");
    assert!(matches!(err, ArgsError::Read(_)), "{err:?}");
    assert!(
        err.to_string().starts_with("cannot read the arguments: "),
        "{err}"
    );
}
