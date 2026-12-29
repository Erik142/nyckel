//! Live check of the argument reader (BR-33, DN-11, V2-R3): the real operating-system query
//! (read-only `sysctl` on macOS, `/proc/<pid>/cmdline` on Linux) against a running `fake-ssh`
//! child. No mocks; the parser cases of SC-140 are unit tests in `src/procinfo/args.rs`.

// The package is a binary crate, so procinfo is compiled into this test crate directly.
#[allow(dead_code, reason = "this crate only writes a script")]
#[path = "common/executable.rs"]
mod executable;
#[allow(dead_code, reason = "the module is shared whole with the binary")]
#[path = "../src/procinfo/mod.rs"]
mod procinfo;

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use procinfo::args::{ArgsError, query_args};

/// Kills the process group and reaps the child, also when an assertion fails; the group holds
/// the askpass that `fake-ssh` started.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        // SAFETY: kill with a negative PID signals the group that the child leads.
        unsafe { libc::kill(-(self.0.id() as libc::pid_t), libc::SIGKILL) };
        let _ = self.0.wait();
    }
}

/// An askpass program that outlives the test body, so `fake-ssh` stays alive waiting for it.
fn slow_askpass(dir: &Path) -> PathBuf {
    let path = dir.join("slow-askpass");
    executable::write_script(&path, "exec sleep 120");
    path
}

/// `fake-ssh` records `argv` once it runs, so the file proves the `exec` has happened and the
/// kernel reports the final arguments.
fn spawn_fake_ssh(record_dir: &Path, args: &[&str]) -> Running {
    spawn_fake_ssh_as(
        Path::new(env!("CARGO_BIN_EXE_fake-ssh")),
        None,
        record_dir,
        args,
    )
}

/// Like `spawn_fake_ssh`, started through `exe` (the path the kernel reports) and, if given, with
/// `arg0` as argv[0].
fn spawn_fake_ssh_as(exe: &Path, arg0: Option<&str>, record_dir: &Path, args: &[&str]) -> Running {
    let mut command = Command::new(exe);
    if let Some(arg0) = arg0 {
        command.arg0(arg0);
    }
    // Not through `common` (this crate shares none of it): the environment is cleared and the
    // PATH holds system directories only, so no `op` can be found (NFR-20).
    let child = Running(
        command
            .args(args)
            .process_group(0)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("FAKE_SSH_RECORD_DIR", record_dir)
            .env("FAKE_SSH_PROMPT", "hold")
            .env("SSH_ASKPASS", slow_askpass(record_dir))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fake-ssh"),
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while !record_dir.join("argv").exists() {
        assert!(Instant::now() < deadline, "fake-ssh did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    child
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

/// A symlink to `fake-ssh` in `dir` whose full path has `residue` modulo 8 bytes.
#[cfg(target_os = "macos")]
fn symlink_with_path_len_residue(dir: &Path, residue: usize) -> PathBuf {
    let base = dir.as_os_str().len() + 1; // the directory, a slash, then the name
    let name_len = (4..12)
        .find(|n| (base + n) % 8 == residue)
        .expect("one of eight consecutive lengths fits");
    let link = dir.join("s".repeat(name_len));
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_fake-ssh"), &link).expect("symlink");
    assert_eq!(link.as_os_str().len() % 8, residue);
    link
}

// Security audit LOW: the macOS parser infers the padding from the path length, so every residue
// of that length modulo 8 is read against the real kernel, not only the measured lengths.
#[cfg(target_os = "macos")]
#[test]
fn live_read_is_correct_for_every_executable_path_length_residue_modulo_8() {
    let links = tempfile::tempdir().expect("tempdir");
    for residue in 0..8 {
        let link = symlink_with_path_len_residue(links.path(), residue);
        let record = tempfile::tempdir().expect("tempdir");
        let child = spawn_fake_ssh_as(&link, None, record.path(), &["-p", "22", "admin@h", ""]);

        let args = query_args(pid_of(&child))
            .unwrap_or_else(|e| panic!("residue {residue} ({link:?}): {e}"));

        let expected: Vec<OsString> = [link.to_str().unwrap(), "-p", "22", "admin@h", ""]
            .iter()
            .map(OsString::from)
            .collect();
        assert_eq!(args, expected, "residue {residue}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn live_read_with_an_empty_argv0_is_ambiguous_on_macos() {
    let dir = tempfile::tempdir().expect("tempdir");
    let child = spawn_fake_ssh_as(
        Path::new(env!("CARGO_BIN_EXE_fake-ssh")),
        Some(""),
        dir.path(),
        &["-p", "22", "admin@h"],
    );

    let err = query_args(pid_of(&child)).expect_err("empty argv[0] is ambiguous");

    assert_eq!(
        err.to_string(),
        "cannot read the arguments: ambiguous argument data (empty argv[0] or unexpected padding)"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn live_read_with_an_empty_argv0_keeps_it_on_linux() {
    let dir = tempfile::tempdir().expect("tempdir");
    let child = spawn_fake_ssh_as(
        Path::new(env!("CARGO_BIN_EXE_fake-ssh")),
        Some(""),
        dir.path(),
        &["-p", "22", "admin@h"],
    );

    let args = query_args(pid_of(&child)).expect("arguments readable");

    let expected: Vec<OsString> = ["", "-p", "22", "admin@h"]
        .iter()
        .map(OsString::from)
        .collect();
    assert_eq!(args, expected);
}
