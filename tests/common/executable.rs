//! Creating the files that tests execute. Linux (and macOS) refuse to execute a file that some
//! process holds open for writing ("Text file busy"). Tests run in parallel threads that start
//! processes all the time, and a child forked by one thread holds every descriptor of the test
//! process until its own exec. So the test process must never hold a write descriptor on a file
//! that will be executed: a separate process does the writing, and it has exited when these
//! functions return.
//!
//! Self-contained (no `super::`), because test crates that share nothing else of `common`
//! include this file by path.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

/// A system program with a cleared environment and a system-only `PATH`: no `op` can be found
/// (NFR-20).
fn system(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear().env("PATH", "/usr/bin:/bin");
    cmd
}

/// Like `std::fs::copy` for an executable: `dest` gets the content and permission bits of
/// `source`. A copy named `ssh` or `op` has run once when this returns (see `run_once`).
pub fn copy_executable(source: impl AsRef<Path>, dest: impl AsRef<Path>) {
    let (source, dest) = (source.as_ref(), dest.as_ref());
    let mut cp = system("/bin/cp");
    // A clone on APFS, as `std::fs::copy` makes one.
    if cfg!(target_os = "macos") {
        cp.arg("-c");
    }
    let status = cp.arg(source).arg(dest).status().expect("run cp");
    assert!(status.success(), "cp {source:?} {dest:?}: {status}");
    // Independent of the umask.
    let permissions = fs::metadata(source).expect("source metadata").permissions();
    fs::set_permissions(dest, permissions).expect("set permissions");
    let timed = dest.file_name().is_some_and(|n| n == "ssh" || n == "op");
    if cfg!(target_os = "macos") && timed {
        run_once(dest);
    }
}

/// macOS checks a new executable file when it first runs, which can take seconds on a loaded
/// machine. ssh-pass gives `ssh -V`, `ssh -G` and `op --version` 5 s, so that check has to be over
/// before a test starts ssh-pass. Without their record directory the fakes record nothing.
fn run_once(fake: &Path) {
    Command::new(fake)
        .arg("-V")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("run {fake:?} once: {e}"));
}

/// Like `std::fs::write` followed by `chmod mode`, for a file that may be executed.
pub fn write_executable(path: impl AsRef<Path>, content: impl AsRef<[u8]>, mode: u32) {
    let path = path.as_ref();
    let mut child = system("/bin/sh")
        .args(["-c", r#"cat > "$1""#, "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .expect("run sh");
    let mut stdin = child.stdin.take().expect("stdin was requested as piped");
    stdin.write_all(content.as_ref()).expect("write to sh");
    drop(stdin);
    let status = child.wait().expect("wait for sh");
    assert!(status.success(), "write {path:?}: {status}");
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set permissions");
}

/// An executable `/bin/sh` script at `path` with mode 0755.
pub fn write_script(path: impl AsRef<Path>, body: &str) {
    write_executable(path, format!("#!/bin/sh\n{body}\n"), 0o755);
}
