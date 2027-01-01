//! Runs with stdout and stderr kept apart, with or without a controlling terminal: for runs with
//! `unmatched = "pick"`, which must never reach the terminal of the developer. No shell starts
//! nyckel, so its environment is exactly that of the command. Also used by `pick_wrapper`.
#![allow(dead_code, reason = "not every test crate needs both runs")]

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};

use crate::common::pty::{Pty, WAIT};
use crate::common::runner::{TEST_TIMEOUT, fail, wait_for};
use crate::common::{Sandbox, guarded};

/// Runs `cmd` as the leader of a session whose controlling terminal is a new pseudo-terminal.
/// The output files are in the records directory, so the canary guard reads them.
pub fn run_on_terminal(sandbox: &Sandbox, mut cmd: Command) -> Output {
    let paths = ["terminal_stdout", "terminal_stderr"].map(|n| sandbox.records_dir().join(n));
    let [out, err] = paths.each_ref().map(|path| File::create(path).unwrap());
    // SAFETY: the closure only calls dup2, which is async-signal-safe.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(out.as_raw_fd(), 1) < 0 || libc::dup2(err.as_raw_fd(), 2) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut pty = Pty::spawn(&mut cmd);
    let status = pty.wait_exit(WAIT).expect("the run ends");
    let [stdout, stderr] = paths.map(|path| fs::read(path).unwrap());
    Output {
        status,
        stdout,
        stderr,
    }
}

/// Runs `cmd` in a session of its own, which has no controlling terminal.
pub fn run_without_terminal(mut cmd: Command) -> Output {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the closure only calls setsid, which is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = guarded(&mut cmd).spawn().unwrap();
    wait_for(child, TEST_TIMEOUT).unwrap_or_else(|t| fail(&t))
}
