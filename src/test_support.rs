//! Helpers shared by the unit tests of more than one module.

use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;

/// Makes the child of `command` write its PID into a pipe before `exec`; call the returned
/// function after the start. A script that writes `$$` to a file can be killed by a short
/// time limit before it gets there; this PID is complete when `spawn` returns.
pub fn report_pid(command: &mut Command) -> impl FnOnce() -> libc::pid_t + use<> {
    let (mut reader, writer) = io::pipe().expect("pipe");
    let report = move || {
        // SAFETY: getpid cannot fail and takes no arguments.
        let pid = unsafe { libc::getpid() }.to_ne_bytes();
        // SAFETY: `pid` is valid for its length and `writer` is open.
        let written = unsafe { libc::write(writer.as_raw_fd(), pid.as_ptr().cast(), pid.len()) };
        if written < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    // SAFETY: the closure calls `getpid` and `write` only, which are async-signal-safe.
    unsafe { command.pre_exec(report) };
    move || {
        let mut pid = [0; size_of::<libc::pid_t>()];
        reader.read_exact(&mut pid).expect("the child's PID");
        libc::pid_t::from_ne_bytes(pid)
    }
}
