//! Helpers shared by the unit tests of more than one module.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, IntoRawFd};
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

/// What `report_zeroing` writes once the secret is gone.
pub const ZEROED: &str = "the buffer is zeroed";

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

/// Makes the next write to stderr block, and returns the read end that unblocks it. The signal
/// handler writes its notice after it has zeroed the buffers, so it stops there.
fn block_stderr() -> io::PipeReader {
    let (reader, writer) = io::pipe().expect("pipe");
    let fd = writer.into_raw_fd();
    let chunk = [0u8; 512];
    // SAFETY: `fd` is an open pipe end that is never closed; `chunk` is valid for its length.
    unsafe {
        libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK);
        while libc::write(fd, chunk.as_ptr().cast(), chunk.len()) > 0 {}
        while libc::write(fd, chunk.as_ptr().cast(), 1) > 0 {}
        libc::fcntl(fd, libc::F_SETFL, 0);
        assert!(libc::dup2(fd, libc::STDERR_FILENO) >= 0);
    }
    reader
}

/// For a test that runs itself as a child process: stops the signal handler after it has zeroed the
/// buffers. A second thread watches `secret`, a registered buffer that lives until then, tells on
/// stdout when it is zero and lets the handler go on.
pub fn report_zeroing(secret: &[u8]) {
    let (address, len) = (secret.as_ptr() as usize, secret.len());
    let stderr = block_stderr();
    thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        // SAFETY: the thread that owns the buffer is stopped in the signal handler, so the buffer stays alive;
        // the handler changes it with volatile writes.
        let zeroed =
            || unsafe { (0..len).all(|i| (address as *const u8).add(i).read_volatile() == 0) };
        while !zeroed() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        let text = if zeroed() {
            ZEROED
        } else {
            "the secret is still there"
        };
        // Not `println!`, which the test harness may capture. The LF flushes the line before the
        // handler ends the process.
        writeln!(io::stdout(), "{text}").expect("write to stdout");
        let mut sink = [0u8; 4096];
        // SAFETY: `sink` is valid for its length and the read end is open.
        while unsafe { libc::read(stderr.as_raw_fd(), sink.as_mut_ptr().cast(), sink.len()) } > 0 {}
    });
}
