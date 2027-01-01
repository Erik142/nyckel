//! Pseudo-terminal harness (test-only): runs a process with a terminal as stdin, stdout,
//! stderr and controlling terminal; types input, sends signals and EOF, records everything
//! the process writes to the terminal and reports whether the terminal's ECHO flag is set.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::runner::{TEST_TIMEOUT, kill_group};

/// How long a test waits for something that must happen. It only runs out when the test fails, so
/// it is as long as the runner's own limit: a slow machine must not fail a test.
pub const WAIT: Duration = TEST_TIMEOUT;
const POLL_INTERVAL: Duration = Duration::from_millis(10);
/// How long `wait_exit` waits, after the exit, for the terminal to close. It only runs out when
/// a process that the child left behind still holds the terminal open.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// The terminal's end-of-file character (VEOF, ^D) in canonical mode.
const EOF_CHAR: u8 = 0x04;

pub struct Pty {
    master: File,
    child: Child,
    output: Arc<Mutex<Vec<u8>>>,
    /// Set once the reader has seen the last byte: no process holds the terminal open any more.
    drained: Arc<AtomicBool>,
}

/// A new terminal as `(master, slave)`. Neither end is inherited by a program that another
/// thread starts: one that kept the slave open would delay the end of the output.
pub fn open_pair() -> (File, File) {
    let (mut master, mut slave) = (0, 0);
    // SAFETY: both out-pointers are valid; the null name/termios/winsize arguments are allowed.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
    // openpty cannot set the flag itself, so it is set before anything else happens.
    for fd in [master, slave] {
        // SAFETY: the descriptor is open; F_SETFD takes an integer, no memory is involved.
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        assert_eq!(rc, 0, "fcntl: {}", std::io::Error::last_os_error());
    }
    // SAFETY: openpty returned two fresh descriptors that nothing else owns.
    unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) }
}

impl Pty {
    /// Starts `cmd` as a session leader whose controlling terminal is the new pty.
    pub fn spawn(cmd: &mut Command) -> Self {
        super::op_guard::assert_startable(cmd);
        let (master, slave) = open_pair();
        let stdio = |file: &File| Stdio::from(file.try_clone().expect("dup pty slave"));
        cmd.stdin(stdio(&slave))
            .stdout(stdio(&slave))
            .stderr(stdio(&slave));
        // SAFETY: the closure only calls signal, setsid and ioctl, all async-signal-safe.
        unsafe {
            cmd.pre_exec(|| {
                reset_inherited_signal_dispositions();
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn().expect("spawn under pty");
        // `cmd` keeps the descriptors given to it above. While this process holds the slave
        // open, the master never reports the end of the output.
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        drop(slave);
        let output = Arc::new(Mutex::new(Vec::new()));
        let mut reader = master.try_clone().expect("dup pty master");
        let sink = Arc::clone(&output);
        let drained = Arc::new(AtomicBool::new(false));
        let closed = Arc::clone(&drained);
        thread::spawn(move || {
            copy_until_closed(&mut reader, &sink);
            closed.store(true, Ordering::SeqCst);
        });
        Self {
            master,
            child,
            output,
            drained,
        }
    }

    /// Types `input` as if the operator did (it is subject to line discipline and echo).
    pub fn send(&mut self, input: &str) {
        self.master
            .write_all(input.as_bytes())
            .expect("write to pty");
    }

    /// Types the end-of-file character (acts at the start of a line in canonical mode).
    pub fn send_eof(&mut self) {
        self.master
            .write_all(&[EOF_CHAR])
            .expect("write EOF to pty");
    }

    /// Gives the terminal a size; a new one has none, and the real `fzf` shows nothing then.
    pub fn resize(&self, rows: u16, cols: u16) {
        // SAFETY: winsize is a plain C struct; all-zero is valid.
        let mut size: libc::winsize = unsafe { std::mem::zeroed() };
        (size.ws_row, size.ws_col) = (rows, cols);
        // SAFETY: the descriptor is open and `size` is a valid in-pointer.
        let rc = unsafe { libc::ioctl(self.master.as_raw_fd(), libc::TIOCSWINSZ as _, &size) };
        assert_eq!(rc, 0, "ioctl: {}", std::io::Error::last_os_error());
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Sends `signal` (for example `libc::SIGINT`) to the child process.
    pub fn signal(&self, signal: i32) {
        // SAFETY: kill takes no pointers.
        let rc = unsafe { libc::kill(self.child.id() as libc::pid_t, signal) };
        assert_eq!(rc, 0, "kill: {}", std::io::Error::last_os_error());
    }

    /// Whether the terminal currently echoes typed characters (ECHO flag of the line discipline).
    pub fn echo_enabled(&self) -> bool {
        self.local_flags() & libc::ECHO != 0
    }

    fn local_flags(&self) -> libc::tcflag_t {
        // SAFETY: termios is a plain C struct; all-zero is valid and tcgetattr fills it in.
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open and `termios` is a valid out-pointer.
        let rc = unsafe { libc::tcgetattr(self.master.as_raw_fd(), &mut termios) };
        assert_eq!(rc, 0, "tcgetattr: {}", std::io::Error::last_os_error());
        termios.c_lflag
    }

    /// Whether the terminal hands over whole lines (ICANON flag), as a shell leaves it.
    pub fn is_canonical(&self) -> bool {
        self.local_flags() & libc::ICANON != 0
    }

    /// Everything the process wrote to the terminal so far, including echoed input.
    pub fn output(&self) -> String {
        String::from_utf8_lossy(&self.output.lock().unwrap()).into_owned()
    }

    /// The raw bytes of `output`, for checks that a lossy text would hide.
    pub fn output_bytes(&self) -> Vec<u8> {
        self.output.lock().unwrap().clone()
    }

    /// Waits until the output contains `needle`; false after `timeout`.
    pub fn wait_for_output(&self, needle: &str, timeout: Duration) -> bool {
        poll_until(timeout, || self.output().contains(needle))
    }

    /// Waits for the process to exit; `None` after `timeout`. What the process wrote before it
    /// exited is in `output` on return: the reader thread may still be behind at the exit.
    pub fn wait_exit(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let mut status = None;
        poll_until(timeout, || {
            status = self.child.try_wait().expect("try_wait");
            status.is_some()
        });
        if status.is_some() {
            poll_until(DRAIN_TIMEOUT, || self.drained.load(Ordering::SeqCst));
        }
        status
    }
}

/// A test runner started in the background, under `nohup` or by a CI agent can hand down
/// ignored SIGINT/SIGHUP/SIGQUIT/SIGTERM. A shell cannot trap a signal that was ignored on
/// entry, so the harness would then fail for a reason that has nothing to do with the program
/// under test. The child starts with default dispositions, like under a real terminal login.
///
/// Async-signal-safe: only `signal` is called (this runs between fork and exec).
fn reset_inherited_signal_dispositions() {
    for signal in [libc::SIGINT, libc::SIGHUP, libc::SIGQUIT, libc::SIGTERM] {
        // SAFETY: SIG_DFL is a valid disposition for these signals; no memory is involved.
        unsafe { libc::signal(signal, libc::SIG_DFL) };
    }
}

/// Appends everything read from the master to `sink`. Ends on end of file or EIO, which is
/// how the master reports a closed slave.
fn copy_until_closed(reader: &mut File, sink: &Mutex<Vec<u8>>) {
    let mut buf = [0u8; 4096];
    while let Ok(n @ 1..) = reader.read(&mut buf) {
        sink.lock().unwrap().extend_from_slice(&buf[..n]);
    }
}

/// Calls `condition` every 10 ms until it holds; false after `timeout`.
pub fn poll_until(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while !condition() {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(POLL_INTERVAL);
    }
    true
}

impl Drop for Pty {
    fn drop(&mut self) {
        // The child leads its own session and group: this also reaps what it left behind.
        kill_group(self.child.id());
        let _ = self.child.wait();
    }
}
