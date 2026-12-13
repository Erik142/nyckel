//! Runs one `op` child to completion under a deadline (DN-17): both pipes are read with `poll`,
//! stdout straight into a caller-owned buffer, so a secret never passes through a buffer that
//! this module owns.

use std::io::{self, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::process::{Child, ExitStatus};
use std::thread::sleep;
use std::time::{Duration, Instant};

use zeroize::Zeroize;

/// Bytes of stderr that are kept (BR-46 c); the rest is read and dropped.
const STDERR_KEEP: usize = 4096;
/// Chunk size for output that is discarded.
const DISCARD_CHUNK: usize = 512;
/// How long a killed child may take to end before it is left unreaped (BR-46 e).
const REAP_WAIT: Duration = Duration::from_millis(2000);
const POLL_STEP: Duration = Duration::from_millis(10);

/// What happens to stdout bytes that do not fit the caller's buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnFull {
    /// Stop at the first extra byte (FR-227): `Outcome::TooLarge`.
    Stop,
    /// Read and drop them, so that the child never blocks on a full pipe.
    Discard,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Both pipes reached end of file and the child exited.
    Exited(ExitStatus),
    /// The deadline passed first. The caller ends the child (`kill_and_reap`).
    TimedOut,
    /// `OnFull::Stop` and stdout held more bytes than the buffer. The caller ends the child.
    TooLarge,
}

#[derive(Debug)]
pub struct Driven {
    pub outcome: Outcome,
    /// Bytes of stdout in the caller's buffer.
    pub stdout_len: usize,
    /// The first 4096 bytes of stderr.
    pub stderr: Vec<u8>,
}

/// Which process a kill signal goes to.
#[derive(Debug, Clone, Copy)]
pub enum Target {
    /// The child only (A-78): `op read`.
    Process,
    /// The child's process group: `op --version`, which was started in its own group.
    Group,
}

/// Reads stdout into `stdout` and stderr into memory until both end and the child has exited,
/// or until `timeout` has passed.
pub fn drive(
    child: &mut Child,
    stdout: &mut [u8],
    on_full: OnFull,
    timeout: Duration,
) -> io::Result<Driven> {
    let deadline = Instant::now() + timeout;
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let mut sink = Sink {
        stdout,
        filled: 0,
        on_full,
        stderr: Vec::new(),
        too_large: false,
    };
    while (out_pipe.is_some() || err_pipe.is_some()) && !sink.too_large {
        let Some(wait) = deadline.checked_duration_since(Instant::now()) else {
            return Ok(sink.finish(Outcome::TimedOut));
        };
        let fds = [
            out_pipe.as_ref().map(AsRawFd::as_raw_fd),
            err_pipe.as_ref().map(AsRawFd::as_raw_fd),
        ];
        let [out_ready, err_ready] = poll_readable(fds, wait)?;
        step(&mut out_pipe, out_ready, |pipe| sink.read_stdout(pipe))?;
        step(&mut err_pipe, err_ready, |pipe| sink.read_stderr(pipe))?;
    }
    if sink.too_large {
        return Ok(sink.finish(Outcome::TooLarge));
    }
    let outcome = wait_for_exit(child, deadline)?;
    Ok(sink.finish(outcome))
}

/// Reads once from `pipe` when it is ready and closes it at end of file.
fn step<P: Read>(
    pipe: &mut Option<P>,
    ready: bool,
    read: impl FnOnce(&mut P) -> io::Result<bool>,
) -> io::Result<()> {
    let Some(open) = pipe.as_mut().filter(|_| ready) else {
        return Ok(());
    };
    if read(open)? {
        *pipe = None;
    }
    Ok(())
}

/// SIGKILL to the child (or its group), then waits up to 2000 ms for it to end and reaps it.
/// An `op` that is still running after that is left unreaped (BR-46 e).
pub fn kill_and_reap(child: &mut Child, target: Target) {
    // A PID always fits `pid_t`.
    let pid = child.id() as libc::pid_t;
    let victim = match target {
        Target::Process => pid,
        Target::Group => -pid,
    };
    // SAFETY: kill takes a PID (or negative group ID) and a signal number; no memory is involved.
    unsafe { libc::kill(victim, libc::SIGKILL) };
    let deadline = Instant::now() + REAP_WAIT;
    while Instant::now() < deadline {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        sleep(POLL_STEP);
    }
}

fn wait_for_exit(child: &mut Child, deadline: Instant) -> io::Result<Outcome> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Outcome::Exited(status));
        }
        if Instant::now() >= deadline {
            return Ok(Outcome::TimedOut);
        }
        sleep(POLL_STEP);
    }
}

/// Waits until a descriptor is readable (data, end of file or error); `None` is skipped.
fn poll_readable(fds: [Option<RawFd>; 2], wait: Duration) -> io::Result<[bool; 2]> {
    let mut set = fds.map(|fd| libc::pollfd {
        fd: fd.unwrap_or(-1),
        events: libc::POLLIN,
        revents: 0,
    });
    let millis = i32::try_from(wait.as_millis()).unwrap_or(i32::MAX).max(1);
    // SAFETY: `set` holds two valid `pollfd` for the whole call; a negative fd is ignored.
    let ready = unsafe { libc::poll(set.as_mut_ptr(), 2, millis) };
    if ready >= 0 {
        return Ok(set.map(|p| p.revents != 0));
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::Interrupted {
        return Ok([false; 2]);
    }
    Err(error)
}

fn read_some(pipe: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match pipe.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

/// Where the bytes of the two pipes go.
struct Sink<'a> {
    stdout: &'a mut [u8],
    filled: usize,
    on_full: OnFull,
    stderr: Vec<u8>,
    too_large: bool,
}

impl Sink<'_> {
    /// One read from stdout; true at end of file.
    fn read_stdout(&mut self, pipe: &mut impl Read) -> io::Result<bool> {
        if self.filled < self.stdout.len() {
            let count = read_some(pipe, &mut self.stdout[self.filled..])?;
            self.filled += count;
            return Ok(count == 0);
        }
        match self.on_full {
            OnFull::Stop => {
                // FR-227: one more byte decides "too large"; it is zeroed at once.
                let mut probe = [0u8; 1];
                let count = read_some(pipe, &mut probe)?;
                probe.zeroize();
                self.too_large = count > 0;
                Ok(count == 0)
            }
            OnFull::Discard => {
                let mut chunk = [0u8; DISCARD_CHUNK];
                Ok(read_some(pipe, &mut chunk)? == 0)
            }
        }
    }

    /// One read from stderr; true at end of file.
    fn read_stderr(&mut self, pipe: &mut impl Read) -> io::Result<bool> {
        let mut chunk = [0u8; DISCARD_CHUNK];
        let count = read_some(pipe, &mut chunk)?;
        let room = STDERR_KEEP.saturating_sub(self.stderr.len());
        self.stderr.extend_from_slice(&chunk[..count.min(room)]);
        Ok(count == 0)
    }

    fn finish(self, outcome: Outcome) -> Driven {
        Driven {
            outcome,
            stdout_len: self.filled,
            stderr: self.stderr,
        }
    }
}
