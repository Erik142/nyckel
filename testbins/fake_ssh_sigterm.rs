//! The SIGTERM knobs of fake-ssh (included by `fake_ssh.rs` with `#[path]`; the knobs are
//! documented in the header of that file): ignore SIGTERM, or catch it and record the arrival
//! time and, with a PID file, whether that process is still alive. Handlers are
//! async-signal-safe.

use std::ffi::c_int;
use std::io;
use std::os::fd::IntoRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicI32, AtomicPtr, Ordering};

static ARRIVAL_FD: AtomicI32 = AtomicI32::new(-1);
/// Where the probe result goes, and the NUL-terminated path of the PID file; -1 / null: off.
static PROBE_FD: AtomicI32 = AtomicI32::new(-1);
static PROBE_PATH: AtomicPtr<libc::c_char> = AtomicPtr::new(std::ptr::null_mut());

/// Async-signal-safe: open, read, close, kill and write only.
fn probe() {
    let path = PROBE_PATH.load(Ordering::SeqCst);
    if path.is_null() {
        return;
    }
    let mut digits = [0u8; 16];
    // SAFETY: `path` is a leaked NUL-terminated string; `digits` is valid for its length.
    let count = unsafe {
        let fd = libc::open(path, libc::O_RDONLY);
        let count = libc::read(fd, digits.as_mut_ptr().cast(), digits.len());
        libc::close(fd);
        count
    };
    let pid = digits[..count.max(0) as usize]
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .fold(0i32, |acc, b| acc * 10 + i32::from(b - b'0'));
    // SAFETY: signal 0 only checks that the PID exists.
    let alive = pid > 0 && unsafe { libc::kill(pid, 0) } == 0;
    let text: &[u8] = if alive { b"alive\n" } else { b"gone\n" };
    // SAFETY: the descriptor stays open; `text` is valid for its length.
    unsafe {
        libc::write(
            PROBE_FD.load(Ordering::SeqCst),
            text.as_ptr().cast(),
            text.len(),
        )
    };
}

/// Async-signal-safe: clock_gettime and write only, no allocation.
extern "C" fn record_arrival(_signal: c_int) {
    probe();
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid timespec for the duration of the call.
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut now) };
    let mut nanos = now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64;
    let mut buf = [0u8; 21];
    let mut at = buf.len();
    at -= 1;
    buf[at] = b'\n';
    while nanos > 0 {
        at -= 1;
        buf[at] = b'0' + (nanos % 10) as u8;
        nanos /= 10;
    }
    // SAFETY: the descriptor stays open for the life of the process; `buf[at..]` is valid.
    unsafe {
        libc::write(
            ARRIVAL_FD.load(Ordering::SeqCst),
            buf[at..].as_ptr().cast(),
            buf.len() - at,
        )
    };
}

pub fn ignore() {
    // SAFETY: SIG_IGN is a valid disposition for SIGTERM.
    unsafe { libc::signal(libc::SIGTERM, libc::SIG_IGN) };
}

/// Turns the probe on: `pid_file` is read by the handler, the result goes to `probe_file`.
pub fn probe_pid_file(pid_file: &Path, probe_file: &Path) -> io::Result<()> {
    let file = std::fs::File::create(probe_file)?;
    PROBE_FD.store(file.into_raw_fd(), Ordering::SeqCst);
    let path = std::ffi::CString::new(pid_file.as_os_str().as_encoded_bytes())
        .map_err(io::Error::other)?;
    PROBE_PATH.store(path.into_raw(), Ordering::SeqCst);
    Ok(())
}

pub fn catch_and_record(record_file: &Path) -> io::Result<()> {
    let file = std::fs::File::create(record_file)?;
    ARRIVAL_FD.store(file.into_raw_fd(), Ordering::SeqCst);
    // SAFETY: the handler only calls async-signal-safe functions.
    unsafe {
        libc::signal(
            libc::SIGTERM,
            record_arrival as *const () as libc::sighandler_t,
        )
    };
    Ok(())
}
