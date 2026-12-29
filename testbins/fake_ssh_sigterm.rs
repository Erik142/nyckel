//! The SIGTERM knobs of fake-ssh (included by `fake_ssh.rs` with `#[path]`). Handlers are
//! async-signal-safe.
//!
//! - `FAKE_SSH_SIGTERM=ignore|catch`: ignore SIGTERM, or record its arrival and carry on.
//!   `sigterm_arrival` gets one line per SIGTERM: nanoseconds since the Unix epoch.
//! - `FAKE_SSH_SIGTERM_PROBE_PID_FILE=<path>` (with `catch`): at each SIGTERM also appends
//!   `alive` or `gone` to `sigterm_probe`: whether the PID in that file still exists then.
//! - `FAKE_SSH_SIGTERM_HUP_ASKPASS=1` (with `catch`): at SIGTERM sends SIGHUP to the askpass
//!   started last and appends `delivered` or `failed` to `sigterm_hup`. A SIGTERM that arrives
//!   while that askpass is being started is answered as soon as its PID is known.

use std::ffi::c_int;
use std::io;
use std::os::fd::IntoRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, Ordering};

static ARRIVAL_FD: AtomicI32 = AtomicI32::new(-1);
/// Where the probe result goes, and the NUL-terminated path of the PID file; -1 / null: off.
static PROBE_FD: AtomicI32 = AtomicI32::new(-1);
static PROBE_PATH: AtomicPtr<libc::c_char> = AtomicPtr::new(std::ptr::null_mut());
/// Where the result of the SIGHUP goes (-1: off) and the PID it goes to (0: being started).
static HUP_FD: AtomicI32 = AtomicI32::new(-1);
static ASKPASS_PID: AtomicI32 = AtomicI32::new(0);
static HUP_PENDING: AtomicBool = AtomicBool::new(false);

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

/// Async-signal-safe: kill and write only.
fn send_hup(pid: i32) {
    // SAFETY: kill takes a PID and a signal number; no memory is involved.
    let sent = unsafe { libc::kill(pid, libc::SIGHUP) };
    let text: &[u8] = if sent == 0 {
        b"delivered\n"
    } else {
        b"failed\n"
    };
    // SAFETY: the descriptor stays open; `text` is valid for its length.
    unsafe {
        libc::write(
            HUP_FD.load(Ordering::SeqCst),
            text.as_ptr().cast(),
            text.len(),
        )
    };
}

fn hup_askpass() {
    if HUP_FD.load(Ordering::SeqCst) < 0 {
        return;
    }
    match ASKPASS_PID.load(Ordering::SeqCst) {
        0 => HUP_PENDING.store(true, Ordering::SeqCst),
        pid => send_hup(pid),
    }
}

/// An askpass is about to be started: the PID from before is no longer the last one.
pub fn askpass_starting() {
    ASKPASS_PID.store(0, Ordering::SeqCst);
}

/// Publishes the PID of the askpass just started. No mask around the start: std would pass a
/// blocked SIGTERM on to askpass.
pub fn askpass_started(pid: u32) {
    // A PID always fits `pid_t`.
    ASKPASS_PID.store(pid as i32, Ordering::SeqCst);
    if HUP_PENDING.swap(false, Ordering::SeqCst) {
        send_hup(pid as i32);
    }
}

/// Async-signal-safe: clock_gettime and write only, no allocation.
extern "C" fn record_arrival(_signal: c_int) {
    probe();
    hup_askpass();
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

/// Sets up the SIGTERM knobs from the environment; records go to `dir`.
pub fn apply(dir: &Path) -> Result<(), String> {
    match std::env::var("FAKE_SSH_SIGTERM").as_deref() {
        Ok("ignore") => ignore(),
        Ok("catch") => catch_and_record(&dir.join("sigterm_arrival"))
            .map_err(|e| format!("cannot record SIGTERM: {e}"))?,
        _ => {}
    }
    if let Some(pid_file) = std::env::var_os("FAKE_SSH_SIGTERM_PROBE_PID_FILE") {
        probe_pid_file(Path::new(&pid_file), &dir.join("sigterm_probe"))
            .map_err(|e| format!("cannot set up the SIGTERM probe: {e}"))?;
    }
    if super::support::env_flag("FAKE_SSH_SIGTERM_HUP_ASKPASS") {
        let file = std::fs::File::create(dir.join("sigterm_hup"))
            .map_err(|e| format!("cannot record SIGHUP: {e}"))?;
        HUP_FD.store(file.into_raw_fd(), Ordering::SeqCst);
    }
    Ok(())
}

fn ignore() {
    // SAFETY: SIG_IGN is a valid disposition for SIGTERM.
    unsafe { libc::signal(libc::SIGTERM, libc::SIG_IGN) };
}

/// Turns the probe on: `pid_file` is read by the handler, the result goes to `probe_file`.
fn probe_pid_file(pid_file: &Path, probe_file: &Path) -> io::Result<()> {
    let file = std::fs::File::create(probe_file)?;
    PROBE_FD.store(file.into_raw_fd(), Ordering::SeqCst);
    let path = std::ffi::CString::new(pid_file.as_os_str().as_encoded_bytes())
        .map_err(io::Error::other)?;
    PROBE_PATH.store(path.into_raw(), Ordering::SeqCst);
    Ok(())
}

fn catch_and_record(record_file: &Path) -> io::Result<()> {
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
