//! The terminal as it was before a full-screen child, `fzf`, opened on it. A child that ends in order
//! puts the terminal back itself. One that dies of a signal leaves it without echo and line
//! editing, on the alternate screen and with mouse reports on; `restore_terminal` repairs that, from
//! the signal handler too (FR-312).

use std::os::fd::RawFd;
use std::sync::atomic::{AtomicPtr, Ordering};

/// Mouse reports and bracketed paste off, line wrap and cursor on, back to the main screen.
const REPAIR: &[u8] = b"\x1b[?1000l\x1b[?1002l\x1b[?1006l\x1b[?2004l\x1b[?7h\x1b[?25h\x1b[?1049l";

struct Saved {
    fd: RawFd,
    attributes: libc::termios,
}

/// What `restore_terminal` puts back; null when nothing is saved.
static SAVED: AtomicPtr<Saved> = AtomicPtr::new(std::ptr::null_mut());

/// Keeps the saved state available. Dropping it changes nothing on the terminal.
pub struct TerminalWatch(*mut Saved);

/// `fd` is a terminal that stays open as long as the watch, `attributes` its state now.
pub fn watch_terminal(fd: RawFd, attributes: libc::termios) -> TerminalWatch {
    let saved = Box::into_raw(Box::new(Saved { fd, attributes }));
    SAVED.store(saved, Ordering::SeqCst);
    TerminalWatch(saved)
}

impl Drop for TerminalWatch {
    fn drop(&mut self) {
        // First, so that the handler never sees storage that is about to be freed.
        SAVED.store(std::ptr::null_mut(), Ordering::SeqCst);
        // SAFETY: the pointer came from `Box::into_raw`, and only this drop frees it.
        drop(unsafe { Box::from_raw(self.0) });
    }
}

/// Repairs the saved terminal after its child died of a signal. Async-signal-safe: an atomic
/// load and system calls. Failures are ignored: the terminal may be gone.
pub fn restore_terminal() {
    let saved = SAVED.load(Ordering::SeqCst);
    if saved.is_null() {
        return;
    }
    // SAFETY: a saved state lives until its watch is dropped, by the thread that runs this.
    let Saved { fd, attributes } = unsafe { &*saved };
    // SAFETY: the descriptor is open; `attributes` and `REPAIR` are valid for the calls.
    unsafe {
        // Not when the shell has the terminal back: it has made its own settings then, and the
        // system would stop this process.
        if libc::tcgetpgrp(*fd) == libc::getpgrp() {
            libc::tcsetattr(*fd, libc::TCSANOW, attributes);
        }
        libc::write(*fd, REPAIR.as_ptr().cast(), REPAIR.len());
    }
}
