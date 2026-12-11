//! Pseudo-terminal helpers shared by the unit tests of `tty` and `delegate`.

use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};

/// A fresh pseudo-terminal as `(master, slave)`. Hold the slave until the test ends, so that
/// nothing written to it is discarded.
pub fn open_pty() -> (File, File) {
    let (mut master, mut slave) = (0, 0);
    // SAFETY: valid out-pointers; null name, termios and winsize are allowed.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "openpty");
    // SAFETY: openpty returned two fresh descriptors that nothing else owns.
    unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) }
}

pub fn set_nonblocking(file: &File) {
    // SAFETY: plain fcntl calls on an open descriptor.
    unsafe {
        let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
}
