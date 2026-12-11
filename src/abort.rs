//! Abort action (BR-13): ends the connection of the bound ssh process so that it cannot try
//! another password.
//!
//! TODO(T-10): this is a stub. It writes the stderr line of BR-13 a and exits 1. The rest of
//! BR-13 (close stdout, identity check, SIGTERM, 2000 ms poll, SIGKILL; signalling through the
//! pidfd of `Requester`) is not implemented yet, so the ssh process is NOT stopped.

use std::ffi::OsStr;
use std::io::Write;

use crate::binding::Requester;

/// Reports `reason` and ends askpass with status 1.
pub fn abort_connection(_requester: &Requester, entry: &OsStr, reason: &str) -> ! {
    // A closed stderr must not change the exit status.
    let _ = writeln!(
        std::io::stderr(),
        "ssh-pass: {reason} (entry '{}'); aborting connection",
        entry.to_string_lossy()
    );
    std::process::exit(1)
}
