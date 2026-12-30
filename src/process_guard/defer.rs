//! Holding a handled signal back while `fill` types (FR-289, BR-66). The handler of `SignalGuard`
//! ends the process at once and may not start a program, but the pipe of a pane goes only with a
//! tmux call. So the typing holds the signals back, looks for one in every wait, cleans up in the
//! ordinary way and only then lets the handler run.

use std::marker::PhantomData;

use super::{SIGNALS, current_action, op_child};

/// While it lives, a handled signal waits. Dropping it lets the handler run, which ends the
/// process: whatever has to be gone by then has to be dropped before.
pub struct DeferredSignals {
    previous: libc::sigset_t,
    /// The mask belongs to the thread, so the guard must not leave it.
    _not_send: PhantomData<*const ()>,
}

pub fn defer_signals() -> DeferredSignals {
    DeferredSignals {
        previous: op_child::block_handled_signals(),
        _not_send: PhantomData,
    }
}

impl Drop for DeferredSignals {
    fn drop(&mut self) {
        // SAFETY: `previous` was filled in by `pthread_sigmask`.
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.previous, std::ptr::null_mut());
        }
    }
}

/// Whether a deferred signal waits that will end the process. Linux also keeps a blocked signal
/// that is ignored; that one ends nothing.
pub fn signal_waits() -> bool {
    // SAFETY: an all-zero sigset_t is valid storage; `sigpending` fills it in.
    let mut waiting: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: `waiting` is a valid out-pointer.
    if unsafe { libc::sigpending(&mut waiting) } != 0 {
        return false;
    }
    SIGNALS.into_iter().any(|signal| {
        // SAFETY: `waiting` is an initialised set and `signal` a valid number.
        let waits = unsafe { libc::sigismember(&waiting, signal) } == 1;
        waits && current_action(signal).is_ok_and(|action| action.sa_sigaction != libc::SIG_IGN)
    })
}
