//! Holding signals back while `fill` types; see `tests.rs` for how a child is forked and watched.

use super::*;

/// Ends the forked child with `status`.
fn leave(status: libc::c_int) -> ! {
    // SAFETY: `_exit` is async-signal-safe.
    unsafe { libc::_exit(status) }
}

// BR-66, FR-289
#[test]
fn a_deferred_signal_is_seen_and_runs_the_handler_only_at_the_end() {
    let page = SharedPage::new();
    fill_page(&page);
    let result = in_child(|| {
        register_page(&page);
        reset_to_default();
        let _guard = SignalGuard::install(SIGINT_STATUS).ok();
        let deferred = defer_signals();
        if signal_waits() {
            leave(3);
        }
        // SAFETY: raising a signal that the guard handles.
        unsafe { libc::raise(libc::SIGTERM) };
        if !signal_waits() || page.bytes()[0] == 0 {
            leave(4);
        }
        drop(deferred);
    });

    assert_eq!(exited_with(&result), Some(143));
    assert!(page.bytes().iter().all(|&b| b == 0));
}

// `nohup nyckel fill` must not stop typing on a SIGHUP.
#[test]
fn an_ignored_signal_does_not_count_as_waiting() {
    let result = in_child(|| {
        reset_to_default();
        set_disposition(libc::SIGHUP, libc::SIG_IGN);
        let _guard = SignalGuard::install(SIGINT_STATUS).ok();
        let deferred = defer_signals();
        // SAFETY: raising an ignored signal does nothing.
        unsafe { libc::raise(libc::SIGHUP) };
        if signal_waits() {
            leave(3);
        }
        drop(deferred);
        leave(0);
    });

    assert_eq!(exited_with(&result), Some(0));
}
