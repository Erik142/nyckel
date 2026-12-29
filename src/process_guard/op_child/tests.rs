use std::os::unix::process::ExitStatusExt;
use std::process::Command;
use std::time::{Duration, Instant};

use super::*;

fn exists(pid: libc::pid_t) -> bool {
    // SAFETY: signal 0 only checks that the PID exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

#[test]
fn a_running_child_is_killed_and_reaped() {
    let _one = CHILD_PID_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let (child, _watch) = spawn_watched(Command::new("/bin/sleep").arg("60")).unwrap();
    let pid = child.id() as libc::pid_t;

    assert!(kill_and_wait(), "no SIGKILL was sent");

    // Reaped by the wait: not even a zombie is left.
    assert!(!exists(pid));
}

#[test]
fn a_child_that_was_already_reaped_is_not_signalled() {
    let _one = CHILD_PID_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let (mut child, watch) = spawn_watched(&mut Command::new("/usr/bin/true")).unwrap();
    child.wait().unwrap();

    // Still published, so it is the reaped state alone that stops the signal.
    assert_eq!(CHILD_PID.load(Ordering::SeqCst), child.id() as libc::pid_t);

    assert!(!kill_and_wait(), "a SIGKILL was sent");

    drop(watch);
    assert_eq!(CHILD_PID.load(Ordering::SeqCst), 0);
}

#[test]
fn the_child_does_not_inherit_the_blocked_signals() {
    let _one = CHILD_PID_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let (mut child, _watch) = spawn_watched(Command::new("/bin/sleep").arg("120")).unwrap();
    let pid = child.id() as libc::pid_t;
    // SAFETY: SIGTERM to our own child.
    unsafe { libc::kill(pid, libc::SIGTERM) };
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() > deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let signal = status.and_then(|status| status.signal());
    assert_eq!(signal, Some(libc::SIGTERM), "{status:?}");
}

/// What a test handler saw: the published PID when the signal was delivered.
static SEEN_PID: AtomicI32 = AtomicI32::new(-1);

extern "C" fn note_published_pid(_signal: libc::c_int) {
    SEEN_PID.store(CHILD_PID.load(Ordering::SeqCst), Ordering::SeqCst);
}

#[test]
fn a_signal_between_the_start_and_the_publication_waits_for_the_pid() {
    let _one = CHILD_PID_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    // SAFETY: an all-zero sigaction is valid; the handler only stores to an atomic.
    let (mut action, mut old): (libc::sigaction, libc::sigaction) =
        unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
    action.sa_sigaction = note_published_pid as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: both pointers are valid for the call.
    unsafe { libc::sigaction(libc::SIGHUP, &action, &mut old) };
    SEEN_PID.store(-1, Ordering::SeqCst);

    // `raise` sends to the calling thread: it is delivered at once unless the signal is blocked.
    let result = spawn_then(Command::new("/bin/sleep").arg("30"), || {
        // SAFETY: raising a signal on the own thread takes no pointers.
        unsafe { libc::raise(libc::SIGHUP) };
    });

    // SAFETY: puts back the action that `sigaction` returned above.
    unsafe { libc::sigaction(libc::SIGHUP, &old, std::ptr::null_mut()) };
    let (mut child, _watch) = result.unwrap();
    let published = child.id() as libc::pid_t;
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(SEEN_PID.load(Ordering::SeqCst), published);
}
