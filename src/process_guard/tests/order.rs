//! The order of the handler's steps (FR-246), in forked stand-ins for R, askpass and `op`;
//! see `tests.rs` for how a child is forked and watched.

use super::*;
use crate::tty::test_support::open_pty;

/// Offsets in the page that a handler-order test shares with its forked processes.
mod order_page {
    /// The handler's step log (`STEP_LOG`): a count, then one byte per step.
    pub const LOG: usize = 0;
    /// `i32`: PID of the `op` stand-in, 0 when there is none.
    pub const OP_PID: usize = 16;
    /// How many SIGTERMs R has received.
    pub const R_SIGTERMS: usize = 20;
    /// 1 when the `op` stand-in still existed as R received SIGTERM.
    pub const R_SAW_OP: usize = 21;
    /// `i32`: wait status of the askpass stand-in, as R reaped it.
    pub const ASKPASS_STATUS: usize = 24;
}

/// R's view of the shared page; set in R after the fork, so parallel tests cannot clash.
static R_PAGE: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

/// R's SIGTERM handler: counts the SIGTERMs and notes whether the `op` stand-in still existed
/// (`kill(pid, 0)` succeeds on a zombie, so "gone" means reaped).
extern "C" fn requester_on_sigterm(_: libc::c_int) {
    let page = R_PAGE.load(Ordering::SeqCst);
    // SAFETY: `page` is the live shared page; the offsets are inside it and aligned for i32.
    unsafe {
        let op = page.add(order_page::OP_PID).cast::<i32>().read_volatile();
        let saw_op = op > 0 && libc::kill(op, 0) == 0;
        page.add(order_page::R_SAW_OP)
            .write_volatile(u8::from(saw_op));
        let count = page.add(order_page::R_SIGTERMS);
        count.write_volatile(count.read_volatile().saturating_add(1));
    }
}

/// What the askpass stand-in has to clean up, besides the secret.
#[derive(Clone, Copy)]
struct Watched {
    op: bool,
    /// The controlling terminal of R, on which askpass has changed the echo.
    terminal: Option<libc::c_int>,
}

/// Forks an `op` stand-in that only waits, notes its PID in `shared` and publishes it as the
/// `op read` child.
fn start_op_stand_in(shared: &SharedPage) -> op_child::ChildWatch {
    // SAFETY: the child only calls `alarm` and `pause`, both async-signal-safe.
    let op = unsafe { libc::fork() };
    if op == 0 {
        wait_until_killed();
    }
    if op < 0 {
        // SAFETY: no panic in a forked child; `_exit` is async-signal-safe. R sees status 4.
        unsafe { libc::_exit(4) };
    }
    // SAFETY: the offset is inside the shared page and aligned for i32.
    unsafe {
        shared
            .0
            .add(order_page::OP_PID)
            .cast::<i32>()
            .write_volatile(op);
    }
    op_child::watch_pid(op)
}

/// The `op` stand-in's life: wait for SIGKILL; a stray one ends by SIGALRM after 30 s.
fn wait_until_killed() -> ! {
    // SAFETY: `alarm` takes a number of seconds.
    unsafe { libc::alarm(30) };
    loop {
        // SAFETY: `pause` takes no arguments.
        unsafe { libc::pause() };
    }
}

/// The askpass stand-in, a child of R: registers the secret page, logs the handler's steps
/// into `shared`, watches R and, as `watched` says, the echo of a terminal and a forked `op`
/// stand-in that only waits. Then it raises SIGTERM; the handler ends the process.
fn askpass_in_release_state(secret: &SharedPage, shared: &SharedPage, watched: Watched) -> ! {
    register_page(secret);
    STEP_LOG.store(shared.0.wrapping_add(order_page::LOG), Ordering::SeqCst);
    // Replaces R's SIGTERM handler, which this process inherited.
    let _guard = SignalGuard::install(SIGINT_STATUS).ok();
    // SAFETY: getppid takes no arguments and cannot fail.
    let _requester = watch_requester(unsafe { libc::getppid() }, None);
    let _echo = watched.terminal.map(|fd| watch_echo(fd, INPUT_FLAGS));
    let _op = watched.op.then(|| start_op_stand_in(shared));
    // SAFETY: raising a signal that the guard handles.
    unsafe { libc::raise(libc::SIGTERM) };
    // SAFETY: not reached when the handler ran; `_exit` is async-signal-safe.
    unsafe { libc::_exit(99) }
}

/// The R stand-in: catches SIGTERM (`requester_on_sigterm`), forks the askpass stand-in, reaps
/// it and stores its wait status in `shared`. Exit 0; 2 when the fork failed, 3 when `waitpid`
/// failed with anything but EINTR.
fn requester_stand_in(secret: &SharedPage, shared: &SharedPage, watched: Watched) -> ! {
    R_PAGE.store(shared.0, Ordering::SeqCst);
    reset_to_default();
    watched.terminal.inspect(|&fd| take_terminal(fd));
    // SAFETY: an all-zero sigaction is valid; the handler only uses async-signal-safe calls.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = requester_on_sigterm as extern "C" fn(libc::c_int) as libc::sighandler_t;
    // SAFETY: valid pointers for the call.
    unsafe { libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()) };
    // SAFETY: the child runs only async-signal-safe calls and ends in `_exit`.
    let askpass = unsafe { libc::fork() };
    if askpass == 0 {
        askpass_in_release_state(secret, shared, watched);
    }
    let status = if askpass < 0 { None } else { reap(askpass) };
    let Some(status) = status else {
        // SAFETY: `_exit` is async-signal-safe.
        unsafe { libc::_exit(if askpass < 0 { 2 } else { 3 }) }
    };
    // SAFETY: the offset is inside the shared page and aligned for i32.
    unsafe {
        shared
            .0
            .add(order_page::ASKPASS_STATUS)
            .cast::<i32>()
            .write_volatile(status);
        libc::_exit(0)
    }
}

/// The wait status of child `pid`; retries on EINTR (R's own SIGTERM), `None` on any other
/// error. `last_os_error` reads errno without allocating.
fn reap(pid: libc::pid_t) -> Option<libc::c_int> {
    let mut status = 0;
    // SAFETY: `status` is a valid out-pointer.
    while unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
        if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return None;
        }
    }
    Some(status)
}

/// What a handler-order run left: R's result, the secret page and the shared page.
fn signal_in_release_state(watched: Watched) -> (ChildResult, SharedPage, SharedPage) {
    // While held, no other test has a PID published that the forked copies would inherit.
    let _one = CHILD_PID_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let secret = SharedPage::new();
    fill_page(&secret);
    let shared = SharedPage::new();
    let result = in_child(|| requester_stand_in(&secret, &shared, watched));
    (result, secret, shared)
}

fn steps_logged(shared: &SharedPage) -> Vec<u8> {
    let log = &shared.bytes()[order_page::LOG..];
    log[1..=usize::from(log[0])].to_vec()
}

fn shared_i32(shared: &SharedPage, offset: usize) -> i32 {
    let bytes = &shared.bytes()[offset..offset + 4];
    i32::from_ne_bytes(bytes.try_into().expect("four bytes"))
}

// SC-206: FR-246, FR-234, E-79
#[test]
fn the_handler_zeroes_the_buffer_before_it_ends_the_op_child() {
    let (result, secret, shared) = signal_in_release_state(Watched {
        op: true,
        terminal: None,
    });

    assert_eq!(exited_with(&result), Some(0), "R");
    let askpass = shared_i32(&shared, order_page::ASKPASS_STATUS);
    assert!(libc::WIFEXITED(askpass) && libc::WEXITSTATUS(askpass) == 143);
    assert_eq!(
        steps_logged(&shared),
        [
            Step::Zeroed as u8,
            Step::OpEnded as u8,
            Step::RequesterSignalled as u8
        ]
    );
    assert!(secret.bytes().iter().all(|&b| b == 0));
    assert_eq!(shared.bytes()[order_page::R_SIGTERMS], 1);
    assert_eq!(
        shared.bytes()[order_page::R_SAW_OP],
        0,
        "op was there at SIGTERM"
    );
    let op = shared_i32(&shared, order_page::OP_PID);
    assert!(op > 0);
    // SAFETY: signal 0 only checks that the PID exists.
    assert_ne!(unsafe { libc::kill(op, 0) }, 0, "op stand-in still exists");
    assert_eq!(
        String::from_utf8_lossy(&result.stderr),
        "nyckel: terminated by SIGTERM\n"
    );
}

// SC-212: FR-246 for a native entry (no `op` child)
#[test]
fn the_handler_zeroes_the_buffer_before_it_signals_the_requester() {
    let (result, secret, shared) = signal_in_release_state(Watched {
        op: false,
        terminal: None,
    });

    assert_eq!(exited_with(&result), Some(0), "R");
    let askpass = shared_i32(&shared, order_page::ASKPASS_STATUS);
    assert!(libc::WIFEXITED(askpass) && libc::WEXITSTATUS(askpass) == 143);
    assert_eq!(
        steps_logged(&shared),
        [Step::Zeroed as u8, Step::RequesterSignalled as u8]
    );
    assert!(secret.bytes().iter().all(|&b| b == 0));
    assert_eq!(shared.bytes()[order_page::R_SIGTERMS], 1);
}

// FR-312: ssh goes on as soon as it has its SIGTERM, and then uses the terminal itself
#[test]
fn the_handler_restores_the_terminal_before_it_signals_the_requester() {
    let (_master, slave) = open_pty();

    let (result, _secret, shared) = signal_in_release_state(Watched {
        op: true,
        terminal: Some(slave.as_raw_fd()),
    });

    assert_eq!(exited_with(&result), Some(0), "R");
    assert_eq!(
        steps_logged(&shared),
        [
            Step::Zeroed as u8,
            Step::OpEnded as u8,
            Step::TerminalRestored as u8,
            Step::RequesterSignalled as u8
        ]
    );
    assert_eq!(shared.bytes()[order_page::R_SIGTERMS], 1);
}
