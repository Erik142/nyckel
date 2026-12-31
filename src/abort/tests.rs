use std::cell::{Cell, RefCell};
use std::io::Read;
use std::os::fd::IntoRawFd;

use super::*;

const PID: Pid = 4242;

/// A scripted operating system: the identity check answers `true` for the first
/// `matches_for` calls and `false` afterwards; signals and pauses are recorded.
struct Script {
    matches_for: Cell<u32>,
    signals: RefCell<Vec<Signal>>,
    pauses: RefCell<Vec<Duration>>,
    fail_with: Option<i32>,
    fail_only: Option<Signal>,
    /// Order of the closing of stdout and the signals.
    events: RefCell<Vec<&'static str>>,
}

impl Script {
    fn matching_for(calls: u32) -> Self {
        Self {
            matches_for: Cell::new(calls),
            signals: RefCell::new(Vec::new()),
            pauses: RefCell::new(Vec::new()),
            fail_with: None,
            fail_only: None,
            events: RefCell::new(Vec::new()),
        }
    }

    fn failing_with(mut self, errno: i32, only: Option<Signal>) -> Self {
        self.fail_with = Some(errno);
        self.fail_only = only;
        self
    }
}

impl Os for Script {
    fn pid(&self) -> Pid {
        PID
    }

    fn close_stdout(&self) {
        self.events.borrow_mut().push("close stdout");
    }

    fn requester_matches(&self) -> bool {
        let left = self.matches_for.get();
        self.matches_for.set(left.saturating_sub(1));
        left > 0
    }

    fn signal_requester(&self, signal: Signal) -> io::Result<()> {
        self.signals.borrow_mut().push(signal);
        self.events.borrow_mut().push(match signal {
            Signal::Term => "sigterm",
            Signal::Kill => "sigkill",
        });
        match self.fail_with {
            Some(errno) if self.fail_only.is_none_or(|only| only == signal) => {
                Err(io::Error::from_raw_os_error(errno))
            }
            _ => Ok(()),
        }
    }

    fn pause(&self, duration: Duration) {
        self.pauses.borrow_mut().push(duration);
    }
}

/// Runs the stop sequence against `os`; returns what went to stderr.
fn run(os: &Script) -> String {
    let mut err = Vec::new();
    stop_requester(os, &mut err);
    String::from_utf8(err).unwrap()
}

fn paused_total(os: &Script) -> Duration {
    os.pauses.borrow().iter().sum()
}

#[test]
fn a_process_that_is_gone_gets_no_signal_and_the_line_names_its_pid() {
    // SC-72, E-36.
    let os = Script::matching_for(0);

    let err = run(&os);

    assert_eq!(
        err,
        "nyckel: ssh process 4242 already gone; no signal sent\n"
    );
    assert!(os.signals.borrow().is_empty());
    assert!(os.pauses.borrow().is_empty());
}

#[test]
fn sigterm_that_works_ends_the_sequence_without_sigkill() {
    // Matches at the first check, still at polls 1 and 2, gone at poll 3.
    let os = Script::matching_for(3);

    let err = run(&os);

    assert_eq!(err, "");
    assert_eq!(*os.signals.borrow(), [Signal::Term]);
    assert_eq!(paused_total(&os), POLL_INTERVAL * 3);
}

#[test]
fn a_process_that_ignores_sigterm_gets_sigkill_after_2000_ms_of_polling() {
    // SC-71, E-35: check + 40 polls + the check before SIGKILL, all matching.
    let os = Script::matching_for(42);

    let err = run(&os);

    assert_eq!(err, "");
    assert_eq!(*os.signals.borrow(), [Signal::Term, Signal::Kill]);
    assert_eq!(os.pauses.borrow().len(), 40);
    assert_eq!(paused_total(&os), Duration::from_millis(2000));
    assert!(os.pauses.borrow().iter().all(|p| *p == POLL_INTERVAL));
}

#[test]
fn a_process_whose_identity_changed_before_sigkill_is_not_signalled_again() {
    // Matching through the last poll, gone at the check right before SIGKILL.
    let os = Script::matching_for(41);

    let err = run(&os);

    assert_eq!(err, "");
    assert_eq!(*os.signals.borrow(), [Signal::Term]);
}

#[test]
fn failing_sigterm_is_reported_and_the_sequence_ends_without_polling() {
    // SC-73, E-37: EPERM.
    let os = Script::matching_for(99).failing_with(libc::EPERM, None);

    let err = run(&os);

    assert_eq!(
        err,
        format!(
            "nyckel: could not stop ssh process 4242: {}\n",
            io::Error::from_raw_os_error(libc::EPERM)
        )
    );
    assert_eq!(*os.signals.borrow(), [Signal::Term]);
    assert!(os.pauses.borrow().is_empty());
}

#[test]
fn failing_sigkill_is_reported_after_the_full_poll() {
    let os = Script::matching_for(99).failing_with(libc::EPERM, Some(Signal::Kill));

    let err = run(&os);

    assert!(
        err.starts_with("nyckel: could not stop ssh process 4242: "),
        "{err}"
    );
    assert_eq!(*os.signals.borrow(), [Signal::Term, Signal::Kill]);
    assert_eq!(os.pauses.borrow().len(), 40);
}

#[test]
fn a_process_that_ends_between_check_and_sigterm_counts_as_gone() {
    let os = Script::matching_for(99).failing_with(libc::ESRCH, None);

    let err = run(&os);

    assert_eq!(
        err,
        "nyckel: ssh process 4242 already gone; no signal sent\n"
    );
}

#[test]
fn a_process_that_ends_between_check_and_sigkill_is_not_an_error() {
    let os = Script::matching_for(99).failing_with(libc::ESRCH, Some(Signal::Kill));

    assert_eq!(run(&os), "");
}

#[test]
fn closing_a_descriptor_gives_the_reader_end_of_file_and_no_bytes() {
    // BR-13 b: stdout is closed without a write.
    // Close-on-exec: a program that another test starts must not keep the write end open.
    let (mut reader, writer) = io::pipe().unwrap();

    close_fd(writer.into_raw_fd());

    let read = reader.read(&mut [0u8]).unwrap();
    assert_eq!(read, 0, "end of file, not data");
}

#[test]
fn closing_an_already_closed_descriptor_is_harmless() {
    close_fd(-1);
}

/// The whole action as `abort_connection` runs it: its stderr and its exit status.
fn abort(os: &Script) -> (String, i32) {
    let mut err = Vec::new();
    let status = run_abort(os, Some(OsStr::new("router")), "entry not found", &mut err);
    (String::from_utf8(err).unwrap(), status)
}

#[test]
fn the_action_reports_closes_stdout_before_any_signal_and_exits_1() {
    // BR-13 a, b, d, e, g.
    let os = Script::matching_for(3);

    let (err, status) = abort(&os);

    assert_eq!(
        err,
        "nyckel: entry not found (entry 'router'); aborting connection\n"
    );
    assert_eq!(*os.events.borrow(), ["close stdout", "sigterm"]);
    assert_eq!(status, 1);
}

// BR-77
#[test]
fn without_a_chosen_entry_the_abort_line_names_none() {
    let mut err = Vec::new();

    run_abort(&Script::matching_for(1), None, "no reason", &mut err);

    let line = "nyckel: no reason; aborting connection\n";
    assert_eq!(String::from_utf8(err).unwrap(), line);
}

#[test]
fn the_action_exits_1_when_the_process_is_gone() {
    let (_, status) = abort(&Script::matching_for(0));

    assert_eq!(status, 1);
}

#[test]
fn the_action_exits_1_when_signalling_fails() {
    // E-37: the sequence continues to g and ends in status 1.
    let os = Script::matching_for(99).failing_with(libc::EPERM, None);

    let (err, status) = abort(&os);

    assert!(err.contains("could not stop ssh process 4242"), "{err}");
    assert_eq!(status, 1);
}

#[test]
fn the_action_exits_1_after_sigkill() {
    let os = Script::matching_for(42);

    let (_, status) = abort(&os);

    assert_eq!(*os.events.borrow(), ["close stdout", "sigterm", "sigkill"]);
    assert_eq!(status, 1);
}

#[test]
fn the_entry_in_the_abort_line_is_in_display_form_with_lf_as_caret_j() {
    // BR-13 a, BR-21 g: the line stays one line and holds no raw control character.
    let os = Script::matching_for(0);
    let mut err = Vec::new();

    run_abort(
        &os,
        Some(OsStr::new("a\nb\x1b[2Jc\x07")),
        "invalid entry name",
        &mut err,
    );

    let err = String::from_utf8(err).unwrap();
    assert_eq!(
        err.lines().next(),
        Some("nyckel: invalid entry name (entry 'a^Jb^[[2Jc^G'); aborting connection")
    );
    assert_eq!(err.lines().count(), 2, "abort line plus gone line: {err:?}");
}
