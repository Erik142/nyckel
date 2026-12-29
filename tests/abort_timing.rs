//! SIGTERM, then SIGKILL after 2000 ms (SC-71, BR-13 e and f, E-35). The assertions are an
//! ordering, a lower bound and a wide upper bound: a loaded machine may be slow, but SIGKILL must
//! not come early. The unit tests in `src/abort/tests.rs` check the exact 2000 ms.
#![cfg(feature = "test-backend")]

#[path = "abort/support.rs"]
mod abort_support;
mod common;
#[path = "release/support.rs"]
mod support;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use abort_support::{assert_ended_by_signal, assert_no_answer_recorded};
use common::{CANARY, Sandbox};
use support::{PASSWORD_PROMPT, wrapper};

/// Lenient: starting askpass and the whole abort take about 2.1 s, so this only catches a hang.
const LATEST_KILL: Duration = Duration::from_secs(10);

/// Below the 2.0 s of the protocol by the tolerance of the spec.
const EARLIEST_KILL: Duration = Duration::from_millis(1900);

fn unix_now() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
}

#[test]
fn sigkill_follows_a_sigterm_that_the_ssh_process_ignores_after_at_least_1_9_seconds() {
    // fake-ssh catches SIGTERM and carries on. The time is taken from before the start of the
    // second askpass, which sends it: the handler may run late, which would shorten the wait.
    let sandbox = Sandbox::new();
    let prompts = format!("{PASSWORD_PROMPT}\n{PASSWORD_PROMPT}");
    let mut cmd = wrapper(&sandbox, "router", &prompts);
    cmd.env("FAKE_SSH_SIGTERM", "catch");

    let output = sandbox.run(&mut cmd);
    let observed_dead_at = unix_now();

    assert_ended_by_signal(&output, libc::SIGKILL);
    let arrivals = String::from_utf8(sandbox.record("sigterm_arrival")).unwrap();
    let lines: Vec<&str> = arrivals.lines().collect();
    assert_eq!(lines.len(), 1, "one SIGTERM expected: {arrivals:?}");
    let started = String::from_utf8(sandbox.record("askpass_starting")).unwrap();
    let started = Duration::from_nanos(started.parse().unwrap());
    let survived = observed_dead_at.saturating_sub(started);
    assert!(
        survived >= EARLIEST_KILL,
        "SIGKILL after {survived:?}, before {EARLIEST_KILL:?}"
    );
    assert!(
        survived < LATEST_KILL,
        "SIGKILL after {survived:?}, later than {LATEST_KILL:?}"
    );
    assert_eq!(sandbox.record("answer"), CANARY.as_bytes());
    assert_no_answer_recorded(&sandbox, ".2");
}
