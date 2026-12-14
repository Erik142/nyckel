//! SC-185, E-79: a handled signal while the `op read` child runs ends that child too (FR-234,
//! FR-233) and ends ssh like any release-state signal (FR-94, FR-72, FR-80, FR-81). The fake
//! `op` is still running when the signal comes: it waits on a file that is never created. The
//! test sends the signal once the fake op has written its last start record (or, when it holds
//! the secret, its `read_partial` record), not after a delay.
#![cfg(feature = "test-backend")]

#[path = "abort/support.rs"]
mod abort_support;
mod common;
#[path = "op_read/support.rs"]
mod op_support;
#[path = "release/support.rs"]
mod support;

use std::process::Output;

use common::{Sandbox, stderr_of};
use op_support::{asking_once, process_exists, read_end, read_pid};
use support::{default_dispositions, only_child_of, text_record, wait_until};

/// Ends the fake op after the test, so that a failing run leaves no process behind.
struct Reaper(i32);

impl Drop for Reaper {
    fn drop(&mut self) {
        // SAFETY: SIGKILL to the PID of the fake op that this test started.
        unsafe { libc::kill(self.0, libc::SIGKILL) };
    }
}

/// Where the fake op is when the signal arrives.
#[derive(Clone, Copy)]
enum Hold {
    /// Before any output.
    BeforeOutput,
    /// After it wrote the whole secret to the pipe, without end of file: askpass holds it in
    /// the buffer that the handler zeroes.
    SecretWritten,
}

/// A signal and what ssh-pass answers with: exit status `code` and stderr line `notice`.
struct Case {
    signal: i32,
    code: i32,
    notice: &'static str,
}

/// Runs a read that never ends, sends `signal` to askpass once the fake op is up, and checks
/// the outcome of SC-185 for exit status `code` and stderr line `notice`. `tweak` adds to the
/// environment of the run.
fn signal_during_read(
    case: Case,
    hold: Hold,
    tweak: impl FnOnce(&Sandbox, &mut std::process::Command),
) -> (Sandbox, Output) {
    let Case {
        signal,
        code,
        notice,
    } = case;
    let sandbox = Sandbox::new();
    let never = sandbox.records_dir().join("op_go");
    let mut cmd = asking_once(&sandbox);
    let (knob, ready) = match hold {
        Hold::BeforeOutput => ("FAKE_OP_READ_WAIT", "open_fds_read"),
        Hold::SecretWritten => ("FAKE_OP_READ_PARTIAL_WAIT", "read_partial"),
    };
    cmd.env("FAKE_SSH_SIGTERM", "catch").env(knob, &never);
    tweak(&sandbox, &mut cmd);
    default_dispositions(&mut cmd);
    let ready = sandbox.op_records_dir().join(ready);
    let records = sandbox.records_dir();
    let watcher = std::thread::spawn(move || {
        wait_until("the fake op to run", || ready.exists());
        let ssh: u32 = std::fs::read_to_string(records.join("pid"))
            .expect("ssh PID record")
            .parse()
            .expect("ssh PID");
        // SAFETY: kill takes a PID and a signal number; no memory is involved.
        unsafe { libc::kill(only_child_of(ssh) as libc::pid_t, signal) }
    });

    let output = sandbox.run(&mut cmd);

    assert_eq!(watcher.join().unwrap(), 0, "the signal was delivered");
    assert_ended_as_wanted(&sandbox, &output, code, notice);
    (sandbox, output)
}

/// SC-185: op is gone, nothing was released, ssh got exactly one SIGTERM, the notice is out.
fn assert_ended_as_wanted(sandbox: &Sandbox, output: &Output, code: i32, notice: &str) {
    let _reaper = Reaper(read_pid(sandbox));
    assert!(!process_exists(read_pid(sandbox)), "op outlived askpass");
    assert_eq!(read_end(sandbox), None);
    assert_eq!(sandbox.op_invocations(), ["read"]);
    let status = format!("exit {code}");
    assert_eq!(sandbox.record("askpass_status"), status.as_bytes());
    assert_eq!(sandbox.record("askpass_stdout"), b"");
    assert_eq!(sandbox.record("answer"), b"");
    let arrivals = text_record(sandbox, "sigterm_arrival");
    assert_eq!(arrivals.lines().count(), 1, "SIGTERM at ssh: {arrivals:?}");
    let stderr = stderr_of(output);
    assert!(stderr.lines().any(|line| line == notice), "{stderr:?}");
    assert!(!stderr.contains("op-canary"), "{stderr:?}");
    sandbox.assert_no_canary();
}

#[test]
fn sigterm_during_the_read_ends_op_and_exits_143() {
    let notice = "ssh-pass: terminated by SIGTERM";
    signal_during_read(
        Case {
            signal: libc::SIGTERM,
            code: 143,
            notice,
        },
        Hold::BeforeOutput,
        |_, _| {},
    );
}

#[test]
fn sigterm_with_the_secret_in_the_buffer_releases_nothing() {
    let notice = "ssh-pass: terminated by SIGTERM";
    signal_during_read(
        Case {
            signal: libc::SIGTERM,
            code: 143,
            notice,
        },
        Hold::SecretWritten,
        |_, _| {},
    );
}

#[test]
fn sigint_during_the_read_ends_op_and_exits_130() {
    let notice = "ssh-pass: interrupted by SIGINT";
    signal_during_read(
        Case {
            signal: libc::SIGINT,
            code: 130,
            notice,
        },
        Hold::SecretWritten,
        |_, _| {},
    );
}

#[test]
fn sighup_during_the_read_ends_op_and_exits_129() {
    let notice = "ssh-pass: terminated by SIGHUP";
    signal_during_read(
        Case {
            signal: libc::SIGHUP,
            code: 129,
            notice,
        },
        Hold::SecretWritten,
        |_, _| {},
    );
}

#[test]
fn sigquit_during_the_read_ends_op_and_exits_131() {
    let notice = "ssh-pass: terminated by SIGQUIT";
    signal_during_read(
        Case {
            signal: libc::SIGQUIT,
            code: 131,
            notice,
        },
        Hold::SecretWritten,
        |_, _| {},
    );
}

// DN-17: op is ended and reaped before ssh gets its SIGTERM: the probe's `kill(pid, 0)` still
// succeeds on a killed child that has not been reaped.
#[test]
fn op_is_gone_before_the_sigterm_reaches_ssh() {
    let (sandbox, _) = signal_during_read(
        Case {
            signal: libc::SIGTERM,
            code: 143,
            notice: "ssh-pass: terminated by SIGTERM",
        },
        Hold::SecretWritten,
        |sandbox, cmd| {
            cmd.env(
                "FAKE_SSH_SIGTERM_PROBE_PID_FILE",
                sandbox.op_records_dir().join("pid_read"),
            );
        },
    );

    assert_eq!(text_record(&sandbox, "sigterm_probe"), "gone\n");
}
