//! pty harness: input, echo flag, signals, EOF, output recording.

use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::time::Duration;

use crate::common::op_guard::clear_env;
use crate::common::pty::{Pty, WAIT, open_pair};
use crate::common::run_for;

/// Keeps a shell running until a trap ends it. Not `sleep 30 & wait`: a signal that arrives just
/// before `wait` starts is only handled once the sleep ends.
const IDLE: &str = "while :; do sleep 0.1; done";

fn shell(script: &str) -> Pty {
    // Cleared environment and a system-only PATH: no `op` can be found (NFR-20).
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", script])
        .env_clear()
        .env("PATH", "/usr/bin:/bin");
    Pty::spawn(&mut cmd)
}

#[test]
fn echo_flag_is_reported_on_and_off_as_the_program_switches_it() {
    let mut pty = shell(
        "printf ready1; read go; stty -echo; printf ready2; read x; stty echo; printf ready3; read y",
    );

    assert!(pty.wait_for_output("ready1", WAIT));
    assert!(pty.echo_enabled(), "a fresh terminal echoes");
    pty.send("go\n");
    assert!(pty.wait_for_output("ready2", WAIT));
    assert!(!pty.echo_enabled(), "stty -echo must show as ECHO off");
    pty.send("hidden-input\n");
    assert!(pty.wait_for_output("ready3", WAIT));
    assert!(pty.echo_enabled(), "stty echo must show as ECHO on");
    assert!(
        !pty.output().contains("hidden-input"),
        "input typed while echo was off must not appear: {:?}",
        pty.output()
    );
}

#[test]
fn typed_input_is_echoed_into_the_output_while_echo_is_on() {
    let mut pty = shell("printf ready; read x; printf 'got:%s' \"$x\"");

    assert!(pty.wait_for_output("ready", WAIT));
    pty.send("visible\n");

    assert!(
        pty.wait_for_output("got:visible", WAIT),
        "{:?}",
        pty.output()
    );
    assert!(
        pty.output().contains("visible\r\ngot:visible"),
        "{:?}",
        pty.output()
    );
}

#[test]
fn signals_reach_the_program_and_its_trap_output_is_recorded() {
    for (name, signal) in [
        ("INT", libc::SIGINT),
        ("TERM", libc::SIGTERM),
        ("HUP", libc::SIGHUP),
    ] {
        let script = format!("trap 'echo got-{name}; exit 4' {name}; echo ready; {IDLE}");
        let mut pty = shell(&script);
        assert!(pty.wait_for_output("ready", WAIT), "{name}");

        pty.signal(signal);

        assert!(
            pty.wait_for_output(&format!("got-{name}"), WAIT),
            "{name}: {:?}",
            pty.output()
        );
        assert_eq!(
            pty.wait_exit(WAIT).and_then(|s| s.code()),
            Some(4),
            "{name}"
        );
    }
}

#[test]
fn eof_ends_a_reader_that_waits_for_input() {
    let mut pty = shell("echo ready; cat >/dev/null; echo eof-seen");
    assert!(pty.wait_for_output("ready", WAIT));

    pty.send_eof();

    assert!(pty.wait_for_output("eof-seen", WAIT), "{:?}", pty.output());
    assert_eq!(pty.wait_exit(WAIT).and_then(|s| s.code()), Some(0));
}

#[test]
fn the_program_has_a_controlling_terminal() {
    let pty = shell("if (exec </dev/tty) 2>/dev/null; then echo has-tty; else echo no-tty; fi");

    assert!(pty.wait_for_output("has-tty", WAIT), "{:?}", pty.output());
}

#[test]
fn wait_for_output_gives_up_after_the_timeout() {
    let pty = shell("echo ready; sleep 30");
    assert!(pty.wait_for_output("ready", WAIT));

    assert!(!pty.wait_for_output("never-printed", Duration::from_millis(100)));
}

#[test]
fn dropping_the_harness_kills_what_the_program_left_running() {
    let pid_file = tempfile::NamedTempFile::new().unwrap();
    let script = format!(
        "sleep 60 & echo $! > '{}'; echo ready; wait",
        pid_file.path().display()
    );
    let pty = shell(&script);
    assert!(pty.wait_for_output("ready", WAIT));
    let sleeper: i32 = std::fs::read_to_string(pid_file.path())
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    drop(pty);

    let gone = crate::common::pty::poll_until(WAIT, || {
        // SAFETY: signal 0 only checks that the process exists.
        unsafe { libc::kill(sleeper, 0) != 0 }
    });
    assert!(gone, "background process {sleeper} survived the harness");
}

/// Set in the copy of this test binary that runs the next test with the signals ignored.
const IGNORING: &str = "PTY_SELFTEST_IGNORED_SIGNALS";
const NOHUP_SIGNALS: [i32; 2] = [libc::SIGINT, libc::SIGHUP];

#[test]
fn signals_still_trap_when_the_test_runner_started_with_them_ignored() {
    // A runner in the background or under nohup ignores SIGINT/SIGHUP; a shell cannot trap a
    // signal that was ignored on entry, so the harness must hand its child default dispositions.
    if std::env::var_os(IGNORING).is_none() {
        return run_again_with_ignored_signals(
            "pty::signals_still_trap_when_the_test_runner_started_with_them_ignored",
        );
    }
    for signal in NOHUP_SIGNALS {
        // SAFETY: signal takes a number and a disposition; no memory is involved.
        let old = unsafe { libc::signal(signal, libc::SIG_IGN) };
        assert_eq!(old, libc::SIG_IGN, "signal {signal} was not ignored");
    }
    let mut pty = shell(&format!(
        "trap 'echo got-INT; exit 4' INT; echo ready; {IDLE}"
    ));
    assert!(pty.wait_for_output("ready", WAIT));

    pty.signal(libc::SIGINT);

    assert!(pty.wait_for_output("got-INT", WAIT), "{:?}", pty.output());
    assert_eq!(pty.wait_exit(WAIT).and_then(|s| s.code()), Some(4));
}

/// Runs the test `name` alone in a new process that starts with the signals ignored: ignoring
/// them in this one would also reach the programs that other tests start meanwhile.
fn run_again_with_ignored_signals(name: &str) {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", name]);
    clear_env(&mut cmd)
        .env("PATH", "/usr/bin:/bin")
        .env(IGNORING, "1");
    // SAFETY: the closure calls `signal`, which is async-signal-safe, and nothing else.
    unsafe {
        cmd.pre_exec(|| {
            for signal in NOHUP_SIGNALS {
                libc::signal(signal, libc::SIG_IGN);
            }
            Ok(())
        });
    }

    // Longer than the waits inside, so that a failing wait ends with its own assertion and the
    // harness there kills its shell, which has a session of its own.
    let output = run_for(&mut cmd, b"", 2 * WAIT).expect("the copy of this test hangs");

    let report = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{report}");
    assert!(report.contains("1 passed"), "{name} did not run: {report}");
}

#[test]
fn neither_end_of_a_new_terminal_is_inherited_by_other_programs() {
    let (master, slave) = open_pair();

    for (name, end) in [("master", &master), ("slave", &slave)] {
        // SAFETY: the descriptor is open; F_GETFD takes no argument.
        let flags = unsafe { libc::fcntl(end.as_raw_fd(), libc::F_GETFD) };
        assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC, "{name}");
    }
}

#[test]
fn the_program_gets_the_terminal_as_its_three_standard_streams() {
    let pty = shell("if [ -t 0 ] && [ -t 1 ] && [ -t 2 ]; then echo all-tty; fi");

    assert!(pty.wait_for_output("all-tty", WAIT), "{:?}", pty.output());
}

// The bytes a program writes last are still on their way through the terminal when it has
// already exited. `wait_exit` returns only once they are recorded, so a test may look at the
// output right after it. The command stays alive here, as it does in tests that build one in a
// variable: the harness must not depend on it being dropped.
#[test]
fn all_output_is_recorded_when_wait_exit_returns() {
    for round in 0..500 {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "printf last-words"])
            .env_clear()
            .env("PATH", "/usr/bin:/bin");
        let mut pty = Pty::spawn(&mut cmd);

        assert!(pty.wait_exit(WAIT).is_some(), "round {round}");

        assert_eq!(pty.output(), "last-words", "round {round}");
    }
}

// The checks "echo must be back on" read the flag after the exit; they would pass for nothing
// if the flag were reset to its default once the program is gone.
#[test]
fn an_echo_flag_left_off_is_still_reported_after_the_exit() {
    let mut pty = shell("stty -echo");

    assert_eq!(pty.wait_exit(WAIT).and_then(|s| s.code()), Some(0));

    assert!(!pty.echo_enabled());
}
