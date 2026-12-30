//! `nyckel fill` when the secret cannot be read, the typing fails or a signal ends it (E-96,
//! E-100 to E-105, E-107, NFR-28), with a real tmux on a private server and a `tmux` stand-in
//! that injects the fault.
#![cfg(feature = "test-backend")]

mod common;

use std::fs;
use std::process::Command;
use std::time::{Duration, Instant};

use common::fake_store::StoreConfig;
use common::pty::{Pty, WAIT, poll_until};
use common::tmux::{Pane, Pick, READS_ONE_BYTE, Tmux, TmuxFault};
use common::{CANARY, Sandbox, StoreMode, stderr_of};

const NOTHING: &str = "; nothing was typed\r\n";
const INCOMPLETE: &str = "; the password may be incomplete in the pane\r\n";
const REFERENCE: &str = "op://Infra/router/password";

/// How one run of nyckel on a terminal ended.
struct Run {
    status: Option<i32>,
    output: String,
    took: Duration,
    /// Not dropped before the end of the test: that kills the process group of nyckel, and so
    /// what `assert_nothing_left` looks for.
    pty: Pty,
}

/// Waits for the end of nyckel; `took` counts from now.
fn finish(mut pty: Pty) -> Run {
    let start = Instant::now();
    let status = pty.wait_exit(WAIT);
    let took = start.elapsed();
    let output = pty.output();
    assert!(status.is_some(), "still running: {output:?}");
    assert!(!output.contains(CANARY), "the secret is on the terminal");
    assert!(pty.echo_enabled(), "echo is off");
    Run {
        status: status.unwrap().code(),
        output,
        took,
        pty,
    }
}

/// Fills `target` and chooses the entry while the picker is open; `took` counts from the choice.
fn choose_and_finish(tmux: &Tmux<'_>, target: &Pane) -> Run {
    tmux.pick(Pick::BlockThenLine(1));
    let pty = Pty::spawn(&mut tmux.fill(target, &[]));
    tmux.wait_for_picker();
    tmux.release_picker();
    finish(pty)
}

/// A server with `fault` and the only entry `lab`, which holds the canary.
fn start_with<'a>(sandbox: &'a Sandbox, fault: &TmuxFault) -> Option<Tmux<'a>> {
    let tmux = Tmux::start(sandbox)?;
    let store = sandbox.fake_store();
    let config = store.configure().without_router();
    config.entry("lab", CANARY).save();
    tmux.inject(fault);
    Some(tmux)
}

/// Runs `cmd` and checks that it reports `reason` and types nothing.
fn assert_read_fails(tmux: &Tmux<'_>, cmd: &mut Command, target: &Pane, expected: (i32, &str)) {
    let (status, reason) = expected;
    let output = common::run(cmd);

    assert_eq!(output.status.code(), Some(status), "{reason}");
    assert_eq!(stderr_of(&output), format!("nyckel: {reason}\n"));
    assert_eq!(output.stdout, b"", "{reason}");
    assert!(tmux.picker_opened(), "{reason}");
    tmux.assert_nothing_typed(&[target]);
}

type Configure = for<'a> fn(StoreConfig<'a>) -> StoreConfig<'a>;

// SC-309: E-100, E-101
#[test]
fn a_failed_read_types_nothing() {
    let rows: [(Configure, i32, &str); 4] = [
        (
            |store| store.fault("read", "lab", "vanishes"),
            3,
            "entry 'lab' not found",
        ),
        (
            |store| store.fault("read", "lab", "denied"),
            4,
            "access denied",
        ),
        (
            |store| store.mode_after(1, StoreMode::Locked),
            4,
            "backend locked",
        ),
        (
            |store| store.mode_after(1, StoreMode::Unavailable),
            5,
            "backend unavailable: fake backend: unavailable",
        ),
    ];
    for (configure, status, reason) in rows {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        let store = sandbox.fake_store();
        configure(store.configure().without_router().entry("lab", CANARY)).save();
        tmux.pick(Pick::Line(1));
        let target = tmux.password_prompt("target");

        let mut cmd = tmux.fill(&target, &[]);
        assert_read_fails(&tmux, &mut cmd, &target, (status, reason));

        assert_eq!(store.count("read", "lab"), 1, "{reason}");
    }
}

/// Lets `op read` give `bytes`.
fn answer_with(sandbox: &Sandbox, cmd: &mut Command, bytes: &[u8]) {
    let file = sandbox.home_dir().join("op-output");
    fs::write(&file, bytes).unwrap();
    cmd.env("FAKE_OP_READ_RAW_FILE", file);
}

type Prepare = fn(&Sandbox, &mut Command);

const INVALID: &str = "invalid secret from 1Password";

/// What goes wrong with `op read`, with the exit status and the reason.
const OP_FAILURES: [(Prepare, i32, &str); 7] = [
    (
        |sandbox, _| sandbox.remove_op(),
        5,
        "1Password unavailable: op not found",
    ),
    (
        |_, cmd| {
            cmd.env("FAKE_OP_READ_EXIT", "6");
        },
        5,
        "1Password read failed: exit status 6",
    ),
    (
        |_, cmd| {
            cmd.env("FAKE_OP_READ_SLEEP_MS", "60000")
                .env("NYCKEL_TEST_OP_TIMEOUT_MS", "200");
        },
        5,
        "1Password read timed out after 60 s",
    ),
    (
        |sandbox, cmd| answer_with(sandbox, cmd, &[b'x'; 1025]),
        5,
        INVALID,
    ),
    (|sandbox, cmd| answer_with(sandbox, cmd, b""), 5, INVALID),
    (
        |sandbox, cmd| answer_with(sandbox, cmd, b"ab\ncd"),
        5,
        INVALID,
    ),
    (
        |sandbox, cmd| answer_with(sandbox, cmd, b"ab\x1bcd"),
        8,
        "the secret is empty, too long or has a control character",
    ),
];

// SC-309: E-102. What E-78 refuses is a failed read; the other control characters are left to
// BR-64 (E-103).
#[test]
fn a_failed_1password_read_types_nothing() {
    for (prepare, status, reason) in OP_FAILURES {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        sandbox.fake_store().configure().without_router().save();
        sandbox.write_config(&format!("default = \"{REFERENCE}\"\n"));
        tmux.pick(Pick::Line(1));
        let target = tmux.password_prompt("target");

        let mut cmd = tmux.fill(&target, &[]);
        prepare(&sandbox, &mut cmd);
        assert_read_fails(&tmux, &mut cmd, &target, (status, reason));
    }
}

// SC-310: E-104. The other faults are a call that opens the pipe but does not end, and a reader
// that comes when nyckel has given up.
#[test]
fn a_pipe_without_a_reader_ends_in_time() {
    let faults = [
        TmuxFault::DropPipe,
        TmuxFault::HangPipe,
        TmuxFault::ReplaceReader("sleep 3; exec /bin/cat"),
    ];
    for fault in faults {
        let sandbox = Sandbox::new();
        let Some(tmux) = start_with(&sandbox, &fault) else {
            return;
        };
        let target = tmux.password_prompt("target");

        let run = choose_and_finish(&tmux, &target);

        assert_eq!(run.status, Some(1), "{:?}", run.output);
        assert!(run.output.ends_with(NOTHING), "{:?}", run.output);
        assert!(run.took < Duration::from_secs(4), "{:?}", run.took);
        tmux.assert_nothing_left(&target, run.pty.pid());
        assert_eq!(tmux.typed_into(&target), "");
    }
}

// SC-311: E-105
#[test]
fn an_interrupted_write_is_reported_as_incomplete() {
    // The FIFO holds the whole secret, so the write itself succeeds.
    let fault = TmuxFault::ReplaceReader(READS_ONE_BYTE);
    let sandbox = Sandbox::new();
    let Some(tmux) = start_with(&sandbox, &fault) else {
        return;
    };
    let target = tmux.password_prompt("target");

    let run = choose_and_finish(&tmux, &target);

    assert_eq!(run.status, Some(1), "{:?}", run.output);
    assert!(run.output.ends_with(INCOMPLETE), "{:?}", run.output);
    tmux.assert_nothing_left(&target, run.pty.pid());
    assert_eq!(tmux.typed_into(&target), CANARY[..1]);
}

// SC-322: E-97
#[test]
fn a_pipe_opened_by_another_is_left_alone() {
    let sandbox = Sandbox::new();
    let Some(tmux) = start_with(&sandbox, &TmuxFault::RivalPipe) else {
        return;
    };
    let target = tmux.password_prompt("target");

    let run = choose_and_finish(&tmux, &target);

    assert_eq!(run.status, Some(12), "{:?}", run.output);
    let reason = "pane already has a pipe (pipe-pane)\r\n";
    assert!(run.output.ends_with(reason), "{:?}", run.output);
    assert_eq!(tmux.format(&target, "#{pane_pipe}"), "1");
    assert_eq!(tmux.typed_into(&target), "");
    tmux.assert_no_files_or_processes(run.pty.pid());
}

// SC-324: E-104. nyckel cannot know that the other pipe was there first.
#[test]
fn a_late_answer_does_not_close_the_pipe_of_another() {
    let sandbox = Sandbox::new();
    let Some(tmux) = start_with(&sandbox, &TmuxFault::HangAfterRival) else {
        return;
    };
    let target = tmux.password_prompt("target");

    let run = choose_and_finish(&tmux, &target);

    assert_eq!(run.status, Some(1), "{:?}", run.output);
    assert!(run.output.ends_with(NOTHING), "{:?}", run.output);
    assert_eq!(tmux.format(&target, "#{pane_pipe}"), "1");
    tmux.assert_no_files_or_processes(run.pty.pid());
}

// SC-323: E-105
#[test]
fn a_pane_that_closes_while_typing_is_reported_at_once() {
    let sandbox = Sandbox::new();
    let Some(tmux) = start_with(&sandbox, &TmuxFault::ClosePane) else {
        return;
    };
    let target = tmux.password_prompt("target");

    let run = choose_and_finish(&tmux, &target);

    assert_eq!(run.status, Some(1), "{:?}", run.output);
    let message = "nyckel: the pane has closed; the password may be incomplete in the pane\r\n";
    assert!(run.output.ends_with(message), "{:?}", run.output);
    assert!(run.took < Duration::from_secs(2), "{:?}", run.took);
    tmux.assert_no_files_or_processes(run.pty.pid());
}

// SC-321: NFR-28, E-104
#[test]
fn a_slow_second_check_types_nothing() {
    let sandbox = Sandbox::new();
    let Some(tmux) = start_with(&sandbox, &TmuxFault::DelaySecondCheck) else {
        return;
    };
    let target = tmux.password_prompt("target");

    let run = choose_and_finish(&tmux, &target);

    assert_eq!(run.status, Some(1), "{:?}", run.output);
    assert!(run.output.ends_with(NOTHING), "{:?}", run.output);
    tmux.assert_nothing_left(&target, run.pty.pid());
    tmux.assert_nothing_typed(&[&target]);
}

// NFR-28: the 2 s count from the start of the second check, not from its end.
#[test]
fn the_check_and_the_wait_for_the_reader_share_one_limit() {
    let sandbox = Sandbox::new();
    let Some(tmux) = start_with(&sandbox, &TmuxFault::SlowCheckAndReader) else {
        return;
    };
    let target = tmux.password_prompt("target");

    let run = choose_and_finish(&tmux, &target);

    assert_eq!(run.status, Some(1), "{:?}", run.output);
    assert!(run.output.ends_with(NOTHING), "{:?}", run.output);
    tmux.assert_nothing_left(&target, run.pty.pid());
    assert_eq!(tmux.typed_into(&target), "");
}

// SC-312: E-96
#[test]
fn a_tmux_call_that_hangs_is_ended() {
    let sandbox = Sandbox::new();
    let Some(tmux) = start_with(&sandbox, &TmuxFault::HangFirstCheck) else {
        return;
    };
    let target = tmux.password_prompt("target");

    let run = finish(Pty::spawn(&mut tmux.fill(&target, &[])));

    assert_eq!(run.status, Some(1), "{:?}", run.output);
    let message = "nyckel: tmux display-message failed: no answer in time\r\n";
    assert_eq!(run.output, message);
    assert!(run.took < Duration::from_secs(7), "{:?}", run.took);
    assert!(!tmux.picker_opened());
    assert_eq!(sandbox.fake_store().total_operations(), 0);
    tmux.assert_nothing_left(&target, run.pty.pid());
    tmux.assert_nothing_typed(&[&target]);
}

/// Where a run of `fill` is when a signal arrives.
struct Stage {
    name: &'static str,
    /// `ICANON` is on in the target pane, and `ECHO` as given here.
    echo: bool,
    prepare: fn(&Sandbox, &Tmux<'_>),
    reached: fn(&Sandbox, &Tmux<'_>, &Pane, &Pty) -> bool,
}

const STAGES: [Stage; 7] = [
    Stage {
        name: "in a tmux call that hangs",
        echo: false,
        prepare: |_, tmux| tmux.inject(&TmuxFault::HangScreen),
        reached: |_, tmux, _, _| tmux.calls().contains("capture-pane"),
    },
    Stage {
        name: "in the picker",
        echo: false,
        prepare: |_, tmux| tmux.pick(Pick::BlockThenLine(1)),
        reached: |_, tmux, _, _| tmux.picker_opened(),
    },
    Stage {
        name: "in the real fzf, which switches echo off",
        echo: false,
        prepare: |_, tmux| assert!(tmux.use_real_fzf()),
        reached: |_, _, _, pty| pty.output().contains("lab") && !pty.echo_enabled(),
    },
    Stage {
        name: "at the confirmation",
        echo: true,
        prepare: |_, tmux| tmux.pick(Pick::Line(1)),
        reached: |_, _, _, pty| pty.output().contains("[y/N] "),
    },
    Stage {
        name: "in a read of the store that blocks",
        echo: false,
        prepare: |_, tmux| tmux.pick(Pick::Line(1)),
        reached: |sandbox, _, _, _| sandbox.fake_store().count("read", "lab") == 1,
    },
    Stage {
        name: "in an `op read` that blocks",
        echo: false,
        prepare: |sandbox, tmux| {
            sandbox.write_config(&format!("default = \"{REFERENCE}\"\n"));
            tmux.pick(Pick::Line(2));
        },
        // The last record of the fake `op` before it waits.
        reached: |sandbox, _, _, _| sandbox.op_records_dir().join("open_fds_read").exists(),
    },
    Stage {
        name: "while waiting for the reader",
        echo: false,
        prepare: |sandbox, tmux| {
            let store = sandbox.fake_store();
            let config = store.configure().without_router();
            config.entry("lab", CANARY).save();
            // Longer than nyckel waits, so the pipe of the pane does not end by itself.
            tmux.inject(&TmuxFault::ReplaceReader("sleep 3; exec /bin/cat"));
            tmux.pick(Pick::Line(1));
        },
        reached: |_, tmux, pane, _| tmux.format(pane, "#{pane_pipe}") == "1",
    },
];

/// Sends `signal` to `fill` when it is at `stage`. `None`: skip the test.
fn end_by_signal(stage: &Stage, signal: libc::c_int) -> Option<Run> {
    let sandbox = Sandbox::new();
    let tmux = Tmux::start(&sandbox)?;
    let store = sandbox.fake_store();
    let config = store.configure().without_router();
    config.entry("lab", CANARY).block_read().save();
    (stage.prepare)(&sandbox, &tmux);
    let target = tmux.open_pane("target", true, stage.echo);
    let mut cmd = tmux.fill(&target, &[]);
    cmd.env("TERM", "xterm-256color")
        .env("FAKE_OP_READ_WAIT", sandbox.records_dir().join("never"));
    let pty = Pty::spawn(&mut cmd);
    pty.resize(50, 200);
    let reached = || (stage.reached)(&sandbox, &tmux, &target, &pty);
    assert!(
        poll_until(WAIT, reached),
        "{}: {:?}",
        stage.name,
        pty.output()
    );

    pty.signal(signal);

    let run = finish(pty);
    tmux.assert_nothing_left(&target, run.pty.pid());
    assert_eq!(tmux.typed_into(&target), "", "{}", stage.name);
    Some(run)
}

// SC-313: E-107, FR-289
#[test]
fn a_signal_during_fill_leaves_nothing_behind() {
    let signals = [
        (libc::SIGHUP, 129, "nyckel: terminated by SIGHUP\r\n"),
        (libc::SIGINT, 130, "nyckel: interrupted by SIGINT\r\n"),
        (libc::SIGTERM, 143, "nyckel: terminated by SIGTERM\r\n"),
    ];
    let rows = STAGES
        .iter()
        .flat_map(|stage| signals.map(|signal| (stage, signal)));
    for (stage, (signal, status, notice)) in rows {
        let Some(run) = end_by_signal(stage, signal) else {
            return;
        };
        let row = format!("{} {}: {:?}", stage.name, notice.trim(), run.output);
        assert_eq!(run.status, Some(status), "{row}");
        assert!(run.output.ends_with(notice), "{row}");
    }
}
