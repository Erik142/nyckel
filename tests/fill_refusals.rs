//! When `nyckel fill` refuses a pane, and when it asks first (BR-60 to BR-62), with a real tmux
//! on a private server. nyckel runs on a terminal of its own, as in the popup.
#![cfg(feature = "test-backend")]

mod common;

use common::pty::{Pty, WAIT, poll_until};
use common::tmux::{Pane, Pick, Tmux};
use common::{CANARY, Sandbox};

/// The end of the question of FR-283.
const QUESTION: &str = "[y/N] ";
const RELAYS: [&str; 7] = [
    "ssh",
    "mosh-client",
    "telnet",
    "picocom",
    "minicom",
    "tio",
    "cu",
];

/// Brings a pane into a state that BR-60 refuses.
type Obstruct = fn(&Tmux<'_>, &Pane);

/// The rows of SC-285 with the reason in the message.
const OBSTACLES: [(&str, Obstruct); 7] = [
    ("pane is gone", |tmux, pane| {
        tmux.run(&["kill-pane", "-t", &pane.id]);
    }),
    ("the program in the pane has ended", end_program),
    ("pane is in copy mode or another tmux mode", |tmux, pane| {
        tmux.run(&["copy-mode", "-t", &pane.id]);
    }),
    ("pane is in copy mode or another tmux mode", |tmux, pane| {
        tmux.run(&["clock-mode", "-t", &pane.id]);
    }),
    ("synchronize-panes is on", |tmux, pane| {
        tmux.run(&[
            "set-option",
            "-w",
            "-t",
            &pane.id,
            "synchronize-panes",
            "on",
        ]);
    }),
    ("input to the pane is disabled", |tmux, pane| {
        tmux.run(&["select-pane", "-d", "-t", &pane.id]);
    }),
    ("pane already has a pipe (pipe-pane)", |tmux, pane| {
        tmux.run(&["pipe-pane", "-t", &pane.id, "cat >/dev/null"]);
    }),
];

/// Ends the program in `pane` and keeps the pane.
fn end_program(tmux: &Tmux<'_>, pane: &Pane) {
    tmux.run(&["set-option", "-p", "-t", &pane.id, "remain-on-exit", "on"]);
    let pid = tmux.format(pane, "#{pane_pid}").parse().unwrap();
    // SAFETY: kill takes no pointers; the process is the program that this test started.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    tmux.wait_for_format(pane, "#{pane_dead}", "1");
}

fn store_with_canary(sandbox: &Sandbox) {
    let store = sandbox.fake_store();
    let config = store.configure().without_router();
    config.entry("lab", CANARY).save();
}

fn reads(sandbox: &Sandbox) -> u64 {
    sandbox.fake_store().count("read", "lab")
}

fn fill_on_terminal(tmux: &Tmux<'_>, pane: &Pane) -> Pty {
    Pty::spawn(&mut tmux.fill(pane, &[]))
}

/// The exit status and the output of nyckel; fails when it waits for something, such as an
/// answer.
fn finish(mut pty: Pty) -> (Option<i32>, String) {
    let status = pty.wait_exit(WAIT);
    let output = pty.output();
    assert!(status.is_some(), "still running: {output:?}");
    assert!(!output.contains(CANARY), "the secret is on the terminal");
    (status.unwrap().code(), output)
}

/// Like `finish`, and says yes should nyckel ask: the terminal of a pane that has gone cannot be
/// read, or belongs to another program by now.
fn finish_with_yes(mut pty: Pty) -> (Option<i32>, String) {
    let asked = || pty.output().contains(QUESTION);
    let ended = || pty.output().contains("nyckel: ");
    assert!(poll_until(WAIT, || asked() || ended()), "{}", pty.output());
    if asked() {
        pty.send("y\n");
    }
    finish(pty)
}

fn assert_refused(outcome: &(Option<i32>, String), pane: &Pane, reason: &str) {
    let (status, output) = outcome;
    assert_eq!(*status, Some(12), "{reason}: {output:?}");
    let message = format!("nyckel: cannot type into {}: {reason}\r\n", pane.id);
    assert!(output.ends_with(&message), "{reason}: {output:?}");
}

// SC-285
#[test]
fn a_pane_that_cannot_take_the_secret_is_refused_before_the_picker() {
    for (reason, obstruct) in OBSTACLES {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        store_with_canary(&sandbox);
        tmux.pick(Pick::Line(1));
        let target = tmux.password_prompt("target");
        obstruct(&tmux, &target);
        let pipe = tmux.format(&target, "#{pane_pipe}");

        let outcome = finish(fill_on_terminal(&tmux, &target));

        assert_refused(&outcome, &target, reason);
        assert!(!tmux.picker_opened(), "{reason}");
        assert_eq!(sandbox.fake_store().total_operations(), 0, "{reason}");
        tmux.assert_nothing_typed(&[&target]);
        let pipe_after = tmux.format(&target, "#{pane_pipe}");
        assert_eq!(pipe_after, pipe, "{reason}: the pipe of the user");
    }
}

// SC-286
#[test]
fn the_pane_is_checked_again_before_typing() {
    for (reason, obstruct) in OBSTACLES {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        store_with_canary(&sandbox);
        tmux.pick(Pick::BlockThenLine(1));
        let other = tmux.password_prompt("other");
        let target = tmux.password_prompt("target");
        let pty = fill_on_terminal(&tmux, &target);
        tmux.wait_for_picker();
        obstruct(&tmux, &target);
        tmux.release_picker();

        let outcome = finish_with_yes(pty);

        assert_refused(&outcome, &target, reason);
        tmux.assert_nothing_typed(&[&target, &other]);
    }
}

/// A shell that turns into `fake-pane` when it gets a line: the process ID stays, only the name
/// of the program changes. `echo` is `on` or `off`, before and after.
fn changing_program(tmux: &Tmux<'_>, echo: &str) -> Pane {
    let script = r#"[ "$2" = on ] || stty -echo
        : > "$1"; read -r line; exec "$0" "$1" on "$2""#;
    let record = tmux.record_path("target");
    let program = ["/bin/sh", "-c", script, env!("CARGO_BIN_EXE_fake-pane")];
    tmux.open_program("target", &[&program[..], &[&record, echo]].concat())
}

/// Lets a `changing_program` change.
fn change_program(tmux: &Tmux<'_>, pane: &Pane) {
    tmux.run(&["send-keys", "-t", &pane.id, "Enter"]);
    tmux.wait_for_format(pane, "#{pane_current_command}", "fake-pane");
}

// SC-287
#[test]
fn a_changed_program_is_refused() {
    let changes: [Obstruct; 2] = [change_program, |tmux, pane| {
        let record = tmux.record_path("respawned");
        let program = [env!("CARGO_BIN_EXE_fake-pane"), &record, "on", "off"];
        let respawn = ["respawn-pane", "-k", "-t", &pane.id];
        tmux.run(&[&respawn[..], &program].concat());
    }];
    let openers: [fn(&Tmux<'_>) -> Pane; 2] = [
        |tmux| changing_program(tmux, "off"),
        |tmux| tmux.password_prompt("target"),
    ];
    for (open, change) in openers.into_iter().zip(changes) {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        store_with_canary(&sandbox);
        tmux.pick(Pick::BlockThenLine(1));
        let target = open(&tmux);
        let pty = fill_on_terminal(&tmux, &target);
        tmux.wait_for_picker();
        change(&tmux, &target);
        tmux.release_picker();

        let outcome = finish_with_yes(pty);

        assert_refused(&outcome, &target, "the program in the pane has changed");
        tmux.assert_nothing_typed(&[&target]);
    }
}

// SC-288
#[test]
fn an_echo_state_that_changes_after_the_choice_is_refused() {
    let openers: [fn(&Tmux<'_>) -> Pane; 2] = [
        |tmux| tmux.password_prompt("target"),
        |tmux| tmux.open_pane_as("ssh", false, false),
    ];
    for open in openers {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        let store = sandbox.fake_store();
        let config = store.configure().without_router();
        config.entry("lab", CANARY).block_read().save();
        tmux.pick(Pick::Line(1));
        let target = open(&tmux);
        let pty = fill_on_terminal(&tmux, &target);
        let reading = poll_until(WAIT, || reads(&sandbox) == 1);
        assert!(reading, "{:?}", pty.output());
        tmux.show_input(&target);
        store.release_read();

        let outcome = finish(pty);

        assert_refused(&outcome, &target, "the pane now shows what is typed");
        assert!(!outcome.1.contains(QUESTION), "{:?}", outcome.1);
        tmux.assert_nothing_typed(&[&target]);
    }
}

/// Changes of a `changing_program` that BR-60 refuses, however late they come.
const LATE_CHANGES: [(&str, Obstruct); 3] = [
    OBSTACLES[2],
    OBSTACLES[4],
    ("the program in the pane has changed", change_program),
];

// BR-62: the second check comes after the confirmation.
#[test]
fn a_change_while_the_question_is_open_is_refused() {
    for (reason, change) in LATE_CHANGES {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        store_with_canary(&sandbox);
        tmux.pick(Pick::Line(1));
        let target = changing_program(&tmux, "on");
        let mut pty = fill_on_terminal(&tmux, &target);
        assert!(pty.wait_for_output(QUESTION, WAIT), "{:?}", pty.output());
        change(&tmux, &target);
        pty.send("y\n");

        let outcome = finish(pty);

        assert_refused(&outcome, &target, reason);
        tmux.assert_nothing_typed(&[&target]);
    }
}

// BR-62: the second check comes after the read, which can wait for a dialog.
#[test]
fn a_change_while_the_secret_is_read_is_refused() {
    for (reason, change) in LATE_CHANGES {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        let store = sandbox.fake_store();
        let config = store.configure().without_router();
        config.entry("lab", CANARY).block_read().save();
        tmux.pick(Pick::Line(1));
        let target = changing_program(&tmux, "off");
        let pty = fill_on_terminal(&tmux, &target);
        let reading = poll_until(WAIT, || reads(&sandbox) == 1);
        assert!(reading, "{:?}", pty.output());
        change(&tmux, &target);
        store.release_read();

        let outcome = finish(pty);

        assert_refused(&outcome, &target, reason);
        tmux.assert_nothing_typed(&[&target]);
    }
}

/// `cat` as at a shell prompt, with its output in the record. A CR ends a line and stays a CR,
/// so that `typed_into` works.
fn open_cat(tmux: &Tmux<'_>) -> Pane {
    let script = r#"stty -icrnl eol '^M'; exec cat > "$0""#;
    let record = tmux.record_path("cat");
    let pane = tmux.open_program("cat", &["/bin/sh", "-c", script, &record]);
    tmux.wait_for_format(&pane, "#{pane_current_command}", "cat");
    pane
}

/// An interactive bash that keeps no history: it would hold the secret.
fn open_bash(tmux: &Tmux<'_>) -> Pane {
    let script = r#": > "$0"
        HISTFILE= PS1='ready> ' exec /bin/bash --norc --noprofile -i"#;
    let record = tmux.record_path("bash");
    let pane = tmux.open_program("bash", &["/bin/sh", "-c", script, &record]);
    assert!(poll_until(WAIT, || screen(tmux, &pane).contains("ready>")));
    pane
}

fn screen(tmux: &Tmux<'_>, pane: &Pane) -> String {
    tmux.run(&["capture-pane", "-p", "-t", &pane.id])
}

/// Runs `fill` on `pane`, which has to ask, and answers with `answer`; `None` is end of input.
fn answer_question(tmux: &Tmux<'_>, pane: &Pane, answer: Option<&str>) -> (Option<i32>, String) {
    let mut pty = fill_on_terminal(tmux, pane);
    assert!(pty.wait_for_output(QUESTION, WAIT), "{:?}", pty.output());
    let before = tmux.calls();
    assert!(!before.contains("pipe-pane"), "typed before the answer");
    match answer {
        Some(line) => pty.send(&format!("{line}\n")),
        None => pty.send_eof(),
    }
    finish(pty)
}

// FR-278, FR-283
#[test]
fn the_question_names_the_chosen_entry_and_shows_a_safe_command() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    let store = sandbox.fake_store();
    let config = store.configure().without_router();
    config
        .entry("lab", "secret-of-lab")
        .entry("switch", CANARY)
        .save();
    tmux.pick(Pick::Line(2));
    // The override would show the rest of the line from right to left.
    let command = "ab\u{202e}cd";
    let target = tmux.open_pane_as(command, true, true);
    assert_eq!(tmux.format(&target, "#{pane_current_command}"), command);

    let (status, output) = answer_question(&tmux, &target, Some("n"));

    assert_eq!(status, Some(0), "{output:?}");
    let question = format!(
        "Input in pane {} (ab?cd): NOT hidden\r\n\
         Type the secret of switch there? [y/N] n\r\n",
        target.id
    );
    assert_eq!(output, question);
}

/// `answer` is no yes: the run ends well, with nothing read and nothing typed.
fn assert_declined(open: fn(&Tmux<'_>) -> Pane, answer: Option<&str>) {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    store_with_canary(&sandbox);
    tmux.pick(Pick::Line(1));
    let target = open(&tmux);

    let (status, output) = answer_question(&tmux, &target, answer);

    assert_eq!(status, Some(0), "{answer:?}: {output:?}");
    assert!(output.contains("NOT hidden"), "{output:?}");
    assert_eq!(reads(&sandbox), 0, "{answer:?}");
    tmux.assert_nothing_typed(&[&target]);
    assert!(!screen(&tmux, &target).contains(CANARY), "{answer:?}");
}

// SC-289
#[test]
fn a_pane_that_shows_input_needs_a_confirmation() {
    for answer in [Some("n"), Some(""), Some("yes"), None] {
        assert_declined(open_cat, answer);
        assert_declined(open_bash, answer);
    }
}

// SC-289
#[test]
fn a_confirmed_secret_is_typed_into_a_pane_that_shows_input() {
    for answer in ["y", "Y"] {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        store_with_canary(&sandbox);
        tmux.pick(Pick::Line(1));
        let cat = open_cat(&tmux);

        let (status, output) = answer_question(&tmux, &cat, Some(answer));

        assert_eq!(status, Some(0), "{answer}: {output:?}");
        assert_eq!(tmux.typed_into(&cat), format!("{CANARY}\r"), "{answer}");
    }
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    store_with_canary(&sandbox);
    tmux.pick(Pick::Line(1));
    let bash = open_bash(&tmux);

    let (status, output) = answer_question(&tmux, &bash, Some("y"));

    assert_eq!(status, Some(0), "{output:?}");
    // With the Enter, bash takes it for a command.
    let typed = format!("ready> {CANARY}\n");
    let run = || screen(&tmux, &bash);
    let arrived = poll_until(WAIT, || {
        run().contains(&typed) && run().contains("command not found")
    });
    assert!(arrived, "{:?}", run());
}

// FR-283: only an answer to the question counts.
#[test]
fn a_yes_typed_before_the_question_is_not_an_answer() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    store_with_canary(&sandbox);
    tmux.pick(Pick::BlockThenLine(1));
    let target = open_cat(&tmux);
    let mut pty = fill_on_terminal(&tmux, &target);
    tmux.wait_for_picker();
    pty.send("y\n");
    // The echo shows that the terminal has the line.
    assert!(pty.wait_for_output("y\r\n", WAIT), "{:?}", pty.output());
    tmux.release_picker();
    assert!(pty.wait_for_output(QUESTION, WAIT), "{:?}", pty.output());
    pty.send("\n");

    let (status, output) = finish(pty);

    assert_eq!(status, Some(0), "{output:?}");
    assert_eq!(reads(&sandbox), 0);
    tmux.assert_nothing_typed(&[&target]);
}

// FR-283: without a terminal nobody can answer.
#[test]
fn a_confirmation_without_a_terminal_types_nothing() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    store_with_canary(&sandbox);
    tmux.pick(Pick::Line(1));
    let target = open_cat(&tmux);
    let mut cmd = tmux.fill(&target, &[]);
    // SAFETY: the closure only calls setsid, which is async-signal-safe.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut cmd, || {
            libc::setsid();
            Ok(())
        });
    }

    let output = common::guarded(&mut cmd).output().unwrap();

    assert_eq!(output.status.code(), Some(1));
    let stderr = common::stderr_of(&output);
    assert!(
        stderr.starts_with("nyckel: cannot ask for the confirmation: "),
        "{stderr}"
    );
    assert_eq!(reads(&sandbox), 0);
    tmux.assert_nothing_typed(&[&target]);
}

// SC-291
#[test]
fn a_password_prompt_needs_no_confirmation() {
    let sandbox = Sandbox::new();
    let Some(tmux) = Tmux::start(&sandbox) else {
        return;
    };
    store_with_canary(&sandbox);
    tmux.pick(Pick::Line(1));
    let target = tmux.password_prompt("target");

    let outcome = finish(fill_on_terminal(&tmux, &target));

    assert_eq!(outcome, (Some(0), String::new()));
    let picker = tmux.picker_record("stdin");
    assert!(picker.contains("input in the pane: hidden\n"), "{picker:?}");
    assert_eq!(tmux.typed_into(&target), format!("{CANARY}\r"));
}

/// A terminal state of a relay in which nyckel does not ask: `ICANON` and `ECHO`.
const UNCHECKABLE: [(bool, bool); 3] = [(false, false), (false, true), (true, false)];

// SC-292
#[test]
fn a_relay_is_reported_as_not_checkable() {
    for relay in RELAYS {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        store_with_canary(&sandbox);
        tmux.pick(Pick::Line(1));
        for (canonical, echo) in UNCHECKABLE {
            let row = format!("{relay} {canonical} {echo}");
            let target = tmux.open_pane_as(relay, canonical, echo);

            let outcome = finish(fill_on_terminal(&tmux, &target));

            assert_eq!(outcome, (Some(0), String::new()), "{row}");
            let picker = tmux.picker_record("stdin");
            let state = format!("cannot be checked over {relay}\n");
            assert!(picker.contains(&state), "{row}: {picker:?}");
            assert!(!picker.contains("hidden"), "{row}: {picker:?}");
            assert_eq!(tmux.typed_into(&target), format!("{CANARY}\r"), "{row}");
        }
    }
}

// SC-292
#[test]
fn a_relay_that_shows_input_needs_a_confirmation() {
    // `screen` is no relay: raw mode is "not checkable" for a relay, but "not hidden" for it.
    let shown = RELAYS.map(|relay| (relay, true));
    for (command, on) in shown.into_iter().chain([("screen", false)]) {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        store_with_canary(&sandbox);
        tmux.pick(Pick::Line(1));
        let target = tmux.open_pane_as(command, on, on);

        let (status, output) = answer_question(&tmux, &target, Some("y"));

        assert_eq!(status, Some(0), "{command}: {output:?}");
        let picker = tmux.picker_record("stdin");
        assert!(picker.contains("NOT hidden\n"), "{command}: {picker:?}");
        assert_eq!(tmux.typed_into(&target), format!("{CANARY}\r"), "{command}");
    }
}
