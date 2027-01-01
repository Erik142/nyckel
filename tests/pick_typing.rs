//! Keys that the operator types while the picker of a pick run is about to open (FR-304): they are
//! meant for the password prompt, so the picker must not get them.
#![cfg(feature = "test-backend")]

mod common;
mod pick_support;

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};

use common::Sandbox;
use common::pty::{Pty, WAIT, poll_until};
use common::tmux::Tmux;
use pick_support::together::{Run, exists, signal};
use pick_support::{PASSWORD_PROMPT, PickWorld, TYPE_IT_LINE, wait_for_count};

/// An entry whose name the operator types. Any part of it finds the entry, and it takes longer to
/// type than a run takes to get to the picker.
const WORD: &str = "correct-horse-battery-staple-tulip";
const KEY_PAUSE: Duration = Duration::from_millis(70);
/// Below the 500 ms after which the operator counts as done. A machine that is too busy to type
/// faster than this cannot run the test.
const LONGEST_PAUSE: Duration = Duration::from_millis(400);
const ATTEMPTS: usize = 5;
const CTRL_Z: &str = "\u{1a}";

fn start_file(world: &PickWorld) -> PathBuf {
    world.sandbox.records_dir().join("start")
}

/// `cmd`, which begins once `start_file` exists. The screen stays after its end.
fn when_started(world: &PickWorld, cmd: &Command) -> Command {
    let mut shell = world.sandbox.command("/bin/sh");
    let wait = r#"until [ -e "$0" ]; do sleep 0.02; done; "$@"; exec sleep 60"#;
    shell
        .args(["-c", wait])
        .arg(start_file(world))
        .arg(cmd.get_program())
        .args(cmd.get_args());
    for (name, value) in cmd.get_envs() {
        match value {
            Some(value) => shell.env(name, value),
            None => shell.env_remove(name),
        };
    }
    shell
}

/// Types `WORD` and Enter, and starts the run after the first key. False when a pause was too long.
fn type_word_and_start(world: &PickWorld, tmux: &Tmux<'_>) -> bool {
    let mut longest = Duration::ZERO;
    let mut last_key = Instant::now();
    for (index, key) in WORD.chars().enumerate() {
        tmux.run(&["send-keys", "-l", &key.to_string()]);
        if index == 0 {
            fs::write(start_file(world), "").unwrap();
        } else {
            longest = longest.max(last_key.elapsed());
        }
        last_key = Instant::now();
        sleep(KEY_PAUSE);
    }
    tmux.run(&["send-keys", "Enter"]);
    longest.max(last_key.elapsed()) < LONGEST_PAUSE
}

/// What is typed into the open picker; `None` while there is none. The search line is at the bottom.
fn query_on(screen: &[String]) -> Option<String> {
    let is_open = ["  host: h", "  user: admin"].map(|line| screen.iter().any(|l| l == line));
    let is_listed = screen.iter().any(|line| line.ends_with(TYPE_IT_LINE));
    let search = screen
        .iter()
        .rev()
        .find_map(|line| line.strip_prefix('>'))?;
    (is_open == [true; 2] && is_listed).then(|| search.trim().to_owned())
}

// SC-375
#[test]
fn keys_typed_while_the_picker_opens_choose_nothing() {
    for _ in 0..ATTEMPTS {
        let world = PickWorld::new(Sandbox::new());
        if !world.use_real_fzf() {
            return;
        }
        let store = world.sandbox.fake_store();
        store.configure().entry(WORD, "secret-of-word").save();
        let cmd = when_started(&world, &world.nyckel(&["admin@h"], PASSWORD_PROMPT));
        let Some(tmux) = world.in_tmux((80, 24), &cmd) else {
            return;
        };

        if !type_word_and_start(&world, &tmux) {
            continue;
        }

        let is_open = || query_on(&tmux.screen()).is_some();
        let was_read = || store.count("read", WORD) > 0;
        assert!(poll_until(WAIT, || is_open() || was_read()));
        assert!(!was_read(), "the typed word chose the entry");
        assert_eq!(query_on(&tmux.screen()).as_deref(), Some(""));
        world.assert_no_read();
        return;
    }
    panic!("no attempt typed without a pause of {LONGEST_PAUSE:?}");
}

fn password_run(world: &PickWorld) -> Command {
    let mut cmd = world.nyckel(&["admin@h"], PASSWORD_PROMPT);
    cmd.env("FAKE_SSH_SIGTERM", "catch");
    cmd
}

/// A run that discards what is typed: the operator has typed `a` and goes on.
fn discarding(world: &PickWorld) -> (Pty, Run) {
    let (mut pty, mut runs) = world.on_one_terminal(vec![password_run(world)]);
    let run = runs.remove(0);
    start_while_typing(&mut pty, &run);
    (pty, run)
}

fn start_while_typing(pty: &mut Pty, run: &Run) {
    pty.send("a");
    wait_for_count(pty, "a", 1);
    run.start();
    assert!(poll_until(WAIT, || {
        pty.send("a");
        !pty.is_canonical()
    }));
    assert!(!pty.echo_enabled());
}

// FR-304, FR-312: every way out restores the terminal
#[test]
fn a_signal_while_keys_are_discarded_restores_the_terminal() {
    let world = PickWorld::with_open_pickers(Sandbox::new());
    let (pty, run) = discarding(&world);

    signal(run.wait_until_queued(), libc::SIGTERM);

    run.assert_unanswered("exit 143");
    assert_eq!(run.sigterms(), 1);
    assert!(pty.is_canonical());
    assert!(pty.echo_enabled());
    assert_eq!(world.picker_starts(), 0);
    world.assert_no_read();
}

// FR-312: the shell has the terminal back, and its line editor has switched both flags off
#[test]
fn a_signal_to_a_stopped_run_leaves_the_terminal_to_the_shell() {
    let world = PickWorld::with_open_pickers(Sandbox::new());
    let (mut pty, run) = world.as_shell_job(password_run(&world));
    start_while_typing(&mut pty, &run);
    pty.send(CTRL_Z);
    run.wait_for("stopped");
    let nyckel = run.wait_until_queued();

    signal(nyckel, libc::SIGTERM);
    for stopped in [nyckel, run.ssh()] {
        signal(stopped, libc::SIGCONT);
    }

    run.assert_unanswered("exit 143");
    // Not `sigterms`: a shell that reads does not always reap the job, so `ssh` seems to exist.
    let sigterms = || run.record("sigterm_arrival").lines().count();
    assert!(poll_until(WAIT, || sigterms() == 1));
    assert!(!pty.is_canonical());
    assert!(!pty.echo_enabled());
    assert_eq!(world.picker_starts(), 0);
    world.assert_no_read();
}

// FR-317, BR-79: the size counts right before the picker opens
#[test]
fn a_terminal_that_shrinks_while_keys_are_discarded_opens_no_picker() {
    let world = PickWorld::with_open_pickers(Sandbox::new());
    let (mut pty, run) = discarding(&world);

    pty.resize(5, 80);
    let has_opened = || world.picker_starts() > 0;
    let is_asked = || pty.output().contains(PASSWORD_PROMPT);
    assert!(poll_until(WAIT, || is_asked() || has_opened()));
    assert!(!has_opened(), "the picker opened on 5 lines");
    pty.send("one-off\n");

    assert_eq!(run.wait_for("answer"), "one-off");
    let reason = "the terminal is too small to show the destination";
    let line = format!("nyckel: no picker: {reason}; prompt delegated");
    assert_eq!(run.stderr(), [line]);
    world.assert_no_read();
}

// FR-304, FR-311: keys that never stop do not keep nyckel from noticing the end of `ssh`
#[test]
fn nyckel_ends_with_ssh_while_keys_are_discarded() {
    let world = PickWorld::with_open_pickers(Sandbox::new());
    let (mut pty, run) = discarding(&world);
    let nyckel = run.wait_until_queued();

    let killed_at = Instant::now();
    signal(run.ssh(), libc::SIGKILL);
    let has_ended = poll_until(WAIT, || {
        pty.send("a");
        !exists(nyckel)
    });

    assert!(has_ended, "{:?}", run.stderr());
    let took = killed_at.elapsed();
    assert!(took < Duration::from_secs(1), "{took:?}");
    assert!(pty.is_canonical() && pty.echo_enabled());
    assert_eq!(world.picker_starts(), 0);
    world.assert_no_read();
}
