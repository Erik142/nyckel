//! One picker or prompt at a time on a terminal (FR-310, FR-318, BR-73), and signals while another
//! question waits (BR-80).
#![cfg(feature = "test-backend")]

mod common;
mod pick_support;

use std::process::Command;
use std::time::{Duration, Instant};

use common::pty::{WAIT, poll_until};
use common::{CANARY, Sandbox};
use pick_support::together::{Run, exists, signal};
use pick_support::{OTHER_SECRET, PASSWORD_PROMPT, Pick, PickWorld, wait_for_count};

const HOST_KEY_PROMPT: &str = "Are you sure you want to continue connecting (yes/no)? ";
const LOCK_LIMIT: &str = "NYCKEL_TEST_LOCK_TIMEOUT_MS";
/// How soon the next picker has to open after the end of its predecessor (SC-355).
const AT_ONCE: Duration = Duration::from_secs(1);

fn run_for(world: &PickWorld, host: &str, prompt: &str) -> Command {
    world.nyckel(&[&format!("admin@{host}")], prompt)
}

/// Waits for the end of the askpass of `run`, which has answered with `answer`.
fn assert_answered(run: &Run, answer: &str) {
    assert_eq!(run.wait_for("answer"), answer);
}

// SC-353
#[test]
fn pickers_on_one_terminal_open_one_after_the_other() {
    let hosts = ["h1", "h2", "h3", "h4"];
    let world = PickWorld::with_open_pickers(Sandbox::new());
    let store = world.sandbox.fake_store();
    let entries = hosts.iter().fold(store.configure(), |entries, host| {
        entries.entry(host, &format!("secret-of-{host}"))
    });
    entries.save();
    let commands = hosts.map(|host| run_for(&world, host, PASSWORD_PROMPT));
    let (_pty, runs) = world.on_one_terminal(commands.into());

    runs.iter().for_each(Run::start);
    for run in &runs {
        run.wait_until_queued();
    }
    let mut last = None;
    for start in 1..=hosts.len() {
        let picker = world.open_picker(start);
        assert_eq!(world.picker_starts(), start);
        assert!(!last.is_some_and(exists), "two pickers are open");
        last = Some(picker.fzf);
        let input = world.picker_input(start);
        let host = input.iter().find_map(|line| line.strip_prefix("\thost: "));
        // Line `start` of the plan is for this picker.
        world.plan(&vec![Pick::Entry(host.unwrap()); start]);
        world.end_picker(start);
    }

    for (run, host) in runs.iter().zip(hosts) {
        assert_answered(run, &format!("secret-of-{host}"));
        assert_eq!(store.count("read", host), 1);
    }
}

// SC-354
#[test]
fn another_question_waits_for_the_open_picker() {
    for pick in [Pick::Entry("router"), Pick::Exit(130)] {
        let world = PickWorld::with_open_pickers(Sandbox::new());
        world.plan(&[pick]);
        let commands = vec![
            run_for(&world, "h", PASSWORD_PROMPT),
            run_for(&world, "h2", HOST_KEY_PROMPT),
        ];
        let (mut pty, runs) = world.on_one_terminal(commands);
        runs[0].start();
        world.open_picker(1);
        runs[1].start();
        let second = runs[1].wait_until_queued();
        assert!(!pty.output().contains(HOST_KEY_PROMPT));

        world.end_picker(1);
        if matches!(pick, Pick::Exit(_)) {
            wait_for_count(&pty, PASSWORD_PROMPT, 1);
            assert!(!pty.output().contains(HOST_KEY_PROMPT));
            assert_eq!(runs[1].wait_until_queued(), second);
            pty.send("one-off\n");
            assert_answered(&runs[0], "one-off");
        }

        wait_for_count(&pty, HOST_KEY_PROMPT, 1);
        pty.send("yes\n");
        assert_answered(&runs[1], "yes");
        assert_eq!(runs[1].stderr(), [""; 0]);
        assert_eq!(world.picker_starts(), 1);
    }
}

// SC-376
#[test]
fn no_rule_is_written_over_another_picker() {
    let world = PickWorld::with_open_pickers(Sandbox::new());
    let store = world.sandbox.fake_store();
    let entries = store.configure().entry("other", OTHER_SECRET);
    entries.fault("read", "router", "block").save();
    world.plan(&[Pick::Entry("router"), Pick::Entry("other")]);
    let commands = ["h1", "h2"].map(|host| run_for(&world, host, PASSWORD_PROMPT));
    let (pty, runs) = world.on_one_terminal(commands.into());
    runs[0].start();
    world.open_picker(1);
    world.start_queued(&runs[1]);
    world.end_picker(1);
    world.open_picker(2);

    store.release_read();
    assert_answered(&runs[0], CANARY);

    // The second run has the terminal for itself, so its rule is there, and it comes last.
    world.end_picker(2);
    assert_answered(&runs[1], OTHER_SECRET);
    wait_for_count(&pty, "entry = \"other\"", 1);
    let output = pty.output();
    assert_eq!(output.matches("skips the picker").count(), 1, "{output:?}");
    assert!(output.contains("match = \"admin@h2\""), "{output:?}");
}

// SC-355
#[test]
fn the_lock_does_not_outlive_its_process() {
    let world = PickWorld::with_open_pickers(Sandbox::new());
    let runs_for = |hosts: [&str; 2]| {
        let commands = hosts.map(|host| run_for(&world, host, PASSWORD_PROMPT));
        world.on_one_terminal(commands.into())
    };
    let (_pty, runs) = runs_for(["h1", "h2"]);
    runs[0].start();
    let first = world.open_picker(1);
    world.start_queued(&runs[1]);
    assert_eq!(world.picker_starts(), 1);

    let killed_at = Instant::now();
    signal(first.nyckel, libc::SIGKILL);
    assert!(poll_until(WAIT, || world.picker_starts() == 2));
    let took = killed_at.elapsed();
    assert!(took < AT_ONCE, "{took:?}");
    let second = world.open_picker(2);

    // Another terminal has its own lock.
    let (_other_pty, other_runs) = runs_for(["h3", "h4"]);
    other_runs[0].start();
    let third = world.open_picker(3);
    assert!(exists(second.nyckel) && exists(third.nyckel));
}

// SC-370
#[test]
fn the_wait_for_the_terminal_ends() {
    let reason = "another question on this terminal took longer than 60 s";
    let line = format!("nyckel: no picker: {reason}; prompt delegated");
    let rows = [
        (PASSWORD_PROMPT, "one-off", vec![line]),
        (HOST_KEY_PROMPT, "yes", vec![]),
    ];
    for (prompt, answer, lines) in rows {
        let world = PickWorld::with_open_pickers(Sandbox::new());
        let mut second = run_for(&world, "h2", prompt);
        second.env(LOCK_LIMIT, "1000");
        let first = run_for(&world, "h", PASSWORD_PROMPT);
        let (mut pty, runs) = world.on_one_terminal(vec![first, second]);
        runs[0].start();
        signal(world.open_picker(1).nyckel, libc::SIGSTOP);

        let started_at = Instant::now();
        runs[1].start();
        wait_for_count(&pty, prompt, 1);
        assert!(started_at.elapsed() >= Duration::from_secs(1), "{prompt}");
        pty.send(&format!("{answer}\n"));

        assert_answered(&runs[1], answer);
        assert_eq!(runs[1].stderr(), lines, "{prompt}");
        assert_eq!(world.picker_starts(), 1, "{prompt}");
        world.assert_no_read();
    }
}

// SC-371
#[test]
fn a_signal_while_another_question_waits() {
    let rows = [
        (libc::SIGINT, "exit 1", "nyckel: interrupted by SIGINT"),
        (libc::SIGHUP, "exit 129", "nyckel: terminated by SIGHUP"),
        (libc::SIGTERM, "exit 143", "nyckel: terminated by SIGTERM"),
    ];
    for (number, status, line) in rows {
        let world = PickWorld::with_open_pickers(Sandbox::new());
        let mut second = run_for(&world, "h2", HOST_KEY_PROMPT);
        second.env("FAKE_SSH_SIGTERM", "catch");
        let first = run_for(&world, "h", PASSWORD_PROMPT);
        let (pty, runs) = world.on_one_terminal(vec![first, second]);
        runs[0].start();
        let picker = world.open_picker(1);
        runs[1].start();

        signal(runs[1].wait_until_queued(), number);

        runs[1].assert_unanswered(status);
        assert_eq!(runs[1].stderr(), [line]);
        assert_eq!(runs[1].sigterms(), 0, "{status}");
        assert_eq!(pty.output(), "", "{status}");
        assert!(exists(picker.fzf), "{status}");
    }
}

/// A password prompt whose nyckel got SIGINT where a signal ends nyckel only (BR-80).
fn assert_ended_alone(run: &Run) {
    run.assert_unanswered("exit 1");
    assert_eq!(run.sigterms(), 0);
    assert_eq!(
        run.stderr().last().unwrap(),
        "nyckel: interrupted by SIGINT"
    );
}

fn password_run(world: &PickWorld, host: &str) -> Command {
    let mut cmd = run_for(world, host, PASSWORD_PROMPT);
    cmd.env("FAKE_SSH_SIGTERM", "catch");
    cmd
}

// BR-80: "when the picker was left, state a ends and state c begins"
#[test]
fn a_signal_at_the_prompt_after_the_picker_ends_nyckel_only() {
    let world = PickWorld::with_open_pickers(Sandbox::new());
    world.plan(&[Pick::Exit(130)]);
    let (pty, runs) = world.on_one_terminal(vec![password_run(&world, "h")]);
    runs[0].start();
    let picker = world.open_picker(1);
    world.end_picker(1);
    wait_for_count(&pty, PASSWORD_PROMPT, 1);

    signal(picker.nyckel, libc::SIGINT);

    assert_ended_alone(&runs[0]);
    assert!(pty.echo_enabled());
}

// BR-80: "state c begins before the wait for the lock"
#[test]
fn a_signal_while_a_prompt_without_a_picker_waits_ends_nyckel_only() {
    let world = PickWorld::with_open_pickers(Sandbox::new());
    let bin = world.sandbox.bin_dir();
    let mut second = password_run(&world, "h2");
    second.env("PATH", &bin);
    let first = run_for(&world, "h", PASSWORD_PROMPT);
    let (pty, runs) = world.on_one_terminal(vec![first, second]);
    runs[0].start();
    world.open_picker(1);
    std::fs::remove_file(bin.join("fzf")).unwrap();

    signal(world.start_queued(&runs[1]), libc::SIGINT);

    assert_ended_alone(&runs[1]);
    assert_eq!(pty.output(), "");
}
