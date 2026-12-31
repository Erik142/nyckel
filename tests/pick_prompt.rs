//! The password prompt of a pick run: the picker, the release of the chosen entry and the normal
//! prompt (FR-299, FR-302, FR-305, FR-306), the refusals and aborts (FR-308, BR-71, BR-72, BR-77)
//! and the debug lines (BR-74).
#![cfg(feature = "test-backend")]

#[path = "abort/support.rs"]
mod abort_support;
mod common;
mod pick_support;

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use abort_support::{assert_no_answer_recorded, assert_stdout_closed_unwritten};
use common::pty::{Pty, WAIT, poll_until};
use common::{CANARY, FAKE_SSH_EXE, OP_CANARY, Sandbox, StoreMode, invocations};
use pick_support::together::{self, OpenPicker, Run, exists};
use pick_support::{
    DEBUG, OTHER_SECRET, PASSWORD_PROMPT, PICK_CONFIG, Pick, PickWorld, TYPE_IT_LINE, finish,
    wait_for_count,
};

const REFERENCE: &str = "op://Infra/router/password";
const AGAIN: &str = "password requested again by the same ssh process";
const BAD_DIRECTORY: &str = "record directory grants group or other permission";

/// A world whose config also offers `REFERENCE`.
fn world_with_reference() -> PickWorld {
    let world = PickWorld::new(Sandbox::new());
    let tables = format!("[[entry]]\nname = \"{REFERENCE}\"\ndescription = \"The router\"\n");
    world
        .sandbox
        .write_config(&format!("{PICK_CONFIG}{tables}"));
    world
}

/// Runs `cmd` until nyckel has aborted the connection at the askpass run with this record
/// `suffix`: `ssh` got one SIGTERM and no answer. Returns the lines of nyckel on stderr.
fn abort_lines(world: &PickWorld, mut cmd: Command, suffix: &str) -> Vec<String> {
    // An `ssh` that lives on records what it read. nyckel then ends it with SIGKILL.
    cmd.env("FAKE_SSH_SIGTERM", "catch");
    let mut pty = world.on_terminal_with_stderr(&cmd);
    let status = pty.wait_exit(WAIT).expect("the run ends");

    let lines = world.stderr();
    assert_eq!(status.code(), Some(128 + libc::SIGKILL), "{lines:?}");
    let signals = world.sandbox.record("sigterm_arrival");
    assert_eq!(signals.iter().filter(|b| **b == b'\n').count(), 1);
    assert_stdout_closed_unwritten(&world.sandbox, suffix);
    assert_no_answer_recorded(&world.sandbox, suffix);
    for secret in [CANARY, OP_CANARY, OTHER_SECRET] {
        assert!(!pty.output().contains(secret), "{:?}", pty.output());
    }
    world.assert_original_askpass_unused();
    lines
}

// SC-336
#[test]
fn the_chosen_entry_answers_the_prompt() {
    for (entry, secret, op_reads) in [("router", CANARY, 0), (REFERENCE, OP_CANARY, 1)] {
        let world = world_with_reference();
        world.plan(&[Pick::Entry(entry)]);

        finish(&mut world.on_terminal(&world.nyckel(&["admin@h"], PASSWORD_PROMPT)));

        let answer = world.sandbox.record("askpass_stdout");
        assert_eq!(answer, format!("{secret}\n").as_bytes(), "{entry}");
        assert_eq!(world.picker_starts(), 1, "{entry}");
        let input = world.picker_input(1);
        let shown = [
            "\tuser: admin".to_owned(),
            "\thost: h".to_owned(),
            format!("0\t{TYPE_IT_LINE}"),
            "1\tother".to_owned(),
            "2\trouter".to_owned(),
            format!("3\t{REFERENCE}  The router"),
        ];
        assert_eq!(input, shown, "{entry}");
        let store = world.sandbox.fake_store();
        assert_eq!(store.count("read", "router"), 1 - op_reads, "{entry}");
        assert_eq!(store.count("read", "other"), 0, "{entry}");
        let op = world.sandbox.op_invocations();
        assert_eq!(op, vec!["read"; op_reads as usize], "{entry}");
        let ssh = ["pid", "start"].map(|name| world.sandbox.record(name));
        let record = String::from_utf8(ssh.join(&b'-')).unwrap();
        assert_eq!(world.release_records(), [record], "{entry}");
        world.assert_original_askpass_unused();
    }
}

// SC-341
#[test]
fn leaving_the_picker_leads_to_the_normal_prompt() {
    for status in [130, 1] {
        let world = PickWorld::new(Sandbox::new());
        world.plan(&[Pick::Exit(status), Pick::Exit(status)]);
        let prompts = format!("{PASSWORD_PROMPT}\n{PASSWORD_PROMPT}");
        let mut pty = world.on_terminal(&world.nyckel(&["admin@h"], &prompts));

        wait_for_count(&pty, PASSWORD_PROMPT, 1);
        assert_eq!(world.picker_starts(), 1, "{status}");
        pty.send("one-off\n");
        wait_for_count(&pty, PASSWORD_PROMPT, 2);
        assert_eq!(world.picker_starts(), 2, "{status}");
        pty.send("another\n");
        finish(&mut pty);

        let answers = ["answer", "answer.2"].map(|name| world.sandbox.record(name));
        assert_eq!(answers, [&b"one-off"[..], b"another"], "{status}");
        let output = pty.output();
        assert!(!output.contains("one-off"), "{status}: {output:?}");
        assert!(!output.contains("nyckel:"), "{status}: {output:?}");
        world.assert_no_read();
        world.assert_original_askpass_unused();
    }
}

// SC-342
#[test]
fn a_wrong_choice_aborts_at_the_second_prompt() {
    let world = PickWorld::new(Sandbox::new());
    world.plan(&[Pick::Entry("router"), Pick::Entry("router")]);
    let prompts = format!("{PASSWORD_PROMPT}\n{PASSWORD_PROMPT}");

    let lines = abort_lines(&world, world.nyckel(&["admin@h"], &prompts), ".2");

    assert_eq!(lines, [format!("nyckel: {AGAIN}; aborting connection")]);
    let first = world.sandbox.record("askpass_stdout");
    assert_eq!(first, format!("{CANARY}\n").as_bytes());
    assert_eq!(world.picker_starts(), 1);
    assert_eq!(world.sandbox.fake_store().count("read", "router"), 1);
}

/// What goes wrong after the choice.
#[derive(Clone, Copy, Debug)]
enum Failure {
    EntryGone,
    StoreIs(StoreMode),
    NoOp,
    OpFails,
    RecordDirectoryReadOnly,
}

fn abort_after_the_choice(failure: Failure, entry: &str, reason: &str) {
    let world = world_with_reference();
    world.plan(&[Pick::Entry(entry)]);
    let mut cmd = world.nyckel(&["admin@h"], PASSWORD_PROMPT);
    let store = world.sandbox.fake_store();
    let entries = store.configure().entry("other", OTHER_SECRET);
    match failure {
        Failure::EntryGone => entries.fault("read", "router", "vanishes").save(),
        // The list is the one operation before the choice.
        Failure::StoreIs(mode) => entries.mode_after(1, mode).save(),
        Failure::NoOp => world.sandbox.remove_op(),
        Failure::OpFails => {
            cmd.env("FAKE_OP_READ_EXIT", "1")
                .env("FAKE_OP_READ_STDERR", "no access\n");
        }
        Failure::RecordDirectoryReadOnly => {
            let dir = world.sandbox.release_record_dir();
            // The lock of the terminal is in it already.
            world.while_picking(&format!("chmod 500 '{}'\n", dir.display()));
        }
    }

    let lines = abort_lines(&world, cmd, "");

    let [line] = &lines[..] else {
        panic!("{failure:?}: {lines:?}");
    };
    let start = format!("nyckel: {reason}");
    let end = format!(" (entry '{entry}'); aborting connection");
    let expected = line.starts_with(&start) && line.ends_with(&end);
    assert!(expected, "{failure:?}: {line}");
    assert_eq!(world.picker_starts(), 1, "{failure:?}");
}

// SC-343
#[test]
fn a_failure_after_the_choice_aborts() {
    let rows = [
        (Failure::EntryGone, "router", "entry not found"),
        (
            Failure::StoreIs(StoreMode::Locked),
            "router",
            "backend locked or access denied",
        ),
        (
            Failure::StoreIs(StoreMode::Unavailable),
            "router",
            "backend unavailable: fake backend: unavailable",
        ),
        (
            Failure::NoOp,
            REFERENCE,
            "1Password unavailable: op not found",
        ),
        (
            Failure::OpFails,
            REFERENCE,
            "1Password read failed: no access",
        ),
        (
            Failure::RecordDirectoryReadOnly,
            "router",
            "cannot record attempt: cannot create the release record: ",
        ),
    ];
    // Each row waits the 2 s that nyckel gives `ssh` to end.
    thread::scope(|scope| {
        for (failure, entry, reason) in rows {
            scope.spawn(move || abort_after_the_choice(failure, entry, reason));
        }
    });
}

// SC-348
#[test]
fn a_process_that_is_not_ssh_gets_no_picker() {
    let own_pid = std::process::id().to_string();
    let not_ssh = [("FAKE_SSH_SELF_BIND", "1")];
    // An ancestor of `ssh`, so that only the start time is wrong.
    let wrong_start = [
        ("NYCKEL_WRAPPER_PID", own_pid.as_str()),
        ("NYCKEL_WRAPPER_START", "1.999999"),
    ];
    let rows = [
        ("notssh", &not_ssh[..], "a"),
        ("ssh", &wrong_start[..], "d"),
    ];
    for (program, wrapper, condition) in rows {
        let world = PickWorld::new(Sandbox::new());
        world.sandbox.install("notssh", FAKE_SSH_EXE);
        world.plan(&[Pick::Entry("router")]);
        let mut cmd = world.unwrapped_ssh(program, PASSWORD_PROMPT);
        cmd.envs(wrapper.iter().copied()).env("NYCKEL_VERBOSE", "1");
        let mut pty = world.on_terminal_with_stderr(&cmd);

        wait_for_count(&pty, PASSWORD_PROMPT, 1);
        pty.send("one-off\n");
        finish(&mut pty);

        assert_eq!(world.sandbox.record("answer"), b"one-off", "{program}");
        let pid = String::from_utf8(world.sandbox.record("pid")).unwrap();
        let lines = [
            format!("{DEBUG}prompt: password prompt: {PASSWORD_PROMPT}"),
            format!("{DEBUG}requester {pid}: not bound: BR-04 {condition}"),
            format!("{DEBUG}action: delegate: terminal"),
        ];
        assert_eq!(world.stderr(), lines, "{program}");
        assert_eq!(world.picker_starts(), 0, "{program}");
        world.assert_no_read();
        world.assert_original_askpass_unused();
    }
}

// SC-368
#[test]
fn a_failed_record_lookup_aborts() {
    let world = PickWorld::new(Sandbox::new());
    world.plan(&[Pick::Entry("router")]);
    world.make_open_record_directory();

    let lines = abort_lines(&world, world.nyckel(&["admin@h"], PASSWORD_PROMPT), "");

    let reason = format!("cannot record attempt: {BAD_DIRECTORY}");
    assert_eq!(lines, [format!("nyckel: {reason}; aborting connection")]);
    // The one `ssh -G` is that of the wrapper.
    assert_eq!(invocations(&world.sandbox), ["V", "G", "connect"]);
    assert_eq!(world.picker_starts(), 0);
    world.assert_no_read();
}

/// The debug lines of one password prompt of `nyckel -v`, without `prompt:`, and with `<R>` in
/// place of the process ID of `ssh`. The operator answers the normal prompt when `is_asked`.
fn verbose_lines(world: &PickWorld, mut cmd: Command, is_asked: bool) -> Vec<String> {
    cmd.env("FAKE_SSH_PROMPTS", PASSWORD_PROMPT);
    let mut pty = world.on_terminal_with_stderr(&cmd);
    if is_asked {
        wait_for_count(&pty, PASSWORD_PROMPT, 1);
        pty.send("one-off\n");
    }
    pty.wait_exit(WAIT).expect("the run ends");

    let mut lines = world.askpass_debug_lines();
    let prompt = lines.remove(0);
    assert_eq!(
        prompt,
        format!("prompt: password prompt: {PASSWORD_PROMPT}")
    );
    let pid = String::from_utf8(world.sandbox.record("pid")).unwrap();
    let with_pid = |line: String| {
        line.replace(&format!("requester {pid}:"), "requester <R>:")
            .replace(&format!("destination of {pid}:"), "destination of <R>:")
    };
    lines.into_iter().map(with_pid).collect()
}

const BEFORE_THE_PICKER: [&str; 3] = [
    "release record: none",
    "destination of <R>: admin@h: no rule matches",
    "requester <R>: bound",
];

fn verbose(world: &PickWorld) -> Command {
    world.nyckel(&["-v", "admin@h"], "")
}

fn verbose_lines_without_fzf() -> Vec<String> {
    let world = PickWorld::new(Sandbox::new());
    fs::remove_file(world.sandbox.bin_dir().join("fzf")).unwrap();
    let mut cmd = verbose(&world);
    // `/usr/bin` can hold an `fzf`.
    cmd.env("PATH", world.sandbox.bin_dir());
    verbose_lines(&world, cmd, true)
}

// SC-372
#[test]
fn verbose_lines_of_askpass_tell_the_result() {
    let rows = [
        (Pick::Entry("router"), "chose 'router'", "release"),
        (Pick::Exit(130), "left", "delegate: terminal"),
        (Pick::Entry(TYPE_IT_LINE), "left", "delegate: terminal"),
    ];
    for (pick, result, action) in rows {
        let world = PickWorld::new(Sandbox::new());
        world.plan(&[pick]);
        let lines = verbose_lines(&world, verbose(&world), result == "left");
        assert_eq!(lines[..3], BEFORE_THE_PICKER, "{result}");
        let end = [format!("picker: {result}"), format!("action: {action}")];
        assert_eq!(lines[3..], end, "{result}");
    }

    let lines = verbose_lines_without_fzf();
    assert_eq!(lines[..3], BEFORE_THE_PICKER);
    let no_picker = "picker: none: fzf not found in PATH";
    assert_eq!(lines[3..], [no_picker, "action: delegate: terminal"]);

    let world = PickWorld::new(Sandbox::new());
    world.make_open_record_directory();
    let failed_lookup = [
        format!("release record: lookup failed: {BAD_DIRECTORY}"),
        "requester <R>: bound".to_owned(),
        format!("action: abort: cannot record attempt: {BAD_DIRECTORY}"),
    ];
    assert_eq!(verbose_lines(&world, verbose(&world), false), failed_lookup);
}

// BR-74: item 5a comes between the choice and the release
#[test]
fn the_debug_lines_of_a_chosen_reference_include_the_read() {
    let world = world_with_reference();
    world.plan(&[Pick::Entry(REFERENCE)]);

    let lines = verbose_lines(&world, verbose(&world), false);

    assert_eq!(lines[..3], BEFORE_THE_PICKER);
    assert_eq!(lines[3], format!("picker: chose '{REFERENCE}'"));
    assert!(lines[4].starts_with("1Password: "), "{lines:?}");
    assert_eq!(lines[5..], ["action: release"]);
}

// SC-373
#[test]
fn an_abort_names_the_entry_only_after_the_choice() {
    let twice = format!("{PASSWORD_PROMPT}\n{PASSWORD_PROMPT}");
    let gone = |world: &PickWorld| {
        let store = world.sandbox.fake_store();
        store.configure().fault("read", "router", "vanishes").save();
    };
    let nothing = |_: &PickWorld| {};
    type Row<'a> = (&'a dyn Fn(&PickWorld), &'a str, &'a str, bool);
    let rows: [Row<'_>; 3] = [
        (&gone, PASSWORD_PROMPT, "", true),
        (&nothing, &twice, ".2", false),
        (
            &PickWorld::make_open_record_directory,
            PASSWORD_PROMPT,
            "",
            false,
        ),
    ];
    for (prepare, prompts, suffix, is_named) in rows {
        let world = PickWorld::new(Sandbox::new());
        world.plan(&[Pick::Entry("router")]);
        prepare(&world);

        let lines = abort_lines(&world, world.nyckel(&["-v", "admin@h"], prompts), suffix);

        let aborts = lines.iter().filter(|l| l.ends_with("aborting connection"));
        let named: Vec<bool> = aborts.map(|l| l.contains("(entry 'router')")).collect();
        assert_eq!(named, [is_named], "{lines:?}");
        let entry_parts = lines.iter().filter(|l| l.contains("(entry"));
        assert_eq!(entry_parts.count(), usize::from(is_named), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("'?'")), "{lines:?}");
    }
}

/// Each reason of BR-75 except the size and the 60 s, for the prompt that `cmd` leads to.
struct NoPicker {
    world: PickWorld,
    cmd: Command,
    /// `<R>` stands for the process ID of `ssh`.
    reason: String,
}

fn no_picker(prepare: impl FnOnce(&PickWorld, &mut Command), reason: &str) -> NoPicker {
    let world = PickWorld::new(Sandbox::new());
    let mut cmd = world.nyckel(&["admin@h"], PASSWORD_PROMPT);
    prepare(&world, &mut cmd);
    let reason = reason.to_owned();
    NoPicker { world, cmd, reason }
}

/// The wrapper refuses this `config`, or finds a rule in it, so `ssh` starts without it.
fn no_picker_for_config(config: &str, reason: &str) -> NoPicker {
    let world = PickWorld::new(Sandbox::new());
    world.sandbox.write_config(config);
    let mut cmd = world.unwrapped_ssh("ssh", PASSWORD_PROMPT);
    cmd.env("FAKE_SSH_SELF_BIND", "1");
    let path = world.sandbox.config_path().display().to_string();
    let reason = reason.replace("<path>", &path);
    NoPicker { world, cmd, reason }
}

/// The rows for what goes wrong before `fzf` is looked for.
fn refused_early() -> [NoPicker; 3] {
    [
        no_picker(
            |_, cmd| {
                cmd.env("FAKE_SSH_G_FAIL_FROM_SECOND", "1");
            },
            "cannot determine the destination of ssh process <R>: exit status 255",
        ),
        no_picker_for_config(
            "unmatched = 1\n",
            "<path>:1: 'unmatched' has the wrong type",
        ),
        no_picker_for_config(
            "[[host]]\nmatch = \"*@h\"\nentry = \"router\"\n",
            "a rule matches admin@h",
        ),
    ]
}

/// The rows for `fzf`, the store and the lock.
fn refused_late() -> [NoPicker; 5] {
    let store = |world: &PickWorld, mode| {
        let store = world.sandbox.fake_store();
        store.configure().without_router().mode(mode).save();
    };
    [
        no_picker(
            |world, _| {
                let dir = world.sandbox.release_record_dir();
                DirBuilder::new().mode(0o500).create(dir).unwrap();
            },
            "cannot lock the terminal: cannot open the lock file: Permission denied (os error 13)",
        ),
        no_picker(
            |world, cmd| {
                fs::remove_file(world.sandbox.bin_dir().join("fzf")).unwrap();
                // `/usr/bin` can hold an `fzf`.
                cmd.env("PATH", world.sandbox.bin_dir());
            },
            "fzf not found in PATH",
        ),
        no_picker(
            |world, _| world.plan(&[Pick::Exit(2)]),
            "fzf failed: exit status: 2",
        ),
        no_picker(
            |world, _| store(world, StoreMode::Unlocked),
            "no entries to choose from",
        ),
        no_picker(
            |world, _| store(world, StoreMode::Unavailable),
            "backend unavailable: fake backend: unavailable",
        ),
    ]
}

// SC-344
#[test]
fn without_a_picker_the_prompt_is_delegated_with_a_reason() {
    for NoPicker { world, cmd, reason } in refused_early().into_iter().chain(refused_late()) {
        let mut pty = world.on_terminal_with_stderr(&cmd);

        wait_for_count(&pty, PASSWORD_PROMPT, 1);
        pty.send("one-off\n");
        finish(&mut pty);

        let pid = String::from_utf8(world.sandbox.record("pid")).unwrap();
        let reason = reason.replace("<R>", &pid);
        let line = format!("nyckel: no picker: {reason}; prompt delegated");
        assert_eq!(world.stderr(), [line]);
        assert_eq!(world.sandbox.record("answer"), b"one-off", "{reason}");
        world.assert_no_read();
        world.assert_original_askpass_unused();
    }
}

/// How soon nyckel and `fzf` have to end after `ssh` (FR-311).
const AT_ONCE: Duration = Duration::from_secs(1);
/// What puts the screen back that an `fzf` killed by a signal leaves.
const MAIN_SCREEN: &str = "\u{1b}[?1049l";

/// A password prompt of an `ssh` that lives on after SIGTERM.
fn password_run(world: &PickWorld, host: &str) -> Command {
    let mut cmd = world.nyckel(&["-v", &format!("admin@{host}")], PASSWORD_PROMPT);
    cmd.env("FAKE_SSH_SIGTERM", "catch");
    cmd
}

/// A run with an open picker that has changed the terminal.
fn picking(world: &PickWorld) -> (Pty, Run, OpenPicker) {
    let (pty, mut runs) = world.on_one_terminal(vec![password_run(world, "h")]);
    let run = runs.remove(0);
    run.start();
    let picker = world.open_picker(1);
    assert!(!pty.echo_enabled(), "the stand-in left the echo on");
    (pty, run, picker)
}

/// A second run that waits for the terminal, where the first one has its picker open.
fn waiting(world: &PickWorld) -> (Pty, Run, OpenPicker, i32) {
    let commands = vec![password_run(world, "first"), password_run(world, "h")];
    let (pty, mut runs) = world.on_one_terminal(commands);
    runs[0].start();
    let picker = world.open_picker(1);
    runs[1].start();
    // The list is the last step before the lock.
    let store = world.sandbox.fake_store();
    assert!(poll_until(WAIT, || store.count("list", "*") == 2));
    let nyckel = runs[1].wait_until_queued();
    (pty, runs.remove(1), picker, nyckel)
}

/// A signal, the exit status of askpass and the line of BR-20 c.
type Signal = (i32, &'static str, &'static str);
const SIGNALS: [Signal; 3] = [
    (libc::SIGINT, "exit 130", "nyckel: interrupted by SIGINT"),
    (libc::SIGTERM, "exit 143", "nyckel: terminated by SIGTERM"),
    (libc::SIGHUP, "exit 129", "nyckel: terminated by SIGHUP"),
];

/// `ssh` got one SIGTERM and no answer, and the operator can use the terminal.
fn assert_ended_with_ssh(world: &PickWorld, pty: &Pty, run: &Run, (_, status, line): Signal) {
    run.assert_unanswered(status);
    assert_eq!(run.sigterms(), 1, "{status}");
    assert_eq!(run.stderr().last().unwrap(), line);
    assert!(pty.echo_enabled(), "{status}");
    assert!(!pty.output().contains(PASSWORD_PROMPT), "{status}");
    world.assert_no_read();
}

// SC-350
#[test]
fn a_signal_in_the_picker_ends_ssh_too() {
    for signal in SIGNALS {
        let (number, status, _) = signal;
        let world = PickWorld::with_raw_pickers(Sandbox::new(), "");
        let (pty, run, picker) = picking(&world);
        together::signal(picker.nyckel, number);
        assert_ended_with_ssh(&world, &pty, &run, signal);
        assert!(!exists(picker.fzf), "{status}");
        assert!(pty.output().contains(MAIN_SCREEN), "{:?}", pty.output());

        let world = PickWorld::with_open_pickers(Sandbox::new());
        let (pty, run, picker, nyckel) = waiting(&world);
        together::signal(nyckel, number);
        assert_ended_with_ssh(&world, &pty, &run, signal);
        assert_eq!(world.picker_starts(), 1, "{status}");
        assert!(exists(picker.fzf), "{status}: the picker of the other run");
    }
}

// FR-312: an `fzf` that does not end on SIGTERM
#[test]
fn a_signal_ends_a_picker_that_ignores_sigterm() {
    let world = PickWorld::with_raw_pickers(Sandbox::new(), "trap '' TERM");
    let (pty, run, picker) = picking(&world);

    together::signal(picker.nyckel, libc::SIGTERM);

    assert_ended_with_ssh(&world, &pty, &run, SIGNALS[1]);
    assert!(!exists(picker.fzf));
    assert!(pty.output().contains(MAIN_SCREEN), "{:?}", pty.output());
}

/// Kills `ssh`: `nyckel` and what it started have to end at once, with exit 1.
fn assert_ends_with_ssh(world: &PickWorld, run: &Run, started: &[i32]) {
    let ssh = run.ssh();
    let killed_at = Instant::now();
    together::signal(ssh, libc::SIGKILL);

    let all_ended = || !started.iter().any(|pid| exists(*pid));
    assert!(poll_until(WAIT, all_ended), "{:?}", run.stderr());
    let took = killed_at.elapsed();

    assert!(took < AT_ONCE, "{took:?}");
    let reason = format!("ssh process {ssh} has ended");
    let lines = run.stderr();
    let end = [
        format!("{DEBUG}action: exit 1: {reason}"),
        format!("nyckel: {reason}"),
    ];
    assert_eq!(lines[lines.len() - 2..], end, "{lines:?}");
    world.assert_no_read();
}

// SC-351
#[test]
fn the_picker_ends_when_ssh_ends() {
    let world = PickWorld::with_raw_pickers(Sandbox::new(), "");
    let (pty, run, picker) = picking(&world);
    assert_ends_with_ssh(&world, &run, &[picker.nyckel, picker.fzf]);
    assert!(pty.echo_enabled());
    assert!(!pty.output().contains(PASSWORD_PROMPT));

    let world = PickWorld::with_open_pickers(Sandbox::new());
    let (pty, run, picker, nyckel) = waiting(&world);
    assert_ends_with_ssh(&world, &run, &[nyckel]);
    assert_eq!(world.picker_starts(), 1);
    assert!(exists(picker.fzf), "the picker of the other run");
    assert_eq!(pty.output(), "");
}

// E-111: the prompt after an `fzf` that could not put the terminal back
#[test]
fn a_killed_picker_leaves_a_usable_terminal() {
    let world = PickWorld::with_raw_pickers(Sandbox::new(), "");
    let (mut pty, run, picker) = picking(&world);

    together::signal(picker.fzf, libc::SIGKILL);
    wait_for_count(&pty, PASSWORD_PROMPT, 1);
    pty.send("one-off\n");

    assert_eq!(run.wait_for("answer"), "one-off");
    let line = "nyckel: no picker: fzf failed: signal: 9 (SIGKILL); prompt delegated";
    assert!(
        run.stderr().contains(&line.to_owned()),
        "{:?}",
        run.stderr()
    );
    assert!(pty.echo_enabled());
    let output = pty.output();
    assert!(
        output.find(MAIN_SCREEN) < output.find(PASSWORD_PROMPT),
        "{output:?}"
    );
    world.assert_no_read();
}

/// A run whose `ssh -G` names this destination, which no rule matches.
fn run_to(world: &PickWorld, user: &str, hostname: &str, prompt: &str) -> Command {
    let mut cmd = world.nyckel(&["target"], prompt);
    cmd.env("FAKE_SSH_G_TABLE", format!("target\t{user}\t{hostname}"));
    cmd
}

/// What the picker shows above the entries, from top to bottom.
fn header_of(world: &PickWorld) -> Vec<String> {
    let input = world.picker_input(1);
    let header = input.iter().filter_map(|line| line.strip_prefix('\t'));
    // `fzf` puts the first header line at the bottom.
    header.rev().map(str::to_owned).collect()
}

// SC-337
#[test]
fn the_picker_shows_the_destination_and_not_the_prompt() {
    let world = PickWorld::new(Sandbox::new());
    world.plan(&[Pick::Entry("router")]);
    let cmd = run_to(&world, "git@core", "evil.example", "(root@core) Password: ");

    finish(&mut world.on_terminal(&cmd));

    let shown = [
        "\tuser: git@core".to_owned(),
        "\thost: evil.example".to_owned(),
        format!("0\t{TYPE_IT_LINE}"),
        "1\tother".to_owned(),
        "2\trouter".to_owned(),
    ];
    assert_eq!(world.picker_input(1), shown);
}

// SC-366
#[test]
fn hidden_characters_in_the_destination_are_visible() {
    let hidden = ['\u{85}', '\u{202e}', '\u{200b}', '\u{3164}', '\u{430}'];
    let name = format!("a{}z", String::from_iter(hidden));
    let world = PickWorld::new(Sandbox::new());
    world.plan(&[Pick::Entry("router")]);

    finish(&mut world.on_terminal(&run_to(&world, &name, &name, PASSWORD_PROMPT)));

    let shown = r"a\u{85}\u{202e}\u{200b}\u{3164}\u{430}z";
    let expected = [format!("host: {shown}"), format!("user: {shown}")];
    assert_eq!(header_of(&world), expected);
    let input = world.picker_input(1).concat();
    assert!(!input.contains(hidden), "{input:?}");
}

const TOO_SMALL: &str =
    "nyckel: no picker: the terminal is too small to show the destination; prompt delegated";

/// 200 characters, of which no two parts of four are the same.
fn long_hostname() -> String {
    (0..50).map(|part| format!("n{part:02}.")).collect()
}

// SC-367
#[test]
fn a_destination_that_does_not_fit_opens_no_picker() {
    for (hostname, size) in [(long_hostname(), (20, 10)), ("h".to_owned(), (0, 0))] {
        let world = PickWorld::new(Sandbox::new());
        world.plan(&[Pick::Entry("router")]);
        let cmd = run_to(&world, "admin", &hostname, PASSWORD_PROMPT);
        let mut pty = world.on_terminal_of(size, &cmd);

        wait_for_count(&pty, PASSWORD_PROMPT, 1);
        pty.send("one-off\n");
        finish(&mut pty);

        assert_eq!(world.stderr(), [TOO_SMALL], "{size:?}");
        assert_eq!(world.sandbox.record("answer"), b"one-off", "{size:?}");
        assert_eq!(world.picker_starts(), 0, "{size:?}");
        world.assert_no_read();
    }
}

// SC-367, last row: only the choice of an entry depends on the size
#[test]
fn a_choice_on_a_terminal_that_has_shrunk_is_dropped() {
    let rows = [("router", vec![TOO_SMALL]), (TYPE_IT_LINE, vec![])];
    for (line, reported) in rows {
        let world = PickWorld::with_open_pickers(Sandbox::new());
        world.plan(&[Pick::Entry(line)]);
        let cmd = world.nyckel(&["admin@h"], PASSWORD_PROMPT);
        let (mut pty, runs) = world.on_one_terminal(vec![cmd]);
        runs[0].start();
        world.open_picker(1);

        pty.resize(5, 80);
        world.end_picker(1);
        wait_for_count(&pty, PASSWORD_PROMPT, 1);
        pty.send("one-off\n");

        assert_eq!(runs[0].wait_for("answer"), "one-off", "{line}");
        assert_eq!(runs[0].stderr(), reported, "{line}");
        world.assert_no_read();
    }
}

const UP: &str = "\u{1b}[A";
const CTRL_C: &str = "\u{3}";

/// A world with the real `fzf`; `None`: skip the test.
fn world_with_real_fzf() -> Option<PickWorld> {
    let world = PickWorld::new(Sandbox::new());
    world.use_real_fzf().then_some(world)
}

/// Waits until the real `fzf` shows its whole list, with `count` lines and no query.
fn wait_for_list(pty: &Pty, count: usize) {
    wait_for_count(pty, TYPE_IT_LINE, 1);
    wait_for_count(pty, &format!("{count}/{count}"), 1);
}

/// The hostname on `screen`, put together from its lines, when the first line of the list is right
/// above it and the user right below it.
fn hostname_on(screen: &[String]) -> Option<String> {
    let host = screen.iter().position(|l| l.starts_with("  host: "))?;
    let user = screen.iter().position(|l| l == "  user: admin")?;
    let is_listed = screen[host.checked_sub(1)?].ends_with(TYPE_IT_LINE);
    let first = screen[host].strip_prefix("  host: ")?;
    let more = screen.get(host + 1..user)?.iter();
    let more = more.map(|line| line.strip_prefix("        "));
    let hostname: Option<String> = std::iter::once(Some(first)).chain(more).collect();
    hostname.filter(|_| is_listed)
}

// SC-338, on the smallest terminal of 40 columns that shows it (BR-79): seven lines for the
// hostname, one for the user, and five of `fzf`
#[test]
fn a_long_hostname_is_shown_in_full() {
    let Some(world) = world_with_real_fzf() else {
        return;
    };
    let cmd = run_to(&world, "admin", &long_hostname(), PASSWORD_PROMPT);
    let Some(tmux) = world.in_tmux((40, 13), &cmd) else {
        return;
    };

    let is_shown = || hostname_on(&tmux.screen()) == Some(long_hostname());
    assert!(poll_until(WAIT, is_shown), "{:#?}", tmux.screen());
}

// SC-339
#[test]
fn the_picker_is_drawn_on_the_terminal_when_stderr_is_a_file() {
    let Some(world) = world_with_real_fzf() else {
        return;
    };
    let cmd = world.nyckel(&["-v", "admin@h"], PASSWORD_PROMPT);
    let mut pty = world.on_terminal_with_stderr(&cmd);

    wait_for_list(&pty, 3);
    pty.send(&format!("{UP}{UP}\r"));
    finish(&mut pty);

    let answer = world.sandbox.record("askpass_stdout");
    assert_eq!(answer, format!("{CANARY}\n").as_bytes());
    let stderr = fs::read_to_string(world.stderr_file()).unwrap();
    assert!(stderr.contains("picker: chose 'router'"), "{stderr:?}");
    assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
}

// SC-340
#[test]
fn input_typed_before_the_picker_is_discarded() {
    let Some(world) = world_with_real_fzf() else {
        return;
    };
    let cmd = world.nyckel(&["admin@h"], PASSWORD_PROMPT);
    let (mut pty, runs) = world.on_one_terminal(vec![cmd]);
    pty.send("other\r");
    // The terminal has it once it is echoed.
    wait_for_count(&pty, "other\r\n", 1);
    runs[0].start();

    wait_for_list(&pty, 3);
    // With a query left from before, this could not reach `router`.
    pty.send(&format!("{UP}{UP}\r"));

    assert_eq!(runs[0].wait_for("answer"), CANARY);
    assert_eq!(world.sandbox.fake_store().count("read", "other"), 0);
}

/// Presses Enter again and again until `run` has its answer. An Enter that comes late or twice is
/// one more stray Enter, so the pace does not matter.
fn press_enter_until_answered(pty: &mut Pty, run: &Run) {
    let pause = Duration::from_millis(200);
    let deadline = Instant::now() + WAIT;
    while !poll_until(pause, || run.has("answer")) {
        assert!(Instant::now() < deadline, "{:?}", pty.output());
        pty.send("\r");
    }
}

/// Runs to `hosts` on one terminal, with the real `fzf` and the one entry `router`. All but the
/// first wait for the terminal, where the picker of the first one is open.
fn queued(world: &PickWorld, hosts: &[&str]) -> (Pty, Vec<Run>) {
    world.sandbox.fake_store().configure().save();
    let run = |host: &&str| world.nyckel(&[&format!("admin@{host}")], PASSWORD_PROMPT);
    let (pty, runs) = world.on_one_terminal(hosts.iter().map(run).collect());
    runs[0].start();
    wait_for_list(&pty, 2);
    for run in &runs[1..] {
        run.start();
        run.wait_until_queued();
    }
    (pty, runs)
}

/// Types `keys` into the first picker and Enter into each later one, and answers every prompt with
/// an empty line.
fn assert_enter_releases_nothing(world: &PickWorld, hosts: &[&str], keys: &str) {
    let (mut pty, runs) = queued(world, hosts);
    for (index, (run, host)) in runs.iter().zip(hosts).enumerate() {
        wait_for_count(&pty, &format!("host: {host}"), 1);
        pty.send(if index == 0 { keys } else { "\r" });
        wait_for_count(&pty, PASSWORD_PROMPT, index + 1);
        press_enter_until_answered(&mut pty, run);
        assert_eq!(run.record("askpass_stdout"), "\n", "{host} {keys:?}");
        assert_eq!(run.stderr(), [""; 0], "{host} {keys:?}");
    }
    world.assert_no_read();
}

// SC-365
#[test]
fn a_stray_enter_never_releases() {
    for (hosts, keys) in [
        (&["h1"][..], "\r"),
        (&["h1"], "\r\r"),
        (&["h1", "h2"], "\r\r"),
    ] {
        let Some(world) = world_with_real_fzf() else {
            return;
        };
        assert_enter_releases_nothing(&world, hosts, keys);
    }
}

// SC-365, last row
#[test]
fn up_and_enter_release_the_entry() {
    let Some(world) = world_with_real_fzf() else {
        return;
    };
    let (mut pty, runs) = queued(&world, &["h"]);

    pty.send(&format!("{UP}\r"));

    assert_eq!(runs[0].wait_for("answer"), CANARY);
    assert_eq!(world.sandbox.fake_store().count("read", "router"), 1);
    assert_eq!(world.release_records().len(), 1);
}

// SC-374
#[test]
fn a_second_ctrl_c_ends_the_connection() {
    let Some(world) = world_with_real_fzf() else {
        return;
    };
    let (mut pty, runs) = queued(&world, &["h"]);
    let ssh = runs[0].ssh();

    pty.send(CTRL_C);
    wait_for_count(&pty, PASSWORD_PROMPT, 1);
    assert!(exists(ssh));
    assert!(!pty.echo_enabled());
    pty.send(CTRL_C);

    assert!(poll_until(WAIT, || !exists(ssh)), "{:?}", pty.output());
    let line = "nyckel: interrupted by SIGINT";
    assert!(poll_until(WAIT, || runs[0].stderr() == [line]));
    assert!(pty.echo_enabled());
    assert!(!runs[0].has("answer"));
    world.assert_no_read();
}
