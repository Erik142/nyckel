//! The password prompt of a pick run: the picker, the release of the chosen entry and the normal
//! prompt (FR-299, FR-302, FR-305, FR-306), the refusals and aborts (FR-308, BR-71, BR-72, BR-77)
//! and the debug lines (BR-74).
#![cfg(feature = "test-backend")]

#[path = "abort/support.rs"]
mod abort_support;
mod common;
mod pick_support;

use std::fs;
use std::process::Command;
use std::thread;

use abort_support::{assert_no_answer_recorded, assert_stdout_closed_unwritten};
use common::pty::WAIT;
use common::{CANARY, FAKE_SSH_EXE, OP_CANARY, Sandbox, StoreMode, invocations};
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
            world.while_picking(&format!("mkdir -m 500 '{}'\n", dir.display()));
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
            "backend unavailable",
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
