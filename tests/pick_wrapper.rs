//! `unmatched` in the wrapper: when a run becomes a pick run, and what `ssh` then gets (FR-295 to
//! FR-297, BR-69, BR-70).
#![cfg(feature = "test-backend")]

mod common;
mod pass_through_support;
mod pick_support;

use std::process::Command;

use common::pty::Pty;
use common::{Sandbox, invocations, nyckel_exe};
use pass_through_support::{OTHER_RULE, env_lines};
use pick_support::{PASSWORD_PROMPT, PickWorld, finish};

/// Variables that a stale or outer nyckel can have left, and one that macOS adds to a process
/// without it (see SC-158).
fn with_inherited_variables(cmd: &mut Command) {
    cmd.env("NYCKEL_BINDING", "stale")
        .env("NYCKEL_VERBOSE", "1")
        .env("__CF_USER_TEXT_ENCODING", "0x1F5:0x0:0x7");
}

/// The environment of the connecting `ssh`, sorted.
fn ssh_environment(world: &PickWorld) -> Vec<String> {
    let mut lines = world.sandbox.record_list("env");
    lines.sort();
    lines
}

fn text_record(world: &PickWorld, name: &str) -> String {
    String::from_utf8(world.sandbox.record(name)).unwrap()
}

// SC-329
#[test]
fn without_the_option_an_unmatched_host_passes_through() {
    for option in ["", "unmatched = \"ssh\"\n"] {
        let world = PickWorld::new(Sandbox::new());
        world.sandbox.write_config(&format!("{option}{OTHER_RULE}"));
        let mut cmd = world.nyckel(&["-p", "22", "admin@h"], PASSWORD_PROMPT);
        with_inherited_variables(&mut cmd);
        let given = env_lines(&cmd);

        finish(&mut Pty::spawn(&mut cmd));

        let argv = world.sandbox.record_list("argv");
        assert_eq!(argv, ["-p", "22", "admin@h"], "{option}");
        assert_eq!(ssh_environment(&world), given, "{option}");
        let answer = world.sandbox.record("askpass_stdout");
        assert_eq!(answer, b"orig-answer\n", "{option}");
        assert_eq!(world.picker_starts(), 0, "{option}");
        let operations = world.sandbox.fake_store().total_operations();
        assert_eq!(operations, 0, "{option}");
    }
}

// SC-330
#[test]
fn a_pick_run_changes_only_the_environment() {
    let world = PickWorld::new(Sandbox::new());
    let bin = world.sandbox.bin_dir();
    for program in ["fzf", "op"] {
        std::fs::remove_file(bin.join(program)).unwrap();
    }
    let mut cmd = world.nyckel(&["-p", "22", "admin@h", "uptime"], "");
    with_inherited_variables(&mut cmd);
    // `/usr/bin` can hold an `fzf`.
    cmd.env("PATH", &bin);
    let mut expected = env_lines(&cmd);

    finish(&mut Pty::spawn(&mut cmd));

    let argv = world.sandbox.record_list("argv");
    assert_eq!(argv, ["-p", "22", "admin@h", "uptime"]);
    assert_eq!(invocations(&world.sandbox), ["V", "G", "connect"]);
    let changed = ["NYCKEL_BINDING=", "NYCKEL_VERBOSE=", "SSH_ASKPASS="];
    expected.retain(|line| !changed.iter().any(|name| line.starts_with(name)));
    let nyckel = std::fs::canonicalize(nyckel_exe()).unwrap();
    expected.extend([
        "NYCKEL_ENTRY=?".to_owned(),
        format!("NYCKEL_ORIG_ASKPASS={}", bin.join("orig-askpass").display()),
        format!("NYCKEL_WRAPPER_PID={}", text_record(&world, "pid")),
        format!("NYCKEL_WRAPPER_START={}", text_record(&world, "start")),
        format!("SSH_ASKPASS={}", nyckel.display()),
        "SSH_ASKPASS_REQUIRE=force".to_owned(),
    ]);
    expected.sort();
    assert_eq!(ssh_environment(&world), expected);
    assert_eq!(world.sandbox.fake_store().total_operations(), 0);
}
