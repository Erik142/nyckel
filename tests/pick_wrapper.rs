//! `unmatched` in the wrapper: when a run becomes a pick run, and what `ssh` then gets (FR-295 to
//! FR-297, BR-69, BR-70).
#![cfg(feature = "test-backend")]

mod common;
mod pass_through_support;
mod pick_support;
#[path = "shell_setup_support/terminal.rs"]
mod terminal;

use std::process::{Command, Output};

use common::pty::Pty;
use common::{SSH_RUNNER_EXE, Sandbox, invocations, nyckel_exe, stderr_of, stdout_of};
use pass_through_support::{OTHER_RULE, env_lines};
use pick_support::{OTHER_SECRET, PASSWORD_PROMPT, PICK_CONFIG, PickWorld, finish};
use terminal::{run_on_terminal, run_without_terminal};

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

/// A world whose config has no `unmatched` key or `"ssh"` in place of `"pick"`.
fn world_with(option: &str) -> PickWorld {
    let world = PickWorld::new(Sandbox::new());
    let config = PICK_CONFIG.replace("\"pick\"", &format!("\"{option}\""));
    world.sandbox.write_config(&config);
    world
}

fn assert_success(output: &Output, row: &str) {
    let stderr = stderr_of(output);
    assert_eq!(output.status.code(), Some(0), "{row}: {stderr}");
}

fn run(world: &PickWorld, cmd: Command, with_terminal: bool) -> Output {
    if with_terminal {
        run_on_terminal(&world.sandbox, cmd)
    } else {
        run_without_terminal(cmd)
    }
}

// SC-331
#[test]
fn pick_without_rules_resolves_the_destination() {
    for (g_exit, code, seen) in [
        ("0", 0, &["V", "G", "connect"][..]),
        ("255", 11, &["V", "G"]),
    ] {
        let world = PickWorld::new(Sandbox::new());
        world.sandbox.write_config("unmatched = \"pick\"\n");
        let mut cmd = world.nyckel(&["admin@h"], "");
        cmd.env("FAKE_SSH_G_EXIT", g_exit);

        let output = run_on_terminal(&world.sandbox, cmd);

        assert_eq!(output.status.code(), Some(code), "{}", stderr_of(&output));
        assert_eq!(invocations(&world.sandbox), seen, "{g_exit}");
    }
}

// SC-332
#[test]
fn without_a_usable_terminal_the_run_passes_through() {
    // Arguments of nyckel and of `ssh`, `SSH_ASKPASS_REQUIRE`, terminal, record suffix.
    type Row<'a> = (&'a [&'a str], &'a [&'a str], &'a str, bool, &'a str);
    let rows: [Row<'_>; 5] = [
        (&["admin@h"], &["admin@h"], "", false, ""),
        (&["admin@h"], &["admin@h"], "force", true, ""),
        (&["admin@h"], &["admin@h"], "prefer", true, ""),
        (&["--ssh"], &[], "", true, ""),
        // The second `-V` run: the first is the version check.
        (&["--ssh", "-V"], &["-V"], "", true, "_V.2"),
    ];
    for row @ (args, ssh_args, require, with_terminal, suffix) in rows {
        let world = PickWorld::new(Sandbox::new());
        let mut cmd = world.nyckel(args, "");
        with_inherited_variables(&mut cmd);
        if !require.is_empty() {
            cmd.env("SSH_ASKPASS_REQUIRE", require);
        }
        let given = env_lines(&cmd);

        let output = run(&world, cmd, with_terminal);

        assert_success(&output, &format!("{row:?}"));
        let argv = world.sandbox.record_list(&format!("argv{suffix}"));
        assert_eq!(argv, ssh_args, "{row:?}");
        let mut env = world.sandbox.record_list(&format!("env{suffix}"));
        env.sort();
        assert_eq!(env, given, "{row:?}");
        let stderr = stderr_of(&output);
        assert!(!stderr.contains("nyckel:"), "{row:?}: {stderr}");
        assert_eq!(world.picker_starts(), 0, "{row:?}");
    }
}

/// Arguments, environment without the process identity, and askpass answer of a matched run.
fn matched_run(world: &PickWorld, option: &str) -> (Vec<String>, Vec<String>, Vec<u8>) {
    let config = PICK_CONFIG.replace("\"pick\"", &format!("\"{option}\""));
    world.sandbox.write_config(&config);
    let cmd = world.nyckel(&["admin@other"], "admin@other's password: ");

    let output = run_on_terminal(&world.sandbox, cmd);

    assert_success(&output, option);
    let mut env = ssh_environment(world);
    env.retain(|line| !line.starts_with("NYCKEL_WRAPPER_"));
    let answer = world.sandbox.record("askpass_stdout");
    (world.sandbox.record_list("argv"), env, answer)
}

// SC-333
#[test]
fn a_matched_host_is_not_changed_by_the_option() {
    let world = PickWorld::new(Sandbox::new());

    let with_ssh = matched_run(&world, "ssh");
    let with_pick = matched_run(&world, "pick");

    assert_eq!(with_pick, with_ssh);
    assert_eq!(with_pick.2, format!("{OTHER_SECRET}\n").into_bytes());
    assert_eq!(world.picker_starts(), 0);
}

// SC-334
#[test]
fn generic_and_pass_mode_ignore_the_option() {
    let runs: [&[&str]; 3] = [
        &["--pass", "other", "--", SSH_RUNNER_EXE, "admin@h"],
        &["--pass", "other", "--", nyckel_exe(), "--ssh", "admin@h"],
        &["--pass", "other", "admin@h"],
    ];
    for args in runs {
        let [with_ssh, with_pick] = ["ssh", "pick"].map(|option| {
            let world = world_with(option);
            let cmd = world.nyckel(args, PASSWORD_PROMPT);

            let output = run_on_terminal(&world.sandbox, cmd);

            assert_success(&output, &format!("{option} {args:?}"));
            assert_eq!(world.picker_starts(), 0, "{option} {args:?}");
            let reads = world.sandbox.fake_store().count("read", "other");
            (world.sandbox.record("askpass_stdout"), reads)
        });
        assert_eq!(with_pick, with_ssh, "{args:?}");
    }
}

const PICK_LINES: [&str; 3] = [
    "rule: none (picker)",
    "entry: chosen at the prompt",
    "host check: none (chosen at the prompt)",
];
const PASS_LINES: [&str; 2] = ["rule: none (pass-through)", "entry: none"];

/// The lines that `form` of `admin@h` prints for a run that is a pick run unless `off` says why
/// no picker can be used.
fn expected_report(world: &PickWorld, form: &str, off: Option<&str>) -> Vec<String> {
    let config = world.sandbox.config_path().display().to_string();
    let ssh = world.sandbox.bin_dir().join("ssh").display().to_string();
    let mut lines = vec!["destination: admin@h".to_owned()];
    let decided: &[&str] = if off.is_some() {
        &PASS_LINES
    } else {
        &PICK_LINES
    };
    lines.extend(decided.iter().map(|line| (*line).to_owned()));
    match form {
        "--dry-run" => lines.push(format!("command: {ssh} admin@h")),
        "-v" => {
            lines.insert(0, format!("config: {config}: 1 rules, unmatched: pick"));
            if let Some(why) = off {
                lines.insert(2, format!("picker: off: {why}"));
            }
            lines.push(format!("exec: {ssh} admin@h"));
        }
        _ => {}
    }
    lines
}

/// The report: the debug lines after the `ssh:` line for `-v`, else stdout.
fn reported(form: &str, output: &Output) -> Vec<String> {
    if form != "-v" {
        return stdout_of(output).lines().map(str::to_owned).collect();
    }
    let stderr = stderr_of(output);
    let debug = stderr
        .lines()
        .filter_map(|l| l.strip_prefix("nyckel: debug: "));
    debug.skip(1).map(str::to_owned).collect()
}

// SC-335
#[test]
fn reports_name_the_picker() {
    // Terminal, `SSH_ASKPASS_REQUIRE`, why no picker can be used.
    let rows = [
        (true, "", None),
        (false, "", Some("no terminal")),
        (true, "force", Some("SSH_ASKPASS_REQUIRE is set")),
        (false, "prefer", Some("no terminal")),
    ];
    for form in ["explain", "--dry-run", "-v"] {
        for (with_terminal, require, off) in rows {
            let row = format!("{form} terminal={with_terminal} require={require}");
            let world = PickWorld::new(Sandbox::new());
            let mut cmd = world.nyckel(&[form, "admin@h"], "");
            // An empty value is the same as none for BR-69 e.
            cmd.env("SSH_ASKPASS_REQUIRE", require);

            let output = run(&world, cmd, with_terminal);

            assert_success(&output, &row);
            let expected = expected_report(&world, form, off);
            assert_eq!(reported(form, &output), expected, "{row}");
            let operations = world.sandbox.fake_store().total_operations();
            assert_eq!(operations, 0, "{row}");
            assert_eq!(world.picker_starts(), 0, "{row}");
        }
    }
}
