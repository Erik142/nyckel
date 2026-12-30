//! The command line of `nyckel fill` (BR-57, E-93), and the ways to reach a host with that name.
#![cfg(feature = "test-backend")]

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;

use common::tmux::{Pick, Tmux};
use common::{ORIG_ASKPASS_EXE, Sandbox, stderr_of, stdout_of};

const NEEDS_ID: &str = "nyckel: --pane needs a tmux pane ID such as %3\n";

const NEEDS_PANE: &str = "nyckel: fill needs --pane <pane_id>\n";
const SURPLUS: &str = "nyckel: fill takes only --pane <pane_id> and --no-enter\n";

/// Arguments and the first line of stderr.
const USAGE_ERRORS: [(&[&str], &str); 13] = [
    (&["fill"], NEEDS_PANE),
    (&["fill", "--no-enter"], NEEDS_PANE),
    (&["fill", "--pane"], NEEDS_ID),
    (&["fill", "--pane", "3"], NEEDS_ID),
    (&["fill", "--pane", "%"], NEEDS_ID),
    (&["fill", "--pane", "%12345678901"], NEEDS_ID),
    (&["fill", "--pane", "#{pane_id}"], NEEDS_ID),
    (&["fill", "--pane", "%1;x"], NEEDS_ID),
    (
        &["fill", "--pane", "%1", "--pane", "%1"],
        "nyckel: option --pane given twice\n",
    ),
    (
        &["fill", "--no-enter", "--pane", "%1", "--no-enter"],
        "nyckel: option --no-enter given twice\n",
    ),
    (&["fill", "--pane", "%1", "hunter2"], SURPLUS),
    (
        &["-v", "fill", "--pane", "%1"],
        "nyckel: -v cannot be used with fill\n",
    ),
    (
        &["--dry-run", "fill", "--pane", "%1"],
        "nyckel: --dry-run cannot be used with fill\n",
    ),
];

// SC-301
#[test]
fn fill_usage_errors_touch_nothing() {
    for (args, reason) in USAGE_ERRORS {
        let sandbox = Sandbox::new();
        let called = sandbox.records_dir().join("called");
        let record = format!("echo \"$0\" >> '{}'", called.display());
        sandbox.install_script("tmux", &record);
        sandbox.install_script("fzf", &record);
        let mut cmd = sandbox.nyckel(args);
        cmd.env("TMUX", "/nonexistent/s,1,0");

        let output = sandbox.run(&mut cmd);

        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let stderr = stderr_of(&output);
        assert!(stderr.starts_with(reason), "{args:?}: {stderr}");
        assert!(!stderr.contains("hunter2"), "{args:?}: {stderr}");
        assert_eq!(output.stdout, b"", "{args:?}");
        assert!(!called.exists(), "{args:?} started tmux or fzf");
        assert_eq!(sandbox.fake_store().total_operations(), 0, "{args:?}");
    }
}

// SC-302
#[test]
fn a_host_named_fill_is_reached_with_ssh_or_a_user() {
    let cases: [(&[&str], &str); 2] = [
        (&["--ssh", "fill"], "fill"),
        (&["admin@fill"], "admin@fill"),
    ];
    for (args, destination) in cases {
        let sandbox = Sandbox::new();

        let output = sandbox.run(&mut sandbox.nyckel(args));

        assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
        assert_eq!(sandbox.record_list("argv"), [destination], "{args:?}");
    }
}

// SC-303
#[test]
fn fill_under_an_entry_variable_is_a_prompt() {
    let sandbox = Sandbox::new();
    let run = |args: &[&str]| {
        let mut cmd = sandbox.nyckel(args);
        cmd.env("NYCKEL_ENTRY", "router")
            .env("NYCKEL_ORIG_ASKPASS", ORIG_ASKPASS_EXE);
        sandbox.run(&mut cmd)
    };

    let prompt = run(&["fill"]);

    assert_eq!(prompt.status.code(), Some(0), "{}", stderr_of(&prompt));
    assert_eq!(prompt.stdout, b"orig-answer\n");
    assert_eq!(sandbox.record_in("orig", "argv1"), b"fill");

    let fill = run(&["fill", "--pane", "%1"]);

    // Outside tmux `fill` ends at once, with a text that no other mode has.
    assert_eq!(fill.status.code(), Some(1));
    assert_eq!(
        stderr_of(&fill),
        "nyckel: fill works only inside tmux: TMUX is not set\n"
    );
    assert_eq!(fill.stdout, b"");
}

// SC-304
#[test]
fn help_names_the_fill_form() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&mut sandbox.nyckel(&["--help"]));

    assert_eq!(output.status.code(), Some(0));
    let form = "nyckel fill --pane <pane_id> [--no-enter]";
    assert!(stdout_of(&output).contains(form), "{}", stdout_of(&output));
}

const NO_TMUX: &str = "nyckel: fill works only inside tmux: TMUX is not set\n";
const NO_FZF: &str = "nyckel: fill needs fzf: not found in PATH\n";

/// Takes something away that `fill` needs. The path is the sandbox `bin/`.
type Removal = fn(&mut Command, &Path);

/// The stand-ins are the only `tmux` and `fzf` then: a CI machine has the real ones in
/// `/usr/bin`.
fn only_bin(cmd: &mut Command, bin: &Path) {
    cmd.env("PATH", bin);
}

fn remove(cmd: &mut Command, bin: &Path, program: &str) {
    only_bin(cmd, bin);
    fs::remove_file(bin.join(program)).unwrap();
}

/// Leaves `fzf` only in `tools/` of the working directory, which `PATH` names.
fn relative_fzf(cmd: &mut Command, bin: &Path) {
    let dir = bin.with_file_name("work");
    fs::create_dir_all(dir.join("tools")).unwrap();
    fs::rename(bin.join("fzf"), dir.join("tools/fzf")).unwrap();
    cmd.env("PATH", format!("tools:{}", bin.display()))
        .current_dir(dir);
}

const MISSING: [(&str, Removal, &str); 6] = [
    (
        "no TMUX",
        |cmd, _| {
            cmd.env_remove("TMUX");
        },
        NO_TMUX,
    ),
    (
        "empty TMUX",
        |cmd, _| {
            cmd.env("TMUX", "");
        },
        NO_TMUX,
    ),
    (
        "no tmux",
        |cmd, bin| remove(cmd, bin, "tmux"),
        "nyckel: fill needs tmux: not found in PATH\n",
    ),
    ("no fzf", |cmd, bin| remove(cmd, bin, "fzf"), NO_FZF),
    ("relative fzf", relative_fzf, NO_FZF),
    (
        "fzf exits 2",
        |_, _| {},
        "nyckel: fzf failed: exit status: 2\n",
    ),
];

// SC-305
#[test]
fn missing_programs_and_tmux_are_reported() {
    for (row, take_away, message) in MISSING {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        tmux.pick(Pick::Exit(2));
        let target = tmux.password_prompt("target");
        let mut cmd = tmux.fill(&target, &[]);
        take_away(&mut cmd, &sandbox.bin_dir());

        let output = sandbox.run(&mut cmd);

        assert_eq!(output.status.code(), Some(1), "{row}");
        assert_eq!(stderr_of(&output), message, "{row}");
        assert_eq!(output.stdout, b"", "{row}");
        assert_eq!(sandbox.fake_store().count("read", "router"), 0, "{row}");
        tmux.assert_nothing_typed(&[&target]);
    }
}

// E-95; the versions themselves are SC-306.
#[test]
fn an_old_tmux_server_is_refused_before_anything_else() {
    let sandbox = Sandbox::new();
    let called = sandbox.records_dir().join("called");
    sandbox.install_script("tmux", "echo 3.1c");
    sandbox.install_script("fzf", &format!("echo fzf >> '{}'", called.display()));
    let mut cmd = sandbox.nyckel(&["fill", "--pane", "%1"]);
    cmd.env("TMUX", "/nonexistent/s,1,0");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stderr_of(&output), "nyckel: fill needs tmux 3.2 or later\n");
    assert!(!called.exists());
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}
