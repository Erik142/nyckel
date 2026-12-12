//! `--dry-run`: the report, the command lookup and nothing started (SC-126, SC-127, SC-149,
//! SC-148 dry-run row, FR-154 to FR-157, FR-170).
#![cfg(feature = "test-backend")]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Output;

use common::Sandbox;

const WARNING: &str = "warning: host pattern '10.0.0.*' has a '*' that is not followed by '.', \
so it also matches hostnames in other domains; prefer an exact hostname or a suffix pattern \
that starts with '*.', such as '*.corp.example'";
const RULE: &str = "[[host]]\nmatch = \"admin@h\"\nentry = \"router\"\n";

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn invocations(sandbox: &Sandbox) -> Vec<String> {
    let log = String::from_utf8(sandbox.record("invocations")).unwrap_or_default();
    log.lines().map(str::to_owned).collect()
}

fn assert_nothing_started(sandbox: &Sandbox) {
    assert!(
        !sandbox.records_dir().join("argv").exists(),
        "connecting ssh started"
    );
    assert!(
        !sandbox.records_dir().join("scp/argv").exists(),
        "scp started"
    );
    assert_eq!(sandbox.fake_store().count("read", "router"), 0);
}

/// SC-126: `<S>` is the fake ssh, `<P>` the config path.
fn sc126_row(args: &[&str], report: &str) {
    let sandbox = Sandbox::new();
    sandbox.write_config(RULE);

    let output = sandbox.run(&mut sandbox.ssh_pass(args));

    let expected = report
        .replace("<S>", &sandbox.bin_dir().join("ssh").display().to_string())
        .replace("<P>", &sandbox.config_path().display().to_string());
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(stdout_of(&output), expected);
    assert_nothing_started(&sandbox);
}

#[test]
fn sc126_plain_pass_reports_the_ssh_command() {
    sc126_row(
        &["--dry-run", "--pass", "router", "admin@h"],
        "rule: --pass\nentry: router\nhost check: none (--pass)\nbackend: test\nentry status: \
         exists\ncommand: <S> -o NumberOfPasswordPrompts=1 admin@h\n",
    );
}

#[test]
fn sc126_mapping_reports_the_destination_and_quotes_a_word_with_a_space() {
    sc126_row(
        &["--dry-run", "admin@h", "echo hi"],
        "destination: admin@h\nrule: <P>:1 admin@h\nentry: router\nhost check: each password \
         prompt\nbackend: test\nentry status: exists\ncommand: <S> -o \
         NumberOfPasswordPrompts=1 admin@h \"echo hi\"\n",
    );
}

#[test]
fn sc126_generic_reports_the_binding_and_the_command_as_given() {
    sc126_row(
        &[
            "--dry-run",
            "--pass",
            "router",
            "--",
            "scp",
            "f",
            "admin@h:/tmp/",
        ],
        "rule: --pass\nbinding: <P>:1 admin@h\nentry: router\nhost check: each password \
         prompt\nbackend: test\nentry status: exists\ncommand: scp f admin@h:/tmp/\n",
    );
}

// SC-127
#[test]
fn sc127_dry_run_stops_at_a_missing_entry_without_a_command_line() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&mut sandbox.ssh_pass(&["--dry-run", "--pass", "nosuch", "admin@h"]));

    assert_eq!(output.status.code(), Some(3));
    assert_eq!(
        stdout_of(&output),
        "rule: --pass\nentry: nosuch\nhost check: none (--pass)\nbackend: test\nentry status: \
         not found\n"
    );
    assert_eq!(invocations(&sandbox), ["V"]);
}

// SC-149
#[test]
fn sc149_generic_dry_run_looks_up_the_command_without_running_it() {
    let missing = Sandbox::new();
    missing.catch_all_config("router");
    let output = missing.run(&mut missing.ssh_pass(&[
        "--dry-run",
        "--pass",
        "router",
        "--",
        "no-such-cmd",
        "x",
    ]));
    assert_eq!(output.status.code(), Some(127));
    assert!(stderr_of(&output).contains("ssh-pass: no-such-cmd: not found"));
    assert!(
        !stdout_of(&output)
            .lines()
            .any(|l| l.starts_with("command:"))
    );

    let plain = Sandbox::new();
    plain.catch_all_config("router");
    let tool = plain.bin_dir().join("tool");
    fs::write(&tool, "#!/bin/sh\ntouch started\n").unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o644)).unwrap();
    let output =
        plain.run(&mut plain.ssh_pass(&["--dry-run", "--pass", "router", "--", "tool", "x"]));
    assert_eq!(output.status.code(), Some(126));
    assert!(
        stderr_of(&output).contains("ssh-pass: tool: "),
        "{}",
        stderr_of(&output)
    );
    assert!(
        !stdout_of(&output)
            .lines()
            .any(|l| l.starts_with("command:"))
    );
}

#[test]
fn a_command_given_with_a_slash_is_looked_up_as_that_path() {
    let sandbox = Sandbox::new();
    sandbox.catch_all_config("router");

    let output = sandbox.run(&mut sandbox.ssh_pass(&[
        "--dry-run",
        "--pass",
        "router",
        "--",
        "/no/such/dir/x",
    ]));

    assert_eq!(output.status.code(), Some(127));
    assert!(stderr_of(&output).contains("ssh-pass: /no/such/dir/x: not found"));
}

// SC-148, dry-run row
#[test]
fn sc148_the_dry_run_warning_follows_the_binding_line() {
    let sandbox = Sandbox::new();
    sandbox.write_config("[[host]]\nmatch = \"10.0.0.*\"\nentry = \"router\"\n");

    let output = sandbox.run(&mut sandbox.ssh_pass(&[
        "--dry-run",
        "--pass",
        "router",
        "--",
        "scp",
        "f",
        "t:/tmp/",
    ]));

    let stdout = stdout_of(&output);
    let lines: Vec<&str> = stdout.lines().collect();
    assert!(lines[1].starts_with("binding: "), "{stdout}");
    assert!(
        lines[2].starts_with("warning: host pattern '10.0.0.*' has a '*'"),
        "{stdout}"
    );
    assert_eq!(stdout.matches("warning:").count(), 1);
}

// FR-156: the entry is known, so the report names it; BR-36 has no `binding:` line without a
// rule (`binding: none` is a debug line only).
#[test]
fn a_generic_dry_run_without_a_rule_for_the_entry_reports_only_defined_lines() {
    let sandbox = Sandbox::new();
    sandbox.write_config("[[host]]\nmatch = \"admin@h\"\nentry = \"other\"\n");

    let output = sandbox.run(&mut sandbox.ssh_pass(&[
        "-v",
        "--dry-run",
        "--pass",
        "router",
        "--",
        "scp",
        "f",
        "admin@h:/",
    ]));

    assert_eq!(output.status.code(), Some(9));
    assert_eq!(stdout_of(&output), "rule: --pass\nentry: router\n");
    assert!(stderr_of(&output).contains("ssh-pass: debug: binding: none\n"));
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

// SC-127, generic mode
#[test]
fn sc127_generic_dry_run_stops_at_a_missing_entry() {
    let sandbox = Sandbox::new();
    sandbox.write_config("[[host]]\nmatch = \"admin@h\"\nentry = \"nosuch\"\n");

    let output = sandbox.run(&mut sandbox.ssh_pass(&[
        "--dry-run",
        "--pass",
        "nosuch",
        "--",
        "scp",
        "f",
        "admin@h:/",
    ]));

    assert_eq!(output.status.code(), Some(3));
    assert_eq!(
        stdout_of(&output),
        format!(
            "rule: --pass\nbinding: {}:1 admin@h\nentry: nosuch\nhost check: each password \
             prompt\nbackend: test\nentry status: not found\n",
            sandbox.config_path().display()
        )
    );
}

fn install_with_mode(sandbox: &Sandbox, dir: &str, name: &str, mode: u32) -> std::path::PathBuf {
    let dir = sandbox.bin_dir().join(dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    fs::write(&path, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    dir
}

fn run_with_path(sandbox: &Sandbox, dirs: &[&std::path::Path], program: &str) -> Output {
    let path =
        std::env::join_paths(dirs.iter().copied().chain([std::path::Path::new("/bin")])).unwrap();
    let mut cmd = sandbox.ssh_pass(&["--dry-run", "--pass", "router", "--", program, "x"]);
    cmd.env("PATH", path);
    sandbox.run(&mut cmd)
}

#[test]
fn an_executable_later_in_path_wins_over_a_non_executable_earlier_one() {
    let sandbox = Sandbox::new();
    sandbox.catch_all_config("router");
    let first = install_with_mode(&sandbox, "first", "tool", 0o644);
    let second = install_with_mode(&sandbox, "second", "tool", 0o755);
    let ssh = sandbox.bin_dir();

    let output = run_with_path(&sandbox, &[&first, &second, &ssh], "tool");

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert!(stdout_of(&output).ends_with("command: tool x\n"));
}

#[test]
fn a_group_only_execute_bit_does_not_let_the_owner_run_it() {
    let sandbox = Sandbox::new();
    sandbox.catch_all_config("router");
    let dir = install_with_mode(&sandbox, "d", "tool", 0o610);
    let ssh = sandbox.bin_dir();

    let output = run_with_path(&sandbox, &[&dir, &ssh], "tool");

    assert_eq!(output.status.code(), Some(126), "{}", stderr_of(&output));
    assert!(!stdout_of(&output).contains("command:"));
}

#[test]
fn a_directory_named_like_the_command_is_not_executable() {
    let sandbox = Sandbox::new();
    sandbox.catch_all_config("router");
    let dir = sandbox.bin_dir().join("d");
    fs::create_dir_all(dir.join("tool")).unwrap();
    let ssh = sandbox.bin_dir();

    let output = run_with_path(&sandbox, &[&dir, &ssh], "tool");

    assert_eq!(output.status.code(), Some(126), "{}", stderr_of(&output));
    assert!(!stdout_of(&output).contains("command:"));
}

// SC-148 with -v (FR-172): report on stdout, debug line on stderr
#[test]
fn sc148_dry_run_with_v_writes_the_warning_to_both_streams() {
    let sandbox = Sandbox::new();
    sandbox.write_config("[[host]]\nmatch = \"10.0.0.*\"\nentry = \"router\"\n");

    let output = sandbox.run(&mut sandbox.ssh_pass(&[
        "-v",
        "--dry-run",
        "--pass",
        "router",
        "--",
        "scp",
        "f",
        "t:/tmp/",
    ]));

    assert!(stdout_of(&output).lines().any(|l| l == WARNING));
    assert!(
        stderr_of(&output)
            .lines()
            .any(|l| l == format!("ssh-pass: debug: {WARNING}"))
    );
}
