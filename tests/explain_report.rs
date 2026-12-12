//! `explain`: the report of BR-36 without reading a secret (SC-124, SC-125, SC-131, SC-148
//! explain rows, FR-150 to FR-153, FR-171, FR-173).
#![cfg(feature = "test-backend")]

mod common;

use std::os::unix::process::CommandExt;
use std::process::{Output, Stdio};

use common::{Sandbox, StoreMode};

const WARNING_TAIL: &str = "' has a '*' that is not followed by '.', so it also matches \
hostnames in other domains; prefer an exact hostname or a suffix pattern that starts with \
'*.', such as '*.corp.example'";

fn rule_for(pattern: &str, entry: &str) -> String {
    format!("[[host]]\nmatch = \"{pattern}\"\nentry = \"{entry}\"\n")
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn explain(sandbox: &Sandbox, args: &[&str]) -> Output {
    let mut words = vec!["explain"];
    words.extend(args);
    sandbox.run(&mut sandbox.ssh_pass(&words))
}

fn assert_no_secret_read(sandbox: &Sandbox) {
    let store = sandbox.fake_store();
    for entry in ["router", "fallback", "nosuch"] {
        assert_eq!(store.count("read", entry), 0, "read of {entry}");
    }
}

// SC-124
#[test]
fn sc124_explain_reports_the_selected_entry_without_reading_it() {
    let sandbox = Sandbox::new();
    sandbox.write_config(
        "default = \"fallback\"\n\n# rules\n[[host]]\nmatch = \"admin@h\"\nentry = \"router\"\n",
    );

    let output = explain(&sandbox, &["-p", "2222", "admin@h"]);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(
        stdout_of(&output),
        format!(
            "destination: admin@h\nrule: {}:4 admin@h\nentry: router\nhost check: each password \
             prompt\nbackend: test\nentry status: exists\n",
            sandbox.config_path().display()
        )
    );
    let store = sandbox.fake_store();
    assert_eq!(store.count("exists", "router"), 1);
    assert_eq!(store.count("read", "router"), 0);
    assert_eq!(store.total_operations(), 1);
    let log = String::from_utf8(sandbox.record("invocations")).unwrap();
    assert_eq!(log.lines().collect::<Vec<_>>(), ["V", "G"]);
    assert_eq!(
        sandbox.record_list("argv_G"),
        ["-G", "-p", "2222", "admin@h"]
    );
}

const OUTCOME_TAIL: &str = "host check: each password prompt\nbackend: test\nentry status: ";

/// SC-125: runs `explain admin@h` after `setup`, with `env` set, and checks status and stdout
/// (`<P>` stands for the config path).
fn sc125_row(setup: impl FnOnce(&Sandbox), env: &[(&str, &str)], code: i32, stdout: &str) {
    let sandbox = Sandbox::new();
    setup(&sandbox);
    let mut cmd = sandbox.ssh_pass(&["explain", "admin@h"]);
    cmd.envs(env.iter().copied());

    let output = sandbox.run(&mut cmd);

    let expected = stdout.replace("<P>", &sandbox.config_path().display().to_string());
    assert_eq!(output.status.code(), Some(code), "{}", stderr_of(&output));
    assert_eq!(stdout_of(&output), expected);
    assert_no_secret_read(&sandbox);
}

fn router_rule_with(sandbox: &Sandbox, mode: StoreMode) {
    sandbox.write_config(&rule_for("admin@h", "router"));
    sandbox
        .fake_store()
        .configure()
        .entry("router", "pw")
        .mode(mode)
        .save();
}

fn status_report(entry: &str, status: &str) -> String {
    format!("destination: admin@h\nrule: <P>:1 admin@h\nentry: {entry}\n{OUTCOME_TAIL}{status}\n")
}

#[test]
fn sc125_default_entry_exits_0() {
    sc125_row(
        |s| {
            s.write_config("default = \"fallback\"\n");
            s.fake_store().configure().entry("fallback", "pw").save();
        },
        &[],
        0,
        "destination: admin@h\nrule: default\nentry: fallback\nhost check: none (default \
         entry)\nbackend: test\nentry status: exists\n",
    );
}

#[test]
fn sc125_no_rule_and_no_default_exits_9() {
    sc125_row(
        |s| s.write_config(&rule_for("admin@x", "router")),
        &[],
        9,
        "destination: admin@h\nrule: none\nentry: none\n",
    );
}

#[test]
fn sc125_missing_entry_exits_3() {
    sc125_row(
        |s| s.write_config(&rule_for("admin@h", "nosuch")),
        &[],
        3,
        &status_report("nosuch", "not found"),
    );
}

#[test]
fn sc125_locked_backend_exits_4() {
    sc125_row(
        |s| router_rule_with(s, StoreMode::LockedUnlockCancelled),
        &[],
        4,
        &status_report("router", "locked"),
    );
}

#[test]
fn sc125_unavailable_backend_exits_5() {
    sc125_row(
        |s| router_rule_with(s, StoreMode::Unavailable),
        &[],
        5,
        &status_report("router", "unavailable"),
    );
}

#[test]
fn sc125_ssh_g_failure_exits_11_with_empty_stdout() {
    sc125_row(
        |s| s.write_config(&rule_for("admin@h", "router")),
        &[("FAKE_SSH_G_EXIT", "255")],
        11,
        "",
    );
}

#[test]
fn sc125_config_syntax_error_exits_10_with_empty_stdout() {
    sc125_row(|s| s.write_config("this is = = not toml\n"), &[], 10, "");
}

// SC-148, explain rows
#[test]
fn sc148_the_warning_follows_the_rule_line_only_for_a_star_not_followed_by_a_dot() {
    let rows = [
        ("admin@10.0.0.*", "10.0.0.7", Some("10.0.0.*")),
        ("10.0.0.*", "10.0.0.7", Some("10.0.0.*")),
        ("*corp.example", "evilcorp.example", Some("*corp.example")),
        ("admin@10.0.0.7", "10.0.0.7", None),
        ("*.corp.example", "db.corp.example", None),
        ("db*.corp.example", "db1.corp.example", None),
        ("admin@*", "10.0.0.7", None),
    ];
    for (pattern, hostname, warned) in rows {
        let sandbox = Sandbox::new();
        sandbox.write_config(&rule_for(pattern, "router"));
        let mut cmd = sandbox.ssh_pass(&["explain", "t"]);
        cmd.env("FAKE_SSH_G_TABLE", format!("t\tadmin\t{hostname}"));

        let output = sandbox.run(&mut cmd);

        let stdout = stdout_of(&output);
        let lines: Vec<&str> = stdout.lines().collect();
        assert!(lines[1].starts_with("rule: "), "{pattern}: {stdout}");
        match warned {
            Some(shown) => assert_eq!(
                lines[2],
                format!("warning: host pattern '{shown}{WARNING_TAIL}"),
                "{pattern}"
            ),
            None => assert!(
                !stdout.lines().any(|l| l.starts_with("warning:")),
                "{pattern}: {stdout}"
            ),
        }
        assert!(!stderr_of(&output).contains("warning"), "{pattern}");
    }
}

fn close_stderr(cmd: &mut std::process::Command) {
    // SAFETY: close(2) is async-signal-safe and runs between fork and exec; it touches no
    // memory of the parent.
    unsafe {
        cmd.pre_exec(|| {
            libc::close(2);
            Ok(())
        });
    }
}

// SC-131
#[test]
fn sc131_a_closed_or_broken_stderr_does_not_change_stdout_or_the_exit_status() {
    let sandbox = Sandbox::new();
    sandbox.write_config(&rule_for("admin@h", "router"));
    let reference = sandbox.run(&mut sandbox.ssh_pass(&["-v", "explain", "admin@h"]));
    let before = std::fs::read(sandbox.config_path()).unwrap();

    let mut closed = sandbox.ssh_pass(&["-v", "explain", "admin@h"]);
    close_stderr(&mut closed);
    let closed = sandbox.run(&mut closed);

    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two descriptors that pipe(2) writes.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: `fds[0]` is the fresh read end from pipe(2); nobody else owns it.
    unsafe { libc::close(fds[0]) };
    // SAFETY: `fds[1]` is the fresh write end from pipe(2) and is handed to `Stdio` once.
    let broken_pipe =
        unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fds[1]) };
    let mut broken = sandbox.ssh_pass(&["-v", "explain", "admin@h"]);
    broken.stderr(Stdio::from(broken_pipe));
    let broken = sandbox.run(&mut broken);

    assert_eq!(reference.status.code(), Some(0));
    for (name, output) in [("closed", closed), ("broken pipe", broken)] {
        assert_eq!(output.status.code(), Some(0), "{name}");
        assert_eq!(output.stdout, reference.stdout, "{name}");
    }
    assert_eq!(std::fs::read(sandbox.config_path()).unwrap(), before);
}

#[test]
fn explain_with_v_writes_the_pre_flight_debug_lines_on_stderr_only() {
    let sandbox = Sandbox::new();
    sandbox.write_config(&rule_for("admin@h", "router"));

    let output = sandbox.run(&mut sandbox.ssh_pass(&["-v", "explain", "admin@h"]));

    assert!(stderr_of(&output).contains("ssh-pass: debug: entry: router\n"));
    assert!(!stdout_of(&output).contains("debug"));
}

// SC-148 with -v (FR-172): report on stdout, debug line on stderr
#[test]
fn sc148_explain_with_v_writes_the_warning_to_both_streams() {
    let sandbox = Sandbox::new();
    sandbox.write_config(&rule_for("10.0.0.*", "router"));
    let mut cmd = sandbox.ssh_pass(&["-v", "explain", "t"]);
    cmd.env("FAKE_SSH_G_TABLE", "t\tadmin\t10.0.0.7");

    let output = sandbox.run(&mut cmd);

    let warning = format!("warning: host pattern '10.0.0.*{WARNING_TAIL}");
    assert!(stdout_of(&output).lines().any(|l| l == warning));
    assert!(
        stderr_of(&output)
            .lines()
            .any(|l| l == format!("ssh-pass: debug: {warning}"))
    );
}
