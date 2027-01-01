//! Debug lines of `-v` in mapping mode (SC-110 last row, SC-128, BR-35 a).
#![cfg(feature = "test-backend")]

mod common;
#[path = "release/support.rs"]
mod support;

use std::process::Stdio;

use common::Sandbox;
use support::finish_bounded;

const ROUTER_RULE: &str = "[[host]]\nmatch = \"admin@h\"\nentry = \"router\"\n";
const PREFIX: &str = "nyckel: debug: ";

fn debug_lines(stderr: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(stderr)
        .lines()
        .filter_map(|l| l.strip_prefix(PREFIX))
        .map(str::to_owned)
        .collect()
}

// SC-128
#[test]
fn sc128_v_writes_the_preflight_steps_in_order_before_the_exec() {
    let sandbox = Sandbox::new();
    sandbox.write_config(ROUTER_RULE);

    let output = sandbox.run(&mut sandbox.nyckel(&["-v", "admin@h"]));

    assert_eq!(output.status.code(), Some(0));
    let lines = debug_lines(&output.stderr);
    let p = sandbox.config_path().display().to_string();
    let wanted = [
        "ssh: ".to_owned(),
        format!("config: {p}: 1 rules, unmatched: ssh"),
        "destination: admin@h".to_owned(),
        format!("rule: {p}:1 admin@h"),
        "entry: router".to_owned(),
        "host check: each password prompt".to_owned(),
        "exec: ".to_owned(),
    ];
    assert_eq!(lines.len(), wanted.len(), "{lines:?}");
    for (line, want) in lines.iter().zip(&wanted) {
        assert!(line.starts_with(want.as_str()), "{want:?} vs {line:?}");
    }
    assert!(lines[0].ends_with(": OpenSSH 10.6"), "{lines:?}");
    assert_eq!(lines[1], wanted[1], "nothing after the number of rules");
    let exec = lines.last().unwrap();
    assert!(
        exec.ends_with("-o NumberOfPasswordPrompts=1 admin@h"),
        "{exec}"
    );
}

#[test]
fn the_third_v_of_sc110_is_ssh_s_and_the_debug_lines_are_nyckel_s() {
    let sandbox = Sandbox::new();
    sandbox.write_config(ROUTER_RULE);

    let output = sandbox.run(&mut sandbox.nyckel(&["-v", "admin@h", "-v"]));

    assert_eq!(output.status.code(), Some(0));
    assert!(!debug_lines(&output.stderr).is_empty());
    assert_eq!(
        sandbox.record_list("argv"),
        ["-o", "NumberOfPasswordPrompts=1", "admin@h", "-v"]
    );
}

// SC-148, `-v` row: the warning directly after the rule line, only for such a pattern.
#[test]
fn sc148_the_warning_line_follows_the_rule_line_directly() {
    let sandbox = Sandbox::new();
    sandbox.write_config("[[host]]\nmatch = \"admin@10.0.0.*\"\nentry = \"router\"\n");
    let mut cmd = sandbox.nyckel(&["-v", "t"]);
    cmd.env("FAKE_SSH_G_TABLE", "t\tadmin\t10.0.0.7");

    let output = sandbox.run(&mut cmd);

    let lines = debug_lines(&output.stderr);
    let rule = lines.iter().position(|l| l.starts_with("rule: ")).unwrap();
    assert_eq!(
        lines[rule + 1],
        "warning: host pattern '10.0.0.*' has a '*' that is not followed by '.', so it also \
         matches hostnames in other domains; prefer an exact hostname or a suffix pattern that \
         starts with '*.', such as '*.corp.example'"
    );
    assert!(lines[rule + 2].starts_with("entry: "), "{lines:?}");
}

#[test]
fn a_catch_all_rule_logs_the_host_check() {
    let sandbox = Sandbox::new();
    sandbox.catch_all_config("router");

    let output = sandbox.run(&mut sandbox.nyckel(&["-v", "x@y"]));

    let lines = debug_lines(&output.stderr);
    assert!(
        lines.contains(&"host check: each password prompt".to_owned()),
        "{lines:?}"
    );
}

#[test]
fn a_failure_stops_the_lines_at_the_failed_step() {
    let sandbox = Sandbox::new();
    sandbox.write_config(ROUTER_RULE);
    let mut cmd = sandbox.nyckel(&["-v", "admin@h"]);
    cmd.env("FAKE_SSH_G_EXIT", "255");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(11));
    let lines = debug_lines(&output.stderr);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("ssh: "));
    assert!(lines[1].starts_with("config: "));
}

#[test]
fn a_closed_stderr_does_not_change_the_outcome() {
    // E-63: the debug writes fail, the run goes on.
    let sandbox = Sandbox::new();
    sandbox.write_config(ROUTER_RULE);
    let mut cmd = sandbox.nyckel(&["-v", "admin@h"]);
    // A pipe without a reader, so that every write fails.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    cmd.stdout(Stdio::null()).stderr(writer);

    let status = finish_bounded(&mut cmd).status;

    assert_eq!(status.code(), Some(0));
    assert_eq!(
        sandbox.record_list("argv"),
        ["-o", "NumberOfPasswordPrompts=1", "admin@h"]
    );
}
