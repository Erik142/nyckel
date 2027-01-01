//! Generic mode and plain `--pass`: `-v` debug lines, `NYCKEL_VERBOSE` and the closed
//! standard descriptors (BR-35 a, FR-159, FR-160, SC-130 wrapper side, SC-150).
#![cfg(feature = "test-backend")]

mod common;

use std::fs;
use std::os::unix::process::CommandExt;

use common::Sandbox;

const PREFIX: &str = "nyckel: debug: ";
const WARNING: &str = "warning: host pattern '10.0.0.*' has a '*' that is not followed by '.', \
     so it also matches hostnames in other domains; prefer an exact hostname or a suffix \
     pattern that starts with '*.', such as '*.corp.example'";
const GENERIC: [&str; 7] = ["-v", "--pass", "router", "--", "scp", "f", "h:/"];

fn debug_lines(stderr: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(stderr)
        .lines()
        .filter_map(|l| l.strip_prefix(PREFIX))
        .map(str::to_owned)
        .collect()
}

fn value_of(env: &[String], name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    env.iter()
        .find_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
}

/// The debug lines of `nyckel <args>`, which must exit 0.
fn debug_run(sandbox: &Sandbox, args: &[&str]) -> Vec<String> {
    let output = sandbox.run(&mut sandbox.nyckel(args));
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    debug_lines(&output.stderr)
}

fn assert_starts(lines: &[String], wanted: &[String]) {
    assert_eq!(lines.len(), wanted.len(), "{lines:?}");
    for (line, want) in lines.iter().zip(wanted) {
        assert!(line.starts_with(want.as_str()), "{want:?} vs {line:?}");
    }
}

#[test]
fn plain_pass_mode_logs_ssh_config_not_read_entry_host_check_and_exec() {
    let sandbox = Sandbox::new();

    let lines = debug_run(&sandbox, &["-v", "--pass", "router", "admin@h"]);

    let wanted = [
        "ssh: ",
        "config: not read (--pass)",
        "rule: --pass",
        "entry: router",
        "host check: none (--pass)",
        "exec: ",
    ];
    assert_starts(&lines, &wanted.map(str::to_owned));
}

#[test]
fn generic_mode_logs_one_binding_line_per_rule_naming_the_entry() {
    let sandbox = Sandbox::new();
    sandbox.write_config(
        "[[host]]\nmatch = \"a@h\"\nentry = \"router\"\n[[host]]\nmatch = \"x@y\"\nentry = \"other\"\n\
         [[host]]\nmatch = \"*.lan\"\nentry = \"router\"\n",
    );

    let lines = debug_run(&sandbox, &GENERIC);

    let p = sandbox.config_path().display().to_string();
    let wanted = [
        "ssh: ".to_owned(),
        format!("config: {p}: 3 rules, unmatched: ssh"),
        format!("binding: {p}:1 a@h"),
        format!("binding: {p}:7 *.lan"),
        "entry: router".to_owned(),
        "host check: each password prompt".to_owned(),
        "exec: scp f h:/".to_owned(),
    ];
    assert_starts(&lines, &wanted);
    assert_eq!(lines[1], wanted[1], "nothing after the number of rules");
}

#[test]
fn generic_mode_logs_the_warning_directly_after_its_binding_line() {
    let sandbox = Sandbox::new();
    sandbox.write_config("[[host]]\nmatch = \"admin@10.0.0.*\"\nentry = \"router\"\n");

    let lines = debug_run(&sandbox, &GENERIC);

    let binding = lines
        .iter()
        .position(|l| l.starts_with("binding: "))
        .unwrap();
    assert_eq!(lines[binding + 1], WARNING);
    assert!(lines[binding + 2].starts_with("entry: "), "{lines:?}");
}

#[test]
fn a_refused_generic_run_logs_binding_none_and_stops() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&mut sandbox.nyckel(&GENERIC));

    assert_eq!(output.status.code(), Some(9));
    let lines = debug_lines(&output.stderr);
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[1].starts_with("config: "));
    assert_eq!(lines[2], "binding: none");
}

#[test]
fn without_v_nothing_is_logged_in_plain_and_generic_mode() {
    let sandbox = Sandbox::new();
    sandbox.catch_all_config("router");

    let plain = ["--pass", "router", "admin@h"];
    for args in [plain.as_slice(), &GENERIC[1..]] {
        let output = sandbox.run(&mut sandbox.nyckel(args));
        assert_eq!(output.status.code(), Some(0));
        assert!(debug_lines(&output.stderr).is_empty());
    }
}

// FR-159
#[test]
fn v_sets_the_verbose_marker_for_every_wrapper_mode() {
    let sandbox = Sandbox::new();
    sandbox.catch_all_config("router");

    debug_run(&sandbox, &["-v", "--pass", "router", "admin@h"]);
    let plain = sandbox.record_list("env");
    debug_run(&sandbox, &GENERIC);
    let generic = sandbox.record_list_in("scp", "env");
    debug_run(&sandbox, &["-v", "admin@h"]);
    let mapping = sandbox.record_list("env");

    for env in [plain, generic, mapping] {
        assert_eq!(value_of(&env, "NYCKEL_VERBOSE").as_deref(), Some("1"));
    }
}

// FR-160, SC-130 wrapper side
#[test]
fn without_v_an_inherited_marker_is_removed_and_no_debug_line_is_written() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.nyckel(&["--pass", "router", "admin@h"]);
    cmd.env("NYCKEL_VERBOSE", "1");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        value_of(&sandbox.record_list("env"), "NYCKEL_VERBOSE"),
        None
    );
    assert!(debug_lines(&output.stderr).is_empty());
}

// SC-150
#[test]
fn sc150_closed_standard_descriptors_become_the_null_device_for_the_target() {
    let sandbox = Sandbox::new();
    let rule = "[[host]]\nmatch = \"admin@h\"\nentry = \"router\"\n";
    sandbox.write_config(rule);
    let mut cmd = sandbox.nyckel(&["admin@h"]);
    // SAFETY: only `close`, which is async-signal-safe, runs between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            for fd in 0..3 {
                libc::close(fd);
            }
            Ok(())
        });
    }

    let status = common::guarded(&mut cmd).status().unwrap();

    assert_eq!(status.code(), Some(0));
    let fds = String::from_utf8(sandbox.record("fds")).unwrap();
    assert_eq!(fds, "0 null\n1 null\n2 null\n");
    assert_eq!(fs::read_to_string(sandbox.config_path()).unwrap(), rule);
}
