//! `ssh -G` in mapping mode: failure causes, the 5 s deadline and the child's stdin and output
//! (SC-121, SC-122, BR-27, DN-13).
#![cfg(feature = "test-backend")]

mod common;

use std::process::{Command, Output};
use std::time::{Duration, Instant};

use common::Sandbox;

const ROUTER_RULE: &str = "[[host]]\nmatch = \"admin@h\"\nentry = \"router\"\n";
const PREFIX: &str = "ssh-pass: cannot resolve the destination with ssh -G: ";

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn invocations(sandbox: &Sandbox) -> Vec<String> {
    let log = String::from_utf8(sandbox.record("invocations")).unwrap();
    log.lines().map(str::to_owned).collect()
}

/// Whether a process started from this sandbox's `bin/` still runs.
fn sandbox_process_runs(sandbox: &Sandbox) -> bool {
    Command::new("pgrep")
        .arg("-f")
        .arg(sandbox.bin_dir().to_str().unwrap())
        .output()
        .unwrap()
        .status
        .success()
}

// SC-121
#[test]
fn sc121_every_failure_is_exit_11_with_its_cause_and_no_connection() {
    let rows: [(&[(&str, &str)], &str); 7] = [
        (
            &[
                ("FAKE_SSH_G_EXIT", "255"),
                ("FAKE_SSH_G_STDERR", "ssh: illegal option -- Q\n"),
            ],
            "illegal option",
        ),
        (&[("FAKE_SSH_G_OMIT", "hostname")], "no user or hostname"),
        (&[("FAKE_SSH_G_EMPTY", "user")], "no user or hostname"),
        (&[("FAKE_SSH_G_BIG", "1")], "output too large"),
        (&[("FAKE_SSH_G_KILL", "1")], "killed by signal 9"),
        (&[("FAKE_SSH_G_SECOND_USER", "eve")], "ambiguous output"),
        (&[("FAKE_SSH_G_HOSTNAME_CR", "1")], "ambiguous output"),
    ];
    for (knobs, cause) in rows {
        let sandbox = Sandbox::new();
        sandbox.write_config(ROUTER_RULE);
        let mut cmd = sandbox.ssh_pass(&["admin@h"]);
        cmd.envs(knobs.iter().copied());

        let output = sandbox.run(&mut cmd);

        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(11), "{cause}: {stderr}");
        assert!(stderr.starts_with(PREFIX), "{cause}: {stderr}");
        assert!(stderr.contains(cause), "{cause}: {stderr}");
        assert_eq!(sandbox.fake_store().total_operations(), 0, "{cause}");
        assert_eq!(invocations(&sandbox), ["V", "G"], "{cause}");
    }
}

#[test]
fn sc121_a_child_that_sleeps_past_5_s_is_killed_and_the_run_ends_within_7_s() {
    let sandbox = Sandbox::new();
    sandbox.write_config(ROUTER_RULE);
    let mut cmd = sandbox.ssh_pass(&["admin@h"]);
    cmd.env("FAKE_SSH_G_SLEEP_MS", "30000");
    let started = Instant::now();

    let output = sandbox.run(&mut cmd);

    assert!(started.elapsed() < Duration::from_secs(7));
    assert_eq!(output.status.code(), Some(11), "{}", stderr_of(&output));
    assert_eq!(stderr_of(&output), format!("{PREFIX}timed out\n"));
    assert!(!sandbox_process_runs(&sandbox), "the -G child still runs");
    assert_eq!(sandbox.fake_store().total_operations(), 0);
    assert_eq!(invocations(&sandbox), ["V", "G"]);
}

#[test]
fn a_cause_with_a_control_character_is_shown_in_display_form() {
    let sandbox = Sandbox::new();
    sandbox.write_config(ROUTER_RULE);
    let mut cmd = sandbox.ssh_pass(&["admin@h"]);
    cmd.env("FAKE_SSH_G_EXIT", "255")
        .env("FAKE_SSH_G_STDERR", "bad\u{1b}[2Joption\n");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(11));
    assert_eq!(stderr_of(&output), format!("{PREFIX}bad^[[2Joption\n"));
}

// SC-122
#[test]
fn sc122_the_g_child_reads_the_null_device_and_its_output_stays_private() {
    let sandbox = Sandbox::new();
    sandbox.write_config(ROUTER_RULE);
    let mut cmd = sandbox.ssh_pass(&["admin@h"]);
    cmd.env("FAKE_SSH_G_MARKER", "1");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let fds = String::from_utf8(sandbox.record("fds_G")).unwrap();
    assert!(fds.lines().any(|l| l == "0 null"), "{fds}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("MARKER-G"));
    assert!(!stderr_of(&output).contains("MARKER-G"));
}
