//! fake-ssh process options: SIGTERM handling, child, orphan, pipe and session options.

use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::common::pty::{WAIT, poll_until};
use crate::common::{FAKE_SSH_EXE, Sandbox};
use crate::ssh::ssh_with_askpass;
use crate::{install_askpass, text};

fn nanos_now() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

/// Askpass that sends SIGTERM to its parent (fake-ssh), then answers after a pause.
const TERM_PARENT_THEN_ANSWER: &str = "kill -TERM $PPID; sleep 0.3; printf x";

#[test]
fn sigterm_default_disposition_terminates_fake_ssh() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_with_askpass(&sandbox, TERM_PARENT_THEN_ANSWER);
    cmd.env("FAKE_SSH_PROMPT", "p: ");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.signal(), Some(15));
    assert!(!sandbox.records_dir().join("answer").exists());
}

#[test]
fn sigterm_ignore_option_lets_fake_ssh_finish_the_prompt() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_with_askpass(&sandbox, TERM_PARENT_THEN_ANSWER);
    cmd.env("FAKE_SSH_PROMPT", "p: ")
        .env("FAKE_SSH_SIGTERM", "ignore");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(sandbox.record("answer"), b"x");
}

#[test]
fn sigterm_catch_option_records_the_arrival_time_and_carries_on() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_with_askpass(&sandbox, TERM_PARENT_THEN_ANSWER);
    cmd.env("FAKE_SSH_PROMPT", "p: ")
        .env("FAKE_SSH_SIGTERM", "catch");
    let before = nanos_now();

    let output = sandbox.run(&mut cmd);

    let after = nanos_now();
    assert_eq!(output.status.code(), Some(0));
    let arrivals = text(sandbox.record("sigterm_arrival"));
    let lines: Vec<&str> = arrivals.lines().collect();
    assert_eq!(lines.len(), 1, "{arrivals:?}");
    let arrival: u128 = lines[0].parse().unwrap();
    assert!(
        (before..=after).contains(&arrival),
        "{arrival} not in {before}..{after}"
    );
    assert_eq!(sandbox.record("answer"), b"x");
}

/// Runs a parent fake-ssh that starts a child fake-ssh asking one prompt, optionally via sh.
fn run_with_child(sandbox: &Sandbox, via_sh: bool) {
    sandbox.install("ssh-child", FAKE_SSH_EXE);
    let mut cmd = ssh_with_askpass(sandbox, "printf 'pw\\n'");
    cmd.env("FAKE_SSH_CHILD", sandbox.bin_dir().join("ssh-child"))
        .env("FAKE_SSH_CHILD_PROMPT", "child prompt: ");
    if via_sh {
        cmd.env("FAKE_SSH_CHILD_VIA_SH", "1");
    }
    assert_eq!(sandbox.run(&mut cmd).status.code(), Some(0));
}

#[test]
fn child_started_directly_has_the_parent_fake_ssh_as_its_parent() {
    let sandbox = Sandbox::new();

    run_with_child(&sandbox, false);

    let parent_pid = text(sandbox.record("pid"));
    let ancestors = text(sandbox.record_in("child", "ancestors"));
    assert_eq!(ancestors.split(',').next(), Some(parent_pid.as_str()));
    assert_eq!(
        sandbox.record_list_in("child", "argv"),
        ["-W", "child-host:22"]
    );
    assert_eq!(sandbox.record_in("child", "answer"), b"pw");
}

#[test]
fn child_started_through_sh_has_a_shell_between_it_and_the_parent() {
    let sandbox = Sandbox::new();

    run_with_child(&sandbox, true);

    let parent_pid = text(sandbox.record("pid"));
    let ancestors = text(sandbox.record_in("child", "ancestors"));
    let chain: Vec<&str> = ancestors.split(',').collect();
    assert_ne!(chain[0], parent_pid, "child's parent must be the shell");
    assert_eq!(chain[1], parent_pid);
    assert_eq!(
        sandbox.record_list_in("child", "argv"),
        ["-W", "child-host:22"]
    );
}

#[test]
fn child_does_not_start_a_child_of_its_own() {
    let sandbox = Sandbox::new();

    run_with_child(&sandbox, false);

    let env = sandbox.record_list_in("child", "env");
    assert!(
        env.iter().all(|v| !v.starts_with("FAKE_SSH_CHILD")),
        "{env:?}"
    );
    assert!(env.contains(&"FAKE_SSH_PROMPT=child prompt: ".to_owned()));
}

#[test]
fn orphan_option_exits_without_waiting_for_askpass() {
    let sandbox = Sandbox::new();
    let marker = sandbox.home_dir().join("askpass-finished");
    // Detach from the runner's stderr pipe first, so the runner does not wait for this stub.
    let go = sandbox.home_dir().join("go");
    // The stub answers only after the test has seen fake-ssh return. When it gives up (25 s), it
    // writes the marker all the same, so a fake-ssh that waits for it fails the test.
    let body = format!(
        r#"exec 2>/dev/null; i=0
while [ ! -e '{}' ] && [ $i -lt 500 ]; do sleep 0.05; i=$((i+1)); done
: > '{}'"#,
        go.display(),
        marker.display()
    );
    let mut cmd = ssh_with_askpass(&sandbox, &body);
    cmd.env("FAKE_SSH_PROMPT", "p: ")
        .env("FAKE_SSH_ORPHAN", "1");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert!(!marker.exists(), "fake-ssh waited for askpass");
    fs::write(&go, "").unwrap();
    assert!(
        poll_until(WAIT, || marker.exists()),
        "the orphaned askpass never finished"
    );
}

#[test]
fn close_pipe_before_read_option_makes_askpass_write_to_a_closed_pipe() {
    let sandbox = Sandbox::new();
    // Askpass writes only after fake-ssh has recorded that it closed its end (up to 25 s).
    let body = r#"i=0
while [ ! -e "$FAKE_SSH_RECORD_DIR/pipe_closed" ] && [ $i -lt 500 ]; do sleep 0.05; i=$((i+1)); done
[ -e "$FAKE_SSH_RECORD_DIR/pipe_closed" ] || exit 9
printf 'secret\n'"#;
    let mut cmd = ssh_with_askpass(&sandbox, body);
    cmd.env("FAKE_SSH_PROMPT", "p: ")
        .env("FAKE_SSH_CLOSE_PIPE_BEFORE_READ", "1");

    sandbox.run(&mut cmd);

    assert_eq!(sandbox.record("askpass_status"), b"signal 13");
    assert_eq!(sandbox.record("askpass_stdout"), b"");
    assert_eq!(sandbox.record("answer"), b"");
}

#[test]
fn concurrent_option_runs_two_askpass_processes_at_the_same_time() {
    let sandbox = Sandbox::new();
    let rendezvous = sandbox.home_dir().join("rendezvous");
    fs::create_dir(&rendezvous).unwrap();
    // Each instance announces itself and waits (up to 5 s) for the other; alone it fails.
    let body = format!(
        r#"d='{}'; : > "$d/$$"; i=0
while [ "$(ls "$d" | wc -l)" -lt 2 ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done
[ "$(ls "$d" | wc -l)" -ge 2 ] || exit 9
printf pw"#,
        rendezvous.display()
    );
    let mut cmd = ssh_with_askpass(&sandbox, &body);
    cmd.env("FAKE_SSH_PROMPT", "p: ")
        .env("FAKE_SSH_CONCURRENT", "1");

    sandbox.run(&mut cmd);

    for suffix in ["", ".2"] {
        assert_eq!(
            sandbox.record(&format!("askpass_status{suffix}")),
            b"exit 0"
        );
        assert_eq!(sandbox.record(&format!("answer{suffix}")), b"pw");
    }
}

#[test]
fn concurrent_option_records_a_finished_run_while_the_other_is_still_waiting() {
    let sandbox = Sandbox::new();
    // The first instance to create the lock directory answers at once; the other answers only
    // after fake-ssh has recorded the first answer (up to 5 s), else it fails.
    let body = r#"if mkdir "$FAKE_SSH_RECORD_DIR/lock" 2>/dev/null; then printf fast; exit 0; fi
i=0
while [ ! -e "$FAKE_SSH_RECORD_DIR/answer" ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done
[ -e "$FAKE_SSH_RECORD_DIR/answer" ] || exit 9
printf slow"#;
    let mut cmd = ssh_with_askpass(&sandbox, body);
    cmd.env("FAKE_SSH_PROMPT", "p: ")
        .env("FAKE_SSH_CONCURRENT", "1");

    sandbox.run(&mut cmd);

    assert_eq!(sandbox.record("answer"), b"fast");
    assert_eq!(sandbox.record("answer.2"), b"slow");
    assert_eq!(sandbox.record("askpass_status.2"), b"exit 0");
}

#[test]
fn askpass_output_is_recorded_before_fake_ssh_waits_for_askpass_to_exit() {
    let sandbox = Sandbox::new();
    // Askpass writes, closes stdout (end of file for fake-ssh), then exits only once the record
    // of its output exists (up to 5 s), else with 9.
    let body = r#"printf x; exec >&-
i=0
while [ ! -e "$FAKE_SSH_RECORD_DIR/askpass_stdout" ] && [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done
[ -e "$FAKE_SSH_RECORD_DIR/askpass_stdout" ] || exit 9"#;
    let mut cmd = ssh_with_askpass(&sandbox, body);
    cmd.env("FAKE_SSH_PROMPT", "p: ");

    sandbox.run(&mut cmd);

    assert_eq!(sandbox.record("askpass_stdout"), b"x");
    assert_eq!(sandbox.record("askpass_status"), b"exit 0");
}

#[test]
fn self_bind_option_exports_its_own_pid_and_start_time() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_with_askpass(&sandbox, "printf 'pw\\n'");
    cmd.env("FAKE_SSH_SELF_BIND", "1");

    sandbox.run(&mut cmd);

    let env = sandbox.record_list("env");
    let pid = text(sandbox.record("pid"));
    let start = text(sandbox.record("start"));
    assert!(
        env.contains(&format!("SSH_PASS_WRAPPER_PID={pid}")),
        "{env:?}"
    );
    assert!(
        env.contains(&format!("SSH_PASS_WRAPPER_START={start}")),
        "{env:?}"
    );
}

/// Starts fake-ssh below a shell, so it is not a process group leader and may call `setsid`.
fn run_below_shell(sandbox: &Sandbox, askpass_body: &str, new_session: bool) {
    let askpass = install_askpass(sandbox, askpass_body);
    let ssh = sandbox.bin_dir().join("ssh");
    let mut cmd = sandbox.command("/bin/sh");
    cmd.args(["-c", r#""$0" host; true"#])
        .arg(ssh)
        .env("SSH_ASKPASS", askpass)
        .env("FAKE_SSH_PROMPT", "p: ");
    if new_session {
        cmd.env("FAKE_SSH_NEW_SESSION", "1");
    }
    assert_eq!(sandbox.run(&mut cmd).status.code(), Some(0));
}

const REPORT_CONTROLLING_TTY: &str =
    "if (exec </dev/tty) 2>/dev/null; then printf tty; else printf notty; fi";

#[test]
fn new_session_option_makes_fake_ssh_a_session_leader_without_controlling_terminal() {
    let sandbox = Sandbox::new();

    run_below_shell(&sandbox, REPORT_CONTROLLING_TTY, true);

    assert_eq!(sandbox.record("sid"), sandbox.record("pid"));
    assert_eq!(sandbox.record("answer"), b"notty");
}

#[test]
fn without_new_session_option_fake_ssh_stays_in_its_parents_session() {
    let sandbox = Sandbox::new();

    run_below_shell(&sandbox, REPORT_CONTROLLING_TTY, false);

    assert_ne!(sandbox.record("sid"), sandbox.record("pid"));
}

#[cfg(target_os = "linux")]
#[test]
fn non_dumpable_option_hides_the_executable_path_from_askpass() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_with_askpass(
        &sandbox,
        r"readlink /proc/$PPID/exe >/dev/null 2>&1 && printf readable || printf hidden",
    );
    cmd.env("FAKE_SSH_PROMPT", "p: ")
        .env("FAKE_SSH_NON_DUMPABLE", "1");

    sandbox.run(&mut cmd);

    assert_eq!(sandbox.record("answer"), b"hidden");
}

#[cfg(target_os = "linux")]
#[test]
fn delete_own_exe_option_leaves_a_deleted_marker_on_the_link() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_with_askpass(&sandbox, r"readlink /proc/$PPID/exe");
    cmd.env("FAKE_SSH_PROMPT", "p: ")
        .env("FAKE_SSH_DELETE_OWN_EXE", "1");

    sandbox.run(&mut cmd);

    assert!(text(sandbox.record("answer")).ends_with(" (deleted)"));
    assert!(!sandbox.bin_dir().join("ssh").exists());
}

#[cfg(not(target_os = "linux"))]
#[test]
fn linux_only_options_fail_loudly_on_other_systems() {
    for option in ["FAKE_SSH_NON_DUMPABLE", "FAKE_SSH_DELETE_OWN_EXE"] {
        let sandbox = Sandbox::new();
        let mut cmd = sandbox.command(sandbox.bin_dir().join("ssh"));
        cmd.arg("host").env(option, "1");

        let output = sandbox.run(&mut cmd);

        assert_eq!(output.status.code(), Some(1), "{option}");
        assert!(
            text(output.stderr).contains("only supported on Linux"),
            "{option}"
        );
    }
}

#[test]
fn exit_option_sets_the_status_after_the_last_askpass_run() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_with_askpass(&sandbox, "printf 'pw\\n'");
    cmd.env("FAKE_SSH_PROMPT", "p: ")
        .env("FAKE_SSH_EXIT", "255");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(255));
    assert_eq!(sandbox.record("answer"), b"pw", "askpass ran before exit");
}

#[test]
fn exit_option_that_is_not_a_number_is_a_fixture_error() {
    let sandbox = Sandbox::new();
    let mut cmd = ssh_with_askpass(&sandbox, "printf 'pw\\n'");
    cmd.env("FAKE_SSH_EXIT", "soon");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(1));
    assert!(text(output.stderr).contains("FAKE_SSH_EXIT is not a number"));
}
