//! ssh-runner: every flag, against a shell `ssh` that logs what it was started with.

use std::fs;
use std::process::Command;

use crate::common::pty::{WAIT, poll_until};
use crate::common::{SSH_RUNNER_EXE, Sandbox};
use crate::text;

/// Replaces the fake `ssh` of the sandbox with a script that appends
/// `<cwd>|<args>|<$MARK>` to `log`; exits 7 when the first argument is `fail`, else 0.
fn install_logging_ssh(sandbox: &Sandbox) -> std::path::PathBuf {
    let log = sandbox.records_dir().join("log");
    sandbox.install_script(
        "ssh",
        &format!(
            r#"echo "$PWD|$*|${{MARK-unset}}" >> '{}'; [ "$1" = fail ] && exit 7; exit 0"#,
            log.display()
        ),
    );
    log
}

fn runner(sandbox: &Sandbox, args: &[&str]) -> Command {
    let mut cmd = sandbox.command(SSH_RUNNER_EXE);
    cmd.args(args);
    cmd
}

fn lines(log: &std::path::Path) -> Vec<String> {
    text(fs::read(log).unwrap())
        .lines()
        .map(str::to_owned)
        .collect()
}

/// Kills the child when a failed assertion unwinds, so no runner is left waiting.
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

#[test]
fn a_process_ended_by_a_signal_is_exit_128_plus_the_signal() {
    let sandbox = Sandbox::new();
    sandbox.install_script("ssh", "kill -TERM $$");

    let output = sandbox.run(&mut runner(&sandbox, &["x"]));

    assert_eq!(output.status.code(), Some(128 + 15));
}

#[test]
fn starts_ssh_through_path_once_with_the_arguments() {
    let sandbox = Sandbox::new();
    let log = install_logging_ssh(&sandbox);

    let output = sandbox.run(&mut runner(&sandbox, &["-p", "22", "host"]));

    assert_eq!(output.status.code(), Some(0));
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(lines(&log), [format!("{}|-p 22 host|unset", cwd.display())]);
}

#[test]
fn next_starts_one_process_per_group_in_order_and_the_last_status_is_ours() {
    let sandbox = Sandbox::new();
    let log = install_logging_ssh(&sandbox);

    let output = sandbox.run(&mut runner(
        &sandbox,
        &["a", "--next", "fail", "--next", "c"],
    ));

    assert_eq!(output.status.code(), Some(0));
    let seen: Vec<String> = lines(&log)
        .iter()
        .map(|l| l.split('|').nth(1).unwrap().to_owned())
        .collect();
    assert_eq!(seen, ["a", "fail", "c"]);
}

#[test]
fn the_exit_status_of_the_last_process_is_passed_through() {
    let sandbox = Sandbox::new();
    install_logging_ssh(&sandbox);

    let output = sandbox.run(&mut runner(&sandbox, &["a", "--next", "fail"]));

    assert_eq!(output.status.code(), Some(7));
}

#[test]
fn chdir_set_and_unset_change_the_started_processes_only() {
    let sandbox = Sandbox::new();
    let log = install_logging_ssh(&sandbox);
    let dir = sandbox.home_dir().canonicalize().unwrap();
    let mut cmd = runner(
        &sandbox,
        &[
            "--chdir",
            dir.to_str().unwrap(),
            "--set",
            "MARK=a=b",
            "--unset",
            "GONE",
            "x",
        ],
    );
    cmd.env("GONE", "present").env("MARK", "old");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(lines(&log), [format!("{}|x|a=b", dir.display())]);
}

#[test]
fn unset_removes_a_variable_the_started_process_would_inherit() {
    let sandbox = Sandbox::new();
    let log = install_logging_ssh(&sandbox);
    let mut cmd = runner(&sandbox, &["--unset", "MARK", "x"]);
    cmd.env("MARK", "inherited");

    sandbox.run(&mut cmd);

    assert!(lines(&log)[0].ends_with("|x|unset"), "{:?}", lines(&log));
}

#[test]
fn exe_starts_that_program_instead_of_ssh() {
    let sandbox = Sandbox::new();
    let ssh_log = install_logging_ssh(&sandbox);
    let other = sandbox.records_dir().join("other.log");
    sandbox.install_script("other", &format!("echo \"$*\" >> '{}'", other.display()));
    let exe = sandbox.bin_dir().join("other");

    let output = sandbox.run(&mut runner(
        &sandbox,
        &["--exe", exe.to_str().unwrap(), "a", "--next", "b"],
    ));

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(lines(&other), ["a", "b"]);
    assert!(!ssh_log.exists());
}

#[test]
fn wait_blocks_until_the_file_exists() {
    let sandbox = Sandbox::new();
    let log = install_logging_ssh(&sandbox);
    let gate = sandbox.records_dir().join("go");
    let mut cmd = runner(&sandbox, &["--wait", gate.to_str().unwrap(), "x"]);
    let mut child = KillOnDrop(crate::common::guarded(&mut cmd).spawn().unwrap());
    let waiting = sandbox.records_dir().join("go.waiting");

    assert!(poll_until(WAIT, || waiting.exists()), "no marker");
    // Time for a runner that does not wait to reach `ssh`; a correct one passes however long.
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert!(!log.exists(), "ssh was started before the file existed");
    fs::write(&gate, "").unwrap();
    let mut status = None;
    poll_until(WAIT, || {
        status = child.0.try_wait().unwrap();
        status.is_some()
    });

    assert_eq!(status.expect("the runner did not end").code(), Some(0));
    assert_eq!(lines(&log).len(), 1);
}

#[test]
fn a_missing_ssh_is_exit_127() {
    let sandbox = Sandbox::new();
    let mut cmd = runner(&sandbox, &["--exe", "/nonexistent/ssh", "x"]);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(127));
    assert!(text(output.stderr).starts_with("ssh-runner: cannot start ssh"));
}

#[test]
fn an_option_without_a_value_is_a_fixture_error() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&mut runner(&sandbox, &["--chdir"]));

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(text(output.stderr), "ssh-runner: --chdir needs a value\n");
}
