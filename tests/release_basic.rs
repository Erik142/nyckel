//! Release of the secret to the bound ssh process: the answer, the failure paths at prompt
//! time, a closed pipe, and signals while the secret is being fetched (SC-28, SC-29, SC-32
//! backend rows, SC-33, SC-68, E-15 to E-18, E-20, FR-48, FR-70 to FR-72).
//!
//! The abort itself (SIGTERM and SIGKILL, BR-13 c to f) belongs to the abort task; here an
//! abort is observed as its stderr line, exit status 1 and an empty answer.
#![cfg(feature = "test-backend")]

mod common;
#[path = "release/support.rs"]
mod support;

use common::{CANARY, Sandbox, StoreMode};
use support::{PASSWORD_PROMPT, only_child_of, self_bound, stderr_of, when_record_exists, wrapper};

#[test]
fn password_prompts_get_the_secret_and_one_lf() {
    // SC-28: OpenSSH password authentication. SC-29: keyboard-interactive with a prefix.
    for prompt in [PASSWORD_PROMPT, "(admin@10.0.0.1) Password: "] {
        let sandbox = Sandbox::new();
        let mut cmd = wrapper(&sandbox, "router", prompt);

        let output = sandbox.run(&mut cmd);

        assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
        assert_eq!(
            sandbox.record("askpass_stdout"),
            format!("{CANARY}\n").into_bytes(),
            "{prompt}"
        );
        assert_eq!(sandbox.record("askpass_status"), b"exit 0");
        assert_eq!(sandbox.record("answer"), CANARY.as_bytes());
        assert_eq!(sandbox.fake_store().count("read", "router"), 1);
    }
}

#[test]
fn closed_askpass_pipe_makes_askpass_exit_1_not_die_by_signal() {
    // SC-33, E-20, C-11. The read is held until the record exists, which is long after
    // fake-ssh closed its end of the pipe.
    let sandbox = Sandbox::new();
    sandbox.fake_store().configure().block_read().save();
    let store = sandbox.fake_store();
    let released = when_record_exists(sandbox.release_record_dir(), move |_| {
        store.release_read();
    });
    let mut cmd = wrapper(&sandbox, "router", PASSWORD_PROMPT);
    cmd.env("FAKE_SSH_CLOSE_PIPE_BEFORE_READ", "1");

    let output = sandbox.run(&mut cmd);
    released.join().unwrap();

    assert_eq!(sandbox.record("askpass_status"), b"exit 1");
    assert!(
        stderr_of(&output).starts_with("ssh-pass: cannot write the answer to stdout"),
        "{}",
        stderr_of(&output)
    );
}

/// A fake ssh that binds itself and asks one password prompt, after `setup` configured the
/// world. Returns the run's output.
fn prompt_time_failure(
    sandbox: &Sandbox,
    configure: impl FnOnce(&mut std::process::Command),
) -> std::process::Output {
    let mut cmd = self_bound(sandbox, "ssh", PASSWORD_PROMPT);
    configure(&mut cmd);
    sandbox.run(&mut cmd)
}

/// The abort observed at the askpass boundary: reason on stderr, status 1, no answer.
fn assert_aborted(sandbox: &Sandbox, output: &std::process::Output, reason: &str) {
    let stderr = stderr_of(output);
    assert!(stderr.starts_with("ssh-pass: "), "{stderr}");
    assert!(stderr.contains(reason), "{reason:?} not in {stderr}");
    assert!(stderr.contains("(entry 'router')"), "{stderr}");
    assert!(stderr.contains("aborting connection"), "{stderr}");
    assert_eq!(sandbox.record("askpass_status"), b"exit 1");
    assert_eq!(sandbox.record("askpass_stdout"), b"");
    assert_eq!(sandbox.record("answer"), b"");
}

#[test]
fn entry_deleted_after_preflight_aborts_with_entry_not_found() {
    let sandbox = Sandbox::new();
    sandbox.fake_store().configure().without_router().save();

    let output = prompt_time_failure(&sandbox, |_| {});

    assert_aborted(&sandbox, &output, "entry not found");
    assert_eq!(sandbox.fake_store().count("read", "router"), 1);
}

#[test]
fn entry_of_another_service_is_not_found_at_prompt_time() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .without_router()
        .foreign("other-service", "router", "not-ours")
        .save();

    let output = prompt_time_failure(&sandbox, |_| {});

    assert_aborted(&sandbox, &output, "entry not found");
}

#[test]
fn locked_backend_whose_unlock_is_cancelled_aborts() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .mode(StoreMode::LockedUnlockCancelled)
        .save();

    let output = prompt_time_failure(&sandbox, |_| {});

    assert_aborted(&sandbox, &output, "backend locked or access denied");
    assert_eq!(sandbox.fake_store().count("unlock", "router"), 1);
}

#[test]
fn locked_backend_that_unlocks_still_releases_the_secret() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .mode(StoreMode::LockedUnlockSucceeds)
        .save();

    let output = prompt_time_failure(&sandbox, |_| {});

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.record("answer"), CANARY.as_bytes());
    assert_eq!(sandbox.fake_store().count("unlock", "router"), 1);
}

#[test]
fn unavailable_backend_aborts_naming_it() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .mode(StoreMode::Unavailable)
        .save();

    let output = prompt_time_failure(&sandbox, |_| {});

    assert_aborted(&sandbox, &output, "backend unavailable");
}

#[test]
fn invalid_entry_name_aborts_before_the_backend_is_read() {
    let sandbox = Sandbox::new();

    let output = prompt_time_failure(&sandbox, |cmd| {
        cmd.env("SSH_PASS_ENTRY", "bad name");
    });

    let stderr = stderr_of(&output);
    assert!(
        stderr.starts_with("ssh-pass: invalid entry name"),
        "{stderr}"
    );
    assert!(stderr.contains("(entry 'bad name')"), "{stderr}");
    assert_eq!(sandbox.record("askpass_status"), b"exit 1");
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

#[test]
fn sigterm_while_the_secret_is_being_fetched_exits_143_without_an_answer() {
    // FR-70 to FR-72 in askpass mode: the guard is installed before the backend read.
    let sandbox = Sandbox::new();
    sandbox.fake_store().configure().block_read().save();
    let fake_ssh_pid = sandbox.records_dir().join("pid");
    let killed = when_record_exists(sandbox.release_record_dir(), move |_| {
        let ssh: u32 = std::fs::read_to_string(fake_ssh_pid)
            .unwrap()
            .parse()
            .unwrap();
        let askpass = only_child_of(ssh);
        // SAFETY: kill takes a PID and a signal number; no memory is involved.
        unsafe { libc::kill(askpass as libc::pid_t, libc::SIGTERM) };
    });
    let mut cmd = wrapper(&sandbox, "router", PASSWORD_PROMPT);

    let output = sandbox.run(&mut cmd);
    killed.join().unwrap();

    assert_eq!(sandbox.record("askpass_status"), b"exit 143");
    assert_eq!(sandbox.record("askpass_stdout"), b"");
    assert!(
        stderr_of(&output).starts_with("ssh-pass: terminated by SIGTERM"),
        "{}",
        stderr_of(&output)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn core_dumps_are_off_while_askpass_waits_for_the_backend() {
    // SC-68, FR-48. macOS: inspection of the `setrlimit` call in `process_guard`.
    let sandbox = Sandbox::new();
    sandbox.fake_store().configure().block_read().save();
    let store = sandbox.fake_store();
    let fake_ssh_pid = sandbox.records_dir().join("pid");
    let limits = when_record_exists(sandbox.release_record_dir(), move |_| {
        let ssh: u32 = std::fs::read_to_string(fake_ssh_pid)
            .unwrap()
            .parse()
            .unwrap();
        let askpass = only_child_of(ssh);
        let limits = std::fs::read_to_string(format!("/proc/{askpass}/limits")).unwrap();
        store.release_read();
        limits
    });
    let mut cmd = wrapper(&sandbox, "router", PASSWORD_PROMPT);

    sandbox.run(&mut cmd);

    let limits = limits.join().unwrap();
    let line = limits
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .expect("core size line");
    let soft = line
        .trim_start_matches("Max core file size")
        .split_whitespace();
    assert_eq!(soft.clone().next(), Some("0"), "{line}");
}
