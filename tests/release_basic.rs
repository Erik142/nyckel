//! Release of the secret to the bound ssh process: the answer, an unlock at prompt time, a
//! closed pipe, and signals while the secret is being fetched (SC-28, SC-29, SC-33, SC-68,
//! E-20, FR-48, FR-70 to FR-72). Refusals at prompt time are in `abort_failures.rs`.
#![cfg(feature = "test-backend")]

mod common;
#[path = "release/support.rs"]
mod support;

use common::{CANARY, Sandbox, StoreMode, stderr_of};
use support::{
    PASSWORD_PROMPT, only_child_of, self_bound, when_exists, when_record_exists, wrapper,
};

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
    // SC-33, E-20, C-11. The read is held until fake-ssh has closed its end of the pipe.
    let sandbox = Sandbox::new();
    sandbox.fake_store().configure().block_read().save();
    let store = sandbox.fake_store();
    let released = when_exists(sandbox.records_dir().join("pipe_closed"), move || {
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

/// A fake ssh that binds itself and asks one password prompt, after `configure` set up the
/// world. Returns the run's output.
fn prompt_time_failure(
    sandbox: &Sandbox,
    configure: impl FnOnce(&mut std::process::Command),
) -> std::process::Output {
    let mut cmd = self_bound(sandbox, "ssh", PASSWORD_PROMPT);
    configure(&mut cmd);
    sandbox.run(&mut cmd)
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
    // The signal now also ends ssh (SIGTERM); fake-ssh survives it, so its record stays.
    cmd.env("FAKE_SSH_SIGTERM", "catch");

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

/// Raises the soft core limit to the hard one, so that a limit of 0 can only come from
/// ssh-pass: the soft limit is normally 0 already.
#[cfg(target_os = "linux")]
fn raise_core_limit(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;

    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: valid out-pointer.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
    assert_ne!(limit.rlim_max, 0, "a hard core limit of 0 proves nothing");
    limit.rlim_cur = limit.rlim_max;
    // SAFETY: the closure only calls setrlimit, which is async-signal-safe.
    unsafe {
        cmd.pre_exec(move || match libc::setrlimit(libc::RLIMIT_CORE, &limit) {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        });
    }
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
    raise_core_limit(&mut cmd);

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

#[cfg(target_os = "linux")]
#[test]
fn askpass_memory_cannot_be_opened_by_another_process_of_the_same_user() {
    // SC-97, FR-75: while askpass waits in the backend read, /proc/<pid>/mem refuses us.
    // Root is exempt from the kernel check, so the scenario needs a non-root test user.
    // SAFETY: geteuid cannot fail and takes no arguments.
    assert_ne!(unsafe { libc::geteuid() }, 0, "needs a non-root user");
    let sandbox = Sandbox::new();
    sandbox.fake_store().configure().block_read().save();
    let store = sandbox.fake_store();
    let fake_ssh_pid = sandbox.records_dir().join("pid");
    let opened = when_record_exists(sandbox.release_record_dir(), move |_| {
        let ssh: u32 = std::fs::read_to_string(fake_ssh_pid)
            .unwrap()
            .parse()
            .unwrap();
        let askpass = only_child_of(ssh);
        let opened = std::fs::File::open(format!("/proc/{askpass}/mem"));
        store.release_read();
        opened.map(drop)
    });
    let mut cmd = wrapper(&sandbox, "router", PASSWORD_PROMPT);

    sandbox.run(&mut cmd);

    let error = opened
        .join()
        .unwrap()
        .expect_err("/proc/<pid>/mem is closed");
    assert_eq!(error.raw_os_error(), Some(libc::EACCES), "{error}");
}
