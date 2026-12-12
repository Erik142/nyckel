//! Which requester is the bound ssh process (BR-04, BR-16): the bound one gets the secret,
//! every other one is delegated to the operator's askpass and the backend is not read
//! (SC-46 to SC-49, SC-74, SC-75, E-24, FR-17, FR-30).
//!
//! BR-04 c allows 64 parent steps from the requester to the wrapper. A `chain N` helper puts
//! N - 1 processes between them, i.e. N parent steps, so `chain 64` is 64 steps (binds) and
//! `chain 65` is 65 (delegated). REQS SC-46/SC-74 labels are off by one (sync pending).
#![cfg(feature = "test-backend")]

mod common;
#[path = "release/support.rs"]
mod support;

use std::os::unix::process::CommandExt;

use common::{CANARY, CHAIN_EXE, FAKE_SSH_EXE, Sandbox, ssh_pass_exe};
use support::{
    ORIG_ANSWER, PASSWORD_PROMPT, askpass_env, generic, record_names, self_bound, stderr_of,
    wrapper,
};

/// Askpass answered by the operator's program and never read the backend.
fn assert_delegated(sandbox: &Sandbox, askpass_stdout: &[u8]) {
    assert_eq!(askpass_stdout, ORIG_ANSWER);
    assert_eq!(sandbox.fake_store().count("read", "router"), 0);
}

fn assert_released(sandbox: &Sandbox, askpass_stdout: &[u8]) {
    assert_eq!(askpass_stdout, format!("{CANARY}\n").as_bytes());
    assert_eq!(sandbox.fake_store().count("read", "router"), 1);
}

fn run_ok(sandbox: &Sandbox, cmd: &mut std::process::Command) {
    let output = sandbox.run(cmd);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
}

#[test]
fn git_asking_directly_is_delegated_for_both_prompts() {
    for prompt in ["Password for 'https://alice@github.com': ", PASSWORD_PROMPT] {
        let sandbox = Sandbox::new();
        let mut cmd = generic(&sandbox, "", &["git"]);
        cmd.env("FAKE_GIT_PROMPT", prompt);

        run_ok(&sandbox, &mut cmd);

        assert_delegated(&sandbox, &sandbox.record_in("git", "askpass_stdout"));
    }
}

#[test]
fn nested_ssh_started_directly_is_delegated_and_the_outer_ssh_still_gets_the_secret() {
    // SC-46 (ProxyJump) and SC-47.
    let sandbox = Sandbox::new();
    let mut cmd = wrapper(&sandbox, "router", PASSWORD_PROMPT);
    cmd.env("FAKE_SSH_CHILD", sandbox.bin_dir().join("ssh"))
        .env("FAKE_SSH_CHILD_PROMPTS", "jump@j's password: ");

    run_ok(&sandbox, &mut cmd);

    assert_eq!(sandbox.record_in("child", "askpass_stdout"), ORIG_ANSWER);
    assert_released(&sandbox, &sandbox.record("askpass_stdout"));
}

#[test]
fn nested_ssh_started_through_a_shell_is_delegated() {
    let sandbox = Sandbox::new();
    let mut cmd = wrapper(&sandbox, "router", "");
    cmd.env("FAKE_SSH_CHILD", sandbox.bin_dir().join("ssh"))
        .env("FAKE_SSH_CHILD_VIA_SH", "1")
        .env("FAKE_SSH_CHILD_PROMPTS", "jump@j's password: ");

    run_ok(&sandbox, &mut cmd);

    assert_delegated(&sandbox, &sandbox.record_in("child", "askpass_stdout"));
}

#[test]
fn nested_wrapper_with_its_own_entry_releases_each_hops_secret() {
    // SC-48, FR-17: the inner wrapper binds its own ssh to the entry `jumppw`.
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .entry("jumppw", "canary-jump-21")
        .save();
    // Only the inner wrapper (generic mode, `--pass jumppw`) needs a rule: it must name
    // `jumppw`, and the catch-all matches the jump hop's destination. The outer wrapper is
    // plain `--pass router`, which has no host check and so needs no rule. The proxy command
    // names the jump host as the destination, as the ssh of a ProxyJump does: the host check
    // resolves it from the process's arguments.
    sandbox.catch_all_config("jumppw");
    sandbox.install_script(
        "proxy",
        &format!(
            "exec '{}' --pass jumppw -- ssh \"$@\" jump@j",
            ssh_pass_exe()
        ),
    );
    let mut cmd = wrapper(&sandbox, "router", PASSWORD_PROMPT);
    cmd.env("FAKE_SSH_CHILD", sandbox.bin_dir().join("proxy"))
        .env("FAKE_SSH_CHILD_PROMPTS", "jump@j's password: ");

    run_ok(&sandbox, &mut cmd);

    assert_eq!(
        sandbox.record_in("child", "askpass_stdout"),
        b"canary-jump-21\n"
    );
    assert_released(&sandbox, &sandbox.record("askpass_stdout"));
    assert_eq!(sandbox.fake_store().count("read", "jumppw"), 1);
}

#[test]
fn renamed_ssh_executables_are_not_bound_whatever_argv0_says() {
    // `ssh2` is another file name; `notssh` is started with argv[0] = "ssh".
    for name in ["ssh2", "notssh"] {
        let sandbox = Sandbox::new();
        sandbox.install(name, FAKE_SSH_EXE);
        let mut cmd = self_bound(&sandbox, name, PASSWORD_PROMPT);
        cmd.arg0("ssh");

        run_ok(&sandbox, &mut cmd);

        assert_delegated(&sandbox, &sandbox.record("askpass_stdout"));
    }
}

#[test]
fn wrapper_variables_that_are_missing_or_invalid_leave_the_prompt_to_the_operator() {
    for pid in [None, Some("abc")] {
        let sandbox = Sandbox::new();
        let mut cmd = self_bound(&sandbox, "ssh", PASSWORD_PROMPT);
        cmd.env("FAKE_SSH_SELF_BIND", "0");
        if let Some(pid) = pid {
            cmd.env("SSH_PASS_WRAPPER_PID", pid)
                .env("SSH_PASS_WRAPPER_START", "1");
        }

        run_ok(&sandbox, &mut cmd);

        assert_delegated(&sandbox, &sandbox.record("askpass_stdout"));
    }
}

#[test]
fn wrapper_start_time_that_does_not_match_means_a_reused_pid_and_is_delegated() {
    let sandbox = Sandbox::new();
    // The shell becomes fake-ssh with `exec`, so wrapper PID and requester PID agree; only the
    // start time is wrong.
    let mut cmd = sandbox.command("/bin/sh");
    cmd.args([
        "-c",
        r#"SSH_PASS_WRAPPER_PID=$$ SSH_PASS_WRAPPER_START=1.999999 exec "$0" admin@10.0.0.1"#,
    ])
    .arg(sandbox.bin_dir().join("ssh"));
    askpass_env(&sandbox, &mut cmd, PASSWORD_PROMPT);

    run_ok(&sandbox, &mut cmd);

    assert_delegated(&sandbox, &sandbox.record("askpass_stdout"));
}

fn through_chain(sandbox: &Sandbox, depth: &str) {
    sandbox.install("chain", CHAIN_EXE);
    let mut cmd = generic(sandbox, PASSWORD_PROMPT, &["chain", depth, "ssh", "h"]);
    run_ok(sandbox, &mut cmd);
}

#[test]
fn parent_chains_of_63_and_64_steps_still_bind() {
    // SC-74 and the upper bound of BR-04 c.
    for depth in ["63", "64"] {
        let sandbox = Sandbox::new();

        through_chain(&sandbox, depth);

        assert_released(&sandbox, &sandbox.record("askpass_stdout"));
    }
}

#[test]
fn parent_chain_of_65_steps_does_not_bind() {
    let sandbox = Sandbox::new();

    through_chain(&sandbox, "65");

    assert_delegated(&sandbox, &sandbox.record("askpass_stdout"));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_ssh_that_marked_itself_non_dumpable_is_unreadable_and_delegated() {
    let sandbox = Sandbox::new();
    let mut cmd = wrapper(&sandbox, "router", PASSWORD_PROMPT);
    cmd.env("FAKE_SSH_NON_DUMPABLE", "1");

    run_ok(&sandbox, &mut cmd);

    assert_delegated(&sandbox, &sandbox.record("askpass_stdout"));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_ssh_whose_executable_was_deleted_still_binds() {
    // SC-75, BR-16: the " (deleted)" marker is removed before the name is compared.
    let sandbox = Sandbox::new();
    let mut cmd = wrapper(&sandbox, "router", PASSWORD_PROMPT);
    cmd.env("FAKE_SSH_DELETE_OWN_EXE", "1");

    run_ok(&sandbox, &mut cmd);

    assert_released(&sandbox, &sandbox.record("askpass_stdout"));
}

#[test]
fn delegated_host_key_prompt_creates_no_record() {
    // SC-49, FR-30.
    let sandbox = Sandbox::new();
    let host_key = "Are you sure you want to continue connecting (yes/no/[fingerprint])? ";
    let mut cmd = wrapper(&sandbox, "router", host_key);

    run_ok(&sandbox, &mut cmd);

    assert_delegated(&sandbox, &sandbox.record("askpass_stdout"));
    assert_eq!(
        record_names(&sandbox.release_record_dir()),
        Vec::<String>::new()
    );
}

#[test]
fn password_after_a_delegated_host_key_prompt_is_released() {
    let sandbox = Sandbox::new();
    let host_key = "Are you sure you want to continue connecting (yes/no/[fingerprint])? ";
    let mut cmd = wrapper(
        &sandbox,
        "router",
        &format!("{host_key}\n{PASSWORD_PROMPT}"),
    );

    run_ok(&sandbox, &mut cmd);

    assert_eq!(sandbox.record("askpass_stdout"), ORIG_ANSWER);
    assert_released(&sandbox, &sandbox.record("askpass_stdout.2"));
    assert_eq!(record_names(&sandbox.release_record_dir()).len(), 1);
}
