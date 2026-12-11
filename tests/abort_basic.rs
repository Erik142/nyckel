//! The abort action against a fake ssh: a second password prompt ends the connection with
//! SIGTERM, concurrent askpass runs release once, and a process that is already gone is not
//! signalled (SC-31, SC-35, SC-72, FR-23, E-14, E-31, E-36, BR-13).
#![cfg(feature = "test-backend")]

#[path = "abort/support.rs"]
mod abort_support;
mod common;
#[path = "release/support.rs"]
mod support;

use abort_support::{
    assert_ended_by_signal, assert_no_answer_recorded, assert_stdout_closed_unwritten, has_children,
};
use common::{CANARY, Sandbox};
use support::{
    PASSWORD_PROMPT, only_child_of, self_bound, stderr_of, text_record, when_record_exists, wrapper,
};

#[test]
fn second_password_prompt_aborts_with_sigterm_and_the_backend_is_read_once() {
    // SC-31, FR-23, E-14: the first prompt is a keyboard-interactive one, the second ssh's
    // own password prompt.
    let sandbox = Sandbox::new();
    let prompts = format!("(admin@10.0.0.1) Password: \n{PASSWORD_PROMPT}");
    let mut cmd = self_bound(&sandbox, "ssh", &prompts);

    let output = sandbox.run(&mut cmd);

    assert_ended_by_signal(&output, libc::SIGTERM);
    let stderr = stderr_of(&output);
    assert!(stderr.starts_with("ssh-pass: "), "{stderr}");
    assert!(stderr.contains("router"), "{stderr}");
    assert!(stderr.contains("aborting connection"), "{stderr}");
    assert_eq!(sandbox.record("answer"), CANARY.as_bytes());
    assert_eq!(sandbox.record("askpass_status"), b"exit 0");
    assert_no_answer_recorded(&sandbox, ".2");
    assert_eq!(sandbox.fake_store().count("read", "router"), 1);
}

#[test]
fn the_abort_closes_stdout_without_writing_to_it() {
    // BR-13 b, SC-31: fake-ssh catches SIGTERM, so it can still read what askpass left in the
    // pipe before it is killed 2 s later.
    let sandbox = Sandbox::new();
    let prompts = format!("(admin@10.0.0.1) Password: \n{PASSWORD_PROMPT}");
    let mut cmd = self_bound(&sandbox, "ssh", &prompts);
    cmd.env("FAKE_SSH_SIGTERM", "catch");

    let output = sandbox.run(&mut cmd);

    assert_ended_by_signal(&output, libc::SIGKILL);
    assert_stdout_closed_unwritten(&sandbox, ".2");
    assert_no_answer_recorded(&sandbox, ".2");
}

#[test]
fn concurrent_askpass_runs_for_one_ssh_process_release_once() {
    // SC-35, E-31, BR-05: exclusive create lets exactly one run through. The loser is aborted
    // (BR-13). fake-ssh ignores SIGTERM, so it lives until SIGKILL 2 s later; it records the
    // winner as soon as that run is complete.
    let sandbox = Sandbox::new();
    let mut cmd = wrapper(&sandbox, "router", PASSWORD_PROMPT);
    cmd.env("FAKE_SSH_CONCURRENT", "1")
        .env("FAKE_SSH_SIGTERM", "ignore");

    let output = sandbox.run(&mut cmd);

    assert_ended_by_signal(&output, libc::SIGKILL);
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("password requested again by the same ssh process"),
        "{stderr}"
    );
    assert!(stderr.contains("aborting connection"), "{stderr}");
    // Runs are numbered as their output is read, so the winner is either 1 or 2; the loser
    // never completes.
    let recorded: Vec<Vec<u8>> = ["answer", "answer.2"]
        .iter()
        .filter(|name| sandbox.records_dir().join(name).exists())
        .map(|name| sandbox.record(name))
        .collect();
    assert_eq!(recorded, [CANARY.as_bytes()], "exactly one recorded answer");
    assert_eq!(sandbox.fake_store().count("read", "router"), 1);
}

#[test]
fn an_ssh_process_that_is_gone_when_the_abort_runs_gets_no_signal() {
    // SC-72, E-36. A fake ssh that exits right after starting askpass races with the binding
    // itself, so the harness ends fake-ssh at a known point instead: askpass is bound and
    // holds a release record, its backend read is blocked. Once askpass has lost its parent,
    // the read is released and fails, which starts the abort.
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .without_router()
        .block_read()
        .save();
    let store = sandbox.fake_store();
    let pid_file = sandbox.records_dir().join("pid");
    let ender = when_record_exists(sandbox.release_record_dir(), move |_| {
        let ssh: u32 = std::fs::read_to_string(pid_file).unwrap().parse().unwrap();
        let _askpass = only_child_of(ssh);
        // SAFETY: kill takes a PID and a signal number; no memory is involved.
        unsafe { libc::kill(ssh as libc::pid_t, libc::SIGKILL) };
        support::wait_until("askpass to lose its parent", || !has_children(ssh));
        store.release_read();
    });
    let mut cmd = self_bound(&sandbox, "ssh", PASSWORD_PROMPT);

    let output = sandbox.run(&mut cmd);
    ender.join().unwrap();

    let pid = text_record(&sandbox, "pid");
    let stderr = stderr_of(&output);
    assert!(stderr.contains("entry not found"), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "ssh-pass: ssh process {pid} already gone; no signal sent\n"
        )),
        "{stderr}"
    );
    assert!(!stderr.contains("could not stop"), "{stderr}");
    assert_ended_by_signal(&output, libc::SIGKILL);
}
