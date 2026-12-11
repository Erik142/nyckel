//! Failures at prompt time end the connection: the backend refuses, the entry name is bad, or
//! the release record cannot be made (SC-32, FR-24, FR-58, E-15 to E-19, BR-10 b).
//! Each case: askpass says why on stderr, fake-ssh dies of SIGTERM and records no answer.
#![cfg(feature = "test-backend")]

#[path = "abort/support.rs"]
mod abort_support;
mod common;
#[path = "release/support.rs"]
mod support;

use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Output};

use abort_support::{
    assert_ended_by_signal, assert_no_answer_recorded, assert_stdout_closed_unwritten,
};
use common::{Sandbox, StoreMode};
use support::{PASSWORD_PROMPT, self_bound, stderr_of};

/// A fake ssh that binds itself and asks one password prompt, after `configure` set up the
/// world.
fn prompt_time_failure(sandbox: &Sandbox, configure: impl FnOnce(&mut Command)) -> Output {
    let mut cmd = self_bound(sandbox, "ssh", PASSWORD_PROMPT);
    configure(&mut cmd);
    sandbox.run(&mut cmd)
}

/// The abort as ssh's side sees it: reason on stderr, SIGTERM, no answer.
fn assert_aborted(sandbox: &Sandbox, output: &Output, reason: &str, entry: &str) {
    assert_ended_by_signal(output, libc::SIGTERM);
    let stderr = stderr_of(output);
    assert!(stderr.starts_with("ssh-pass: "), "{stderr}");
    assert!(stderr.contains(reason), "{reason:?} not in {stderr}");
    assert!(stderr.contains(&format!("(entry '{entry}')")), "{stderr}");
    assert!(stderr.contains("aborting connection"), "{stderr}");
    assert_no_answer_recorded(sandbox, "");
}

#[test]
fn entry_deleted_after_preflight_aborts_with_entry_not_found() {
    let sandbox = Sandbox::new();
    sandbox.fake_store().configure().without_router().save();

    let output = prompt_time_failure(&sandbox, |_| {});

    assert_aborted(&sandbox, &output, "entry not found", "router");
    assert_eq!(sandbox.fake_store().count("read", "router"), 1);
}

#[test]
fn a_failed_release_closes_stdout_without_writing_to_it() {
    // BR-13 b for a prompt-time failure: fake-ssh survives SIGTERM and reads askpass's stdout.
    let sandbox = Sandbox::new();
    sandbox.fake_store().configure().without_router().save();

    let output = prompt_time_failure(&sandbox, |cmd| {
        cmd.env("FAKE_SSH_SIGTERM", "catch");
    });

    assert_ended_by_signal(&output, libc::SIGKILL);
    assert_stdout_closed_unwritten(&sandbox, "");
    assert_no_answer_recorded(&sandbox, "");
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

    assert_aborted(&sandbox, &output, "entry not found", "router");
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

    assert_aborted(
        &sandbox,
        &output,
        "backend locked or access denied",
        "router",
    );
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

    assert_aborted(&sandbox, &output, "backend unavailable", "router");
}

#[test]
fn invalid_entry_name_aborts_before_the_backend_is_read() {
    let sandbox = Sandbox::new();

    let output = prompt_time_failure(&sandbox, |cmd| {
        cmd.env("SSH_PASS_ENTRY", "bad name");
    });

    assert_aborted(&sandbox, &output, "invalid entry name", "bad name");
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

/// Runs a password prompt with the record directory prepared by `prepare`, and checks the
/// attempt was refused (FR-58, E-19): reason on stderr, SIGTERM, backend never read.
fn assert_refused_for(prepare: impl FnOnce(&Path), tidy: impl FnOnce(&Path)) {
    let sandbox = Sandbox::new();
    let dir = sandbox.release_record_dir();
    prepare(&dir);

    let output = prompt_time_failure(&sandbox, |_| {});
    tidy(&dir);

    assert_aborted(&sandbox, &output, "cannot record attempt", "router");
    assert_eq!(sandbox.fake_store().count("read", "router"), 0);
}

fn private_dir(path: &Path) {
    DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn read_only_record_directory_aborts_without_reading() {
    assert_refused_for(
        |dir| {
            private_dir(dir);
            chmod(dir, 0o500);
        },
        |dir| chmod(dir, 0o700),
    );
}

#[test]
fn record_directory_open_to_everyone_aborts_without_reading() {
    assert_refused_for(
        |dir| {
            private_dir(dir);
            chmod(dir, 0o777);
        },
        |dir| chmod(dir, 0o700),
    );
}

#[test]
fn record_directory_that_is_a_symbolic_link_aborts_without_reading() {
    assert_refused_for(
        |dir| {
            let real = dir.with_file_name("real-dir");
            private_dir(&real);
            symlink(&real, dir).unwrap();
        },
        |_| {},
    );
}
