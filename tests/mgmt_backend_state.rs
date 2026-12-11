//! Management commands when the backend is locked or unavailable (SC-63, E-10, E-11).
#![cfg(feature = "test-backend")]

mod common;

use std::process::Output;

use common::{CANARY, Sandbox, StoreMode, run_with_stdin};

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn run_in(mode: StoreMode, args: &[&str]) -> (Sandbox, Output) {
    let sandbox = Sandbox::new();
    sandbox.fake_store().configure().mode(mode).save();
    let output = run_with_stdin(&mut sandbox.ssh_pass(args), b"pw\n");
    (sandbox, output)
}

#[test]
fn ls_with_an_unlock_that_succeeds_lists_the_entries() {
    let (sandbox, output) = run_in(StoreMode::LockedUnlockSucceeds, &["ls"]);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(output.stdout, b"router\n");
    assert_eq!(sandbox.fake_store().count("unlock", "*"), 1);
}

#[test]
fn ls_with_a_cancelled_unlock_exits_4() {
    let (_sandbox, output) = run_in(StoreMode::LockedUnlockCancelled, &["ls"]);

    assert_eq!(output.status.code(), Some(4));
    assert!(stderr_of(&output).starts_with("ssh-pass: "));
    assert!(output.stdout.is_empty());
}

#[test]
fn ls_with_an_unavailable_backend_exits_5_and_names_the_backend() {
    let (_sandbox, output) = run_in(StoreMode::Unavailable, &["ls"]);

    assert_eq!(output.status.code(), Some(5));
    assert!(
        stderr_of(&output).starts_with("ssh-pass: backend unavailable"),
        "{}",
        stderr_of(&output)
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn writing_commands_with_a_cancelled_unlock_exit_4_and_change_nothing() {
    for args in [["add", "sw1"], ["set", "sw1"], ["rm", "router"]] {
        let (sandbox, output) = run_in(StoreMode::LockedUnlockCancelled, &args);

        assert_eq!(output.status.code(), Some(4), "{args:?}");
        assert!(stderr_of(&output).starts_with("ssh-pass: "), "{args:?}");
        let store = sandbox.fake_store();
        assert_eq!(store.entries(), ["router"], "{args:?}");
        assert_eq!(store.secret_of("router").as_deref(), Some(CANARY));
    }
}

#[test]
fn writing_commands_with_an_unavailable_backend_exit_5() {
    for args in [["add", "sw1"], ["set", "sw1"], ["rm", "router"]] {
        let (_sandbox, output) = run_in(StoreMode::Unavailable, &args);

        assert_eq!(output.status.code(), Some(5), "{args:?}");
        assert!(stderr_of(&output).starts_with("ssh-pass: "), "{args:?}");
    }
}

#[test]
fn set_with_an_unlock_that_succeeds_stores_the_secret() {
    let (sandbox, output) = run_in(StoreMode::LockedUnlockSucceeds, &["set", "sw1"]);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.fake_store().secret_of("sw1").as_deref(), Some("pw"));
}
