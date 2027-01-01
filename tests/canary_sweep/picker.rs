//! SC-356: the secret of a picked entry, and a password typed in place of a choice, reach `ssh` only.

use std::time::Duration;

use crate::common::pty::{Pty, WAIT, poll_until};
use crate::common::{CANARY, OP_CANARY, Sandbox};
use crate::pick_support::{PASSWORD_PROMPT, PICK_CONFIG, Pick, PickWorld, wait_for_count};

const REFERENCE: &str = "op://Infra/router/password";

/// Waits for the end of the run and returns its status. Until then and after it, no secret is in a
/// file, which includes stderr and what `fzf` got and gave, or on the terminal.
fn status_without_leak(world: &PickWorld, pty: &mut Pty) -> Option<i32> {
    let (mut status, mut leaks) = (None, Vec::new());
    poll_until(WAIT, || {
        leaks.extend(world.sandbox.canary_findings());
        status = pty.wait_exit(Duration::ZERO);
        status.is_some()
    });
    leaks.extend(world.sandbox.canary_findings());
    assert_eq!(leaks, [""; 0]);
    let output = pty.output();
    for secret in [CANARY, OP_CANARY] {
        assert!(!output.contains(secret), "{output:?}");
    }
    // Control: the files that were looked at have the records of `fzf`.
    assert!(world.picker_record(1, "argv").contains("--header-lines="));
    assert!(world.picker_record(1, "env").contains("PATH="));
    assert!(world.picker_record(1, "stdin").contains("\trouter\n"));
    status.and_then(|status| status.code())
}

/// A verbose run that asks for one password.
fn start(world: &PickWorld, pick: Pick<'_>) -> Pty {
    world.plan(&[pick]);
    world.on_terminal_with_stderr(&world.nyckel(&["-v", "admin@h"], PASSWORD_PROMPT))
}

// SC-356
#[test]
fn the_picked_secret_reaches_only_ssh() {
    let world = PickWorld::new(Sandbox::new());
    let mut pty = start(&world, Pick::Entry("router"));
    assert_eq!(status_without_leak(&world, &mut pty), Some(0));
    assert_eq!(world.picker_record(1, "stdout"), "2\trouter\n");
    let received = world.sandbox.record("askpass_stdout");
    assert_eq!(received, format!("{CANARY}\n").as_bytes());

    // nyckel has the secret and refuses it, because it is too long for `ssh`.
    let world = PickWorld::new(Sandbox::new());
    let table = format!("[[entry]]\nname = \"{REFERENCE}\"\n");
    world.sandbox.write_config(&format!("{PICK_CONFIG}{table}"));
    world
        .sandbox
        .op_table(&[(REFERENCE, &OP_CANARY.repeat(64))]);
    let mut pty = start(&world, Pick::Entry(REFERENCE));
    let status = status_without_leak(&world, &mut pty);
    assert_eq!(status, Some(128 + libc::SIGTERM));
    assert_eq!(world.sandbox.op_invocations(), ["read"]);
    let refused = format!("nyckel: invalid secret from 1Password (entry '{REFERENCE}')");
    let lines = world.stderr();
    assert!(lines.last().unwrap().starts_with(&refused), "{lines:?}");
    assert!(!world.sandbox.records_dir().join("answer").exists());

    let world = PickWorld::new(Sandbox::new());
    let mut pty = start(&world, Pick::Exit(130));
    wait_for_count(&pty, PASSWORD_PROMPT, 1);
    pty.send(&format!("{OP_CANARY}\n"));
    assert_eq!(status_without_leak(&world, &mut pty), Some(0));
    let received = world.sandbox.record("askpass_stdout");
    assert_eq!(received, format!("{OP_CANARY}\n").as_bytes());
    world.assert_no_read();
}
