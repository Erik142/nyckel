//! Delivery of the answer (FR-66, BR-07, C-07, SC-69): ssh reads at most 1023 bytes and then
//! closes the pipe, so the secret and its LF must reach the pipe in one write.
#![cfg(feature = "test-backend")]

mod common;
#[path = "release/support.rs"]
mod support;

use common::{Sandbox, stderr_of};
use support::{PASSWORD_PROMPT, wrapper};

fn store_secret_of(sandbox: &Sandbox, len: usize) {
    sandbox
        .fake_store()
        .configure()
        .entry("long", &"a".repeat(len))
        .save();
}

/// One release of entry `long` to a fake ssh that reads like OpenSSH (C-07): the answer it
/// recorded and the status of askpass.
fn release_once(sandbox: &Sandbox) -> (Vec<u8>, Vec<u8>) {
    let mut cmd = wrapper(sandbox, "long", PASSWORD_PROMPT);
    let output = sandbox.run(&mut cmd);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    (sandbox.record("answer"), sandbox.record("askpass_status"))
}

#[test]
fn a_1023_byte_secret_survives_the_read_limit_in_100_consecutive_runs() {
    let sandbox = Sandbox::new();
    store_secret_of(&sandbox, 1023);

    for run in 1..=100 {
        let (answer, status) = release_once(&sandbox);

        assert_eq!(answer, vec![b'a'; 1023], "run {run}");
        assert_eq!(status, b"exit 0", "run {run}");
    }
}

#[test]
fn secrets_of_every_boundary_length_arrive_whole() {
    for len in [1, 2, 1022, 1023] {
        let sandbox = Sandbox::new();
        store_secret_of(&sandbox, len);

        let (answer, status) = release_once(&sandbox);

        assert_eq!(answer, vec![b'a'; len], "length {len}");
        assert_eq!(status, b"exit 0", "length {len}");
    }
}
