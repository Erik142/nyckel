//! The host check with a 1Password reference as the entry (SC-187, SC-189; BR-31, BR-32 c,
//! E-58, E-59, DN-12). Askpass compares the reference byte for byte with the binding data of the
//! rules up to the matched one; the secret then comes from the fake `op`. The wrapper refuses
//! a generic-mode reference that no rule names (E-58).
//!
//! The wrapper's pre-flight runs `op --version` for a reference (BR-45), so the fake `op` logs
//! one `version` before the `read` of the askpass side under test.
#![cfg(feature = "test-backend")]

mod common;
#[path = "release/support.rs"]
mod support;

use std::process::Output;

use common::{OP_CANARY, Sandbox, stderr_of};
use support::{ORIG_ANSWER, install_orig_askpass, text_record};

const REFERENCE: &str = "op://Infra/router/password";
const GOOD_PROMPT: &str = "admin@good's password: ";

/// `ssh-pass --pass <entry> -- ssh-runner <destination>` with one rule `admin@good -> rule_entry`.
fn run_generic(sandbox: &Sandbox, entry: &str, rule_entry: &str, destination: &str) -> Output {
    sandbox.write_config(&format!(
        "[[host]]\nmatch = \"admin@good\"\nentry = \"{rule_entry}\"\n"
    ));
    let orig = install_orig_askpass(sandbox);
    let mut cmd = sandbox.ssh_pass(&["--pass", entry, "--", "ssh-runner", destination]);
    cmd.env("SSH_ASKPASS", orig)
        .env("FAKE_SSH_PROMPT", GOOD_PROMPT);
    let output = sandbox.run(&mut cmd);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    output
}

fn not_bound_line(entry: &str, destination: &str) -> String {
    format!("ssh-pass: entry '{entry}' is not bound to {destination}; prompt delegated")
}

// SC-187, E-59: the bound host gets the secret from `op`, another host gets nothing
#[test]
fn sc187_a_reference_is_released_to_its_bound_host_only() {
    let rows = [
        (
            "admin@good",
            OP_CANARY,
            None,
            ["version", "read"].as_slice(),
        ),
        (
            "admin@evil",
            "orig-answer",
            Some("admin@evil"),
            ["version"].as_slice(),
        ),
    ];
    for (destination, answer, not_bound, op_calls) in rows {
        let sandbox = Sandbox::new();

        let output = run_generic(&sandbox, REFERENCE, REFERENCE, destination);

        assert_eq!(text_record(&sandbox, "answer"), answer, "{destination}");
        assert_eq!(sandbox.op_invocations(), op_calls, "{destination}");
        let stderr = stderr_of(&output);
        match not_bound {
            Some(shown) => {
                assert!(
                    stderr.contains(&not_bound_line(REFERENCE, shown)),
                    "{destination}: {stderr}"
                );
                assert_eq!(sandbox.record("askpass_stdout"), ORIG_ANSWER);
            }
            None => assert_eq!(stderr, "", "{destination}"),
        }
    }
}

// SC-189, E-58: a reference that differs only in letter case is another entry, so the rule that
// names the other spelling does not bind it; the wrapper fails closed before anything starts
#[test]
fn sc189_references_differing_in_case_are_different_entries() {
    let sandbox = Sandbox::new();
    sandbox
        .write_config("[[host]]\nmatch = \"admin@good\"\nentry = \"op://infra/router/password\"\n");

    let output = sandbox.run(&mut sandbox.ssh_pass(&[
        "--pass",
        REFERENCE,
        "--",
        "ssh-runner",
        "admin@good",
    ]));

    let message = format!(
        "ssh-pass: entry '{REFERENCE}' is bound to no host in {}\n",
        sandbox.config_path().display()
    );
    assert_eq!(stderr_of(&output), message);
    assert_eq!(output.status.code(), Some(9));
    assert_eq!(sandbox.op_invocations(), Vec::<String>::new());
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

// SC-147 with a reference, E-59 beats E-18: an invalid reference in SSH_PASS_ENTRY fails the host
// check, so the prompt is delegated and neither `op` nor the backend is asked for a secret
#[test]
fn an_invalid_reference_as_ssh_pass_entry_is_delegated_not_aborted() {
    let sandbox = Sandbox::new();
    sandbox.write_config(&format!(
        "[[host]]\nmatch = \"*\"\nentry = \"{REFERENCE}\"\n"
    ));
    let orig = install_orig_askpass(&sandbox);
    let invalid = "op://Infra/router";
    let entry = format!("SSH_PASS_ENTRY={invalid}");
    let mut cmd = sandbox.ssh_pass(&[
        "--pass",
        REFERENCE,
        "--",
        "ssh-runner",
        "--set",
        &entry,
        "admin@h",
    ]);
    cmd.env("SSH_ASKPASS", orig)
        .env("FAKE_SSH_PROMPT", "admin@h's password: ");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains(&not_bound_line(invalid, "admin@h")),
        "{stderr}"
    );
    assert!(!stderr.contains("aborting connection"), "{stderr}");
    assert_eq!(sandbox.record("askpass_stdout"), ORIG_ANSWER);
    assert_eq!(sandbox.op_invocations(), ["version"]);
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}
