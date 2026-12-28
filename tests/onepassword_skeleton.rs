//! 1Password backend walking skeleton: a reference after `--pass` is checked at the boundary
//! (SC-178), and askpass reads one field through `op read --no-newline` (SC-180, SC-198, BR-44,
//! BR-46, BR-47). `op` is always the fake `op` of the sandbox (NFR-20).
//!
//! The reads are driven the way `release_*` does: a fake ssh that binds itself and has ssh-pass
//! as `SSH_ASKPASS`, without the wrapper pre-flight. The run through the wrapper, with its
//! `op --version` check, is in `op_preflight.rs`.
#![cfg(feature = "test-backend")]

#[path = "abort/support.rs"]
mod abort_support;
mod common;
#[path = "release/support.rs"]
mod support;

use std::process::{Command, Output};

use abort_support::assert_ended_by_signal;
use common::{CANARY, OP_CANARY, Sandbox, stderr_of};
use support::{PASSWORD_PROMPT, record_names, self_bound, without_inherited_descriptors};

const REFERENCE: &str = "op://Infra/router/password";
const BR38_REASON: &str = "ssh-pass: invalid 1Password reference: use op://<vault>/<item>/<field> or op://<vault>/<item>/<section>/<field>";

/// A fake ssh that asks one password prompt for `entry` through ssh-pass.
fn asking_for(sandbox: &Sandbox, entry: &str) -> Command {
    let mut cmd = self_bound(sandbox, "ssh", PASSWORD_PROMPT);
    cmd.env("SSH_PASS_ENTRY", entry);
    cmd
}

fn nothing_started(sandbox: &Sandbox) {
    assert!(
        !sandbox.records_dir().join("invocations").exists(),
        "fake-ssh ran"
    );
    assert_eq!(
        sandbox.op_invocations(),
        Vec::<String>::new(),
        "fake-op ran"
    );
    assert_eq!(sandbox.fake_store().total_operations(), 0, "backend used");
}

// SC-178
#[test]
fn an_invalid_reference_after_pass_is_a_usage_error_before_anything_starts() {
    let too_long = format!("op://a/b/{}", "c".repeat(513 - "op://a/b/".len()));
    let cases: [(Vec<&str>, &str); 6] = [
        (vec!["--pass", "op://vault/x"], "op://vault/x"),
        (vec!["--pass=op://Infra/router"], "op://Infra/router"),
        (
            vec!["--pass", "op://Infra/router/password?attribute=otp"],
            "?attribute=otp",
        ),
        (
            vec!["--pass", "op://Infra/ router/password"],
            "op://Infra/ router",
        ),
        (
            vec!["--pass", "op://Infra/router/admin/x/password"],
            "router/admin/x",
        ),
        (vec!["--pass", &too_long], &too_long),
    ];
    for (args, value) in cases {
        let sandbox = Sandbox::new();
        let mut all = args.clone();
        all.push("admin@h");

        let output = sandbox.run(&mut sandbox.ssh_pass(&all));

        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(stderr.starts_with(BR38_REASON), "{args:?}: {stderr}");
        assert!(!stderr.contains(value), "{args:?} echoed the value");
        nothing_started(&sandbox);
    }
}

// SC-180, BR-46 a, b
#[test]
fn askpass_reads_the_field_with_op_read_and_releases_it_once() {
    let sandbox = Sandbox::new();
    let mut cmd = asking_for(&sandbox, REFERENCE);
    without_inherited_descriptors(&mut cmd);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.record("askpass_status"), b"exit 0");
    assert_eq!(sandbox.record("answer"), OP_CANARY.as_bytes());
    assert_eq!(
        sandbox.record("askpass_stdout"),
        format!("{OP_CANARY}\n").into_bytes()
    );
    assert_eq!(sandbox.op_invocations(), ["read"]);
    assert_eq!(
        sandbox.op_record_list("argv_read"),
        ["read", "--no-newline", REFERENCE]
    );
    assert_eq!(
        sandbox.record_in("op", "fds_read"),
        b"0 null\n1 pipe\n2 pipe\n"
    );
    assert_eq!(sandbox.record_in("op", "open_fds_read"), b"");
    assert_eq!(record_names(&sandbox.release_record_dir()).len(), 1);
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

// A-64: the child stays in the session of askpass, which is the session of ssh.
#[test]
fn the_op_child_runs_in_the_session_of_ssh() {
    let sandbox = Sandbox::new();

    sandbox.run(&mut asking_for(&sandbox, REFERENCE));

    assert_eq!(sandbox.record_in("op", "sid_read"), sandbox.record("sid"));
}

// FR-226, C-24: exactly one trailing LF goes; the secret is released without it.
#[test]
fn one_trailing_lf_of_the_op_output_is_removed() {
    let sandbox = Sandbox::new();
    sandbox.op_table(&[(REFERENCE, "pw with space")]);
    let mut cmd = asking_for(&sandbox, REFERENCE);
    cmd.env("FAKE_OP_APPEND_LF", "1");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.record("askpass_stdout"), b"pw with space\n");
}

#[test]
fn a_reference_is_looked_up_by_its_exact_text() {
    let sandbox = Sandbox::new();
    sandbox.op_table(&[("op://Infra/router/password", "right")]);

    let output = sandbox.run(&mut asking_for(&sandbox, "op://Infra/other/password"));

    assert_ended_by_signal(&output, libc::SIGTERM);
    assert!(
        stderr_of(&output).contains("1Password read failed: "),
        "{}",
        stderr_of(&output)
    );
    assert_eq!(sandbox.op_invocations(), ["read"]);
}

// SC-181 (BR-47), the part of it this task owns.
#[test]
fn the_op_child_gets_the_environment_without_the_ssh_and_ssh_pass_variables() {
    let sandbox = Sandbox::new();
    let mut cmd = asking_for(&sandbox, REFERENCE);
    cmd.env("OP_ACCOUNT", "acme.1password.com")
        .env("OP_SERVICE_ACCOUNT_TOKEN", "ops-test-token")
        .env("FOO", "bar")
        .env("SSH_ASKPASS_REQUIRE", "force");

    sandbox.run(&mut cmd);

    let mut expected: Vec<String> = sandbox
        .record_list("env")
        .into_iter()
        .filter(|var| !var.starts_with("FAKE_OP_"))
        .filter(|var| !var.starts_with("SSH_ASKPASS=") && !var.starts_with("SSH_ASKPASS_REQUIRE="))
        .filter(|var| !var.starts_with("SSH_PASS_"))
        .collect();
    // macOS adds this variable to a process that links CoreFoundation, on its own.
    let mut actual: Vec<String> = sandbox
        .op_record_list("env_read")
        .into_iter()
        .filter(|var| !var.starts_with("__CF_USER_TEXT_ENCODING="))
        .collect();
    expected.sort();
    actual.sort();
    assert_eq!(actual, expected);
    for kept in [
        "OP_ACCOUNT=acme.1password.com",
        "OP_SERVICE_ACCOUNT_TOKEN=ops-test-token",
        "FOO=bar",
    ] {
        assert!(actual.iter().any(|var| var == kept), "{kept} missing");
    }
    assert!(!actual.iter().any(|var| var.starts_with("SSH_PASS_")));
}

// SC-198, BR-44: the entry name alone selects the backend.
#[test]
fn a_native_entry_name_still_uses_the_fake_backend_and_never_starts_op() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&mut asking_for(&sandbox, "router"));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.record("answer"), CANARY.as_bytes());
    assert_eq!(sandbox.fake_store().count("read", "router"), 1);
    assert_eq!(sandbox.op_invocations(), Vec::<String>::new());
}

// SC-198, E-18
#[test]
fn an_invalid_reference_in_askpass_aborts_before_op_or_the_backend_is_used() {
    for value in [
        "op://Infra/router",
        "op://Infra/router/password?attribute=otp",
    ] {
        let sandbox = Sandbox::new();

        let output: Output = sandbox.run(&mut asking_for(&sandbox, value));

        let stderr = stderr_of(&output);
        assert_ended_by_signal(&output, libc::SIGTERM);
        assert!(stderr.contains("invalid entry name"), "{value}: {stderr}");
        assert!(stderr.contains(value), "{value}: {stderr}");
        assert_eq!(sandbox.op_invocations(), Vec::<String>::new(), "{value}");
        assert_eq!(sandbox.fake_store().total_operations(), 0, "{value}");
    }
}

#[test]
fn without_op_on_the_path_the_read_aborts_with_the_unavailable_reason() {
    let sandbox = Sandbox::new();
    sandbox.remove_op();

    let output = sandbox.run(&mut asking_for(&sandbox, REFERENCE));

    assert_ended_by_signal(&output, libc::SIGTERM);
    assert!(
        stderr_of(&output).contains("1Password unavailable: op not found"),
        "{}",
        stderr_of(&output)
    );
    assert_eq!(sandbox.op_invocations(), Vec::<String>::new());
}
