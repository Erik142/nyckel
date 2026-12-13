//! 1Password references in the config file through the binary (SC-188, SC-190; BR-28 f/g,
//! E-57). A reference in `default` or `entry` that violates BR-43 is exit 10 after the version
//! check and before anything else starts. The wrapper's own pre-flight for a valid reference is
//! not part of this task, so the accepted rows stop at the config check (`--dry-run` starts no
//! process but the version check).
#![cfg(feature = "test-backend")]

mod common;

use std::process::Output;

use common::{CANARY, Sandbox, invocations, stderr_of};

const REFERENCE: &str = "op://Infra/router/password";
const REASON: &str = "is not a valid 1Password reference";

fn run_admin(sandbox: &Sandbox) -> Output {
    sandbox.run(&mut sandbox.ssh_pass(&["admin@h"]))
}

fn assert_rejected(sandbox: &Sandbox, output: &Output, expected: &str) {
    let stderr = stderr_of(output);
    assert_eq!(output.status.code(), Some(10), "{stderr}");
    let path = sandbox.config_path();
    assert_eq!(stderr, format!("ssh-pass: {}:{expected}\n", path.display()));
    assert!(!stderr.contains(CANARY), "{stderr}");
    assert_eq!(invocations(sandbox), ["V"], "only the version check ran");
    assert_eq!(
        sandbox.op_invocations(),
        Vec::<String>::new(),
        "fake op ran"
    );
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

// SC-190, E-57
#[test]
fn sc190_an_invalid_reference_in_entry_or_default_is_a_config_error() {
    let rows = [
        (
            "[[host]]\nmatch = \"admin@h\"\nentry = \"op://vault/x\"\n",
            format!("3: 'entry' {REASON}"),
        ),
        (
            "default = \"op://Infra/router/password?attribute=otp\"\n",
            format!("1: 'default' {REASON}"),
        ),
        (
            "[[host]]\nmatch = \"admin@h\"\nentry = \"op://Infra/router/admin/x/password\"\n",
            format!("3: 'entry' {REASON}"),
        ),
    ];
    for (text, expected) in rows {
        let sandbox = Sandbox::new();
        sandbox.write_config(text);

        let output = run_admin(&sandbox);

        assert_rejected(&sandbox, &output, &expected);
        assert!(!stderr_of(&output).contains("vault/x"), "value echoed");
    }
}

// SC-190: a reference in the wrong case of the prefix is a native-form violation (BR-42)
#[test]
fn sc190_a_prefix_in_the_wrong_case_keeps_the_entry_name_reason() {
    let sandbox = Sandbox::new();
    sandbox.write_config("default = \"OP://Infra/router/password\"\n");

    let output = run_admin(&sandbox);

    assert_rejected(&sandbox, &output, "1: 'default' is not a valid entry name");
}

// SC-188: mapping mode names the reference of the matched rule, or of the default, as the entry
// (the backend line and the existence check belong to the wrapper pre-flight, not to this task)
#[test]
fn sc188_mapping_mode_selects_the_reference_of_the_rule_or_the_default() {
    let spaced = "op://Private/Core switch/admin/password";
    let rows = [
        ("admin@h", spaced, "2 admin@h"),
        ("bob@other", REFERENCE, "default"),
    ];
    for (destination, entry, rule) in rows {
        let sandbox = Sandbox::new();
        sandbox.write_config(&format!(
            "default = \"{REFERENCE}\"\n[[host]]\nmatch = \"admin@h\"\nentry = \"{spaced}\"\n"
        ));

        let output = sandbox.run(&mut sandbox.ssh_pass(&["--dry-run", destination]));

        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(
            stdout.contains(&format!("\nentry: {entry}\n")),
            "{destination}: {stdout}"
        );
        assert!(
            stdout
                .lines()
                .any(|l| l.starts_with("rule: ") && l.ends_with(rule)),
            "{stdout}"
        );
        assert!(!stderr_of(&output).contains(REASON));
    }
}
