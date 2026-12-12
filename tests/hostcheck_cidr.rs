//! The host check at the password prompt with a CIDR rule: mapping mode (SC-171) and generic mode
//! (SC-172); FR-142, FR-168, FR-199, FR-200, BR-31, BR-32, BR-34, BR-39, A-54, E-59. The wrapper
//! writes binding data of format version 2 and askpass applies BR-39 to the rule again.
#![cfg(feature = "test-backend")]

mod common;
#[path = "release/support.rs"]
mod support;

use std::fs;

use common::{Sandbox, stderr_of};
use support::{install_orig_askpass, text_record};

const CANARY_ANSWER: &str = "canary-7f3a9c";

fn g_invocations(sandbox: &Sandbox) -> usize {
    text_record(sandbox, "invocations")
        .lines()
        .filter(|line| *line == "G")
        .count()
}

fn not_bound_line(destination: &str) -> String {
    format!("ssh-pass: entry 'router' is not bound to {destination}; prompt delegated")
}

// SC-171
#[test]
fn sc171_the_second_resolution_is_checked_against_the_range_in_format_version_2() {
    let rows = [
        ("10.0.5.9", CANARY_ANSWER, None),
        ("10.0.6.1", "orig-answer", Some("root@10.0.6.1")),
        (
            "10.0.5.9.attacker.example",
            "orig-answer",
            Some("root@10.0.5.9.attacker.example"),
        ),
    ];
    for (second, answer, not_bound) in rows {
        let sandbox = Sandbox::new();
        sandbox.write_config("[[host]]\nmatch = \"root@10.0.5.0/24\"\nentry = \"router\"\n");
        let orig = install_orig_askpass(&sandbox);
        let mut cmd = sandbox.ssh_pass(&["t"]);
        cmd.env("SSH_ASKPASS", orig)
            .env("FAKE_SSH_PROMPT", "root@10.0.5.7's password: ")
            .env("FAKE_SSH_G_TABLE", "t\troot\t10.0.5.7")
            .env("FAKE_SSH_G_TABLE2", format!("t\troot\t{second}"));

        let output = sandbox.run(&mut cmd);

        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(0), "{second}: {stderr}");
        let binding = "SSH_PASS_BINDING=2\nrouter\troot@10.0.5.0/24".to_owned();
        assert!(sandbox.record_list("env").contains(&binding), "{second}");
        assert_eq!(g_invocations(&sandbox), 2, "{second}");
        assert_eq!(text_record(&sandbox, "answer"), answer, "{second}");
        match not_bound {
            Some(shown) => assert!(
                stderr.contains(&not_bound_line(shown)),
                "{second}: {stderr}"
            ),
            None => assert_eq!(stderr, "", "{second}"),
        }
        let reads = sandbox.fake_store().count("read", "router");
        assert_eq!(reads, u64::from(not_bound.is_none()), "{second}");
    }
}

// SC-172
#[test]
fn sc172_generic_mode_binds_through_a_range() {
    let sandbox = Sandbox::new();
    sandbox.write_config("[[host]]\nmatch = \"admin@10.0.5.0/24\"\nentry = \"router\"\n");
    let orig = install_orig_askpass(&sandbox);
    let bound = sandbox.records_dir().join("bound");
    let unbound = sandbox.records_dir().join("unbound");
    fs::create_dir(&bound).unwrap();
    fs::create_dir(&unbound).unwrap();
    // One generic-mode run, two ssh processes, each with its own record directory.
    sandbox.install_script(
        "two",
        &format!(
            "FAKE_SSH_RECORD_DIR='{}' ssh-runner admin@10.0.5.7\n\
             FAKE_SSH_RECORD_DIR='{}' ssh-runner admin@10.0.6.1",
            bound.display(),
            unbound.display()
        ),
    );
    let mut cmd = sandbox.ssh_pass(&["--pass", "router", "--", "two"]);
    cmd.env("SSH_ASKPASS", orig)
        .env("FAKE_SSH_PROMPT", "admin@10.0.5.7's password: ");

    let output = sandbox.run(&mut cmd);

    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert_eq!(
        fs::read(bound.join("askpass_stdout")).unwrap(),
        b"canary-7f3a9c\n"
    );
    assert_eq!(
        fs::read(unbound.join("askpass_stdout")).unwrap(),
        b"orig-answer\n"
    );
    assert!(
        stderr.contains(&not_bound_line("admin@10.0.6.1")),
        "{stderr}"
    );
    assert_eq!(sandbox.fake_store().count("read", "router"), 1);
}
