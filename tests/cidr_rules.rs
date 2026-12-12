//! CIDR rules through the binary: invalid ranges are config errors (SC-169), a range selects its
//! entry for numeric addresses only (SC-170) and gets no wildcard warning (SC-173); FR-196 to
//! FR-200, FR-206, FR-207, BR-28 f and g, BR-39, A-53.
#![cfg(feature = "test-backend")]

mod common;

use common::{CANARY, Sandbox, invocations, stderr_of};

// SC-169, rows in the order of the scenario
#[test]
fn sc169_an_invalid_range_fails_the_config_check_with_its_reason_and_starts_nothing() {
    const HOST_BITS: &str = "'match' has host bits set beyond the prefix length";
    const PREFIX: &str = "'match' has an invalid prefix length";
    const ADDRESS: &str = "'match' is not a valid address range";
    let rows = [
        ("10.0.5.7/24", HOST_BITS),
        ("2001:db8::1/64", HOST_BITS),
        ("root@10.0.5.0/33", PREFIX),
        ("10.0.5.0/", PREFIX),
        ("10.0.5.0/024", PREFIX),
        ("10.0.5.0/24/8", PREFIX),
        ("2001:db8::/129", PREFIX),
        ("10.0.5.*/24", ADDRESS),
        ("010.0.5.0/24", ADDRESS),
        ("[2001:db8::]/32", ADDRESS),
        ("fe80::%en0/64", ADDRESS),
        ("db/1", ADDRESS),
        ("12345::/16", ADDRESS),
        ("::1::/64", ADDRESS),
        ("1:2:3:4:5:6:7:8:9/64", ADDRESS),
        ("10.0.5.0/+24", PREFIX),
        ("10.0.5.0/-1", PREFIX),
    ];
    for (value, reason) in rows {
        assert_rejected(value, reason);
    }
}

fn assert_rejected(value: &str, reason: &str) {
    let sandbox = Sandbox::new();
    // the value sits on line 2 of the file, as in the scenario
    sandbox.write_config(&format!(
        "[[host]]\nmatch = \"{value}\"\nentry = \"router\"\n"
    ));

    let output = sandbox.run(&mut sandbox.ssh_pass(&["admin@h"]));

    let stderr = stderr_of(&output);
    let path = sandbox.config_path().display().to_string();
    assert_eq!(output.status.code(), Some(10), "{value}: {stderr}");
    assert_eq!(stderr, format!("ssh-pass: {path}:2: {reason}\n"), "{value}");
    assert!(!stderr.contains(value), "{value}: {stderr}");
    assert!(!stderr.contains(CANARY), "{value}");
    assert_eq!(
        invocations(&sandbox),
        ["V"],
        "{value}: only the version check"
    );
    assert_eq!(sandbox.fake_store().total_operations(), 0, "{value}");
}

const SC170_CONFIG: &str = "[[host]]\nmatch = \"root@10.0.5.0/24\"\nentry = \"router\"\n\
     [[host]]\nmatch = \"2001:db8:5::/48\"\nentry = \"lan\"\n";

// SC-170, rows in the order of the scenario
#[test]
fn sc170_a_range_selects_its_entry_for_numeric_addresses_only() {
    let rows = [
        ("root", "10.0.5.7", Some("router")),
        ("root", "10.0.5.255", Some("router")),
        ("Root", "10.0.5.7", None),
        ("root", "10.0.6.1", None),
        ("root", "10.0.5.7.attacker.example", None),
        ("root", "::ffff:10.0.5.7", None),
        ("bob", "2001:db8:5::7", Some("lan")),
        ("bob", "2001:db8:6::7", None),
        ("bob", "fe80::1%en0", None),
    ];
    for (user, hostname, entry) in rows {
        let sandbox = Sandbox::new();
        sandbox.write_config(SC170_CONFIG);
        let store = sandbox.fake_store();
        store.configure().entry("lan", "pw").save();
        let mut cmd = sandbox.ssh_pass(&["t"]);
        cmd.env("FAKE_SSH_G_TABLE", format!("t\t{user}\t{hostname}"));

        let output = sandbox.run(&mut cmd);

        let case = format!("{user}@{hostname}: {}", stderr_of(&output));
        assert_eq!(output.status.code(), Some(0), "{case}");
        let selected: Vec<String> = sandbox
            .record_list("env")
            .into_iter()
            .filter(|line| line.starts_with("SSH_PASS_ENTRY="))
            .collect();
        let expected: Vec<String> = entry
            .map(|name| format!("SSH_PASS_ENTRY={name}"))
            .into_iter()
            .collect();
        assert_eq!(selected, expected, "{case}");
    }
}

// SC-173, rows in the order of the scenario
#[test]
fn sc173_a_range_gets_no_wildcard_warning_in_any_report() {
    let rows: [(&[&str], bool, &str); 3] = [
        (&["explain", "t"], true, "rule: <P>:1 *@10.0.5.0/24"),
        (
            &["--dry-run", "--pass", "router", "--", "scp", "f", "t:/tmp/"],
            true,
            "binding: <P>:1 *@10.0.5.0/24",
        ),
        (
            &["-v", "t"],
            false,
            "ssh-pass: debug: rule: <P>:1 *@10.0.5.0/24",
        ),
    ];
    for (args, on_stdout, line) in rows {
        let sandbox = Sandbox::new();
        sandbox.write_config("[[host]]\nmatch = \"*@10.0.5.0/24\"\nentry = \"router\"\n");
        let mut cmd = sandbox.ssh_pass(args);
        cmd.env("FAKE_SSH_G_TABLE", "t\tadmin\t10.0.5.7");

        let output = sandbox.run(&mut cmd);

        let case = format!("{args:?}: {}", stderr_of(&output));
        assert_eq!(output.status.code(), Some(0), "{case}");
        let stream = if on_stdout {
            &output.stdout
        } else {
            &output.stderr
        };
        let text = String::from_utf8_lossy(stream);
        let wanted = line.replace("<P>", &sandbox.config_path().display().to_string());
        assert!(text.lines().any(|l| l == wanted), "{case}: {text}");
        assert!(!text.to_lowercase().contains("warning"), "{case}: {text}");
    }
}
