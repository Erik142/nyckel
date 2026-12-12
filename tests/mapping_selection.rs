//! Mapping mode: entry selection and its pre-flight (SC-113, SC-114, SC-118, SC-119, SC-123,
//! E-09).
#![cfg(feature = "test-backend")]

mod common;

use std::process::Output;

use common::Sandbox;

const ENTRIES: [&str; 6] = ["router", "lan", "rootpw", "other", "ad", "fallback"];

const SC113_CONFIG: &str = r#"default = "fallback"
[[host]]
match = "admin@10.0.0.*"
entry = "router"
[[host]]
match = "*.LAN"
entry = "lan"
[[host]]
match = "root@*"
entry = "rootpw"
[[host]]
match = "*@10.0.0.7"
entry = "other"
[[host]]
match = "alice@corp@h"
entry = "ad"
"#;

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn invocations(sandbox: &Sandbox) -> Vec<String> {
    let log = String::from_utf8(sandbox.record("invocations")).unwrap();
    log.lines().map(str::to_owned).collect()
}

fn store_with(sandbox: &Sandbox, entries: &[&str]) {
    let store = sandbox.fake_store();
    let mut config = store.configure().without_router();
    for name in entries {
        config = config.entry(name, "pw");
    }
    config.save();
}

// SC-113
#[test]
fn sc113_the_first_matching_rule_then_the_default_selects_the_entry() {
    let rows = [
        ("admin", "10.0.0.7", "router"),
        ("bob", "sw1.lan", "lan"),
        ("root", "10.0.1.9", "rootpw"),
        ("Root", "10.0.0.7", "other"),
        ("alice@corp", "h", "ad"),
        ("nobody", "x.example", "fallback"),
        ("admin", "10.0.0.7.attacker.example", "router"),
    ];
    for (user, hostname, entry) in rows {
        let sandbox = Sandbox::new();
        sandbox.write_config(SC113_CONFIG);
        store_with(&sandbox, &ENTRIES);
        let mut cmd = sandbox.ssh_pass(&["t"]);
        cmd.env("FAKE_SSH_G_TABLE", format!("t\t{user}\t{hostname}"));

        let output = sandbox.run(&mut cmd);

        let case = format!("{user}@{hostname}: {}", stderr_of(&output));
        assert_eq!(output.status.code(), Some(0), "{case}");
        let env = sandbox.record_list("env");
        assert!(
            env.contains(&format!("SSH_PASS_ENTRY={entry}")),
            "{case}: {env:?}"
        );
        let store = sandbox.fake_store();
        assert_eq!(store.count("exists", entry), 1, "{case}");
        for name in ENTRIES {
            assert_eq!(store.count("read", name), 0, "{case}: read {name}");
        }
    }
}

// SC-114
#[test]
fn sc114_no_rule_and_no_default_is_exit_9_and_touches_nothing() {
    let rows: [(&[&str], &str); 3] = [
        (&["admin@h"], "admin@h"),
        (&["foo"], "fakeuser@foo"),
        (&["get", "router"], "fakeuser@get"),
    ];
    for (args, destination) in rows {
        let sandbox = Sandbox::new();
        sandbox.write_config("[[host]]\nmatch = \"nobody@nowhere\"\nentry = \"router\"\n");

        let output = sandbox.run(&mut sandbox.ssh_pass(args));

        let expected = format!(
            "ssh-pass: no entry for {destination} in {}\n",
            sandbox.config_path().display()
        );
        assert_eq!(output.status.code(), Some(9), "{args:?}");
        assert_eq!(stderr_of(&output), expected, "{args:?}");
        assert_eq!(sandbox.fake_store().total_operations(), 0, "{args:?}");
        assert_eq!(invocations(&sandbox), ["V", "G"], "{args:?}");
    }
}

#[test]
fn sc114_a_missing_file_and_a_missing_location_say_so() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&mut sandbox.ssh_pass(&["admin@h"]));
    let missing = format!(
        "ssh-pass: no entry for admin@h in {} (file not found)\n",
        sandbox.config_path().display()
    );
    assert_eq!(output.status.code(), Some(9));
    assert_eq!(stderr_of(&output), missing);

    let mut cmd = sandbox.ssh_pass(&["admin@h"]);
    cmd.env_remove("XDG_CONFIG_HOME").env_remove("HOME");
    let output = sandbox.run(&mut cmd);
    assert_eq!(output.status.code(), Some(9));
    assert_eq!(
        stderr_of(&output),
        "ssh-pass: no entry for admin@h: no config file location\n"
    );
}

// SC-118
#[test]
fn sc118_pass_never_reads_the_config_and_runs_no_ssh_g() {
    let sandbox = Sandbox::new();
    sandbox.write_config_mode("this is = = not toml", 0o666);

    let output = sandbox.run(&mut sandbox.ssh_pass(&["--pass", "router", "admin@h"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(invocations(&sandbox), ["V", "connect"]);
    let env = sandbox.record_list("env");
    assert!(env.contains(&"SSH_PASS_ENTRY=router".to_owned()), "{env:?}");
}

// SC-119
#[test]
fn sc119_an_explicit_entry_wins_over_the_rule_and_the_default() {
    let sandbox = Sandbox::new();
    sandbox
        .write_config("default = \"fallback\"\n[[host]]\nmatch = \"admin@h\"\nentry = \"lan\"\n");
    store_with(&sandbox, &["router", "lan", "fallback"]);

    let output = sandbox.run(&mut sandbox.ssh_pass(&["--pass", "router", "admin@h"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let env = sandbox.record_list("env");
    assert!(env.contains(&"SSH_PASS_ENTRY=router".to_owned()), "{env:?}");
    let store = sandbox.fake_store();
    assert_eq!(store.count("exists", "router"), 1);
    assert_eq!(store.count("exists", "lan"), 0);
    assert_eq!(store.count("exists", "fallback"), 0);
}

// SC-123 (wrapper part), E-09
#[test]
fn sc123_the_default_entry_is_the_only_one_tried_and_carries_no_binding() {
    let sandbox = Sandbox::new();
    sandbox.write_config("default = \"fallback\"\n");
    sandbox
        .fake_store()
        .configure()
        .without_router()
        .entry("fallback", "wrong-pw")
        .entry("router", "pw")
        .entry("other", "pw")
        .save();
    let mut cmd = sandbox.ssh_pass(&["admin@h"]);
    cmd.env("FAKE_SSH_PROMPT", "admin@h's password: ")
        .env("FAKE_SSH_EXIT", "255");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(255), "{}", stderr_of(&output));
    let store = sandbox.fake_store();
    assert_eq!(store.count("read", "fallback"), 1);
    assert_eq!(store.count("read", "router"), 0);
    assert_eq!(store.count("read", "other"), 0);
    let env = sandbox.record_list("env");
    assert!(
        env.iter().all(|v| !v.starts_with("SSH_PASS_BINDING=")),
        "{env:?}"
    );
    let g_runs = invocations(&sandbox).iter().filter(|l| *l == "G").count();
    assert_eq!(g_runs, 1);
}

#[test]
fn e09_a_selected_entry_that_does_not_exist_is_exit_3_naming_it() {
    let configs = [
        ("default = \"nosuch\"\n", "nosuch"),
        ("[[host]]\nmatch = \"admin@h\"\nentry = \"gone\"\n", "gone"),
    ];
    for (config, entry) in configs {
        let sandbox = Sandbox::new();
        sandbox.write_config(config);

        let output = sandbox.run(&mut sandbox.ssh_pass(&["admin@h"]));

        assert_eq!(output.status.code(), Some(3), "{entry}");
        assert_eq!(
            stderr_of(&output),
            format!("ssh-pass: entry '{entry}' not found\n")
        );
        assert_eq!(invocations(&sandbox), ["V", "G"], "{entry}: not started");
    }
}
