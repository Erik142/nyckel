//! Mapping mode: entry selection and its pre-flight (SC-113, SC-114, SC-118, SC-119, E-09).
#![cfg(feature = "test-backend")]

mod common;

use common::{Sandbox, invocations, stderr_of};

const ENTRIES: [&str; 6] = ["router", "lan", "rootpw", "other", "ad", "fallback"];

const SC113_CONFIG: &str = r#"[[host]]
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
[[host]]
match = "*"
entry = "fallback"
"#;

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
fn sc113_the_first_matching_rule_selects_the_entry() {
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
        let mut cmd = sandbox.nyckel(&["t"]);
        cmd.env("FAKE_SSH_G_TABLE", format!("t\t{user}\t{hostname}"));

        let output = sandbox.run(&mut cmd);

        let case = format!("{user}@{hostname}: {}", stderr_of(&output));
        assert_eq!(output.status.code(), Some(0), "{case}");
        let env = sandbox.record_list("env");
        assert!(
            env.contains(&format!("NYCKEL_ENTRY={entry}")),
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
fn sc114_no_rule_passes_through_and_touches_nothing() {
    let rows: [&[&str]; 3] = [&["admin@h"], &["foo"], &["get", "router"]];
    for args in rows {
        let sandbox = Sandbox::new();
        sandbox.write_config("[[host]]\nmatch = \"nobody@nowhere\"\nentry = \"router\"\n");

        let output = sandbox.run(&mut sandbox.nyckel(args));

        assert_eq!(output.status.code(), Some(0), "{args:?}");
        assert_eq!(stderr_of(&output), "", "{args:?}");
        assert_eq!(invocations(&sandbox), ["V", "G", "connect"], "{args:?}");
        let mut resolution = vec!["-G".to_owned()];
        resolution.extend(args.iter().map(|a| (*a).to_owned()));
        assert_eq!(sandbox.record_list("argv_G"), resolution, "{args:?}");
        assert_eq!(sandbox.record_list("argv"), args, "{args:?}");
        let env = sandbox.record_list("env");
        for name in ["SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "NYCKEL_ENTRY"] {
            assert!(
                !env.iter().any(|line| line.starts_with(&format!("{name}="))),
                "{args:?}: {name} in {env:?}"
            );
        }
        assert_eq!(sandbox.fake_store().total_operations(), 0, "{args:?}");
    }
}

#[test]
fn sc114_a_missing_file_and_a_missing_location_pass_through_without_ssh_g() {
    let sandbox = Sandbox::new();
    let output = sandbox.run(&mut sandbox.nyckel(&["admin@h"]));
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stderr_of(&output), "");

    let mut cmd = sandbox.nyckel(&["admin@h"]);
    cmd.env_remove("XDG_CONFIG_HOME").env_remove("HOME");
    let output = sandbox.run(&mut cmd);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stderr_of(&output), "");
    assert_eq!(invocations(&sandbox), ["V", "connect", "V", "connect"]);
}

// SC-118
#[test]
fn sc118_pass_never_reads_the_config_and_runs_no_ssh_g() {
    let sandbox = Sandbox::new();
    sandbox.write_config_mode("this is = = not toml", 0o666);

    let output = sandbox.run(&mut sandbox.nyckel(&["--pass", "router", "admin@h"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(invocations(&sandbox), ["V", "connect"]);
    let env = sandbox.record_list("env");
    assert!(env.contains(&"NYCKEL_ENTRY=router".to_owned()), "{env:?}");
}

// SC-119
#[test]
fn sc119_an_explicit_entry_wins_over_the_rules() {
    let sandbox = Sandbox::new();
    sandbox.write_config(
        "[[host]]\nmatch = \"admin@h\"\nentry = \"lan\"\n\
         [[host]]\nmatch = \"*\"\nentry = \"fallback\"\n",
    );
    store_with(&sandbox, &["router", "lan", "fallback"]);

    let output = sandbox.run(&mut sandbox.nyckel(&["--pass", "router", "admin@h"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let env = sandbox.record_list("env");
    assert!(env.contains(&"NYCKEL_ENTRY=router".to_owned()), "{env:?}");
    let store = sandbox.fake_store();
    assert_eq!(store.count("exists", "router"), 1);
    assert_eq!(store.count("exists", "lan"), 0);
    assert_eq!(store.count("exists", "fallback"), 0);
}

// E-09
#[test]
fn e09_a_selected_entry_that_does_not_exist_is_exit_3_naming_it() {
    let configs = [
        ("[[host]]\nmatch = \"*\"\nentry = \"nosuch\"\n", "nosuch"),
        ("[[host]]\nmatch = \"admin@h\"\nentry = \"gone\"\n", "gone"),
    ];
    for (config, entry) in configs {
        let sandbox = Sandbox::new();
        sandbox.write_config(config);

        let output = sandbox.run(&mut sandbox.nyckel(&["admin@h"]));

        assert_eq!(output.status.code(), Some(3), "{entry}");
        assert_eq!(
            stderr_of(&output),
            format!("nyckel: entry '{entry}' not found\n")
        );
        assert_eq!(invocations(&sandbox), ["V", "G"], "{entry}: not started");
    }
}
