//! Wrapper environment contract: the variables the target receives (SC-12 to SC-17).
#![cfg(feature = "test-backend")]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::process::Command;

use common::{Sandbox, ssh_pass_exe};

/// Names of the variables ssh-pass itself sets for the target (FR-11 to FR-14, FR-67).
const CONTRACT_NAMES: [&str; 5] = [
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    "SSH_PASS_ENTRY",
    "SSH_PASS_WRAPPER_PID",
    "SSH_PASS_WRAPPER_START",
];

/// Runs `ssh-pass --pass router h` with `configure` applied to the command, and returns
/// fake-ssh's recorded environment.
fn target_env(sandbox: &Sandbox, configure: impl FnOnce(&mut Command)) -> Vec<String> {
    let mut cmd = sandbox.ssh_pass(&["--pass", "router", "h"]);
    configure(&mut cmd);
    let output = sandbox.run(&mut cmd);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    sandbox.record_list("env")
}

fn value_of(env: &[String], name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    env.iter()
        .find_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
}

#[test]
fn sc12_askpass_is_the_canonical_path_when_started_through_a_relative_link() {
    let sandbox = Sandbox::new();
    let work = tempfile::tempdir().unwrap();
    fs::create_dir(work.path().join("bin")).unwrap();
    symlink(ssh_pass_exe(), work.path().join("bin/sp")).unwrap();
    // The shell resolves the relative path, as an operator's shell would.
    let mut cmd = sandbox.command("/bin/sh");
    cmd.args(["-c", "exec ./bin/sp --pass router h"])
        .current_dir(work.path());

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    let env = sandbox.record_list("env");
    let canonical = fs::canonicalize(ssh_pass_exe()).unwrap();
    assert_eq!(
        value_of(&env, "SSH_ASKPASS").as_deref(),
        canonical.to_str(),
        "must be the resolved path, not the link"
    );
}

#[test]
fn sc13_control_variables_describe_the_wrapper_process() {
    let sandbox = Sandbox::new();

    let env = target_env(&sandbox, |cmd| {
        cmd.env("SSH_ASKPASS_REQUIRE", "never");
    });

    let pid = String::from_utf8(sandbox.record("pid")).unwrap();
    let start = String::from_utf8(sandbox.record("start")).unwrap();
    assert_eq!(
        value_of(&env, "SSH_ASKPASS_REQUIRE").as_deref(),
        Some("force")
    );
    assert_eq!(value_of(&env, "SSH_PASS_ENTRY").as_deref(), Some("router"));
    assert_eq!(value_of(&env, "SSH_PASS_WRAPPER_PID"), Some(pid));
    assert_eq!(value_of(&env, "SSH_PASS_WRAPPER_START"), Some(start));
}

#[test]
fn sc14_inherited_askpass_becomes_the_original_askpass() {
    let sandbox = Sandbox::new();

    let env = target_env(&sandbox, |cmd| {
        cmd.env("SSH_ASKPASS", "/usr/local/bin/my-askpass");
    });

    assert_eq!(
        value_of(&env, "SSH_PASS_ORIG_ASKPASS").as_deref(),
        Some("/usr/local/bin/my-askpass")
    );
    assert_ne!(
        value_of(&env, "SSH_ASKPASS").as_deref(),
        Some("/usr/local/bin/my-askpass")
    );
}

fn assert_stale_original_removed(configure_askpass: impl FnOnce(&mut Command)) {
    let sandbox = Sandbox::new();

    let env = target_env(&sandbox, |cmd| {
        cmd.env("SSH_PASS_ORIG_ASKPASS", "/stale/path");
        configure_askpass(cmd);
    });

    assert_eq!(value_of(&env, "SSH_PASS_ORIG_ASKPASS"), None);
}

#[test]
fn sc15_stale_original_askpass_is_removed_when_askpass_is_unset() {
    assert_stale_original_removed(|_| {});
}

#[test]
fn sc15_stale_original_askpass_is_removed_when_askpass_is_empty() {
    assert_stale_original_removed(|cmd| {
        cmd.env("SSH_ASKPASS", "");
    });
}

#[test]
fn sc16_askpass_that_is_ssh_pass_keeps_the_inherited_original() {
    let sandbox = Sandbox::new();
    let link = sandbox.bin_dir().join("askpass-link");
    symlink(ssh_pass_exe(), &link).unwrap();

    let env = target_env(&sandbox, |cmd| {
        cmd.env("SSH_ASKPASS", &link)
            .env("SSH_PASS_ORIG_ASKPASS", "/usr/local/bin/my-askpass");
    });

    assert_eq!(
        value_of(&env, "SSH_PASS_ORIG_ASKPASS").as_deref(),
        Some("/usr/local/bin/my-askpass")
    );
}

#[test]
fn sc17_other_variables_pass_unchanged_and_no_other_name_appears() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.ssh_pass(&["--pass", "router", "h"]);
    cmd.env("FOO", "bar")
        .env("LANG", "sv_SE.UTF-8")
        .env("DISPLAY", ":0");
    let operator_names: BTreeSet<String> = cmd
        .get_envs()
        .filter(|(name, _)| *name != common::op_guard::CLEARED_MARKER)
        .map(|(name, _)| name.to_string_lossy().into_owned())
        .collect();

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    let env = sandbox.record_list("env");
    assert_eq!(value_of(&env, "FOO").as_deref(), Some("bar"));
    assert_eq!(value_of(&env, "LANG").as_deref(), Some("sv_SE.UTF-8"));
    assert_eq!(value_of(&env, "DISPLAY").as_deref(), Some(":0"));
    // macOS adds this variable to every process it starts; it does not come from ssh-pass.
    const ADDED_BY_MACOS: &str = "__CF_USER_TEXT_ENCODING";
    let target_names: BTreeSet<String> = env
        .iter()
        .map(|line| line.split('=').next().unwrap().to_owned())
        .filter(|name| name != ADDED_BY_MACOS)
        .collect();
    let added: BTreeSet<String> = target_names.difference(&operator_names).cloned().collect();
    let expected: BTreeSet<String> = CONTRACT_NAMES.iter().map(|n| (*n).to_owned()).collect();
    assert_eq!(added, expected);
    assert!(
        operator_names.is_subset(&target_names),
        "a variable was dropped"
    );
}

/// Names the target gets that the operator's command did not set (minus the macOS addition).
fn added_names(cmd: &Command, env: &[String]) -> BTreeSet<String> {
    let operator: BTreeSet<String> = cmd
        .get_envs()
        .map(|(name, _)| name.to_string_lossy().into_owned())
        .collect();
    env.iter()
        .map(|line| line.split('=').next().unwrap().to_owned())
        .filter(|name| name != "__CF_USER_TEXT_ENCODING")
        .filter(|name| !operator.contains(name))
        .collect()
}

fn names(list: &[&str]) -> BTreeSet<String> {
    list.iter().map(|n| (*n).to_owned()).collect()
}

// SC-17 updated: generic mode adds SSH_PASS_BINDING, `-v` adds SSH_PASS_VERBOSE (FR-142, FR-159).
#[test]
fn sc17_generic_mode_adds_only_the_binding_variable_to_the_contract() {
    let sandbox = Sandbox::new();
    sandbox.catch_all_config("router");
    let mut cmd = sandbox.ssh_pass(&["--pass", "router", "--", "scp", "f", "h:/"]);
    cmd.env("FOO", "bar");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    let env = sandbox.record_list_in("scp", "env");
    let mut expected = names(&CONTRACT_NAMES);
    expected.insert("SSH_PASS_BINDING".to_owned());
    assert_eq!(added_names(&cmd, &env), expected);
    assert_eq!(value_of(&env, "FOO").as_deref(), Some("bar"));
}

#[test]
fn sc17_v_adds_the_verbose_variable_and_nothing_else() {
    let sandbox = Sandbox::new();

    let mut cmd = sandbox.ssh_pass(&["-v", "--pass", "router", "h"]);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    let mut expected = names(&CONTRACT_NAMES);
    expected.insert("SSH_PASS_VERBOSE".to_owned());
    assert_eq!(added_names(&cmd, &sandbox.record_list("env")), expected);
}
