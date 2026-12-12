//! Generic mode and plain `--pass`: refusals and the binding data the target receives
//! (SC-132, SC-133, SC-152 rows 1 and 2, FR-141 to FR-143, FR-168, E-58).
#![cfg(feature = "test-backend")]

mod common;

use std::process::Output;

use common::Sandbox;

const SC133_CONFIG: &str =
    "default = \"fallback\"\n[[host]]\nmatch = \"*@h\"\nentry = \"router\"\n";

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn scp_args(destination: &'static str) -> [&'static str; 6] {
    ["--pass", "router", "--", "scp", "f", destination]
}

fn target_started(sandbox: &Sandbox) -> bool {
    sandbox.records_dir().join("argv").exists() || sandbox.records_dir().join("scp/argv").exists()
}

fn value_of(env: &[String], name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    env.iter()
        .find_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
}

fn assert_refused(sandbox: &Sandbox, output: &Output, wanted: &str) {
    let stderr = stderr_of(output);
    assert_eq!(output.status.code(), Some(9), "{stderr}");
    assert!(stderr.contains(wanted), "{wanted:?} missing in {stderr}");
    assert!(!target_started(sandbox));
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

fn refusal_with_path(sandbox: &Sandbox) -> String {
    format!(
        "ssh-pass: entry 'router' is bound to no host in {}",
        sandbox.config_path().display()
    )
}

// SC-132, row 1
#[test]
fn sc132_a_config_without_a_rule_for_the_entry_is_refused() {
    let sandbox = Sandbox::new();
    sandbox.write_config("[[host]]\nmatch = \"admin@h\"\nentry = \"other\"\n");

    let output = sandbox.run(&mut sandbox.ssh_pass(&scp_args("admin@h:/tmp/")));

    assert_refused(&sandbox, &output, &refusal_with_path(&sandbox));
}

// SC-132, row 2
#[test]
fn sc132_a_missing_config_file_is_refused_with_the_path() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&mut sandbox.ssh_pass(&scp_args("admin@h:/tmp/")));

    assert_refused(&sandbox, &output, &refusal_with_path(&sandbox));
}

// E-58, no-location form
#[test]
fn e58_without_a_config_location_the_message_says_so() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.ssh_pass(&scp_args("admin@h:/tmp/"));
    cmd.env_remove("XDG_CONFIG_HOME").env_remove("HOME");

    let output = sandbox.run(&mut cmd);

    assert_refused(
        &sandbox,
        &output,
        "ssh-pass: entry 'router' is bound to no host: no config file location",
    );
}

// SC-152 row 1
#[test]
fn sc152_an_entry_no_rule_names_never_starts_the_runner() {
    let sandbox = Sandbox::new();
    sandbox.write_config("[[host]]\nmatch = \"admin@good.example\"\nentry = \"router\"\n");
    let args = ["--pass", "other", "--", "ssh-runner", "admin@good.example"];

    let output = sandbox.run(&mut sandbox.ssh_pass(&args));

    assert_eq!(output.status.code(), Some(9), "{}", stderr_of(&output));
    assert!(!target_started(&sandbox));
}

// SC-152 row 2: `default` is not a rule
#[test]
fn sc152_the_default_entry_does_not_bind_a_generic_mode_entry() {
    let sandbox = Sandbox::new();
    sandbox.write_config("default = \"router\"\n");
    let args = ["--pass", "router", "--", "ssh-runner", "admin@good.example"];

    let output = sandbox.run(&mut sandbox.ssh_pass(&args));

    assert_eq!(output.status.code(), Some(9), "{}", stderr_of(&output));
    assert!(!target_started(&sandbox));
}

#[test]
fn a_broken_config_in_generic_mode_is_exit_10() {
    let sandbox = Sandbox::new();
    sandbox.write_config("this is not toml [");

    let output = sandbox.run(&mut sandbox.ssh_pass(&scp_args("h:/tmp/")));

    assert_eq!(output.status.code(), Some(10), "{}", stderr_of(&output));
    assert!(!target_started(&sandbox));
}

/// Runs `args` with the SC-133 config, the entry `fallback` in the store and a stale
/// `SSH_PASS_BINDING` in the operator environment.
fn run_with_stale_binding(sandbox: &Sandbox, args: &[&str]) {
    sandbox.write_config(SC133_CONFIG);
    sandbox
        .fake_store()
        .configure()
        .entry("fallback", "pw")
        .save();
    let mut cmd = sandbox.ssh_pass(args);
    cmd.env("SSH_PASS_BINDING", "stale");
    let output = sandbox.run(&mut cmd);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
}

// SC-133 row 1
#[test]
fn sc133_generic_mode_hands_over_every_rule() {
    let sandbox = Sandbox::new();

    run_with_stale_binding(&sandbox, &scp_args("h:/tmp/"));

    let env = sandbox.record_list_in("scp", "env");
    assert_eq!(
        value_of(&env, "SSH_PASS_BINDING").as_deref(),
        Some("1\nrouter\t*@h")
    );
}

#[test]
fn generic_mode_hands_over_all_rules_in_file_order_not_only_the_ones_naming_the_entry() {
    let sandbox = Sandbox::new();
    sandbox.write_config(
        "[[host]]\nmatch = \"x@y\"\nentry = \"other\"\n[[host]]\nmatch = \"*@h\"\nentry = \"router\"\n",
    );

    let output = sandbox.run(&mut sandbox.ssh_pass(&scp_args("h:/tmp/")));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let env = sandbox.record_list_in("scp", "env");
    assert_eq!(
        value_of(&env, "SSH_PASS_BINDING").as_deref(),
        Some("1\nother\tx@y\nrouter\t*@h")
    );
}

// SC-133 row 2
#[test]
fn sc133_mapping_with_a_matched_rule_hands_over_the_rule() {
    let sandbox = Sandbox::new();

    run_with_stale_binding(&sandbox, &["admin@h"]);

    let env = sandbox.record_list("env");
    assert_eq!(
        value_of(&env, "SSH_PASS_BINDING").as_deref(),
        Some("1\nrouter\t*@h")
    );
}

// FR-168: the rules up to and including the matched one
#[test]
fn fr168_mapping_hands_over_the_rules_up_to_the_matched_one_only() {
    let sandbox = Sandbox::new();
    sandbox.write_config(
        "[[host]]\nmatch = \"x@y\"\nentry = \"other\"\n[[host]]\nmatch = \"*@h\"\nentry = \"router\"\n\
         [[host]]\nmatch = \"z\"\nentry = \"lan\"\n",
    );

    let output = sandbox.run(&mut sandbox.ssh_pass(&["admin@h"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let env = sandbox.record_list("env");
    assert_eq!(
        value_of(&env, "SSH_PASS_BINDING").as_deref(),
        Some("1\nother\tx@y\nrouter\t*@h")
    );
}

// SC-133 row 3
#[test]
fn sc133_the_default_entry_removes_the_inherited_binding() {
    let sandbox = Sandbox::new();

    run_with_stale_binding(&sandbox, &["admin@other"]);

    let env = sandbox.record_list("env");
    assert_eq!(value_of(&env, "SSH_PASS_BINDING"), None);
}

// SC-133 row 4
#[test]
fn sc133_plain_pass_mode_removes_the_inherited_binding() {
    let sandbox = Sandbox::new();

    run_with_stale_binding(&sandbox, &["--pass", "router", "h"]);

    let env = sandbox.record_list("env");
    assert_eq!(value_of(&env, "SSH_PASS_BINDING"), None);
}
