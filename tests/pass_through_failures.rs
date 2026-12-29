//! Pre-flight failures never pass through (SC-163; FR-195, FR-205, BR-40 e, E-09, E-71): every
//! failing step ends with its own status, and no connecting ssh starts.
#![cfg(feature = "test-backend")]

mod common;
mod pass_through_support;

use std::process::Command;

use common::{CANARY, Sandbox, stderr_of, stdout_of};
use pass_through_support::connecting_ssh_started;

const G_USAGE: &str = "cannot resolve the destination with ssh -G: usage: ssh";

/// Compared whole: every line of ssh-pass holds "ssh", so a part of it would prove nothing.
const NO_SSH: &str = "ssh-pass: ssh: not found in PATH (OpenSSH 8.4 or newer is required)\n";

type Setup = fn(&Sandbox, &mut Command);

/// One row of SC-163: the options before `--ssh`, the setup, the ssh arguments, and the
/// expected status and stderr text.
struct Row {
    options: &'static [&'static str],
    setup: Setup,
    ssh_args: &'static [&'static str],
    code: i32,
    text: &'static str,
}

/// A row with its expected `(status, stderr text)`.
const fn row(
    options: &'static [&'static str],
    setup: Setup,
    ssh_args: &'static [&'static str],
    expected: (i32, &'static str),
) -> Row {
    Row {
        options,
        setup,
        ssh_args,
        code: expected.0,
        text: expected.1,
    }
}

fn toml_error(sandbox: &Sandbox, _: &mut Command) {
    sandbox.write_config("this is = = not toml\n");
}

fn g_usage_error(sandbox: &Sandbox, cmd: &mut Command) {
    sandbox.catch_all_config("router");
    cmd.env("FAKE_SSH_G_EXIT", "255")
        .env("FAKE_SSH_G_STDERR", "usage: ssh\n");
}

fn g_sleeps(sandbox: &Sandbox, cmd: &mut Command) {
    sandbox.catch_all_config("router");
    cmd.env("FAKE_SSH_G_SLEEP_MS", "30000");
    Sandbox::use_standard_limits(cmd);
}

fn old_openssh(_: &Sandbox, cmd: &mut Command) {
    cmd.env("FAKE_SSH_VERSION", "OpenSSH_8.3p1");
}

fn no_ssh_on_path(sandbox: &Sandbox, cmd: &mut Command) {
    cmd.env("PATH", sandbox.home_dir());
}

fn missing_rule_entry(sandbox: &Sandbox, _: &mut Command) {
    sandbox.write_config("[[host]]\nmatch = \"admin@h\"\nentry = \"nosuch\"\n");
}

fn missing_default_entry(sandbox: &Sandbox, _: &mut Command) {
    sandbox.write_config("default = \"nosuch\"\n");
}

fn rows() -> Vec<Row> {
    const DRY: &[&str] = &["--dry-run"];
    const H: &[&str] = &["admin@h"];
    vec![
        row(&[], toml_error, &[], (10, "")),
        row(&[], toml_error, H, (10, "")),
        row(DRY, toml_error, H, (10, "")),
        row(&[], g_usage_error, &["-G"], (11, G_USAGE)),
        row(DRY, g_usage_error, &["-G"], (11, G_USAGE)),
        row(&[], g_sleeps, H, (11, "timed out")),
        row(&[], old_openssh, H, (6, "8.4")),
        row(&[], no_ssh_on_path, H, (6, NO_SSH)),
        row(&[], missing_rule_entry, H, (3, "nosuch")),
        row(DRY, missing_rule_entry, H, (3, "nosuch")),
        row(&[], missing_default_entry, H, (3, "nosuch")),
        row(DRY, missing_default_entry, H, (3, "nosuch")),
    ]
}

#[test]
fn sc163_a_failed_step_ends_with_its_status_and_never_passes_through() {
    for (n, row) in rows().iter().enumerate() {
        let sandbox = Sandbox::new();
        let mut line: Vec<&str> = row.options.to_vec();
        line.push("--ssh");
        line.extend(row.ssh_args);
        let mut cmd = sandbox.ssh_pass(&line);
        (row.setup)(&sandbox, &mut cmd);

        let output = sandbox.run(&mut cmd);

        let stderr = stderr_of(&output);
        let shown = format!("row {}: {stderr}", n + 1);
        assert_eq!(output.status.code(), Some(row.code), "{shown}");
        if row.text == NO_SSH {
            assert_eq!(stderr, NO_SSH, "{shown}");
        } else {
            assert!(stderr.contains(row.text), "{shown}");
        }
        if row.code == 10 {
            let prefix = format!("ssh-pass: {}", sandbox.config_path().display());
            assert!(stderr.starts_with(&prefix), "{shown}");
            assert!(!stderr.contains(CANARY), "{shown}");
        }
        assert!(!connecting_ssh_started(&sandbox), "{shown}");
        let stdout = stdout_of(&output);
        assert!(
            !stdout.lines().any(|l| l.starts_with("command:")),
            "{shown}"
        );
    }
}
