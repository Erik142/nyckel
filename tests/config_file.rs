//! The config file through the binary: location (SC-120), missing file (SC-115) and the checks
//! of BR-28 (SC-116). Every exit-10 row also shows that nothing started after the version check:
//! no `ssh -G`, no connecting ssh, no backend operation, and no canary in stderr.
#![cfg(feature = "test-backend")]

mod common;

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::Output;

use common::{CANARY, Sandbox, invocations, stderr_of};

const RULE: &str = "[[host]]\nmatch = \"admin@h\"\nentry = \"router\"\n";

/// Writes the config file with exactly `mode` (`Sandbox::write_config` always uses 0600).
fn write_with_mode(sandbox: &Sandbox, content: &[u8], mode: u32) {
    let path = sandbox.config_path();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, content).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
}

fn run_admin(sandbox: &Sandbox) -> Output {
    sandbox.run(&mut sandbox.ssh_pass(&["admin@h"]))
}

/// SC-116 "Then" for the exit-10 rows. Returns stderr for row-specific checks.
fn assert_rejected(sandbox: &Sandbox, output: &Output) -> String {
    let stderr = stderr_of(output);
    assert_eq!(output.status.code(), Some(10), "{stderr}");
    let prefix = format!("ssh-pass: {}", sandbox.config_path().display());
    assert!(stderr.starts_with(&prefix), "{stderr}");
    assert!(!stderr.contains(CANARY), "{stderr}");
    assert_eq!(invocations(sandbox), ["V"], "only the version check ran");
    assert_eq!(sandbox.fake_store().total_operations(), 0);
    stderr
}

/// SC-116 "Then" for the accepted rows: the connecting fake-ssh ran.
fn assert_connected(sandbox: &Sandbox, output: &Output) {
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(output));
    assert_eq!(invocations(sandbox), ["V", "G", "connect"]);
}

fn rejected_with(content: &[u8], mode: u32) -> (Sandbox, String) {
    let sandbox = Sandbox::new();
    write_with_mode(&sandbox, content, mode);
    let output = run_admin(&sandbox);
    let stderr = assert_rejected(&sandbox, &output);
    (sandbox, stderr)
}

// ---- SC-116: files that fail a check ----

#[test]
fn sc116_a_file_writable_by_group_or_others_is_rejected() {
    for mode in [0o620, 0o602] {
        let (sandbox, stderr) = rejected_with(RULE.as_bytes(), mode);

        let expected = format!(
            "ssh-pass: {}: writable by group or others\n",
            sandbox.config_path().display()
        );
        assert_eq!(stderr, expected, "{mode:o}");
    }
}

#[test]
fn sc116_a_directory_is_not_a_regular_file() {
    let sandbox = Sandbox::new();
    fs::create_dir_all(sandbox.config_path()).unwrap();

    let output = run_admin(&sandbox);

    let stderr = assert_rejected(&sandbox, &output);
    assert!(stderr.contains("not a regular file"), "{stderr}");
}

#[test]
fn sc116_a_fifo_without_a_writer_is_rejected_within_the_test_timeout() {
    let sandbox = Sandbox::new();
    let path = sandbox.config_path();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: c_path is a valid NUL-terminated string that outlives the call.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

    // `Sandbox::run` kills the process group after 30 s and fails the test; a blocked open
    // would show up that way.
    let output = run_admin(&sandbox);

    let stderr = assert_rejected(&sandbox, &output);
    assert!(stderr.contains("not a regular file"), "{stderr}");
}

#[test]
fn sc116_a_file_without_read_permission_is_rejected() {
    // SAFETY: geteuid cannot fail and takes no arguments.
    if unsafe { libc::geteuid() } == 0 {
        // Root reads any file, so this row cannot fail as written. Say so; do not pass quietly.
        eprintln!("SKIPPED: running as root, the mode-0000 row needs a non-root user");
        return;
    }

    let (_sandbox, stderr) = rejected_with(RULE.as_bytes(), 0o000);

    assert!(stderr.contains(": cannot read: "), "{stderr}");
}

#[test]
fn sc116_a_file_of_65537_bytes_is_too_large_and_65536_is_not() {
    let mut content = RULE.as_bytes().to_vec();
    content.resize(65537, b'#');
    let (_sandbox, stderr) = rejected_with(&content, 0o600);
    assert!(stderr.ends_with(": larger than 65536 bytes\n"), "{stderr}");

    let sandbox = Sandbox::new();
    content.truncate(65536);
    write_with_mode(&sandbox, &content, 0o600);
    assert_connected(&sandbox, &run_admin(&sandbox));
}

#[test]
fn sc116_a_byte_0xff_in_a_comment_is_not_valid_utf8_on_its_line() {
    let mut content = RULE.as_bytes().to_vec();
    content.extend_from_slice(b"# bad \xff byte\n");

    let (sandbox, stderr) = rejected_with(&content, 0o600);

    let expected = format!("{}:4: not valid UTF-8\n", sandbox.config_path().display());
    assert_eq!(stderr, format!("ssh-pass: {expected}"));
}

#[test]
fn sc116_a_toml_error_names_its_line() {
    let content = "[[host]]\nmatch = \"admin@h\"\nentry = \n";

    let (sandbox, stderr) = rejected_with(content.as_bytes(), 0o600);

    let expected = format!("{}:3: not valid TOML", sandbox.config_path().display());
    assert!(stderr.contains(&expected), "{stderr}");
}

#[test]
fn sc116_an_unknown_top_level_key_is_named_by_line_only() {
    let content = format!("{RULE}password = \"{CANARY}\"\n");

    let (sandbox, stderr) = rejected_with(content.as_bytes(), 0o600);

    assert!(stderr.contains(":4: unknown key"), "{stderr}");
    assert!(!stderr.contains("password"), "{stderr}");
    // The canary was planted in the config file on purpose; remove it so the sandbox guard
    // checks only what the run left behind (stderr, records, other files).
    fs::remove_file(sandbox.config_path()).unwrap();
}

#[test]
fn sc116_an_unknown_key_inside_a_host_table_is_named_by_line_only() {
    let content = format!("{RULE}comment = \"{CANARY}\"\n");

    let (sandbox, stderr) = rejected_with(content.as_bytes(), 0o600);

    assert!(stderr.contains(":4: unknown key"), "{stderr}");
    assert!(!stderr.contains("comment"), "{stderr}");
    // The canary was planted in the config file on purpose; remove it so the sandbox guard
    // checks only what the run left behind (stderr, records, other files).
    fs::remove_file(sandbox.config_path()).unwrap();
}

#[test]
fn sc116_schema_violations_name_their_reason_and_line() {
    let cases = [
        (
            "match = \"\"",
            "[[host]]\nmatch = \"\"\nentry = \"router\"\n",
            ":2: 'match' is empty",
        ),
        (
            "match with a TAB",
            "[[host]]\nmatch = \"admin@\\th\"\nentry = \"router\"\n",
            ":2: 'match' contains a control character",
        ),
        (
            "entry with a space",
            "[[host]]\nmatch = \"admin@h\"\nentry = \"bad name\"\n",
            ":3: 'entry' is not a valid entry name",
        ),
        (
            "default = 5",
            "default = 5\n",
            ":1: 'default' has the wrong type",
        ),
    ];
    for (label, content, expected) in cases {
        let (_sandbox, stderr) = rejected_with(content.as_bytes(), 0o600);

        assert!(stderr.contains(expected), "{label}: {stderr}");
    }
}

#[test]
fn sc116_1001_rules_in_a_file_under_64_kib_are_rejected_at_the_1001st_header() {
    let content: String = (1..=1001)
        .map(|n| format!("[[host]]\nmatch = \"x{n}\"\nentry = \"router\"\n"))
        .collect();
    assert!(content.len() < 65536);

    let (_sandbox, stderr) = rejected_with(content.as_bytes(), 0o600);

    assert!(
        stderr.ends_with(":3001: more than 1000 [[host]] rules\n"),
        "{stderr}"
    );
}

// ---- SC-116: files that pass ----

#[test]
fn sc116_a_read_only_file_is_accepted() {
    let sandbox = Sandbox::new();
    write_with_mode(&sandbox, RULE.as_bytes(), 0o400);

    assert_connected(&sandbox, &run_admin(&sandbox));
}

#[test]
fn sc116_a_symbolic_link_to_a_0600_file_is_accepted() {
    let sandbox = Sandbox::new();
    let target = sandbox.home_dir().join("real-config.toml");
    fs::write(&target, RULE).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    fs::create_dir_all(sandbox.config_path().parent().unwrap()).unwrap();
    symlink(&target, sandbox.config_path()).unwrap();

    assert_connected(&sandbox, &run_admin(&sandbox));
}

#[test]
fn sc116_an_empty_file_has_no_rules_so_ssh_passes_through_without_ssh_g() {
    let sandbox = Sandbox::new();
    write_with_mode(&sandbox, b"", 0o600);

    let output = run_admin(&sandbox);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(stderr_of(&output), "");
    assert_eq!(invocations(&sandbox), ["V", "connect"]);
    assert_eq!(sandbox.record_list("argv"), ["admin@h"]);
    assert!(!entry_recorded(&sandbox));
}

// ---- SC-115 ----

#[test]
fn sc115_a_missing_file_is_no_config_and_pass_still_works() {
    let sandbox = Sandbox::new();
    let missing = sandbox.run(&mut sandbox.ssh_pass(&["admin@h"]));
    assert_eq!(missing.status.code(), Some(0), "{}", stderr_of(&missing));
    assert_eq!(stderr_of(&missing), "");
    assert_eq!(invocations(&sandbox), ["V", "connect"]);
    assert_eq!(sandbox.record_list("argv"), ["admin@h"]);
    assert!(!entry_recorded(&sandbox));

    let explicit = sandbox.run(&mut sandbox.ssh_pass(&["--pass", "router", "admin@h"]));

    assert_eq!(explicit.status.code(), Some(0), "{}", stderr_of(&explicit));
    assert!(
        sandbox
            .record_list("env")
            .contains(&"SSH_PASS_ENTRY=router".to_owned())
    );
}

#[test]
fn sc115_a_symbolic_link_to_a_missing_file_is_no_config() {
    let sandbox = Sandbox::new();
    fs::create_dir_all(sandbox.config_path().parent().unwrap()).unwrap();
    symlink(sandbox.home_dir().join("gone.toml"), sandbox.config_path()).unwrap();

    let output = run_admin(&sandbox);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(stderr_of(&output), "");
    assert_eq!(invocations(&sandbox), ["V", "connect"]);
    assert_eq!(sandbox.record_list("argv"), ["admin@h"]);
    assert!(
        !sandbox
            .record_list("env")
            .iter()
            .any(|var| var.starts_with("SSH_PASS_ENTRY=")),
        "SSH_PASS_ENTRY must be absent from the connecting environment"
    );
}

// ---- SC-120 ----

fn entry_recorded(sandbox: &Sandbox) -> bool {
    sandbox
        .record_list("env")
        .contains(&"SSH_PASS_ENTRY=router".to_owned())
}

#[test]
fn sc120_xdg_config_home_is_used_when_absolute() {
    let sandbox = Sandbox::new();
    sandbox.write_config(RULE);

    let output = run_admin(&sandbox);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert!(entry_recorded(&sandbox));
}

#[test]
fn sc120_home_is_used_when_xdg_is_unset_or_relative() {
    for xdg in [None, Some("relative/xdg")] {
        let sandbox = Sandbox::new();
        let path = sandbox.home_dir().join(".config/ssh-pass/config.toml");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, RULE).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut cmd = sandbox.ssh_pass(&["admin@h"]);
        match xdg {
            Some(value) => cmd.env("XDG_CONFIG_HOME", value),
            None => cmd.env_remove("XDG_CONFIG_HOME"),
        };

        let output = sandbox.run(&mut cmd);

        assert_eq!(
            output.status.code(),
            Some(0),
            "{xdg:?}: {}",
            stderr_of(&output)
        );
        assert!(entry_recorded(&sandbox), "{xdg:?}");
    }
}

#[test]
fn sc120_without_any_variable_there_is_no_location_so_ssh_passes_through() {
    let sandbox = Sandbox::new();
    sandbox.write_config(RULE);
    let mut cmd = sandbox.ssh_pass(&["admin@h"]);
    cmd.env_remove("XDG_CONFIG_HOME").env_remove("HOME");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(stderr_of(&output), "");
    assert_eq!(invocations(&sandbox), ["V", "connect"]);
    assert!(!entry_recorded(&sandbox));
}
