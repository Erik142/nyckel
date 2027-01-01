//! The config file through the binary: location (SC-120), missing file (SC-115), the checks of
//! BR-28 (SC-116), the removed key `default` (SC-325 to SC-327), the values of `unmatched` (SC-328)
//! and the fallback to the old file (BR-52). Every exit-10 row also shows that nothing started after the version check: no `ssh -G`, no connecting ssh, no
//! backend operation, and no canary in stderr.
#![cfg(feature = "test-backend")]

mod common;

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Output;

use common::pty::{Pty, WAIT};
use common::tmux::Tmux;
use common::{CANARY, OLD_NAME, Sandbox, invocations, stderr_of, stdout_of};

const RULE: &str = "[[host]]\nmatch = \"admin@h\"\nentry = \"router\"\n";

/// Writes the config file with exactly `mode` (`Sandbox::write_config` always uses 0600).
fn write_with_mode(sandbox: &Sandbox, content: &[u8], mode: u32) {
    write_at(&sandbox.config_path(), content, mode);
}

fn write_at(path: &Path, content: &[u8], mode: u32) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// The config file of the old name, next to the directory of the new one.
fn old_config_path(sandbox: &Sandbox) -> PathBuf {
    let new_dir = sandbox.config_path().parent().unwrap().to_owned();
    new_dir.with_file_name(OLD_NAME).join("config.toml")
}

fn run_admin(sandbox: &Sandbox) -> Output {
    sandbox.run(&mut sandbox.nyckel(&["admin@h"]))
}

/// SC-116 "Then" for the exit-10 rows. Returns stderr for row-specific checks.
fn assert_rejected(sandbox: &Sandbox, output: &Output) -> String {
    assert_rejected_at(&sandbox.config_path(), sandbox, output)
}

fn assert_rejected_at(path: &Path, sandbox: &Sandbox, output: &Output) -> String {
    let stderr = stderr_of(output);
    assert_eq!(output.status.code(), Some(10), "{stderr}");
    let prefix = format!("nyckel: {}:", path.display());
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
            "nyckel: {}: writable by group or others\n",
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
    // Root reads any file, so this row would prove nothing: fail instead of passing quietly.
    // SAFETY: geteuid cannot fail and takes no arguments.
    assert_ne!(unsafe { libc::geteuid() }, 0, "needs a non-root user");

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
    assert_eq!(stderr, format!("nyckel: {expected}"));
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
        ("host = 5", "host = 5\n", ":1: 'host' has the wrong type"),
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

// ---- The removed key `default` ----

/// Every value of `default` is refused in the same way: the entry of a rule, another type, an
/// invalid reference.
const DEFAULT_LINES: [&str; 3] = [
    "default = \"router\"",
    "default = 5",
    "default = \"op://bad\"",
];

/// `line` above a rule for `admin@h`, so that only `line` can stop the run.
fn above_a_rule(line: &str) -> String {
    format!("{line}\n{RULE}")
}

/// BR-67 for line 1 of the file at `path`: all of stderr, so it quotes no value.
fn default_was_removed(path: &Path) -> String {
    format!(
        "nyckel: {}:1: 'default' was removed: use a last [[host]] rule with match = \"*\", or \
         unmatched = \"pick\"\n",
        path.display()
    )
}

// SC-325
#[test]
fn a_default_key_is_refused_with_a_way_out() {
    let commands: [&[&str]; 3] = [
        &["admin@h"],
        &["explain", "admin@h"],
        &["--pass", "router", "--", "ssh-runner", "admin@h"],
    ];
    for line in DEFAULT_LINES {
        for args in commands {
            let sandbox = Sandbox::new();
            sandbox.write_config(&above_a_rule(line));

            let output = sandbox.run(&mut sandbox.nyckel(args));

            let stderr = assert_rejected(&sandbox, &output);
            let expected = default_was_removed(&sandbox.config_path());
            assert_eq!(stderr, expected, "{line}: {args:?}");
            assert_eq!(stdout_of(&output), "", "{line}: {args:?}");
        }

        // FR-132: `--pass` for one `ssh` run does not read the file.
        let sandbox = Sandbox::new();
        sandbox.write_config(&above_a_rule(line));
        let output = sandbox.run(&mut sandbox.nyckel(&["--pass", "router", "admin@h"]));
        assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
        assert_eq!(invocations(&sandbox), ["V", "connect"], "{line}");
        assert!(entry_recorded(&sandbox), "{line}");
    }
    for line in DEFAULT_LINES {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        sandbox.write_config(&above_a_rule(line));
        let target = tmux.password_prompt("target");

        let output = sandbox.run(&mut tmux.fill(&target, &[]));

        let expected = default_was_removed(&sandbox.config_path());
        assert_eq!(stderr_of(&output), expected, "fill: {line}");
        assert_eq!(output.status.code(), Some(10), "fill: {line}");
        assert_eq!(sandbox.fake_store().total_operations(), 0, "fill: {line}");
        tmux.assert_nothing_typed(&[&target]);
    }
}

// SC-326
#[test]
fn a_default_in_the_old_config_file_is_refused() {
    let sandbox = Sandbox::new();
    let old = old_config_path(&sandbox);
    write_at(&old, above_a_rule(DEFAULT_LINES[0]).as_bytes(), 0o600);

    let stderr = assert_rejected_at(&old, &sandbox, &run_admin(&sandbox));

    assert_eq!(stderr, default_was_removed(&old));
}

// SC-327
#[test]
fn a_last_catch_all_rule_replaces_the_default() {
    for (destination, entry, unused, secret) in [
        ("admin@h", "router", "other", CANARY),
        ("admin@other", "other", "router", "pw-of-other"),
    ] {
        let sandbox = Sandbox::new();
        sandbox.write_config(
            "[[host]]\nmatch = \"admin@other\"\nentry = \"other\"\n\
             [[host]]\nmatch = \"*\"\nentry = \"router\"\n",
        );
        let store = sandbox.fake_store();
        store.configure().entry("other", "pw-of-other").save();
        let mut cmd = sandbox.nyckel(&[destination]);
        cmd.env("FAKE_SSH_PROMPT", format!("{destination}'s password: "));

        let output = sandbox.run(&mut cmd);

        assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
        assert_eq!(stderr_of(&output), "", "{destination}");
        assert_eq!(sandbox.record("answer"), secret.as_bytes(), "{destination}");
        assert_eq!(store.count("read", entry), 1, "{destination}");
        assert_eq!(store.count("read", unused), 0, "{destination}");
        // The second `ssh -G` is the host check at the prompt.
        let resolutions = invocations(&sandbox).iter().filter(|i| *i == "G").count();
        assert_eq!(resolutions, 2, "{destination}");
    }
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
fn sc116_an_empty_file_has_no_rules_so_the_run_passes_through_without_ssh_g() {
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
    let missing = sandbox.run(&mut sandbox.nyckel(&["admin@h"]));
    assert_eq!(missing.status.code(), Some(0), "{}", stderr_of(&missing));
    assert_eq!(stderr_of(&missing), "");
    assert_eq!(invocations(&sandbox), ["V", "connect"]);
    assert_eq!(sandbox.record_list("argv"), ["admin@h"]);
    assert!(!entry_recorded(&sandbox));

    let explicit = sandbox.run(&mut sandbox.nyckel(&["--pass", "router", "admin@h"]));

    assert_eq!(explicit.status.code(), Some(0), "{}", stderr_of(&explicit));
    assert!(
        sandbox
            .record_list("env")
            .contains(&"NYCKEL_ENTRY=router".to_owned())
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
            .any(|var| var.starts_with("NYCKEL_ENTRY=")),
        "NYCKEL_ENTRY must be absent from the connecting environment"
    );
}

#[test]
fn sc115_a_directory_that_is_a_link_to_nowhere_is_no_config() {
    let sandbox = Sandbox::new();
    let config_path = sandbox.config_path();
    let dir = config_path.parent().unwrap();
    fs::create_dir_all(dir.parent().unwrap()).unwrap();
    symlink(sandbox.home_dir().join("gone"), dir).unwrap();

    let output = run_admin(&sandbox);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(stderr_of(&output), "");
    assert_eq!(invocations(&sandbox), ["V", "connect"]);
}

// ---- SC-120 ----

fn entry_recorded(sandbox: &Sandbox) -> bool {
    sandbox
        .record_list("env")
        .contains(&"NYCKEL_ENTRY=router".to_owned())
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
        let path = sandbox.home_dir().join(".config/nyckel/config.toml");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, RULE).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut cmd = sandbox.nyckel(&["admin@h"]);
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
fn sc120_without_any_variable_there_is_no_location_so_the_run_passes_through() {
    let sandbox = Sandbox::new();
    sandbox.write_config(RULE);
    let mut cmd = sandbox.nyckel(&["admin@h"]);
    cmd.env_remove("XDG_CONFIG_HOME").env_remove("HOME");

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(stderr_of(&output), "");
    assert_eq!(invocations(&sandbox), ["V", "connect"]);
    assert!(!entry_recorded(&sandbox));
}

// ---- BR-52: the config file of the old name ----

/// The `nyckel` directory of an SC-242 row.
enum NewDir {
    Missing,
    Empty,
    LinkToEmpty,
}

// SC-242
#[test]
fn the_old_config_file_is_read_when_the_new_one_is_missing() {
    for (label, use_home, new_dir) in [
        ("XDG_CONFIG_HOME", false, NewDir::Missing),
        ("HOME", true, NewDir::Missing),
        ("nyckel directory without config.toml", false, NewDir::Empty),
        ("link to such a directory", false, NewDir::LinkToEmpty),
    ] {
        let sandbox = Sandbox::new();
        let old = if use_home {
            let base = sandbox.home_dir().join(".config");
            base.join(OLD_NAME).join("config.toml")
        } else {
            old_config_path(&sandbox)
        };
        write_at(&old, RULE.as_bytes(), 0o600);
        let config_path = sandbox.config_path();
        let dir = config_path.parent().unwrap();
        match new_dir {
            NewDir::Missing => (),
            NewDir::Empty => fs::create_dir(dir).unwrap(),
            NewDir::LinkToEmpty => {
                let target = sandbox.home_dir().join("dotfiles");
                fs::create_dir(&target).unwrap();
                symlink(target, dir).unwrap();
            }
        }
        let mut cmd = sandbox.nyckel(&["explain", "admin@h"]);
        if use_home {
            cmd.env_remove("XDG_CONFIG_HOME");
        }

        let output = sandbox.run(&mut cmd);

        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(0), "{label}: {stderr}");
        let rule = format!("rule: {}:1 admin@h", old.display());
        let stdout = stdout_of(&output);
        assert!(stdout.lines().any(|line| line == rule), "{label}: {stdout}");
    }
}

// SC-243
#[test]
fn the_new_config_file_wins_and_the_old_one_is_not_read() {
    let sandbox = Sandbox::new();
    write_with_mode(&sandbox, RULE.as_bytes(), 0o600);
    write_at(&old_config_path(&sandbox), b"unknown = 1\n", 0o600);

    let output = sandbox.run(&mut sandbox.nyckel(&["explain", "admin@h"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let rule = format!("rule: {}:1 admin@h", sandbox.config_path().display());
    let stdout = stdout_of(&output);
    assert!(stdout.lines().any(|line| line == rule), "{stdout}");
}

// SC-244
#[test]
fn an_invalid_new_config_file_does_not_fall_back() {
    for (label, content, mode, reason) in [
        ("group-writable", RULE, 0o620, "writable by group or others"),
        ("unknown key", "unknown = 1\n", 0o600, "unknown key"),
    ] {
        let sandbox = Sandbox::new();
        write_with_mode(&sandbox, content.as_bytes(), mode);
        write_at(&old_config_path(&sandbox), RULE.as_bytes(), 0o600);

        let stderr = assert_rejected(&sandbox, &run_admin(&sandbox));

        assert!(stderr.contains(reason), "{label}: {stderr}");
    }
}

// SC-245
#[test]
fn an_invalid_old_config_file_is_an_error() {
    let sandbox = Sandbox::new();
    let old = old_config_path(&sandbox);
    write_at(&old, RULE.as_bytes(), 0o620);

    let stderr = assert_rejected_at(&old, &sandbox, &run_admin(&sandbox));

    assert!(stderr.contains("writable by group or others"), "{stderr}");
}

// SC-246
#[test]
fn without_any_config_file_messages_name_the_new_path() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&mut sandbox.nyckel(&["-v", "myhost"]));

    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let line = format!("config: {}: not found", sandbox.config_path().display());
    assert!(stderr.lines().any(|l| l.ends_with(&line)), "{stderr}");
    assert_eq!(invocations(&sandbox), ["V", "connect"]);
}

// SC-274. The link rows without an old file are SC-115.
#[test]
fn a_new_config_path_that_is_not_plainly_missing_does_not_fall_back() {
    // Root searches any directory, so that row would prove nothing.
    // SAFETY: geteuid cannot fail and takes no arguments.
    assert_ne!(unsafe { libc::geteuid() }, 0, "needs a non-root user");
    for row in [
        "link to a missing file",
        "directory link to nowhere",
        "unsearchable",
        "regular file",
    ] {
        let sandbox = Sandbox::new();
        write_at(&old_config_path(&sandbox), RULE.as_bytes(), 0o600);
        let path = sandbox.config_path();
        let dir = path.parent().unwrap();
        match row {
            "link to a missing file" => {
                fs::create_dir(dir).unwrap();
                symlink(sandbox.home_dir().join("gone.toml"), &path).unwrap();
            }
            "directory link to nowhere" => {
                symlink(sandbox.home_dir().join("gone"), dir).unwrap();
            }
            "unsearchable" => {
                fs::create_dir(dir).unwrap();
                fs::set_permissions(dir, fs::Permissions::from_mode(0o600)).unwrap();
            }
            _ => fs::write(dir, "").unwrap(),
        }

        let output = run_admin(&sandbox);

        if row == "unsearchable" {
            // The sandbox is searched for canaries and removed at the end.
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let stderr = assert_rejected(&sandbox, &output);
        assert!(stderr.contains(": cannot read: "), "{row}: {stderr}");
    }
}

// BR-52: every message names the file that was read. SC-242 covers the report.
#[test]
fn debug_lines_and_errors_name_the_old_config_file_when_it_was_read() {
    let sandbox = Sandbox::new();
    let old = old_config_path(&sandbox);
    let other = "[[host]]\nmatch = \"admin@h\"\nentry = \"other\"\n";
    write_at(&old, other.as_bytes(), 0o600);

    let output = sandbox.run(&mut sandbox.nyckel(&["-v", "--pass", "router", "--", "git"]));

    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(9), "{stderr}");
    let shown = old.display();
    let config_line = format!("config: {shown}: 1 rules, unmatched: ssh");
    assert!(
        stderr.lines().any(|l| l.ends_with(&config_line)),
        "{stderr}"
    );
    let error = format!("nyckel: entry 'router' is bound to no host in {shown}\n");
    assert!(stderr.ends_with(&error), "{stderr}");
}

// SC-308
#[test]
fn entry_tables_do_not_affect_other_modes() {
    let tables = "[[entry]]\nname = \"router\"\ndescription = \"myhost\"\n\
                  [[entry]]\nname = \"op://Infra/router/password\"\n";
    let sandbox = Sandbox::new();
    sandbox.write_config(tables);

    let output = sandbox.run(&mut sandbox.nyckel(&["myhost"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(stderr_of(&output), "");
    assert_eq!(invocations(&sandbox), ["V", "connect"]);
    assert_eq!(sandbox.record_list("argv"), ["myhost"]);
    assert!(!entry_recorded(&sandbox));

    for entry in ["router", "op://Infra/router/password"] {
        let sandbox = Sandbox::new();
        sandbox.write_config(tables);

        let output = sandbox.run(&mut sandbox.nyckel(&["--pass", entry, "--", "scp"]));

        assert_eq!(output.status.code(), Some(9), "{}", stderr_of(&output));
        assert_eq!(sandbox.fake_store().count("read", entry), 0, "{entry}");
        assert!(!sandbox.op_invocations().contains(&"read".to_owned()));
    }
}

// SC-328
#[test]
fn unmatched_accepts_two_values() {
    for value in ["ssh", "pick"] {
        let sandbox = Sandbox::new();
        sandbox.write_config(&format!("unmatched = \"{value}\"\n{RULE}"));

        // Its own terminal: no run with "pick" may reach the one of the developer.
        let mut pty = Pty::spawn(&mut sandbox.nyckel(&["admin@h"]));

        let status = pty.wait_exit(WAIT).expect("the run ends");
        assert_eq!(status.code(), Some(0), "{value}: {:?}", pty.output());
        assert_eq!(invocations(&sandbox), ["V", "G", "connect"], "{value}");
    }
    let bad_value = "'unmatched' is not \"ssh\" or \"pick\"";
    let rows = [
        ("unmatched = \"Pick\"\n".to_owned(), 1, bad_value),
        ("\nunmatched = \"\"\n".to_owned(), 2, bad_value),
        (
            "unmatched = true\n".to_owned(),
            1,
            "'unmatched' has the wrong type",
        ),
        (format!("{RULE}unmatched = \"pick\"\n"), 4, "unknown key"),
        (
            "[[entry]]\nname = \"router\"\nunmatched = \"pick\"\n".to_owned(),
            3,
            "unknown key",
        ),
    ];
    for (content, line, reason) in rows {
        let (sandbox, stderr) = rejected_with(content.as_bytes(), 0o600);

        let path = sandbox.config_path();
        let expected = format!("nyckel: {}:{line}: {reason}\n", path.display());
        assert_eq!(stderr, expected, "{content}");
    }
}
