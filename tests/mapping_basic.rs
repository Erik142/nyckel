//! Mapping mode walking skeleton: the config file and `ssh -G` pick the entry (SC-110 row 1 and
//! the argument forms of its other rows), the pre-flight order of BR-14, the exit codes 3, 9, 10
//! and 11, management commands without an entry name (SC-109) and the precedence of askpass
//! mode over a single-argument mapping invocation (SC-112).
#![cfg(feature = "test-backend")]

mod common;

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::process::{Output, Stdio};

use common::Sandbox;

const ROUTER_RULE: &str = "[[host]]\nmatch = \"admin@h\"\nentry = \"router\"\n";

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn invocations(sandbox: &Sandbox) -> Vec<String> {
    let log = sandbox.record("invocations");
    String::from_utf8(log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn ssh_argv(ssh_args: &[&str]) -> Vec<String> {
    ["-o", "NumberOfPasswordPrompts=1"]
        .into_iter()
        .chain(ssh_args.iter().copied())
        .map(str::to_owned)
        .collect()
}

// SC-110 rows 1 to 4 (the binding variable and the `-v` debug line belong to later tasks).
#[test]
fn sc110_mapping_mode_runs_version_then_resolution_then_the_connecting_ssh() {
    let cases: [(&str, &[&str]); 4] = [
        ("admin@h", &["admin@h"]),
        (
            "-p 2222 admin@h uptime",
            &["-p", "2222", "admin@h", "uptime"],
        ),
        ("-vv admin@h", &["-vv", "admin@h"]),
        ("-v admin@h -v", &["admin@h", "-v"]),
    ];
    for (args, ssh_args) in cases {
        let sandbox = Sandbox::new();
        sandbox.write_config(ROUTER_RULE);
        let words: Vec<&str> = args.split(' ').collect();

        let output = sandbox.run(&mut sandbox.ssh_pass(&words));

        assert_eq!(
            output.status.code(),
            Some(0),
            "{args}: {}",
            stderr_of(&output)
        );
        assert_eq!(invocations(&sandbox), ["V", "G", "connect"], "{args}");
        let mut resolution = vec!["-G".to_owned()];
        resolution.extend(ssh_args.iter().map(|a| (*a).to_owned()));
        assert_eq!(sandbox.record_list("argv_G"), resolution, "{args}");
        assert_eq!(sandbox.record_list("argv"), ssh_argv(ssh_args), "{args}");
        let env = sandbox.record_list("env");
        assert!(
            env.contains(&"SSH_PASS_ENTRY=router".to_owned()),
            "{args}: {env:?}"
        );
    }
}

#[test]
fn sc110_without_v_no_stderr_line_is_a_debug_line() {
    let sandbox = Sandbox::new();
    sandbox.write_config(ROUTER_RULE);

    let output = sandbox.run(&mut sandbox.ssh_pass(&["admin@h"]));

    assert!(
        !stderr_of(&output)
            .lines()
            .any(|line| line.starts_with("ssh-pass: debug: ")),
        "{}",
        stderr_of(&output)
    );
}

#[test]
fn mapping_without_a_matching_rule_exits_9_and_starts_no_connection() {
    let sandbox = Sandbox::new();
    sandbox.write_config(ROUTER_RULE);

    let output = sandbox.run(&mut sandbox.ssh_pass(&["other@h"]));

    assert_eq!(output.status.code(), Some(9));
    assert_eq!(
        stderr_of(&output),
        format!(
            "ssh-pass: no entry for other@h in {}\n",
            sandbox.config_path().display()
        )
    );
    assert_eq!(invocations(&sandbox), ["V", "G"]);
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

#[test]
fn mapping_without_a_config_file_exits_9_and_says_so() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&mut sandbox.ssh_pass(&["admin@h"]));

    assert_eq!(output.status.code(), Some(9));
    assert_eq!(
        stderr_of(&output),
        format!(
            "ssh-pass: no entry for admin@h in {} (file not found)\n",
            sandbox.config_path().display()
        )
    );
}

#[test]
fn a_config_error_exits_10_with_the_line_and_before_ssh_g_runs() {
    let sandbox = Sandbox::new();
    sandbox.write_config("[[host]]\nmatch = \"admin@h\"\nentry = \"router\"\nsecret = \"x\"\n");

    let output = sandbox.run(&mut sandbox.ssh_pass(&["admin@h"]));

    assert_eq!(output.status.code(), Some(10));
    assert_eq!(
        stderr_of(&output),
        format!(
            "ssh-pass: {}:4: unknown key\n",
            sandbox.config_path().display()
        )
    );
    assert_eq!(invocations(&sandbox), ["V"], "BR-14: config before ssh -G");
}

#[test]
fn a_failing_ssh_g_exits_11_with_the_first_stderr_line() {
    let sandbox = Sandbox::new();
    sandbox.write_config(ROUTER_RULE);
    sandbox.install_script(
        "ssh",
        r#"[ "$1" = -V ] && { echo OpenSSH_9.9p1 >&2; exit 0; }; echo "boom" >&2; exit 255"#,
    );

    let output = sandbox.run(&mut sandbox.ssh_pass(&["admin@h"]));

    assert_eq!(output.status.code(), Some(11));
    assert_eq!(
        stderr_of(&output),
        "ssh-pass: cannot resolve the destination with ssh -G: boom\n"
    );
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

#[test]
fn a_rule_naming_a_missing_entry_exits_3_before_the_connection() {
    let sandbox = Sandbox::new();
    sandbox.write_config("[[host]]\nmatch = \"admin@h\"\nentry = \"nosuch\"\n");

    let output = sandbox.run(&mut sandbox.ssh_pass(&["admin@h"]));

    assert_eq!(output.status.code(), Some(3));
    assert_eq!(stderr_of(&output), "ssh-pass: entry 'nosuch' not found\n");
    assert_eq!(invocations(&sandbox), ["V", "G"]);
}

#[test]
fn an_old_ssh_stops_mapping_mode_before_the_config_file_is_read() {
    let sandbox = Sandbox::new();
    sandbox.write_config("not toml at all = =");

    let mut cmd = sandbox.ssh_pass(&["admin@h"]);
    let output = sandbox.run(cmd.env("FAKE_SSH_VERSION", "OpenSSH_7.9p1"));

    assert_eq!(output.status.code(), Some(6));
    assert_eq!(invocations(&sandbox), ["V"]);
}

/// A pipe that holds `bytes` and whose read end the test keeps a handle on (SC-109).
fn pipe_holding(bytes: &[u8]) -> (File, File) {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two descriptors that pipe(2) writes.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: both descriptors are fresh from pipe(2) and owned by nobody else.
    let (read, mut write) = unsafe {
        (
            File::from(OwnedFd::from_raw_fd(fds[0])),
            File::from(OwnedFd::from_raw_fd(fds[1])),
        )
    };
    write.write_all(bytes).unwrap();
    (read, write)
}

// SC-109
#[test]
fn sc109_management_commands_without_an_entry_name_read_no_input() {
    for command in ["add", "set", "rm"] {
        let sandbox = Sandbox::new();
        let (mut read_end, write_end) = pipe_holding(b"pw\n");
        drop(write_end);
        let mut cmd = sandbox.ssh_pass(&[command]);
        cmd.stdin(Stdio::from(read_end.try_clone().unwrap()));

        let output = sandbox.run(&mut cmd);

        assert_eq!(output.status.code(), Some(2), "{command}");
        assert!(output.stdout.is_empty(), "{command}");
        let expected = format!("ssh-pass: {command} takes exactly one entry name\nUsage:");
        assert!(stderr_of(&output).starts_with(&expected), "{command}");
        assert_eq!(sandbox.fake_store().total_operations(), 0, "{command}");
        let mut left = Vec::new();
        read_end.read_to_end(&mut left).unwrap();
        assert_eq!(left, b"pw\n", "{command}: no input consumed");
    }
}

// SC-112
#[test]
fn sc112_single_argument_under_ssh_pass_entry_is_askpass_mode() {
    let sandbox = Sandbox::new();
    sandbox.write_config(ROUTER_RULE);
    sandbox.install("orig-askpass", common::ORIG_ASKPASS_EXE);
    let mut cmd = sandbox.command(common::ssh_pass_exe());
    cmd.arg("myhost").env("SSH_PASS_ENTRY", "router").env(
        "SSH_PASS_ORIG_ASKPASS",
        sandbox.bin_dir().join("orig-askpass"),
    );

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(output.stdout, b"orig-answer\n");
    assert_eq!(
        sandbox.record_in("orig", "argv1"),
        OsStr::new("myhost").as_encoded_bytes()
    );
    assert!(!sandbox.records_dir().join("invocations").exists());
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}
