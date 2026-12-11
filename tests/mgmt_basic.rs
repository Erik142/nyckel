//! `add`, `set`, `rm` and `ls` with input from a pipe, against the fake backend (SC-02, SC-07
//! and SC-08 management rows, SC-50 to SC-56, SC-60 to SC-62, E-02, E-25, E-26, E-30).
#![cfg(feature = "test-backend")]

mod common;

use std::os::unix::process::CommandExt;
use std::process::Output;

use common::{CANARY, Sandbox, run, run_with_stdin};

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Runs `ssh-pass <args>` with `stdin` on a pipe.
fn piped(sandbox: &Sandbox, args: &[&str], stdin: &[u8]) -> Output {
    run_with_stdin(&mut sandbox.ssh_pass(args), stdin)
}

#[test]
fn add_stores_the_pipe_line_without_its_crlf() {
    let sandbox = Sandbox::new();

    let output = piped(&sandbox, &["add", "sw1"], b"pw1\r\n");

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(
        sandbox.fake_store().secret_of("sw1").as_deref(),
        Some("pw1")
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn add_reads_only_the_first_line() {
    let sandbox = Sandbox::new();

    let output = piped(&sandbox, &["add", "sw1"], b"first\nsecond\n");

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        sandbox.fake_store().secret_of("sw1").as_deref(),
        Some("first")
    );
}

#[test]
fn add_without_a_final_lf_uses_the_whole_input() {
    let sandbox = Sandbox::new();

    let output = piped(&sandbox, &["add", "sw1"], b"pw1");

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        sandbox.fake_store().secret_of("sw1").as_deref(),
        Some("pw1")
    );
}

// SC-51
#[test]
fn add_refuses_an_existing_entry_and_keeps_its_secret() {
    let sandbox = Sandbox::new();

    let output = piped(&sandbox, &["add", "router"], b"other\n");

    assert_eq!(output.status.code(), Some(7));
    assert!(stderr_of(&output).starts_with("ssh-pass: "));
    let store = sandbox.fake_store();
    assert_eq!(store.secret_of("router").as_deref(), Some(CANARY));
    assert_eq!(store.entries(), ["router"]);
}

// SC-52
#[test]
fn set_creates_a_missing_entry() {
    let sandbox = Sandbox::new();

    let output = piped(&sandbox, &["set", "sw1"], b"pw2\n");

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(
        sandbox.fake_store().secret_of("sw1").as_deref(),
        Some("pw2")
    );
}

// SC-52
#[test]
fn set_replaces_an_existing_entry() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .without_router()
        .entry("sw1", "pw1")
        .save();

    let output = piped(&sandbox, &["set", "sw1"], b"pw2\n");

    assert_eq!(output.status.code(), Some(0));
    let store = sandbox.fake_store();
    assert_eq!(store.secret_of("sw1").as_deref(), Some("pw2"));
    assert_eq!(store.entries(), ["sw1"]);
}

// SC-53
#[test]
fn rm_deletes_the_entry() {
    let sandbox = Sandbox::new();

    let output = run(&mut sandbox.ssh_pass(&["rm", "router"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert!(sandbox.fake_store().entries().is_empty());
    assert!(output.stdout.is_empty());
}

// SC-54
#[test]
fn rm_of_a_missing_entry_exits_3_and_changes_nothing() {
    let sandbox = Sandbox::new();

    let output = run(&mut sandbox.ssh_pass(&["rm", "nosuch"]));

    assert_eq!(output.status.code(), Some(3));
    assert!(stderr_of(&output).starts_with("ssh-pass: "));
    assert_eq!(sandbox.fake_store().entries(), ["router"]);
}

// SC-55
#[test]
fn ls_prints_names_sorted_by_byte_value() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .without_router()
        .entry("b", "x")
        .entry("A", "x")
        .entry("a.1", "x")
        .save();

    let output = run(&mut sandbox.ssh_pass(&["ls"]));

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout_of(&output), "A\na.1\nb\n");
}

#[test]
fn ls_of_an_empty_namespace_prints_nothing_and_exits_0() {
    let sandbox = Sandbox::new();
    sandbox.fake_store().configure().without_router().save();

    let output = run(&mut sandbox.ssh_pass(&["ls"]));

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
}

#[test]
fn ls_lists_even_when_the_askpass_variable_is_set() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.ssh_pass(&["ls"]);
    cmd.env("SSH_PASS_ENTRY", "router");

    let output = run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stdout_of(&output), "router\n");
}

// SC-61
#[test]
fn stored_item_is_labelled_with_the_entry_name() {
    let sandbox = Sandbox::new();

    piped(&sandbox, &["add", "sw1"], b"pw\n");

    let store = sandbox.fake_store();
    assert_eq!(store.label_of("sw1").as_deref(), Some("ssh-pass: sw1"));
}

#[test]
fn set_refreshes_the_label_of_an_existing_item() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .labelled_entry("sw1", "pw1", "stale")
        .save();

    piped(&sandbox, &["set", "sw1"], b"pw2\n");

    let store = sandbox.fake_store();
    assert_eq!(store.label_of("sw1").as_deref(), Some("ssh-pass: sw1"));
}

#[test]
fn foreign_items_are_not_listed_removed_or_overwritten() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .foreign("other", "router2", "foreign-pw")
        .save();

    let removed = run(&mut sandbox.ssh_pass(&["rm", "router2"]));
    let listed = run(&mut sandbox.ssh_pass(&["ls"]));

    assert_eq!(removed.status.code(), Some(3));
    assert_eq!(stdout_of(&listed), "router\n");
    assert!(
        std::fs::read_to_string(sandbox.state_file())
            .unwrap()
            .contains("!foreign\tother\trouter2\tforeign-pw"),
        "the foreign item must stay"
    );
}

#[test]
fn surplus_arguments_exit_2_without_echo_and_without_backend_access() {
    let cases: [&[&str]; 4] = [
        &["set", "sw1", "hunter2"],
        &["add", "sw1", "hunter2"],
        &["rm", "sw1", "hunter2"],
        &["ls", "hunter2"],
    ];
    for args in cases {
        let sandbox = Sandbox::new();

        let output = piped(&sandbox, args, b"pw\n");

        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let stderr = stderr_of(&output);
        assert!(stderr.starts_with("ssh-pass: "), "{args:?}");
        assert!(!stderr.contains("hunter2"), "{args:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert_eq!(sandbox.fake_store().total_operations(), 0, "{args:?}");
    }
}

#[test]
fn missing_entry_argument_exits_2() {
    for verb in ["add", "set", "rm"] {
        let sandbox = Sandbox::new();

        let output = piped(&sandbox, &[verb], b"pw\n");

        assert_eq!(output.status.code(), Some(2), "{verb}");
        assert_eq!(sandbox.fake_store().total_operations(), 0, "{verb}");
    }
}

#[test]
fn invalid_entry_names_exit_2_before_any_backend_operation() {
    let too_long = "a".repeat(129);
    let cases: [(&str, &str); 3] = [("set", ""), ("add", &too_long), ("rm", "tab\there")];
    for (verb, name) in cases {
        let sandbox = Sandbox::new();

        let output = piped(&sandbox, &[verb, name], b"pw\n");

        assert_eq!(output.status.code(), Some(2), "{verb} {name:?}");
        assert!(stderr_of(&output).starts_with("ssh-pass: "));
        assert_eq!(
            sandbox.fake_store().total_operations(),
            0,
            "{verb} {name:?}"
        );
    }
}

#[test]
fn entry_name_of_128_characters_is_accepted() {
    let sandbox = Sandbox::new();
    let name = "a".repeat(128);

    let output = piped(&sandbox, &["set", &name], b"pw\n");

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.fake_store().secret_of(&name).as_deref(), Some("pw"));
}

// SC-98: mlock is best effort (FR-77). The limit is set in the child, between fork and exec,
// with one async-signal-safe call. Runs on every Unix host: any refusal must stay silent.
#[test]
fn set_with_no_lockable_memory_succeeds_silently() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.ssh_pass(&["set", "sw1"]);
    // SAFETY: the closure only calls setrlimit, which is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            let none = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            match libc::setrlimit(libc::RLIMIT_MEMLOCK, &none) {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        });
    }

    let output = run_with_stdin(&mut cmd, b"pw\n");

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(stderr_of(&output), "");
    assert_eq!(sandbox.fake_store().secret_of("sw1").as_deref(), Some("pw"));
}
