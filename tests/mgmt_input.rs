//! Secret input of `add` and `set`: terminal prompts without echo, pipe line handling and
//! BR-07 validation (SC-57 to SC-59, FR-35, FR-36, FR-63, FR-64, FR-48, E-27, E-28).
#![cfg(feature = "test-backend")]

mod common;

use std::process::Output;
use std::time::Duration;

use common::pty::Pty;
use common::{Sandbox, run_with_stdin};

const WAIT: Duration = Duration::from_secs(10);

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Starts `ssh-pass set sw1` under a terminal and answers the two prompts.
fn set_on_terminal(sandbox: &Sandbox, first: &str, second: &str) -> (Pty, Option<i32>) {
    let mut pty = Pty::spawn(&mut sandbox.ssh_pass(&["set", "sw1"]));
    assert!(
        pty.wait_for_output("Secret for sw1: ", WAIT),
        "{:?}",
        pty.output()
    );
    pty.send(first);
    assert!(
        pty.wait_for_output("Repeat secret: ", WAIT),
        "{:?}",
        pty.output()
    );
    pty.send(second);
    let code = pty.wait_exit(WAIT).expect("process exits").code();
    (pty, code)
}

#[test]
fn terminal_asks_twice_without_echo_and_stores_the_answer() {
    let sandbox = Sandbox::new();

    let (pty, code) = set_on_terminal(&sandbox, "pw\n", "pw\n");

    assert_eq!(code, Some(0), "{:?}", pty.output());
    assert_eq!(sandbox.fake_store().secret_of("sw1").as_deref(), Some("pw"));
    let output = pty.output();
    assert!(output.contains("Secret for sw1: "), "{output:?}");
    assert!(output.contains("Repeat secret: "), "{output:?}");
    assert!(!output.contains("pw"), "answer was echoed: {output:?}");
    assert!(pty.echo_enabled(), "echo must be back on");
}

#[test]
fn terminal_echo_is_off_while_the_prompts_wait() {
    let sandbox = Sandbox::new();
    let mut pty = Pty::spawn(&mut sandbox.ssh_pass(&["set", "sw1"]));

    assert!(pty.wait_for_output("Secret for sw1: ", WAIT));

    assert!(!pty.echo_enabled(), "echo must be off at the first prompt");
    pty.send("pw\n");
    assert!(pty.wait_for_output("Repeat secret: ", WAIT));
    assert!(!pty.echo_enabled(), "echo must be off at the second prompt");
}

#[test]
fn terminal_answers_that_differ_exit_8_and_store_nothing() {
    let sandbox = Sandbox::new();

    let (pty, code) = set_on_terminal(&sandbox, "pw\n", "px\n");

    assert_eq!(code, Some(8), "{:?}", pty.output());
    assert!(pty.output().contains("ssh-pass: "), "{:?}", pty.output());
    assert_eq!(sandbox.fake_store().count("write", "sw1"), 0);
    assert!(pty.echo_enabled(), "echo must be back on");
}

#[test]
fn terminal_empty_answer_exits_8_and_stores_nothing() {
    let sandbox = Sandbox::new();

    let (pty, code) = set_on_terminal(&sandbox, "\n", "\n");

    assert_eq!(code, Some(8), "{:?}", pty.output());
    assert_eq!(sandbox.fake_store().count("write", "sw1"), 0);
}

#[test]
fn terminal_end_of_input_at_the_first_prompt_exits_8() {
    let sandbox = Sandbox::new();
    let mut pty = Pty::spawn(&mut sandbox.ssh_pass(&["set", "sw1"]));
    assert!(pty.wait_for_output("Secret for sw1: ", WAIT));

    pty.send_eof();

    let code = pty.wait_exit(WAIT).expect("process exits").code();
    assert_eq!(code, Some(8), "{:?}", pty.output());
    assert_eq!(sandbox.fake_store().count("write", "sw1"), 0);
    assert!(pty.echo_enabled(), "echo must be back on");
}

/// SC-58 pipe rows: every invalid input exits 8 with a diagnostic and writes nothing.
#[test]
fn invalid_pipe_input_exits_8_and_stores_nothing() {
    let too_long = [vec![b'a'; 1024], b"\n".to_vec()].concat();
    let cr_at_end = b"pw\r";
    let cr_cr_lf = [vec![b'a'; 1023], b"\r\r\n".to_vec()].concat();
    let cases: [(&str, &[u8]); 9] = [
        ("CR at end of input", cr_at_end),
        ("1023 bytes and two CRs", &cr_cr_lf),
        ("empty line", b"\n"),
        ("empty input", b""),
        ("1024 bytes", &too_long),
        ("NUL byte", b"a\x00b\n"),
        ("inner CR", b"a\rb\n"),
        ("lone CR", b"\r\n"),
        ("two trailing CRs", b"a\r\r\n"),
    ];
    for (name, input) in cases {
        let sandbox = Sandbox::new();

        let output = run_with_stdin(&mut sandbox.ssh_pass(&["set", "sw1"]), input);

        assert_eq!(output.status.code(), Some(8), "{name}");
        assert!(stderr_of(&output).starts_with("ssh-pass: "), "{name}");
        assert_eq!(sandbox.fake_store().count("write", "sw1"), 0, "{name}");
    }
}

#[test]
fn pipe_input_of_1023_bytes_is_stored_whole() {
    let sandbox = Sandbox::new();
    let input = [vec![b'a'; 1023], b"\n".to_vec()].concat();

    let output = run_with_stdin(&mut sandbox.ssh_pass(&["set", "sw1"]), &input);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let stored = sandbox.fake_store().secret_of("sw1").expect("stored");
    assert_eq!(stored.len(), 1023);
    assert!(stored.bytes().all(|b| b == b'a'));
}

#[test]
fn pipe_input_of_multibyte_characters_filling_1023_bytes_is_stored_whole() {
    let sandbox = Sandbox::new();
    let secret = "\u{20ac}".repeat(341);
    let input = format!("{secret}\n");

    let output = run_with_stdin(&mut sandbox.ssh_pass(&["set", "sw1"]), input.as_bytes());

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.fake_store().secret_of("sw1"), Some(secret));
}

#[test]
fn pipe_input_whose_last_character_crosses_the_1023_byte_limit_exits_8() {
    let sandbox = Sandbox::new();
    // 1021 bytes, then a 3-byte character that would end at byte 1024.
    let input = format!("{}\u{20ac}\n", "a".repeat(1021));

    let output = run_with_stdin(&mut sandbox.ssh_pass(&["set", "sw1"]), input.as_bytes());

    assert_eq!(output.status.code(), Some(8));
    assert_eq!(
        stderr_of(&output),
        "ssh-pass: the secret is longer than 1023 bytes\n"
    );
    assert_eq!(sandbox.fake_store().count("write", "sw1"), 0);
}

#[test]
fn pipe_input_of_1023_bytes_with_crlf_is_stored_without_the_cr() {
    let sandbox = Sandbox::new();
    let input = [vec![b'a'; 1023], b"\r\n".to_vec()].concat();

    let output = run_with_stdin(&mut sandbox.ssh_pass(&["set", "big"]), &input);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    let stored = sandbox.fake_store().secret_of("big").expect("stored");
    assert_eq!(stored.len(), 1023);
    assert!(stored.bytes().all(|b| b == b'a'));
}

#[test]
fn invalid_input_to_add_leaves_the_existing_store_unchanged() {
    let sandbox = Sandbox::new();

    let output = run_with_stdin(&mut sandbox.ssh_pass(&["add", "sw1"]), b"a\x00b\n");

    assert_eq!(output.status.code(), Some(8));
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

/// FR-48: the core-dump limit is 0 while the process still waits for the secret. The soft limit
/// is raised to the hard limit first, so a limit of 0 can only come from ssh-pass. Linux reads
/// it from `/proc`; macOS has no way to read another process's limits.
#[cfg(target_os = "linux")]
#[test]
fn core_dump_limit_is_zero_while_the_secret_is_awaited() {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: valid out-pointer.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
    if limit.rlim_max == 0 {
        eprintln!("hard core limit is 0: the check would be vacuous, skipped");
        return;
    }
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.ssh_pass(&["set", "sw1"]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: the closure only calls setrlimit, which is async-signal-safe.
    unsafe {
        cmd.pre_exec(move || {
            let raised = libc::rlimit {
                rlim_cur: limit.rlim_max,
                rlim_max: limit.rlim_max,
            };
            match libc::setrlimit(libc::RLIMIT_CORE, &raised) {
                0 => Ok(()),
                _ => Err(std::io::Error::last_os_error()),
            }
        });
    }
    let mut child = cmd.spawn().expect("spawn ssh-pass");
    let limits = format!("/proc/{}/limits", child.id());

    let zero = common::pty::poll_until(WAIT, || {
        std::fs::read_to_string(&limits).is_ok_and(|text| {
            let line = text.lines().find(|l| l.starts_with("Max core file size"));
            line.and_then(|l| l.split_whitespace().nth(4)) == Some("0")
        })
    });

    child.kill().expect("kill ssh-pass");
    child.wait().expect("reap ssh-pass");
    assert!(zero, "soft core limit never became 0");
}
