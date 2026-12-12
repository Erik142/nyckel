use std::os::unix::process::ExitStatusExt;

use super::*;

fn shell(script: &str, limit: Duration) -> Result<Output, String> {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", script]);
    run(command, limit)
}

fn exited(code: i32) -> ExitStatus {
    ExitStatus::from_raw(code << 8)
}

#[test]
fn user_and_hostname_lines_give_the_destination() {
    let out = b"host h\nuser admin\nhostname 10.0.0.1\nport 22\n";

    let destination = parse_output(out).unwrap().unwrap();

    assert_eq!(destination.to_string(), "admin@10.0.0.1");
}

#[test]
fn a_missing_or_empty_line_is_no_user_or_hostname() {
    for out in [
        &b"hostname h\n"[..],
        b"user u\n",
        b"user \nhostname h\n",
        b"user u\nhostname \n",
    ] {
        assert_eq!(parse_output(out), Err("no user or hostname"), "{out:?}");
    }
}

#[test]
fn neither_line_is_no_destination() {
    for out in [&b""[..], b"aes128-ctr\n", b"host h\nport 22\n"] {
        assert_eq!(parse_output(out), Ok(None), "{out:?}");
    }
}

#[test]
fn a_destination_less_exit_0_is_none_for_resolve_and_a_failure_for_the_host_check() {
    let silent = Path::new("/usr/bin/true");

    assert_eq!(resolve(silent, &[]).unwrap(), None);
    assert_eq!(lookup(silent, &[]), Err("no user or hostname".to_owned()));
}

#[test]
fn repeated_lines_and_control_characters_are_ambiguous() {
    let cases = [
        &b"user a\nuser b\nhostname h\n"[..],
        b"user a\nhostname h\nhostname i\n",
        b"user a\nhostname h\x07\n",
        b"user a\x7f\nhostname h\n",
    ];
    for out in cases {
        assert_eq!(parse_output(out), Err("ambiguous output"), "{out:?}");
    }
}

#[test]
fn oversized_output_is_refused_before_the_exit_status_is_looked_at() {
    let output = Output {
        status: exited(1),
        stdout: vec![b'x'; MAX_OUTPUT + 1],
        stderr: b"bad option\n".to_vec(),
    };

    assert_eq!(
        destination_from(&output),
        Err("output too large".to_owned())
    );
}

#[test]
fn exit_cause_prefers_the_first_stderr_line() {
    assert_eq!(exit_cause(exited(1), b"\nbad option\nmore\n"), "bad option");
    assert_eq!(exit_cause(exited(1), b""), "exit status 1");
    assert_eq!(
        exit_cause(ExitStatus::from_raw(9), b""),
        "killed by signal 9"
    );
}

#[test]
fn destination_display_shows_c1_controls_visibly() {
    let destination = Destination {
        user: "a\u{9b}b".to_owned(),
        hostname: "h".to_owned(),
    };

    assert_eq!(destination.to_string(), "a?b@h");
}

#[test]
fn the_cause_is_shown_in_display_form() {
    let failure = failure("x\u{1b}[2Jy");

    assert_eq!(
        failure.message,
        "cannot resolve the destination with ssh -G: x^[[2Jy"
    );
}

#[test]
fn a_missing_ssh_is_exit_11_with_the_os_error() {
    let failure = resolve(Path::new("/nonexistent/ssh"), &[]).unwrap_err();

    assert_eq!(failure.code, code::DESTINATION_FAILED);
    assert!(
        failure
            .message
            .starts_with("cannot resolve the destination with ssh -G: "),
        "{}",
        failure.message
    );
}

#[test]
fn stdout_and_stderr_are_collected_with_the_status() {
    let output = shell("echo out; echo err >&2; exit 3", Duration::from_secs(10)).unwrap();

    assert_eq!(output.stdout, b"out\n");
    assert_eq!(output.stderr, b"err\n");
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn stdin_is_the_null_device() {
    // `cat` returns at once only if stdin is at end of file.
    let output = shell("cat; echo done", Duration::from_secs(10)).unwrap();

    assert_eq!(output.stdout, b"done\n");
}

#[test]
fn output_beyond_the_limits_is_drained_and_dropped() {
    // 3 MiB on stdout and 64 KiB on stderr would block a child that nobody reads.
    let script = "head -c 3145728 /dev/zero; head -c 65536 /dev/zero >&2";

    let output = shell(script, Duration::from_secs(20)).unwrap();

    assert_eq!(output.stdout.len(), MAX_OUTPUT + 1);
    assert_eq!(output.stderr.len(), STDERR_LIMIT);
}

#[test]
fn a_child_that_outlives_the_deadline_is_killed_and_reaped() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("pid");
    let script = format!("echo $$ > '{}'; sleep 30", pid_file.display());
    let started = Instant::now();

    let result = shell(&script, Duration::from_millis(300));

    assert_eq!(result.err().as_deref(), Some("timed out"));
    assert!(started.elapsed() < Duration::from_secs(10));
    let pid: libc::pid_t = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // SAFETY: signal 0 only checks that the process exists; no memory is touched.
    assert_ne!(unsafe { libc::kill(pid, 0) }, 0, "child {pid} still runs");
}

/// `user u` and `hostname h` lines padded with an ignored line to exactly `len` bytes.
fn valid_output_of(len: usize) -> Vec<u8> {
    let mut out = b"user u\nhostname h\n".to_vec();
    out.resize(len, b'x');
    out
}

#[test]
fn stdout_of_exactly_the_cap_is_accepted() {
    let output = Output {
        status: exited(0),
        stdout: valid_output_of(MAX_OUTPUT),
        stderr: Vec::new(),
    };

    let destination = destination_from(&output).unwrap().unwrap();

    assert_eq!(destination.to_string(), "u@h");
}

#[test]
fn stdout_one_byte_over_the_cap_is_refused() {
    let output = Output {
        status: exited(0),
        stdout: valid_output_of(MAX_OUTPUT + 1),
        stderr: Vec::new(),
    };

    assert_eq!(
        destination_from(&output),
        Err("output too large".to_owned())
    );
}

#[test]
fn stderr_of_4096_bytes_is_kept_whole_and_4097_is_cut_to_4096() {
    let at_limit = shell("head -c 4096 /dev/zero >&2", Duration::from_secs(10)).unwrap();
    let over = shell("head -c 4097 /dev/zero >&2", Duration::from_secs(10)).unwrap();

    assert_eq!(at_limit.stderr.len(), 4096);
    assert_eq!(over.stderr.len(), 4096);
}

#[test]
fn stdout_at_the_cap_and_one_over_reach_the_check_with_their_exact_sizes() {
    let at_cap = shell("head -c 1048576 /dev/zero", Duration::from_secs(20)).unwrap();
    let over = shell("head -c 1048577 /dev/zero", Duration::from_secs(20)).unwrap();

    assert_eq!(at_cap.stdout.len(), MAX_OUTPUT);
    assert_eq!(over.stdout.len(), MAX_OUTPUT + 1);
}
