//! The wrapper pre-flight for a 1Password entry (SC-179, SC-188, SC-191, SC-204; FR-216 to
//! FR-220, BR-45, BR-40 e, E-73, E-74, E-81, A-77). The wrapper looks `op` up and runs
//! `op --version`, nothing else. `op` is always the fake `op` of the sandbox (NFR-20).
#![cfg(feature = "test-backend")]

#[path = "abort/support.rs"]
mod abort_support;
mod common;
#[path = "op_preflight/support.rs"]
mod op_support;
#[path = "release/support.rs"]
mod support;

use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::Stdio;
use std::time::{Duration, Instant};

use common::{OP_CANARY, Sandbox, guarded, stderr_of};
use op_support::{REFERENCE, pass_reference, target_started};
use support::{PASSWORD_PROMPT, wait_until, wrapper};

// SC-179, FR-217
#[test]
fn the_wrapper_runs_op_version_once_and_reads_nothing() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&mut pass_reference(&sandbox));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(
        sandbox.record_list("argv"),
        ["-o", "NumberOfPasswordPrompts=1", "h"]
    );
    let env = sandbox.record_list("env");
    assert!(
        env.contains(&format!("NYCKEL_ENTRY={REFERENCE}")),
        "{env:?}"
    );
    assert!(!env.iter().any(|v| v.starts_with("NYCKEL_BINDING=")));
    assert_eq!(sandbox.op_invocations(), ["version"]);
    assert_eq!(sandbox.op_record_list("argv_version"), ["--version"]);
    assert_eq!(
        sandbox.record_in("op", "fds_version"),
        b"0 null\n1 pipe\n2 pipe\n"
    );
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

// SC-191, BR-45 b: the versions that pass
#[test]
fn accepted_versions_start_the_target() {
    let long_tail = format!("2.41.1{}", "x".repeat(5000));
    for (version, no_lf) in [
        ("2.41.1", false),
        ("2.0.0", false),
        ("2.30.0-beta.01", false),
        ("10.1.0", false),
        (long_tail.as_str(), true),
    ] {
        let sandbox = Sandbox::new();
        let mut cmd = pass_reference(&sandbox);
        cmd.env("FAKE_OP_VERSION", version);
        if no_lf {
            cmd.env("FAKE_OP_VERSION_NO_LF", "1");
        }

        let output = sandbox.run(&mut cmd);

        assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
        assert!(target_started(&sandbox), "{version:.20}");
        assert_eq!(sandbox.op_invocations(), ["version"], "{version:.20}");
    }
}

// SC-191: a native entry never needs `op`
#[test]
fn a_native_entry_does_not_look_up_op() {
    let sandbox = Sandbox::new();
    sandbox.remove_op();

    let output = sandbox.run(&mut sandbox.nyckel(&["--pass", "router", "h"]));

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert!(target_started(&sandbox));
    assert_eq!(sandbox.fake_store().count("exists", "router"), 1);
}

// FR-218: --dry-run starts no op
#[test]
fn dry_run_looks_op_up_without_starting_it() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&mut sandbox.nyckel(&["--dry-run", "--pass", REFERENCE, "h"]));

    assert_eq!(sandbox.op_invocations(), Vec::<String>::new());
    assert!(!target_started(&sandbox));
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

/// One row of SC-188: what the wrapper started for `dest` and which checks it ran.
struct Row {
    dest: &'static str,
    entry: &'static str,
    binding: Option<&'static str>,
    /// `op --version` runs, and `exists("router")` calls on the fake backend.
    versions: usize,
    exists: u64,
}

fn assert_row(row: &Row) {
    let Row { dest, entry, .. } = row;
    let sandbox = Sandbox::new();
    sandbox.write_config(&format!(
        "[[host]]\nmatch = \"admin@h\"\nentry = \"{REFERENCE}\"\n\
         [[host]]\nmatch = \"root@h\"\nentry = \"router\"\n\
         [[host]]\nmatch = \"*\"\nentry = \"op://Private/fallback/password\"\n"
    ));

    let output = sandbox.run(&mut sandbox.nyckel(&[dest]));

    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(0), "{dest}: {stderr}");
    let env = sandbox.record_list("env");
    assert!(env.contains(&format!("NYCKEL_ENTRY={entry}")), "{dest}");
    let binding = env.iter().find_map(|v| v.strip_prefix("NYCKEL_BINDING="));
    assert_eq!(binding, row.binding, "{dest}");
    let versions = vec!["version"; row.versions];
    assert_eq!(sandbox.op_invocations(), versions, "{dest}");
    let exists = sandbox.fake_store().count("exists", "router");
    assert_eq!(exists, row.exists, "{dest}");
}

// SC-188: rules select references, the check runs only for those
#[test]
fn mapping_mode_checks_op_only_for_a_reference_entry() {
    assert_row(&Row {
        dest: "admin@h",
        entry: REFERENCE,
        binding: Some("1\nop://Infra/router/password\tadmin@h"),
        versions: 1,
        exists: 0,
    });
    assert_row(&Row {
        dest: "root@h",
        entry: "router",
        binding: Some("1\nop://Infra/router/password\tadmin@h\nrouter\troot@h"),
        versions: 0,
        exists: 1,
    });
    assert_row(&Row {
        dest: "bob@x",
        entry: "op://Private/fallback/password",
        binding: Some(
            "1\nop://Infra/router/password\tadmin@h\nrouter\troot@h\n\
             op://Private/fallback/password\t*",
        ),
        versions: 1,
        exists: 0,
    });
}

// SC-180, SC-198: through the wrapper, ssh asks and askpass reads the field
#[test]
fn the_wrapper_started_run_releases_the_field_after_the_version_check() {
    let sandbox = Sandbox::new();
    let mut cmd = wrapper(&sandbox, REFERENCE, PASSWORD_PROMPT);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(sandbox.record("askpass_status"), b"exit 0");
    assert_eq!(sandbox.record("answer"), OP_CANARY.as_bytes());
    assert_eq!(sandbox.op_invocations(), ["version", "read"]);
    assert_eq!(
        sandbox.op_record_list("argv_read"),
        ["read", "--no-newline", REFERENCE]
    );
    assert_eq!(sandbox.record_in("op", "sid_read"), sandbox.record("sid"));
    assert_eq!(
        support::record_names(&sandbox.release_record_dir()).len(),
        1
    );
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

// SC-204, E-81, A-77: a handled signal while `op --version` runs
#[test]
fn sigterm_during_op_version_ends_nyckel_and_leaves_the_child() {
    signal_during_op_version(libc::SIGTERM);
}

#[test]
fn sigquit_during_op_version_ends_nyckel_and_leaves_the_child() {
    signal_during_op_version(libc::SIGQUIT);
}

#[test]
fn sigint_during_op_version_ends_nyckel_and_leaves_the_child() {
    signal_during_op_version(libc::SIGINT);
}

fn signal_during_op_version(signal: libc::c_int) {
    let sandbox = Sandbox::new();
    let mut cmd = pass_reference(&sandbox);
    // `op --version` waits for the test, so the signal arrives while it runs. The product's own
    // limit is 5 s, too short for a loaded host, so it is raised.
    let go = sandbox.home_dir().join("go");
    cmd.env("FAKE_OP_VERSION_WAIT", &go)
        .env("NYCKEL_TEST_OP_VERSION_TIMEOUT_MS", "60000")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: the closure only calls `signal`, which is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            // A caller that ignores these signals must not hide the disposition under test.
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            libc::signal(libc::SIGQUIT, libc::SIG_DFL);
            Ok(())
        });
    }
    let mut nyckel = guarded(&mut cmd).spawn().expect("start nyckel");
    let records = sandbox.op_records_dir();
    wait_until("the op --version child", || {
        records.join("open_fds_version").exists()
    });

    // SAFETY: kill takes a PID and a signal number; no memory is involved.
    let sent = unsafe { libc::kill(nyckel.id() as libc::pid_t, signal) };
    let status = wait_bounded(&mut nyckel);

    assert_eq!(sent, 0);
    // Checked first, so that a missed window reads as "target started" rather than a bare status.
    assert!(
        !target_started(&sandbox),
        "signal {signal}: the target started"
    );
    assert_eq!(status.signal(), Some(signal), "signal {signal}: {status:?}");
    assert_eq!(sandbox.op_invocations(), ["version"], "signal {signal}");
    // The child has outlived nyckel; now it ends by itself and records that it wrote.
    assert!(!records.join("version_end").exists(), "signal {signal}");
    std::fs::write(&go, "").expect("let the op --version child go on");
    wait_until("the op --version child to end by itself", || {
        records.join("version_end").exists()
    });
}

fn wait_bounded(child: &mut std::process::Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.try_wait().expect("wait for nyckel") {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("nyckel did not end after the signal");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
