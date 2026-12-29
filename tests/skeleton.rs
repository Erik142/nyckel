//! Walking-skeleton tests: mode dispatch, wrapper exec, askpass release, release-build gating.
#![cfg(feature = "test-backend")]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use common::{CANARY, Sandbox, nyckel_exe, run, stderr_of};

/// SC-03 and FR-02, FR-09 to FR-13, FR-56 for the given wrapper invocation.
fn assert_plain_wrapper_invocation(wrapper_args: &[&str]) {
    let sandbox = Sandbox::new();

    let output = run(&mut sandbox.nyckel(wrapper_args));

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        stderr_of(&output)
    );
    assert_eq!(
        sandbox.record_list("argv"),
        ["-o", "NumberOfPasswordPrompts=1", "admin@10.0.0.1"]
    );
    let env = sandbox.record_list("env");
    let own_path = fs::canonicalize(nyckel_exe()).unwrap();
    assert!(env.contains(&"SSH_ASKPASS_REQUIRE=force".to_owned()));
    assert!(env.contains(&"NYCKEL_ENTRY=router".to_owned()));
    assert!(env.contains(&format!("SSH_ASKPASS={}", own_path.display())));
    // FR-14: the wrapper replaces itself, so fake-ssh runs under the wrapper's PID.
    let pid = String::from_utf8(sandbox.record("pid")).unwrap();
    assert!(env.contains(&format!("NYCKEL_WRAPPER_PID={pid}")));
}

#[test]
fn wrapper_with_separate_entry_argument_starts_ssh_with_askpass_environment() {
    assert_plain_wrapper_invocation(&["--pass", "router", "admin@10.0.0.1"]);
}

#[test]
fn wrapper_with_equals_form_starts_ssh_with_askpass_environment() {
    assert_plain_wrapper_invocation(&["--pass=router", "admin@10.0.0.1"]);
}

#[test]
fn askpass_releases_secret_and_lf_for_a_password_prompt() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.nyckel(&["--pass", "router", "admin@10.0.0.1"]);
    cmd.env("FAKE_SSH_PROMPT", "admin@10.0.0.1's password: ");

    let output = run(&mut cmd);

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        stderr_of(&output)
    );
    assert_eq!(
        sandbox.record("askpass_stdout"),
        format!("{CANARY}\n").into_bytes()
    );
    assert_eq!(sandbox.record("askpass_status"), b"exit 0");
    assert_eq!(sandbox.record("answer"), CANARY.as_bytes());
}

#[test]
fn askpass_never_releases_the_secret_for_a_host_key_prompt() {
    let sandbox = Sandbox::new();
    // The original askpass answers, so the test never opens a terminal.
    sandbox.install("orig-askpass", env!("CARGO_BIN_EXE_orig-askpass"));
    let mut cmd = sandbox.nyckel(&["Are you sure you want to continue connecting (yes/no)? "]);
    cmd.env("NYCKEL_ENTRY", "router").env(
        "NYCKEL_ORIG_ASKPASS",
        sandbox.bin_dir().join("orig-askpass"),
    );

    let output = run(&mut cmd);

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"orig-answer\n");
    assert_eq!(sandbox.fake_store().count("read", "router"), 0);
}

// SC-05
#[test]
fn help_lists_pass_and_add_and_exits_0() {
    let sandbox = Sandbox::new();

    let output = run(&mut sandbox.nyckel(&["--help"]));

    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(
        stdout.contains("--pass") && stdout.contains("add"),
        "{stdout}"
    );
}

#[test]
fn version_prints_name_and_semver_and_exits_0() {
    let sandbox = Sandbox::new();

    let output = run(&mut sandbox.nyckel(&["--version"]));

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(is_version_line(&stdout), "{stdout:?}");
}

// SC-237
#[test]
fn version_and_diagnostics_use_the_new_name() {
    let sandbox = Sandbox::new();

    let version = run(&mut sandbox.nyckel(&["--version"]));
    let no_arguments = run(&mut sandbox.nyckel(&[]));

    assert_eq!(
        String::from_utf8(version.stdout).unwrap(),
        concat!("nyckel ", env!("CARGO_PKG_VERSION"), "\n")
    );
    let stderr = stderr_of(&no_arguments);
    assert!(stderr.starts_with("nyckel: "), "{stderr}");
}

/// Matches `^nyckel [0-9]+\.[0-9]+\.[0-9]+\n$` (SC-06) without a regex dependency.
fn is_version_line(text: &str) -> bool {
    let Some(version) = text
        .strip_prefix("nyckel ")
        .and_then(|rest| rest.strip_suffix('\n'))
    else {
        return false;
    };
    let parts: Vec<&str> = version.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

#[test]
fn generic_mode_passes_arguments_to_the_command_unchanged() {
    let sandbox = Sandbox::new();
    sandbox.catch_all_config("router");
    sandbox.install_script(
        "scp",
        r#"for a in "$@"; do printf '%s\0' "$a"; done > "$FAKE_SSH_RECORD_DIR/scp_argv""#,
    );

    let output = run(&mut sandbox.nyckel(&["--pass", "router", "--", "scp", "a", "b c", "", "-o"]));

    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        stderr_of(&output)
    );
    assert_eq!(sandbox.record_list("scp_argv"), ["a", "b c", "", "-o"]);
}

#[test]
fn generic_mode_with_unknown_command_exits_127() {
    let sandbox = Sandbox::new();
    sandbox.catch_all_config("router");

    let output = run(&mut sandbox.nyckel(&["--pass", "router", "--", "no-such-program-t01"]));

    assert_eq!(output.status.code(), Some(127));
    assert_eq!(
        stderr_of(&output),
        "nyckel: no-such-program-t01: not found\n"
    );
}

#[test]
fn usage_errors_exit_2_with_prefixed_diagnostic_and_start_nothing() {
    // The rows `foo` and `get router` are mapping-mode invocations since v0.2 (see mapping_basic.rs).
    let cases: [&[&str]; 3] = [&["--pass"], &[], &["--pass", "bad name", "x"]];
    for args in cases {
        let sandbox = Sandbox::new();

        let output = run(&mut sandbox.nyckel(args));

        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(stderr_of(&output).starts_with("nyckel: "), "{args:?}");
        assert!(
            !sandbox.records_dir().join("argv").exists(),
            "{args:?}: fake-ssh must not run"
        );
    }
}

#[test]
fn management_command_is_dispatched_to_the_store() {
    let sandbox = Sandbox::new();

    let output = run(&mut sandbox.nyckel(&["ls"]));

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"router\n");
}

/// Regular executable files directly inside `dir`, by name.
fn executables_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| {
            let meta = entry.metadata().unwrap();
            meta.is_file() && meta.permissions().mode() & 0o111 != 0
        })
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

/// NFR-05, NFR-06: a default-feature release build has only `nyckel`, no fake backend code,
/// and ignores `NYCKEL_TEST_BACKEND`. Builds into a private target directory so it cannot
/// block on the lock of the running test build.
#[test]
fn release_build_has_only_nyckel_and_ignores_the_test_backend() {
    let target = tempfile::tempdir().unwrap();
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let build = Command::new(cargo)
        .args(["build", "--release", "--locked", "--offline"])
        .arg("--manifest-path")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .arg("--target-dir")
        .arg(target.path())
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let release_dir = target.path().join("release");

    assert_eq!(executables_in(&release_dir), ["nyckel"]);

    let binary = fs::read(release_dir.join("nyckel")).unwrap();
    for forbidden in ["NYCKEL_TEST_BACKEND", CANARY, "FakeBackend"] {
        assert!(
            !contains(&binary, forbidden),
            "release binary contains {forbidden}"
        );
    }

    assert_delegates_an_unbound_request(&release_dir.join("nyckel"));
}

/// The release build with a filled state file and `NYCKEL_TEST_BACKEND` set. It gets an
/// original askpass: without one it asks on the terminal of whoever runs the tests, and is
/// stopped there as a background process. No wrapper binds the request, so it is delegated and
/// no password store (native in this build) is asked. That the fake backend is absent is shown by
/// the search of the binary above, and on Linux by the `release-checks` job.
fn assert_delegates_an_unbound_request(release: &Path) {
    let sandbox = Sandbox::new();
    fs::write(sandbox.state_file(), "release-probe\tstate-file-secret\n").unwrap();
    sandbox.install("orig-askpass", common::ORIG_ASKPASS_EXE);
    let mut cmd = Command::new(release);
    cmd.arg("Password:");
    sandbox.apply_env(&mut cmd);
    cmd.env("NYCKEL_ENTRY", "release-probe").env(
        "NYCKEL_ORIG_ASKPASS",
        sandbox.bin_dir().join("orig-askpass"),
    );

    let output = run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(output.stdout, b"orig-answer\n");
    assert!(!contains(&output.stderr, "state-file-secret"));
}
