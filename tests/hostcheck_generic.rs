//! The host check at the password prompt in generic mode (SC-134 to SC-139, SC-146, SC-147,
//! SC-152 row 3; FR-144 to FR-149, BR-32, E-59 to E-61). Askpass decides from the process's
//! own arguments, never from the prompt.
#![cfg(feature = "test-backend")]

mod common;
#[path = "release/support.rs"]
mod support;

use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use common::executable::copy_executable;
use common::{FAKE_SSH_EXE, Sandbox, stderr_of};
use support::{ORIG_ANSWER, install_orig_askpass, record_names, text_record};

const GOOD_PROMPT: &str = "admin@good's password: ";
const CANARY_ANSWER: &str = "canary-7f3a9c";
const SC134_CONFIG: &str = "[[host]]\nmatch = \"admin@good\"\nentry = \"router\"\n\
     [[host]]\nmatch = \"*@good\"\nentry = \"other\"\n\
     [[host]]\nmatch = \"*@*.lan\"\nentry = \"router\"\n";
const CATCH_ALL: &str = "[[host]]\nmatch = \"*\"\nentry = \"router\"\n";

/// `ssh-pass --pass router -- ssh-runner <runner_args>` with `config`, the original askpass
/// `orig-askpass` and a fake-ssh that asks `prompt` once.
fn generic(sandbox: &Sandbox, config: &str, prompt: &str, runner_args: &[&str]) -> Command {
    let orig = install_orig_askpass(sandbox);
    sandbox.write_config(config);
    let mut args = vec!["--pass", "router", "--", "ssh-runner"];
    args.extend_from_slice(runner_args);
    let mut cmd = sandbox.ssh_pass(&args);
    cmd.env("SSH_ASKPASS", orig).env("FAKE_SSH_PROMPT", prompt);
    cmd
}

fn run_ok(sandbox: &Sandbox, cmd: &mut Command) -> Output {
    let output = sandbox.run(cmd);
    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    output
}

fn answer(sandbox: &Sandbox) -> String {
    text_record(sandbox, "answer")
}

fn g_invocations(sandbox: &Sandbox) -> usize {
    text_record(sandbox, "invocations")
        .lines()
        .filter(|line| *line == "G")
        .count()
}

fn reads(sandbox: &Sandbox) -> u64 {
    sandbox.fake_store().count("read", "router")
}

fn orig_answer() -> String {
    String::from_utf8(ORIG_ANSWER.to_vec())
        .unwrap()
        .trim_end()
        .to_owned()
}

fn not_bound_line(destination: &str) -> String {
    format!("ssh-pass: entry 'router' is not bound to {destination}; prompt delegated")
}

// SC-134
#[test]
fn sc134_the_destination_of_the_process_decides_not_the_prompt() {
    let rows = [
        ("admin@good", CANARY_ANSWER, None, 1),
        ("bob@good", "orig-answer", Some("bob@good"), 0),
        ("admin@SW.lan", CANARY_ANSWER, None, 1),
        ("admin@evil", "orig-answer", Some("admin@evil"), 0),
    ];
    for (destination, wanted, not_bound, read_count) in rows {
        let sandbox = Sandbox::new();
        let mut cmd = generic(&sandbox, SC134_CONFIG, GOOD_PROMPT, &[destination]);

        let output = run_ok(&sandbox, &mut cmd);

        assert_eq!(answer(&sandbox), wanted, "{destination}");
        assert_eq!(reads(&sandbox), read_count, "{destination}");
        let stderr = stderr_of(&output);
        match not_bound {
            Some(shown) => {
                assert!(
                    stderr.contains(&not_bound_line(shown)),
                    "{destination}: {stderr}"
                );
                assert!(record_names(&sandbox.release_record_dir()).is_empty());
            }
            None => assert_eq!(stderr, "", "{destination}"),
        }
    }
}

// SC-135
#[test]
fn sc135_one_run_releases_to_the_bound_process_and_not_to_the_other() {
    let sandbox = Sandbox::new();
    let config = "[[host]]\nmatch = \"admin@good.example\"\nentry = \"router\"\n";
    let prompt = "admin@good.example's password: ";
    // One generic-mode run, two ssh processes, each with its own record directory.
    let (good, evil) = (
        sandbox.records_dir().join("good"),
        sandbox.records_dir().join("evil"),
    );
    fs::create_dir(&good).unwrap();
    fs::create_dir(&evil).unwrap();
    sandbox.install_script(
        "two",
        &format!(
            "FAKE_SSH_RECORD_DIR='{}' ssh-runner admin@good.example\n\
             FAKE_SSH_RECORD_DIR='{}' ssh-runner admin@evil.example",
            good.display(),
            evil.display()
        ),
    );
    sandbox.write_config(config);
    let orig = install_orig_askpass(&sandbox);
    let mut cmd = sandbox.ssh_pass(&["--pass", "router", "--", "two"]);
    cmd.env("SSH_ASKPASS", orig).env("FAKE_SSH_PROMPT", prompt);

    let output = run_ok(&sandbox, &mut cmd);

    let read = |dir: &Path, name: &str| fs::read(dir.join(name)).unwrap();
    assert_eq!(read(&good, "askpass_stdout"), b"canary-7f3a9c\n");
    assert_eq!(read(&evil, "askpass_stdout"), ORIG_ANSWER);
    for name in fs::read_dir(&evil).unwrap().flatten() {
        let bytes = fs::read(name.path()).unwrap_or_default();
        assert!(!String::from_utf8_lossy(&bytes).contains(CANARY_ANSWER));
    }
    assert!(stderr_of(&output).contains(&not_bound_line("admin@evil.example")));
    assert_eq!(reads(&sandbox), 1);
}

/// One row of SC-136: environment of fake-ssh's `-G`, options of the runner and the cause.
struct Undeterminable {
    knobs: &'static [(&'static str, &'static str)],
    runner_args: &'static [&'static str],
    cause: &'static str,
}

const SC136_ROWS: [Undeterminable; 5] = [
    Undeterminable {
        knobs: &[("FAKE_SSH_G_OMIT", "both")],
        runner_args: &["admin@h"],
        cause: "no user or hostname",
    },
    Undeterminable {
        knobs: &[
            ("FAKE_SSH_G_EXIT", "255"),
            ("FAKE_SSH_G_STDERR", "bad config\n"),
        ],
        runner_args: &["admin@h"],
        cause: "bad config",
    },
    Undeterminable {
        knobs: &[("FAKE_SSH_G_SLEEP_MS", "30000")],
        runner_args: &["admin@h"],
        cause: "timed out",
    },
    Undeterminable {
        knobs: &[],
        runner_args: &["--unset", "SSH_PASS_BINDING", "admin@h"],
        cause: "no binding data",
    },
    Undeterminable {
        knobs: &[],
        runner_args: &["--set", "SSH_PASS_BINDING=garbage", "admin@h"],
        cause: "invalid binding data",
    },
];

// SC-136
#[test]
fn sc136_an_undeterminable_destination_is_delegated_with_its_cause() {
    for row in SC136_ROWS {
        let cause = row.cause;
        let sandbox = Sandbox::new();
        let prompt = "admin@h's password: ";
        let mut cmd = generic(&sandbox, CATCH_ALL, prompt, row.runner_args);
        cmd.envs(row.knobs.iter().copied());
        let started = Instant::now();

        let output = run_ok(&sandbox, &mut cmd);

        // The slowest row's `ssh -G` sleeps 30 s, so under 20 s means the 5 s deadline (not the
        // child finishing) ended it; the wide bound keeps a loaded CI runner from flaking.
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(20), "{cause}: {elapsed:?}");
        assert_eq!(answer(&sandbox), "orig-answer", "{cause}");
        let stderr = stderr_of(&output);
        let line = "ssh-pass: cannot determine the destination of ssh process ";
        assert!(stderr.contains(line), "{stderr}");
        assert!(
            stderr.contains(&format!(": {cause}; prompt delegated")),
            "{stderr}"
        );
        assert_eq!(reads(&sandbox), 0, "{cause}");
    }
}

fn canonical(path: &Path) -> String {
    fs::canonicalize(path).unwrap().display().to_string()
}

// SC-137
#[test]
fn sc137_ssh_g_runs_the_requesters_own_executable_arguments_and_directory() {
    let sandbox = Sandbox::new();
    let (outside, workdir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let copy = outside.path().join("ssh");
    copy_executable(FAKE_SSH_EXE, &copy);
    let config = "[[host]]\nmatch = \"admin@h\"\nentry = \"router\"\n";
    let (copy_arg, dir_arg) = (copy.to_str().unwrap(), workdir.path().to_str().unwrap());
    let args = [
        "--exe", copy_arg, "--chdir", dir_arg, "-F", "cfg", "-p", "2222", "admin@h",
    ];
    let mut cmd = generic(&sandbox, config, "admin@h's password: ", &args);

    run_ok(&sandbox, &mut cmd);

    assert_eq!(
        sandbox.record_list("argv_G"),
        ["-G", "-F", "cfg", "-p", "2222", "admin@h"]
    );
    assert_eq!(text_record(&sandbox, "exe_G"), canonical(&copy));
    assert_eq!(text_record(&sandbox, "cwd_G"), canonical(workdir.path()));
    assert!(text_record(&sandbox, "fds_G").starts_with("0 null\n"));
    assert_eq!(answer(&sandbox), CANARY_ANSWER);
}

/// Waits until the process the wrapper turned into (`ssh-runner --wait <go>`) exists.
fn wait_for_runner(go: &Path) {
    let pattern = format!("^ssh-runner --wait {}", go.display());
    support::wait_until("the runner to wait", || {
        Command::new("pgrep")
            .args(["-f", &pattern])
            .output()
            .is_ok_and(|out| out.status.success())
    });
}

// SC-138, E-64
#[test]
fn sc138_the_binding_is_fixed_when_the_wrapper_starts() {
    let sandbox = Sandbox::new();
    let config = "[[host]]\nmatch = \"admin@h\"\nentry = \"router\"\n";
    let go = sandbox.records_dir().join("go");
    let go_arg = go.to_str().unwrap().to_owned();
    let mut cmd = generic(
        &sandbox,
        config,
        "admin@h's password: ",
        &["--wait", &go_arg, "admin@h"],
    );
    let rewritten = "[[host]]\nmatch = \"admin@h\"\nentry = \"other\"\n";
    let config_path = sandbox.config_path();
    let editor = std::thread::spawn(move || {
        wait_for_runner(&go);
        fs::write(config_path, rewritten).unwrap();
        fs::write(&go, "").unwrap();
    });

    run_ok(&sandbox, &mut cmd);

    editor.join().unwrap();
    assert_eq!(answer(&sandbox), CANARY_ANSWER);
}

// SC-139
#[test]
fn sc139_only_a_password_prompt_of_generic_or_matched_mapping_mode_runs_ssh_g() {
    let config = "[[host]]\nmatch = \"admin@good\"\nentry = \"router\"\n";
    let passphrase = "Enter passphrase for key '/k': ";
    let rows: [(&[&str], &str, &str, usize); 5] = [
        (
            &["--pass", "router", "--", "ssh", "admin@good"],
            GOOD_PROMPT,
            CANARY_ANSWER,
            1,
        ),
        (
            &["--pass", "router", "--", "ssh", "admin@evil"],
            "admin@evil's password: ",
            "orig-answer",
            1,
        ),
        (
            &["--pass", "router", "admin@evil"],
            "admin@evil's password: ",
            CANARY_ANSWER,
            0,
        ),
        (
            &["--pass", "router", "--", "ssh", "admin@good"],
            passphrase,
            "orig-answer",
            0,
        ),
        (&["admin@good"], GOOD_PROMPT, CANARY_ANSWER, 2),
    ];
    for (args, prompt, wanted, g) in rows {
        let sandbox = Sandbox::new();
        let orig = install_orig_askpass(&sandbox);
        sandbox.write_config(config);
        let mut cmd = sandbox.ssh_pass(args);
        cmd.env("SSH_ASKPASS", orig).env("FAKE_SSH_PROMPT", prompt);

        run_ok(&sandbox, &mut cmd);

        assert_eq!(answer(&sandbox), wanted, "{args:?} {prompt}");
        assert_eq!(g_invocations(&sandbox), g, "{args:?} {prompt}");
    }
}

// SC-146
#[test]
fn sc146_a_nested_ssh_is_delegated_without_a_host_check() {
    let sandbox = Sandbox::new();
    let mut cmd = generic(&sandbox, CATCH_ALL, "admin@h's password: ", &["admin@h"]);
    cmd.env("FAKE_SSH_CHILD", sandbox.bin_dir().join("ssh"))
        .env("FAKE_SSH_CHILD_PROMPTS", "jump@j's password: ");

    let output = run_ok(&sandbox, &mut cmd);

    assert_eq!(sandbox.record_in("child", "askpass_stdout"), ORIG_ANSWER);
    let stderr = stderr_of(&output);
    assert!(!stderr.contains("not bound"), "{stderr}");
    assert!(
        !stderr.contains("cannot determine the destination"),
        "{stderr}"
    );
    assert_eq!(answer(&sandbox), CANARY_ANSWER);
    assert_eq!(g_invocations(&sandbox), 1);
}

// SC-147: E-59 beats E-18
#[test]
fn sc147_an_invalid_entry_name_is_delegated_not_aborted() {
    let sandbox = Sandbox::new();
    let args = ["--set", "SSH_PASS_ENTRY=bad name", "admin@h"];
    let mut cmd = generic(&sandbox, CATCH_ALL, "admin@h's password: ", &args);

    let output = run_ok(&sandbox, &mut cmd);

    assert_eq!(answer(&sandbox), orig_answer());
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("ssh-pass: entry 'bad name' is not bound to admin@h; prompt delegated"),
        "{stderr}"
    );
    assert!(!stderr.contains("aborting connection"), "{stderr}");
    assert_eq!(reads(&sandbox), 0);
}

// SC-152 row 3
#[test]
fn sc152_a_catch_all_rule_releases_to_any_destination() {
    let sandbox = Sandbox::new();
    let mut cmd = generic(
        &sandbox,
        CATCH_ALL,
        "admin@evil.example's password: ",
        &["admin@evil.example"],
    );

    run_ok(&sandbox, &mut cmd);

    assert_eq!(answer(&sandbox), CANARY_ANSWER);
    assert_eq!(reads(&sandbox), 1);
}

// SC-145 row 1
#[test]
fn sc145_a_second_prompt_aborts_without_a_second_host_check() {
    let sandbox = Sandbox::new();
    let prompts = "admin@h's password: \nadmin@h's password: ";
    let mut cmd = generic(&sandbox, CATCH_ALL, "", &["admin@h"]);
    cmd.env("FAKE_SSH_PROMPTS", prompts)
        .env("FAKE_SSH_SIGTERM", "catch")
        .env("FAKE_SSH_G_FAIL_FROM_SECOND", "1");

    let output = sandbox.run(&mut cmd);

    let stderr = stderr_of(&output);
    assert_eq!(sandbox.record("askpass_stdout"), b"canary-7f3a9c\n");
    assert!(stderr.contains("aborting connection"), "{stderr}");
    assert!(
        !stderr.contains("cannot determine the destination"),
        "{stderr}"
    );
    assert!(!sandbox.record("sigterm_arrival").is_empty());
    assert_eq!(g_invocations(&sandbox), 1);
    assert_eq!(reads(&sandbox), 1);
}
