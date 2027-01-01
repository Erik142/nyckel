//! SC-66 / NFR-03 (FR-43 to FR-46): the canary secret never leaves the process that releases it,
//! except as the answer on the askpass pipe.
//!
//! Every test that uses `tests/common` already runs the canary guard when its sandbox is
//! dropped. This file adds the two things a per-test guard cannot say:
//! - a table of scenarios over every way nyckel runs (release, abort, delegation, pre-flight
//!   failures, every management command), checked for the canary on stdout and stderr and in
//!   the files left behind, with a positive control that the release scenarios really carry it
//!   on the askpass pipe;
//! - a check that no test file runs nyckel outside the guard.
//!
//! `fill` types the secret into a tmux pane, so it has a sweep of its own (SC-316), which also
//! looks at the running processes and at what the tmux server keeps. So has the picker of a pick run
//! (SC-356, `picker`), which needs a terminal.
#![cfg(feature = "test-backend")]

mod common;
mod pick_support;
#[path = "canary_sweep/picker.rs"]
mod picker;
#[path = "release/support.rs"]
mod support;

use std::fs;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};

use common::pty::{WAIT, poll_until};
use common::runner::kill_group;
use common::tmux::{Pick, READS_ONE_BYTE, Tmux, TmuxFault};
use common::{CANARY, Sandbox, StoreMode, run_with_stdin, stderr_of};
use support::{PASSWORD_PROMPT, askpass_env, generic, install_orig_askpass, self_bound, wrapper};

/// Runs one scenario and returns every process output it produced.
type Scenario = fn(&Sandbox) -> Vec<Output>;

/// A scenario and whether it contains a release (FR-21): the only place where the canary may
/// appear, as the answer ssh reads from the askpass pipe.
struct Case {
    name: &'static str,
    releases: bool,
    /// How each run ends, in order: an exit status, or a signal as its negated number. Without
    /// this a scenario that dies early would pass as "no leak".
    ends: &'static [i32],
    run: Scenario,
}

fn managed(sandbox: &Sandbox, args: &[&str], stdin: &str) -> Vec<Output> {
    vec![run_with_stdin(&mut sandbox.nyckel(args), stdin.as_bytes())]
}

fn plain_release(sandbox: &Sandbox) -> Vec<Output> {
    vec![sandbox.run(&mut wrapper(sandbox, "router", PASSWORD_PROMPT))]
}

fn generic_release(sandbox: &Sandbox) -> Vec<Output> {
    let mut cmd = generic(sandbox, PASSWORD_PROMPT, &["scp", "a", "b"]);
    vec![sandbox.run(&mut cmd)]
}

/// `-v` writes debug lines about every decision (BR-35, FR-163, FR-174): none may carry the
/// secret (SC-66, `-v` row). The wrapper's `-v` reaches askpass as `NYCKEL_VERBOSE=1`.
fn plain_release_verbose(sandbox: &Sandbox) -> Vec<Output> {
    let orig = install_orig_askpass(sandbox);
    let mut cmd = sandbox.nyckel(&["-v", "--pass", "router", "admin@10.0.0.1"]);
    cmd.env("FAKE_SSH_PROMPTS", PASSWORD_PROMPT)
        .env("SSH_ASKPASS", orig);
    vec![sandbox.run(&mut cmd)]
}

fn generic_release_verbose(sandbox: &Sandbox) -> Vec<Output> {
    let orig = install_orig_askpass(sandbox);
    sandbox.catch_all_config("router");
    let args = ["-v", "--pass", "router", "--", "scp", "a", "b"];
    let mut cmd = sandbox.nyckel(&args);
    cmd.env("FAKE_SSH_PROMPTS", PASSWORD_PROMPT)
        .env("SSH_ASKPASS", orig);
    vec![sandbox.run(&mut cmd)]
}

fn second_prompt_abort_verbose(sandbox: &Sandbox) -> Vec<Output> {
    let prompts = format!("(admin@10.0.0.1) Password: \n{PASSWORD_PROMPT}");
    let mut cmd = self_bound(sandbox, "ssh", &prompts);
    cmd.env("NYCKEL_VERBOSE", "1");
    vec![sandbox.run(&mut cmd)]
}

fn delegated_unbound_destination_verbose(sandbox: &Sandbox) -> Vec<Output> {
    let orig = install_orig_askpass(sandbox);
    sandbox.write_config("[[host]]\nmatch = \"other@host\"\nentry = \"router\"\n");
    let args = [
        "-v",
        "--pass",
        "router",
        "--",
        "ssh-runner",
        "admin@10.0.0.1",
    ];
    let mut cmd = sandbox.nyckel(&args);
    cmd.env("FAKE_SSH_PROMPTS", PASSWORD_PROMPT)
        .env("SSH_ASKPASS", orig);
    vec![sandbox.run(&mut cmd)]
}

fn second_prompt_abort(sandbox: &Sandbox) -> Vec<Output> {
    let prompts = format!("(admin@10.0.0.1) Password: \n{PASSWORD_PROMPT}");
    vec![sandbox.run(&mut self_bound(sandbox, "ssh", &prompts))]
}

fn delegated_other_prompt(sandbox: &Sandbox) -> Vec<Output> {
    let mut cmd = wrapper(sandbox, "router", "Enter passphrase for key '/k': ");
    vec![sandbox.run(&mut cmd)]
}

fn unbound_requester(sandbox: &Sandbox) -> Vec<Output> {
    let mut cmd = sandbox.nyckel(&[PASSWORD_PROMPT]);
    askpass_env(sandbox, &mut cmd, "");
    vec![sandbox.run(&mut cmd)]
}

fn entry_missing_at_prompt(sandbox: &Sandbox) -> Vec<Output> {
    sandbox.fake_store().configure().without_router().save();
    vec![sandbox.run(&mut self_bound(sandbox, "ssh", PASSWORD_PROMPT))]
}

fn backend_locked_and_cancelled(sandbox: &Sandbox) -> Vec<Output> {
    let mode = StoreMode::LockedUnlockCancelled;
    sandbox.fake_store().configure().mode(mode).save();
    vec![sandbox.run(&mut wrapper(sandbox, "router", PASSWORD_PROMPT))]
}

fn backend_unavailable(sandbox: &Sandbox) -> Vec<Output> {
    sandbox
        .fake_store()
        .configure()
        .mode(StoreMode::Unavailable)
        .save();
    vec![sandbox.run(&mut wrapper(sandbox, "router", PASSWORD_PROMPT))]
}

/// The canary is the secret being stored: it passes through the management commands' input.
fn management_commands_with_the_canary_as_input(sandbox: &Sandbox) -> Vec<Output> {
    let secret = format!("{CANARY}\n");
    vec![
        managed(sandbox, &["set", "sw1"], &secret).remove(0),
        managed(sandbox, &["add", "sw1"], &secret).remove(0),
        managed(sandbox, &["add", "sw2"], &secret).remove(0),
        managed(sandbox, &["ls"], "").remove(0),
        managed(sandbox, &["rm", "sw1"], "").remove(0),
    ]
}

fn secret_given_as_an_argument(sandbox: &Sandbox) -> Vec<Output> {
    managed(sandbox, &["set", "sw1", CANARY], "")
}

/// The canary is every old secret: one that is copied, one whose read is denied, one that is too
/// long, and with `--delete-old` one that is deleted, one that differs and one of two items.
fn migrate_with_the_canary_in_the_old_entries(sandbox: &Sandbox) -> Vec<Output> {
    let store = sandbox.fake_store();
    let old = store.configure().without_router().old_entry("sw1", CANARY);
    old.save();
    let copied = managed(sandbox, &["migrate"], "").remove(0);
    assert_eq!(store.secret_of("sw1").as_deref(), Some(CANARY));
    let again = managed(sandbox, &["migrate"], "").remove(0);
    let failing = store.configure().without_router();
    failing
        .old_entry("sw2", CANARY)
        .old_entry("sw3", &CANARY.repeat(80))
        .fault("old-read", "sw2", "denied")
        .save();
    let failed = managed(sandbox, &["migrate"], "").remove(0);
    let deleting = store.configure().without_router().entry("sw2", "other");
    deleting
        .old_entry("sw1", CANARY)
        .old_entry("sw2", CANARY)
        .old_entry("sw3", CANARY)
        .old_entry("sw3", CANARY)
        .save();
    let deleted = managed(sandbox, &["migrate", "--delete-old"], "").remove(0);
    assert_eq!(store.old_entries().len(), 3, "only sw1 is deleted");
    vec![copied, again, failed, deleted]
}

const ABORTED: i32 = -libc::SIGTERM;

const CASES: [Case; 15] = [
    Case {
        name: "plain wrapper release",
        releases: true,
        ends: &[0],
        run: plain_release,
    },
    Case {
        name: "generic mode release",
        releases: true,
        ends: &[0],
        run: generic_release,
    },
    Case {
        name: "second prompt aborts",
        releases: true,
        ends: &[ABORTED],
        run: second_prompt_abort,
    },
    Case {
        name: "plain wrapper release with -v",
        releases: true,
        ends: &[0],
        run: plain_release_verbose,
    },
    Case {
        name: "generic mode release with -v",
        releases: true,
        ends: &[0],
        run: generic_release_verbose,
    },
    Case {
        name: "second prompt aborts with -v",
        releases: true,
        ends: &[ABORTED],
        run: second_prompt_abort_verbose,
    },
    Case {
        name: "unbound destination delegated with -v",
        releases: false,
        ends: &[0],
        run: delegated_unbound_destination_verbose,
    },
    Case {
        name: "other prompt delegated",
        releases: false,
        ends: &[0],
        run: delegated_other_prompt,
    },
    Case {
        name: "unbound requester delegated",
        releases: false,
        ends: &[0],
        run: unbound_requester,
    },
    Case {
        name: "entry missing at prompt time",
        releases: false,
        ends: &[ABORTED],
        run: entry_missing_at_prompt,
    },
    Case {
        name: "backend locked, unlock cancelled",
        releases: false,
        ends: &[4],
        run: backend_locked_and_cancelled,
    },
    Case {
        name: "backend unavailable",
        releases: false,
        ends: &[5],
        run: backend_unavailable,
    },
    Case {
        name: "management commands carrying the canary",
        releases: false,
        ends: &[0, 7, 0, 0, 0],
        run: management_commands_with_the_canary_as_input,
    },
    Case {
        name: "migrate with the canary in the old entries",
        releases: false,
        ends: &[0, 0, 1, 1],
        run: migrate_with_the_canary_in_the_old_entries,
    },
    Case {
        name: "secret passed as an argument",
        releases: false,
        ends: &[2],
        run: secret_given_as_an_argument,
    },
];

fn contains_canary(bytes: &[u8]) -> bool {
    bytes.windows(CANARY.len()).any(|w| w == CANARY.as_bytes())
}

/// The askpass answers that fake-ssh read: the only records allowed to hold the secret.
fn released_secret_on_the_pipe(sandbox: &Sandbox) -> bool {
    fs::read_dir(sandbox.records_dir())
        .expect("record directory")
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("askpass_stdout")
        })
        .any(|e| fs::read(e.path()).is_ok_and(|bytes| contains_canary(&bytes)))
}

fn all_stderr(outputs: &[Output]) -> String {
    outputs.iter().map(stderr_of).collect()
}

fn end_of(output: &Output) -> i32 {
    let signal = || -output.status.signal().expect("an exit status or a signal");
    output.status.code().unwrap_or_else(signal)
}

#[test]
fn the_canary_appears_only_on_the_askpass_pipe_of_a_release() {
    for case in &CASES {
        let sandbox = Sandbox::new();

        let outputs = (case.run)(&sandbox);

        let ends: Vec<i32> = outputs.iter().map(end_of).collect();
        assert_eq!(ends, case.ends, "{}: {}", case.name, all_stderr(&outputs));
        for (i, output) in outputs.iter().enumerate() {
            assert!(
                !contains_canary(&output.stdout),
                "{}: stdout of run {i}",
                case.name
            );
            assert!(
                !contains_canary(&output.stderr),
                "{}: stderr of run {i}",
                case.name
            );
        }
        assert_eq!(
            released_secret_on_the_pipe(&sandbox),
            case.releases,
            "{}: canary on the askpass pipe",
            case.name
        );
        let leaks = sandbox.canary_findings();
        assert!(
            leaks.is_empty(),
            "{}: canary leaked into {leaks:?}",
            case.name
        );
    }
}

#[test]
fn the_scan_sees_the_state_file_and_ignores_it() {
    // Control for the table above: the canary does rest in the store, and the guard accepts
    // that, so a clean result is not an empty scan.
    let sandbox = Sandbox::new();

    managed(&sandbox, &["set", "sw1"], &format!("{CANARY}\n"));

    let state = fs::read(sandbox.state_file()).expect("state file");
    assert!(contains_canary(&state));
    assert_eq!(sandbox.canary_findings(), Vec::<String>::new());
}

/// Arguments and environment of `child` and of every process that names a path of `sandbox`.
fn processes_of(sandbox: &Sandbox, child: &Child) -> String {
    let mut ps = sandbox.command("/bin/ps");
    let output = common::run(ps.args(["axeww", "-o", "pid=,command="]));
    let home = sandbox.home_dir();
    let root = home.parent().unwrap().to_string_lossy();
    let is_child = |line: &str| line.trim_start().starts_with(&format!("{} ", child.id()));
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| is_child(line) || line.contains(&*root))
        .map(|line| format!("{line}\n"))
        .collect()
}

/// Runs `fill` and looks at its processes and files until it ends. Returns its output, the
/// processes seen and the files with the canary.
fn watch_fill(sandbox: &Sandbox, cmd: &mut Command) -> (Output, String, Vec<String>) {
    let mut child = common::guarded(cmd)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (mut processes, mut leaks) = (String::new(), Vec::new());
    let ended = poll_until(WAIT, || {
        processes += &processes_of(sandbox, &child);
        leaks.extend(sandbox.canary_findings());
        child.try_wait().unwrap().is_some()
    });
    if !ended {
        kill_group(child.id());
    }
    let output = child.wait_with_output().unwrap();
    assert!(ended, "still running: {}", stderr_of(&output));
    leaks.extend(sandbox.canary_findings());
    (output, processes, leaks)
}

// SC-316: FR-286
#[test]
fn the_secret_appears_only_in_the_pane() {
    let typed = format!("{CANARY}\r");
    let runs = [
        ("exec /bin/cat", 0, typed.as_str()),
        // Ends with E-105, and the next one with E-104.
        (READS_ONE_BYTE, 1, &CANARY[..1]),
        ("sleep 3; exec /bin/cat", 1, ""),
    ];
    for (reader, status, in_pane) in runs {
        let sandbox = Sandbox::new();
        let Some(tmux) = Tmux::start(&sandbox) else {
            return;
        };
        let store = sandbox.fake_store();
        let config = store.configure().without_router();
        config.entry("lab", CANARY).save();
        tmux.inject(&TmuxFault::ReplaceReader(reader));
        tmux.pick(Pick::Line(1));
        let target = tmux.password_prompt("target");

        let (output, processes, leaks) = watch_fill(&sandbox, &mut tmux.fill(&target, &[]));

        let stderr = stderr_of(&output);
        assert_eq!(output.status.code(), Some(status), "{reader}: {stderr}");
        assert_eq!(output.stdout, b"", "{reader}");
        assert!(!stderr.contains(CANARY), "{reader}: stderr");
        assert_eq!(leaks, Vec::<String>::new(), "{reader}");
        assert!(!processes.contains(CANARY), "{reader}: a process");
        let (buffers, messages) = tmux.buffers_and_messages();
        assert_eq!(buffers, "", "{reader}");
        assert!(!messages.contains(CANARY), "{reader}: the message log");
        // Controls: the pane has the secret, the log has the calls, and `ps` showed nyckel and,
        // where one waits, the reader with its FIFO.
        assert_eq!(tmux.typed_into(&target), in_pane, "{reader}");
        assert!(messages.contains("pipe-pane"), "{reader}: {messages}");
        assert!(processes.contains("fill --pane"), "{reader}: {processes}");
        let waited = processes.contains("nyckel-fill-");
        assert!(waited || status == 0, "{reader}: {processes}");
    }
}

/// Test files that run nyckel against the real OS store, not the fake one: there is no
/// canary in them to leak, and they carry their own guard (`NYCKEL_NATIVE_TESTS`).
const NATIVE: [&str; 2] = ["native_keychain.rs", "native_secret_service.rs"];

#[test]
fn every_test_file_that_runs_nyckel_is_under_the_canary_guard() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut unguarded = Vec::new();
    for entry in fs::read_dir(&dir).expect("tests directory").flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(".rs") || NATIVE.contains(&name.as_str()) {
            continue;
        }
        let source = fs::read_to_string(entry.path()).expect("read test source");
        let runs_nyckel = ["nyckel_exe", "CARGO_BIN_EXE_nyckel", ".nyckel("]
            .iter()
            .any(|way| source.contains(way));
        let code: String = source
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let guarded = code.contains("Sandbox::new(") || code.contains("canary::assert_clean(");
        if runs_nyckel && !guarded {
            unguarded.push(name);
        }
    }
    assert!(unguarded.is_empty(), "no canary guard in: {unguarded:?}");
}
