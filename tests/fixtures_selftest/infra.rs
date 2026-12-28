//! Runner, sandbox environment, canary guard and fake-backend configuration.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use crate::common::pty::poll_until;
use crate::common::runner::{TimedOut, run_for, run_with_stdin};
use crate::common::{CANARY, FAKE_SSH_EXE, Sandbox, StoreMode};
use crate::text;

const WAIT: Duration = Duration::from_secs(10);

// --- runner ---

#[test]
fn runner_kills_the_whole_process_group_on_timeout_and_reports_it() {
    let pid_file = tempfile::NamedTempFile::new().unwrap();
    let script = format!("sleep 60 & echo $! > '{}'; wait", pid_file.path().display());
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", &script]);

    let result = run_for(&mut cmd, b"", Duration::from_secs(1));

    let timed_out = result.expect_err("a 60 s sleep must hit the 1 s timeout");
    assert_eq!(timed_out.after, Duration::from_secs(1));
    let sleeper: i32 = fs::read_to_string(pid_file.path())
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let gone = poll_until(WAIT, || {
        // SAFETY: signal 0 only checks that the process exists.
        unsafe { libc::kill(sleeper, 0) != 0 }
    });
    assert!(gone, "grandchild {sleeper} survived the group kill");
    assert_eq!(
        TimedOut {
            pid: timed_out.pid,
            after: timed_out.after
        },
        timed_out
    );
}

#[test]
fn runner_collects_output_and_feeds_stdin() {
    let mut cmd = Command::new("/bin/cat");

    let output = run_with_stdin(&mut cmd, b"hello");

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"hello");
}

#[test]
fn runner_does_not_hang_on_a_child_that_never_reads_a_large_stdin() {
    let mut cmd = Command::new("/usr/bin/true");

    let result = run_for(&mut cmd, &vec![b'x'; 4 << 20], Duration::from_secs(10));

    assert_eq!(result.expect("must finish").status.code(), Some(0));
}

// Linux refuses to execute a file that any process holds open for writing ("Text file busy"),
// and a process forked by another thread holds every descriptor of this one until its own exec.
// Each thread here installs an executable and starts it at once, while the others keep forking.
#[test]
fn a_freshly_installed_executable_can_be_started_while_other_threads_start_processes() {
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(install_and_start_repeatedly);
        }
    });
}

fn install_and_start_repeatedly() {
    let sandbox = Sandbox::new();
    for round in 0..40 {
        let (script, copy) = (format!("script{round}"), format!("copy{round}"));
        sandbox.install_script(&script, "exit 0");
        sandbox.install(&copy, FAKE_SSH_EXE);
        start(&sandbox, &script);
        start(&sandbox, &copy);
    }
}

/// Starts `bin/<name>` with `-V`, which a script ignores and fake-ssh answers with status 0.
fn start(sandbox: &Sandbox, name: &str) {
    let mut cmd = sandbox.command(sandbox.bin_dir().join(name));
    cmd.arg("-V");
    assert_eq!(sandbox.run(&mut cmd).status.code(), Some(0), "{name}");
}

// --- sandbox environment ---

#[test]
fn sandbox_environment_contains_exactly_the_documented_variables() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command("/usr/bin/env");

    let output = sandbox.run(&mut cmd);

    let mut keys: Vec<String> = text(output.stdout)
        .lines()
        .filter_map(|l| l.split_once('=').map(|(k, _)| k.to_owned()))
        .collect();
    keys.sort();
    let mut expected = vec![
        "FAKE_GIT_RECORD_DIR",
        "FAKE_OP_RECORD_DIR",
        "FAKE_OP_TABLE_FILE",
        "FAKE_ORIG_ASKPASS_RECORD_DIR",
        "FAKE_SCP_RECORD_DIR",
        "FAKE_SSH_CHILD_RECORD_DIR",
        "FAKE_SSH_RECORD_DIR",
        "HOME",
        "PATH",
        "SSH_PASS_TEST_BACKEND",
        "TMPDIR",
        "XDG_CONFIG_HOME",
    ];
    if cfg!(target_os = "linux") {
        expected.push("XDG_RUNTIME_DIR");
    }
    expected.sort_unstable();
    assert_eq!(keys, expected);
}

#[test]
fn sandbox_puts_its_bin_directory_first_in_path_and_locates_release_records_under_tmp_or_xdg() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.command("/usr/bin/env");

    let output = sandbox.run(&mut cmd);

    let env = text(output.stdout);
    let path = env.lines().find_map(|l| l.strip_prefix("PATH=")).unwrap();
    assert!(
        path.starts_with(&format!("{}:", sandbox.bin_dir().display())),
        "{path}"
    );
    let records = sandbox.release_record_dir();
    let variable = if cfg!(target_os = "linux") {
        "XDG_RUNTIME_DIR"
    } else {
        "TMPDIR"
    };
    let base = env
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{variable}=")))
        .unwrap();
    assert!(records.starts_with(base), "{records:?} is not below {base}");
    assert!(
        records.ends_with(if cfg!(target_os = "linux") {
            "ssh-pass".to_owned()
        } else {
            // SAFETY: getuid cannot fail.
            format!("ssh-pass-{}", unsafe { libc::getuid() })
        }),
        "{records:?}"
    );
}

// --- fake backend through the product ---

/// Runs `ssh-pass --pass <entry>` with fake-ssh asking one password prompt; the answer is
/// in the `answer` record under `records_dir`.
fn command_for_entry(sandbox: &Sandbox, entry: &str, records_dir: &Path) -> Command {
    fs::create_dir_all(records_dir).unwrap();
    let mut cmd = sandbox.ssh_pass(&["--pass", entry, "admin@10.0.0.1"]);
    cmd.env("FAKE_SSH_PROMPT", "admin@10.0.0.1's password: ")
        .env("FAKE_SSH_RECORD_DIR", records_dir);
    cmd
}

fn answer(records_dir: &Path) -> Vec<u8> {
    fs::read(records_dir.join("answer")).unwrap()
}

fn run_entry(sandbox: &Sandbox, entry: &str) -> (Output, Vec<u8>) {
    let output = sandbox.run(&mut command_for_entry(
        sandbox,
        entry,
        &sandbox.records_dir(),
    ));
    (output, answer(&sandbox.records_dir()))
}

#[test]
fn counters_are_exact_across_concurrent_ssh_pass_processes_sharing_the_state_file() {
    const PROCESSES: usize = 4;
    let sandbox = Sandbox::new();
    let mut commands: Vec<Command> = (0..PROCESSES)
        .map(|i| {
            command_for_entry(
                &sandbox,
                "router",
                &sandbox.records_dir().join(format!("run{i}")),
            )
        })
        .collect();

    thread::scope(|scope| {
        let handles: Vec<_> = commands
            .iter_mut()
            .map(|cmd| scope.spawn(|| crate::common::run(cmd)))
            .collect();
        for handle in handles {
            assert_eq!(handle.join().unwrap().status.code(), Some(0));
        }
    });

    let store = sandbox.fake_store();
    assert_eq!(store.count("read", "router"), PROCESSES as u64);
    // Each wrapper checks existence once (pre-flight) and its askpass reads once.
    assert_eq!(store.count("exists", "router"), PROCESSES as u64);
    assert_eq!(store.total_operations(), 2 * PROCESSES as u64);
}

#[test]
fn preloaded_store_releases_the_canary_and_counts_one_read() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    assert_eq!(
        store.total_operations(),
        0,
        "no state file yet means no operations"
    );

    let (output, answer) = run_entry(&sandbox, "router");

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(answer, CANARY.as_bytes());
    assert_eq!(store.count("read", "router"), 1);
    assert_eq!(store.entries(), ["router"]);
}

#[test]
fn configured_entries_foreign_items_and_labels_are_kept_apart() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    store
        .configure()
        .without_router()
        .labelled_entry("lab", "pw-lab", "ssh-pass: lab")
        .foreign("other", "it-test-1", "foreign-pw")
        .save();

    let (own, own_answer) = run_entry(&sandbox, "lab");
    let foreign_records = sandbox.records_dir().join("foreign");
    let foreign = sandbox.run(&mut command_for_entry(
        &sandbox,
        "it-test-1",
        &foreign_records,
    ));

    assert_eq!(own.status.code(), Some(0));
    assert_eq!(own_answer, b"pw-lab");
    // Pre-flight finds no such entry (exit 3): the foreign item is not in the namespace.
    assert_eq!(foreign.status.code(), Some(3));
    assert!(!foreign_records.join("answer").exists());
    assert_eq!(store.entries(), ["lab"]);
    assert_eq!(store.label_of("lab").as_deref(), Some("ssh-pass: lab"));
    assert_eq!(store.secret_of("it-test-1"), None);
}

#[test]
fn locked_store_whose_unlock_succeeds_releases_after_one_counted_unlock() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .mode(StoreMode::LockedUnlockSucceeds)
        .save();

    let (output, answer) = run_entry(&sandbox, "router");

    assert_eq!(output.status.code(), Some(0));
    assert_eq!(answer, CANARY.as_bytes());
    assert_eq!(sandbox.fake_store().count("unlock", "router"), 1);
}

#[test]
fn locked_store_whose_unlock_is_cancelled_releases_nothing() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .mode(StoreMode::LockedUnlockCancelled)
        .save();

    // The wrapper's pre-flight hits the locked store first: exit 4, fake-ssh never starts.
    let output = sandbox.run(&mut command_for_entry(
        &sandbox,
        "router",
        &sandbox.records_dir(),
    ));

    assert_eq!(output.status.code(), Some(4));
    assert!(!sandbox.records_dir().join("answer").exists());
    assert_eq!(sandbox.fake_store().count("unlock", "router"), 1);
    assert!(text(output.stderr).contains("access denied"));
}

#[test]
fn unavailable_store_fails_with_a_cause_and_releases_nothing() {
    let sandbox = Sandbox::new();
    sandbox
        .fake_store()
        .configure()
        .mode(StoreMode::Unavailable)
        .save();

    // The wrapper's pre-flight hits the unavailable store first: exit 5, fake-ssh never starts.
    let output = sandbox.run(&mut command_for_entry(
        &sandbox,
        "router",
        &sandbox.records_dir(),
    ));

    assert_eq!(output.status.code(), Some(5));
    assert!(!sandbox.records_dir().join("answer").exists());
    assert!(text(output.stderr).contains("unavailable"));
}

#[test]
fn blocked_read_waits_for_the_go_file_and_then_releases() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    store.configure().block_read().save();
    let mut cmd = command_for_entry(&sandbox, "router", &sandbox.records_dir());

    let released = AtomicBool::new(false);
    thread::scope(|scope| {
        let run = scope.spawn(|| {
            let output = crate::common::run(&mut cmd);
            // Finishing before the flag is set would mean it did not wait for the go file.
            (output, released.load(Ordering::SeqCst))
        });
        assert!(
            poll_until(WAIT, || store.count("read", "router") == 1),
            "read never started"
        );
        released.store(true, Ordering::SeqCst);
        store.release_read();

        let (output, was_released) = run.join().unwrap();
        assert!(was_released, "read returned before the go file existed");
        assert_eq!(output.status.code(), Some(0));
    });
    assert_eq!(answer(&sandbox.records_dir()), CANARY.as_bytes());
}

// --- config file helpers ---

#[test]
fn write_config_creates_the_file_with_mode_0600_under_xdg_config_home() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Sandbox::new();

    sandbox.write_config("text\n");

    let path = sandbox.config_path();
    assert_eq!(fs::read_to_string(&path).unwrap(), "text\n");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(path.ends_with("config/ssh-pass/config.toml"), "{path:?}");
    let mut probe = sandbox.command("/usr/bin/env");
    let env = text(sandbox.run(&mut probe).stdout);
    let expected = format!(
        "XDG_CONFIG_HOME={}",
        sandbox.config_path().ancestors().nth(2).unwrap().display()
    );
    assert!(env.lines().any(|l| l == expected), "{env}");
}

#[test]
fn write_config_mode_sets_exactly_the_given_permission_bits() {
    use std::os::unix::fs::PermissionsExt;
    let sandbox = Sandbox::new();

    sandbox.write_config_mode("x", 0o644);

    let mode = fs::metadata(sandbox.config_path())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o644);
}

#[test]
fn catch_all_config_holds_one_rule_that_matches_everything_and_names_the_entry() {
    let sandbox = Sandbox::new();

    sandbox.catch_all_config("router");

    assert_eq!(
        fs::read_to_string(sandbox.config_path()).unwrap(),
        "[[host]]\nmatch = \"*\"\nentry = \"router\"\n"
    );
}
