//! Release records (BR-05, BR-10, DN-04): created before the backend is read, one per ssh
//! process, safe against a bad directory, and cleaned up when stale (SC-30, SC-32 record rows,
//! SC-34, SC-35, SC-36, SC-76, SC-90, E-19, E-31, E-34).
//!
//! The abort itself belongs to the abort task; here it is observed as its stderr line, exit
//! status 1 and an empty answer.
#![cfg(feature = "test-backend")]

mod common;
#[path = "release/support.rs"]
mod support;

use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use common::{CANARY, Sandbox};
use support::{
    PASSWORD_PROMPT, generic, record_names, self_bound, stderr_of, text_record, when_exists,
    when_record_exists, wrapper,
};

const CANARY_LINE: &[u8] = b"canary-7f3a9c\n";

/// What the test saw of a record while the backend read was held.
struct Snapshot {
    names: Vec<String>,
    mode: u32,
    content: Vec<u8>,
}

fn snapshot_of(path: &Path) -> Snapshot {
    let dir = path.parent().unwrap();
    Snapshot {
        names: record_names(dir),
        mode: fs::metadata(path).unwrap().mode() & 0o777,
        content: fs::read(path).unwrap(),
    }
}

#[test]
fn record_of_the_requesting_process_exists_before_the_backend_read_and_holds_no_secret() {
    // SC-30, FR-22, BR-10 c.
    let sandbox = Sandbox::new();
    sandbox.fake_store().configure().block_read().save();
    let store = sandbox.fake_store();
    let seen = when_record_exists(sandbox.release_record_dir(), move |path| {
        let snapshot = snapshot_of(&path);
        store.release_read();
        snapshot
    });
    let mut cmd = wrapper(&sandbox, "router", PASSWORD_PROMPT);

    sandbox.run(&mut cmd);

    let seen = seen.join().unwrap();
    let identity = format!(
        "{}-{}",
        text_record(&sandbox, "pid"),
        text_record(&sandbox, "start")
    );
    assert_eq!(seen.names, [identity]);
    assert_eq!(seen.mode, 0o600);
    assert!(seen.content.len() <= 256, "{} bytes", seen.content.len());
    assert!(
        !seen
            .content
            .windows(CANARY.len())
            .any(|w| w == CANARY.as_bytes())
    );
    let text = String::from_utf8(seen.content).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text:?}");
    assert!(!lines[0].is_empty(), "boot ID line");
    assert_eq!(lines[1], "router");
}

/// Plain `scp` replaced by a script that starts two fake ssh processes one after another,
/// each recording into its own directory. Returns those directories.
fn two_ssh_processes(sandbox: &Sandbox) -> [PathBuf; 2] {
    let dirs = ["first", "second"].map(|name| sandbox.records_dir().join(name));
    let mut body = String::new();
    for dir in &dirs {
        fs::create_dir(dir).unwrap();
        body += &format!("FAKE_SSH_RECORD_DIR='{}' ssh -x host\n", dir.display());
    }
    sandbox.install_script("scp", &body);
    dirs
}

fn name_of_process_recorded_in(dir: &Path) -> String {
    let read = |file: &str| fs::read_to_string(dir.join(file)).unwrap();
    format!("{}-{}", read("pid"), read("start"))
}

#[test]
fn each_ssh_process_started_one_after_another_gets_its_own_release() {
    // SC-34, BR-05, A-05.
    let sandbox = Sandbox::new();
    let dirs = two_ssh_processes(&sandbox);
    let mut cmd = generic(&sandbox, PASSWORD_PROMPT, &["scp", "a", "b"]);

    let output = sandbox.run(&mut cmd);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    for dir in &dirs {
        assert_eq!(fs::read(dir.join("askpass_stdout")).unwrap(), CANARY_LINE);
    }
    assert_eq!(sandbox.fake_store().count("read", "router"), 2);
}

#[test]
fn records_of_exited_processes_are_removed_by_the_next_askpass_run() {
    // SC-36, E-34, BR-10 d: the second release removes the first record; a further run, even a
    // delegated one, removes the second.
    let sandbox = Sandbox::new();
    let [first, second] = two_ssh_processes(&sandbox);
    let mut scp = generic(&sandbox, PASSWORD_PROMPT, &["scp", "a", "b"]);
    sandbox.run(&mut scp);
    let records = sandbox.release_record_dir();

    assert_eq!(
        record_names(&records),
        [name_of_process_recorded_in(&second)],
        "the second askpass run removed the record of {}",
        first.display()
    );

    let mut later = self_bound(&sandbox, "ssh", "Enter passphrase for key '/k': ");
    sandbox.run(&mut later);

    assert_eq!(record_names(&records), Vec::<String>::new());
}

#[test]
fn concurrent_askpass_runs_for_one_ssh_process_release_once() {
    // SC-35, E-31, BR-05: exclusive create lets exactly one run through. The loser is aborted
    // (BR-13); fake-ssh ignores SIGTERM so that it stays alive to be observed.
    let sandbox = Sandbox::new();
    let mut cmd = wrapper(&sandbox, "router", PASSWORD_PROMPT);
    cmd.env("FAKE_SSH_CONCURRENT", "1")
        .env("FAKE_SSH_SIGTERM", "ignore");

    sandbox.run(&mut cmd);

    let answers = [sandbox.record("answer"), sandbox.record("answer.2")];
    let released = answers.iter().filter(|a| a.as_slice() == CANARY.as_bytes());
    assert_eq!(released.count(), 1, "{} answers differ", answers.len());
    assert!(
        answers.iter().any(Vec::is_empty),
        "the loser gave no answer"
    );
    assert_eq!(sandbox.fake_store().count("read", "router"), 1);
}

fn current_boot_id() -> String {
    let sandbox = Sandbox::new();
    let mut cmd = wrapper(&sandbox, "router", PASSWORD_PROMPT);
    sandbox.run(&mut cmd);
    let names = record_names(&sandbox.release_record_dir());
    let record = fs::read_to_string(sandbox.release_record_dir().join(&names[0])).unwrap();
    record.lines().next().unwrap().to_owned()
}

/// fake-ssh (self-bound) asks a delegated prompt first, answered by a script that waits for
/// `go`; meanwhile `plant(pid-start name)` places a record for fake-ssh; then it asks for the
/// password. Returns the sandbox for inspection.
fn password_after_planting(plant: impl FnOnce(&Path, &str) + Send + 'static) -> Sandbox {
    let sandbox = Sandbox::new();
    let go = sandbox.home_dir().join("go");
    sandbox.install_script(
        "orig-wait",
        r#"while [ ! -e "$GO" ]; do sleep 0.02; done; echo answered"#,
    );
    let prompts = format!("Enter passphrase for key '/k': \n{PASSWORD_PROMPT}");
    let mut cmd = self_bound(&sandbox, "ssh", &prompts);
    cmd.env("SSH_PASS_ORIG_ASKPASS", sandbox.bin_dir().join("orig-wait"))
        .env("GO", &go);
    let (records_dir, process_dir) = (sandbox.release_record_dir(), sandbox.records_dir());
    // `ancestors` is the last file fake-ssh records before it starts asking.
    let planted = when_exists(process_dir.join("ancestors"), move || {
        let read = |file: &str| fs::read_to_string(process_dir.join(file)).unwrap();
        let identity = format!("{}-{}", read("pid"), read("start"));
        DirBuilder::new().mode(0o700).create(&records_dir).unwrap();
        plant(&records_dir, &identity);
        fs::write(go, "").unwrap();
    });

    sandbox.run(&mut cmd);
    planted.join().unwrap();
    sandbox
}

fn assert_replaced_by_a_fresh_record(sandbox: &Sandbox, boot: &str) {
    assert_eq!(sandbox.record("askpass_stdout.2"), CANARY_LINE);
    let names = record_names(&sandbox.release_record_dir());
    let identity = format!(
        "{}-{}",
        text_record(sandbox, "pid"),
        text_record(sandbox, "start")
    );
    assert_eq!(names, [identity]);
    let content = fs::read_to_string(sandbox.release_record_dir().join(&names[0])).unwrap();
    assert_eq!(content, format!("{boot}\nrouter\n"));
}

#[test]
fn record_with_another_start_time_for_the_same_pid_does_not_block_a_release() {
    // SC-76 row 1, E-34: the PID was reused, so the record belongs to an earlier process.
    let boot = current_boot_id();
    let planted_boot = boot.clone();

    let sandbox = password_after_planting(move |dir, identity| {
        fs::write(
            dir.join(format!("{identity}1")),
            format!("{planted_boot}\nrouter\n"),
        )
        .unwrap();
    });

    assert_replaced_by_a_fresh_record(&sandbox, &boot);
}

#[test]
fn record_from_another_boot_does_not_block_a_release() {
    // SC-76 row 2, BR-18.
    let boot = current_boot_id();

    let sandbox = password_after_planting(|dir, identity| {
        fs::write(dir.join(identity), "boot-of-long-ago\nrouter\n").unwrap();
    });

    assert_replaced_by_a_fresh_record(&sandbox, &boot);
}

#[test]
fn symbolic_link_in_a_parent_of_the_record_directory_is_accepted() {
    // SC-90, BR-10 b: `/var` -> `/private/var` on macOS.
    let sandbox = Sandbox::new();
    let private = sandbox.home_dir().join("private");
    DirBuilder::new().mode(0o700).create(&private).unwrap();
    fs::create_dir(private.join("base")).unwrap();
    symlink(&private, sandbox.home_dir().join("link")).unwrap();
    let base = sandbox.home_dir().join("link/base");
    let variable = if cfg!(target_os = "linux") {
        "XDG_RUNTIME_DIR"
    } else {
        "TMPDIR"
    };
    let mut cmd = wrapper(&sandbox, "router", PASSWORD_PROMPT);
    cmd.env(variable, &base);

    sandbox.run(&mut cmd);

    assert_eq!(sandbox.record("askpass_stdout"), CANARY_LINE);
    assert_eq!(record_names(&private.join("base")).len(), 1);
}

/// Runs a password prompt with the record directory prepared by `prepare`, and checks the
/// attempt was refused (FR-58, E-19): reason on stderr, no answer, backend never read.
fn assert_refused_for(prepare: impl FnOnce(&Path), tidy: impl FnOnce(&Path)) {
    let sandbox = Sandbox::new();
    let dir = sandbox.release_record_dir();
    prepare(&dir);
    let mut cmd = wrapper(&sandbox, "router", PASSWORD_PROMPT);

    let output = sandbox.run(&mut cmd);
    tidy(&dir);

    let stderr = stderr_of(&output);
    assert!(
        stderr.starts_with("ssh-pass: cannot record attempt"),
        "{stderr}"
    );
    assert!(stderr.contains("aborting connection"), "{stderr}");
    assert_eq!(sandbox.record("askpass_status"), b"exit 1");
    assert_eq!(sandbox.record("answer"), b"");
    assert_eq!(sandbox.fake_store().count("read", "router"), 0);
}

fn private_dir(path: &Path) {
    DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn read_only_record_directory_aborts_without_reading() {
    assert_refused_for(
        |dir| {
            private_dir(dir);
            chmod(dir, 0o500);
        },
        |dir| chmod(dir, 0o700),
    );
}

#[test]
fn record_directory_open_to_everyone_aborts_without_reading() {
    assert_refused_for(
        |dir| {
            private_dir(dir);
            chmod(dir, 0o777);
        },
        |dir| chmod(dir, 0o700),
    );
}

#[test]
fn record_directory_that_is_a_symbolic_link_aborts_without_reading() {
    assert_refused_for(
        |dir| {
            let real = dir.with_file_name("real-dir");
            private_dir(&real);
            symlink(&real, dir).unwrap();
        },
        |_| {},
    );
}
