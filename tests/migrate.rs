//! `nyckel migrate`: copies the entries of the old service (FR-259 to FR-265, BR-54 to BR-56,
//! E-83, E-85 to E-91). `--delete-old` is in `migrate_delete_old.rs`.
#![cfg(feature = "test-backend")]

mod common;
mod migrate_support;

use std::process::{Child, Output};

use common::fake_store::StoreConfig;
use common::{OLD_NAME, ORIG_ASKPASS_EXE, Sandbox, StoreMode, stderr_of, stdout_of};
use migrate_support::{
    blocked_in_a_read, empty, ended, finish, old, result_of, secret_operations, send,
};

fn migrate(sandbox: &Sandbox) -> Output {
    sandbox.run(&mut sandbox.nyckel(&["migrate"]))
}

// SC-252
#[test]
fn migrate_copies_every_old_entry_and_keeps_the_old_ones() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    let config = empty(&store).old_entry("b", "two\ttabs");
    config.old_entry("a", "one").save();

    let output = migrate(&sandbox);

    assert_eq!(result_of(&output), ended(0, "a: copied\nb: copied\n", ""));
    assert_eq!(store.entries(), ["a", "b"]);
    assert_eq!(store.secret_of("a").as_deref(), Some("one"));
    assert_eq!(store.secret_of("b").as_deref(), Some("two\ttabs"));
    assert_eq!(store.label_of("a").as_deref(), Some("nyckel: a"));
    assert_eq!(store.label_of("b").as_deref(), Some("nyckel: b"));
    assert_eq!(
        store.old_entries(),
        old(&[("b", "two\ttabs"), ("a", "one")])
    );
    // NFR-27
    assert_eq!(store.count("old-read", "a"), 1);
    assert_eq!(store.count("old-read", "b"), 1);
}

// SC-253
#[test]
fn a_second_migrate_changes_nothing_and_reads_no_secret() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    let config = empty(&store).old_entry("a", "one");
    config.old_entry("b", "two").save();
    migrate(&sandbox);
    let before = secret_operations(&store, &["a", "b"]);
    assert_eq!(before, 4, "two reads and two writes in the first run");

    let output = migrate(&sandbox);

    let already = "a: already in nyckel\nb: already in nyckel\n";
    assert_eq!(result_of(&output), ended(0, already, ""));
    assert_eq!(secret_operations(&store, &["a", "b"]), before);
}

// SC-254
#[test]
fn migrate_never_overwrites() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    let config = empty(&store).labelled_entry("a", "new", "my label");
    config.old_entry("a", "old").save();

    let output = migrate(&sandbox);

    assert_eq!(result_of(&output), ended(0, "a: already in nyckel\n", ""));
    assert_eq!(store.secret_of("a").as_deref(), Some("new"));
    assert_eq!(store.label_of("a").as_deref(), Some("my label"));
    assert_eq!(store.old_entries(), old(&[("a", "old")]));
}

// SC-255
#[test]
fn migrate_without_old_entries_says_so() {
    let sandbox = Sandbox::new();
    sandbox.fake_store().configure().save();

    let output = migrate(&sandbox);

    assert_eq!(result_of(&output), ended(0, "nothing to migrate\n", ""));
    assert_eq!(sandbox.fake_store().entries(), ["router"]);
}

// SC-272
#[test]
fn an_entry_that_appears_during_migrate_is_not_overwritten() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    let config = empty(&store).old_entry("a", "old");
    config.fault("write", "a", "appears").save();

    let output = migrate(&sandbox);

    let stderr = "nyckel: entry 'a': entry already exists\n";
    assert_eq!(result_of(&output), ended(1, "", stderr));
    assert_eq!(store.secret_of("a").as_deref(), Some("appeared"));
    assert_eq!(
        store.label_of("a").as_deref(),
        Some("written by another program")
    );
    assert_eq!(store.old_entries(), old(&[("a", "old")]));
}

// SC-259
#[test]
fn a_denied_entry_does_not_stop_the_others() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    let config = empty(&store).old_entry("a", "one").old_entry("b", "two");
    config.fault("old-read", "a", "denied").save();

    let output = migrate(&sandbox);

    let stderr = "nyckel: entry 'a': access denied\n";
    assert_eq!(result_of(&output), ended(1, "b: copied\n", stderr));
    assert_eq!(store.entries(), ["b"]);
    assert_eq!(store.old_entries(), old(&[("a", "one"), ("b", "two")]));
}

// SC-260
#[test]
fn invalid_old_items_are_reported_and_kept() {
    let too_long = "x".repeat(1024);
    let rows = [
        ("a b", "pw", "a b", "invalid entry name"),
        ("op://v/i/f", "pw", "op://v/i/f", "invalid entry name"),
        ("a\x1b[2Jb", "pw", "a^[[2Jb", "invalid entry name"),
        ("a", "", "a", "stored secret has an invalid length"),
        ("a", &too_long, "a", "stored secret has an invalid length"),
    ];
    for (name, secret, shown, reason) in rows {
        let sandbox = Sandbox::new();
        let store = sandbox.fake_store();
        // `z` sorts last, so its copy shows that the run went on.
        let config = empty(&store).old_entry(name, secret);
        config.old_entry("z", "last").save();

        let output = migrate(&sandbox);

        let stderr = format!("nyckel: entry '{shown}': {reason}\n");
        assert_eq!(result_of(&output), ended(1, "z: copied\n", &stderr));
        assert_eq!(store.entries(), ["z"], "{shown}: {reason}");
        assert_eq!(store.old_entries(), old(&[(name, secret), ("z", "last")]));
    }
}

// SC-260, the longest valid secret
#[test]
fn an_old_secret_of_1023_bytes_is_copied() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    let longest = "x".repeat(1023);
    empty(&store).old_entry("a", &longest).save();

    let output = migrate(&sandbox);

    assert_eq!(result_of(&output), ended(0, "a: copied\n", ""));
    assert_eq!(store.secret_of("a"), Some(longest));
}

const LOCKED: &str = "nyckel: backend locked\n";
const UNAVAILABLE: &str = "nyckel: backend unavailable: fake backend: unavailable\n";

// SC-261
#[test]
fn a_locked_or_unavailable_store_ends_migrate() {
    type Break = fn(StoreConfig<'_>) -> StoreConfig<'_>;
    // Copying `a` takes four operations: the list, then exists, old read and write.
    let rows: [(Break, i32, &str, &str); 5] = [
        (|c| c.mode(StoreMode::Locked), 4, "", LOCKED),
        (|c| c.mode(StoreMode::Unavailable), 5, "", UNAVAILABLE),
        (
            |c| c.fault("old-list", "*", "denied"),
            4,
            "",
            "nyckel: access denied\n",
        ),
        (
            |c| c.mode_after(4, StoreMode::Locked),
            4,
            "a: copied\n",
            LOCKED,
        ),
        (
            |c| c.mode_after(4, StoreMode::Unavailable),
            5,
            "a: copied\n",
            UNAVAILABLE,
        ),
    ];
    for (row, (break_store, code, stdout, stderr)) in rows.into_iter().enumerate() {
        let sandbox = Sandbox::new();
        let store = sandbox.fake_store();
        let config = empty(&store).old_entry("a", "one").old_entry("b", "two");
        break_store(config.old_entry("c", "three")).save();

        let output = migrate(&sandbox);

        assert_eq!(result_of(&output), ended(code, stdout, stderr), "row {row}");
        let copied: &[&str] = if stdout.is_empty() { &[] } else { &["a"] };
        assert_eq!(store.entries(), copied, "row {row}");
        assert_eq!(secret_operations(&store, &["b", "c"]), 0, "row {row}");
        assert_eq!(store.count("exists", "c"), 0, "row {row}");
        assert_eq!(store.old_entries().len(), 3, "row {row}");
    }
}

/// Starts `nyckel migrate` and waits until it blocks in the read of the old entry `b`.
fn blocked_in_the_read_of_b(sandbox: &Sandbox) -> Child {
    let store = sandbox.fake_store();
    let config = empty(&store).old_entry("a", "one").old_entry("b", "two");
    config.fault("old-read", "b", "block").save();
    blocked_in_a_read(sandbox, &["migrate"], "old-read", "b")
}

// SC-262
#[test]
fn a_signal_during_migrate_keeps_finished_entries() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    let child = blocked_in_the_read_of_b(&sandbox);

    send(&child, libc::SIGINT);

    let output = finish(child);
    let stderr = "nyckel: interrupted by SIGINT\n";
    assert_eq!(result_of(&output), ended(130, "a: copied\n", stderr));
    assert_eq!(store.entries(), ["a"]);
    assert_eq!(store.old_entries(), old(&[("a", "one"), ("b", "two")]));

    store.release_read();
    let next = migrate(&sandbox);

    let stdout = "a: already in nyckel\nb: copied\n";
    assert_eq!(result_of(&next), ended(0, stdout, ""));
    assert_eq!(store.secret_of("b").as_deref(), Some("two"));
}

// SC-276
#[cfg(target_os = "linux")]
#[test]
fn migrate_is_hardened_while_it_reads() {
    // Root is exempt from the kernel check, so the scenario needs a non-root test user.
    // SAFETY: geteuid cannot fail and takes no arguments.
    assert_ne!(unsafe { libc::geteuid() }, 0, "needs a non-root user");
    let sandbox = Sandbox::new();
    let child = blocked_in_the_read_of_b(&sandbox);

    let limits = std::fs::read_to_string(format!("/proc/{}/limits", child.id()));
    let memory = std::fs::File::open(format!("/proc/{}/mem", child.id())).map(drop);

    sandbox.fake_store().release_read();
    assert_eq!(finish(child).status.code(), Some(0));
    let limits = limits.expect("read limits");
    let core = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max core file size"))
        .expect("core size line");
    assert_eq!(core.split_whitespace().next(), Some("0"), "{core}");
    let error = memory.expect_err("/proc/<pid>/mem is closed");
    assert_eq!(error.raw_os_error(), Some(libc::EACCES), "{error}");
}

// SC-263
#[test]
fn migrate_usage_errors_touch_no_backend() {
    let surplus = "migrate takes at most --delete-old";
    let rows: [(&[&str], &str); 5] = [
        (&["migrate", "x"], surplus),
        (&["migrate", "--delete-old", "x"], surplus),
        (&["migrate", "--delete-old", "--delete-old"], surplus),
        (&["-v", "migrate"], "-v cannot be used with migrate"),
        (
            &["--dry-run", "migrate"],
            "--dry-run cannot be used with migrate",
        ),
    ];
    for (args, reason) in rows {
        let sandbox = Sandbox::new();

        let output = sandbox.run(&mut sandbox.nyckel(args));

        assert_eq!(output.status.code(), Some(2), "{args:?}");
        let first = format!("nyckel: {reason}\nUsage:\n");
        let stderr = stderr_of(&output);
        assert!(stderr.starts_with(&first), "{args:?}: {stderr}");
        assert_eq!(sandbox.fake_store().total_operations(), 0, "{args:?}");
    }
}

// SC-264
#[test]
fn migrate_under_an_entry_variable_is_a_prompt() {
    let sandbox = Sandbox::new();
    let mut cmd = sandbox.nyckel(&["migrate"]);
    cmd.env("NYCKEL_ENTRY", "router")
        .env("NYCKEL_ORIG_ASKPASS", ORIG_ASKPASS_EXE);

    let output = sandbox.run(&mut cmd);

    assert_eq!(result_of(&output), ended(0, "orig-answer\n", ""));
    assert_eq!(sandbox.record_in("orig", "argv1"), b"migrate");
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}

// SC-273
#[test]
fn help_names_the_migrate_form() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&mut sandbox.nyckel(&["--help"]));

    let line = format!(
        "  {:<46}copy the entries stored by {OLD_NAME}\n",
        "nyckel migrate [--delete-old]"
    );
    assert!(stdout_of(&output).contains(&line), "{}", stdout_of(&output));
}

// The other commands see the current service only.
#[test]
fn ls_and_rm_do_not_see_old_entries() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    let config = empty(&store).entry("new", "pw");
    config.old_entry("router", "old").save();

    let listed = sandbox.run(&mut sandbox.nyckel(&["ls"]));
    let removed = sandbox.run(&mut sandbox.nyckel(&["rm", "router"]));

    assert_eq!(result_of(&listed), ended(0, "new\n", ""));
    assert_eq!(removed.status.code(), Some(3));
    assert_eq!(store.old_entries(), old(&[("router", "old")]));
}
