//! `nyckel migrate --delete-old`: deletes an old entry only after a comparison in the same run
//! (FR-262, FR-263, FR-269, BR-54, E-83, E-84, E-86, E-92).
#![cfg(feature = "test-backend")]

mod common;
mod migrate_support;

use std::process::Output;

use common::{Sandbox, StoreMode};
use migrate_support::{
    blocked_in_a_read, empty, ended, finish, old, result_of, secret_operations, send,
};

const DELETE_OLD: [&str; 2] = ["migrate", "--delete-old"];
const DIFFER: &str = "nyckel: entry 'a': the two stored passwords differ; old entry kept\n";
const SEVERAL: &str = "nyckel: entry 'a': more than one old item has this name; old entries kept\n";

fn delete_old(sandbox: &Sandbox) -> Output {
    sandbox.run(&mut sandbox.nyckel(&DELETE_OLD))
}

// SC-256
#[test]
fn delete_old_deletes_after_comparing() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    let config = empty(&store).entry("b", "two").old_entry("b", "two");
    config.old_entry("a", "one").save();

    let output = delete_old(&sandbox);

    let stdout = "a: copied, old entry deleted\nb: already in nyckel, old entry deleted\n";
    assert_eq!(result_of(&output), ended(0, stdout, ""));
    assert_eq!(store.secret_of("a").as_deref(), Some("one"));
    assert_eq!(store.secret_of("b").as_deref(), Some("two"));
    assert_eq!(store.old_entries(), []);
    for entry in ["a", "b"] {
        // NFR-27; the new entry is read back in the same run (FR-262).
        assert_eq!(store.count("old-read", entry), 1, "{entry}");
        assert_eq!(store.count("read", entry), 1, "{entry}");
    }

    let next = delete_old(&sandbox);

    assert_eq!(result_of(&next), ended(0, "nothing to migrate\n", ""));
}

// SC-257
#[test]
fn delete_old_keeps_an_entry_whose_password_differs() {
    let too_long = "x".repeat(1024);
    let rows = [
        ("new", "old"),
        ("same-start", "same"),
        ("same", "same-start"),
        ("", "old"),
        (&too_long, "old"),
    ];
    for (new, old_secret) in rows {
        let sandbox = Sandbox::new();
        let store = sandbox.fake_store();
        let config = empty(&store).entry("a", new).old_entry("a", old_secret);
        config.old_entry("b", "two").save();

        let output = delete_old(&sandbox);

        let stdout = "b: copied, old entry deleted\n";
        assert_eq!(result_of(&output), ended(1, stdout, DIFFER), "{new}");
        assert_eq!(store.secret_of("a").as_deref(), Some(new));
        assert_eq!(store.secret_of("b").as_deref(), Some("two"));
        assert_eq!(store.old_entries(), old(&[("a", old_secret)]));
    }
}

// SC-258
#[test]
fn delete_old_keeps_the_old_entry_when_the_copy_cannot_be_verified() {
    let rows = [
        ("write", "denied", "", "access denied"),
        ("read", "denied", "a: copied\n", "access denied"),
        ("read", "vanishes", "a: copied\n", "entry not found"),
    ];
    for (operation, kind, stdout, reason) in rows {
        let sandbox = Sandbox::new();
        let store = sandbox.fake_store();
        let config = empty(&store).old_entry("a", "one");
        config.fault(operation, "a", kind).save();

        let output = delete_old(&sandbox);

        let stderr = format!("nyckel: entry 'a': {reason}\n");
        let row = format!("{operation} {kind}");
        assert_eq!(result_of(&output), ended(1, stdout, &stderr), "{row}");
        assert_eq!(store.old_entries(), old(&[("a", "one")]), "{row}");
        assert_eq!(store.count("old-delete", "a"), 0, "{row}");
    }
}

// SC-271
#[test]
fn a_failed_delete_is_reported_and_keeps_the_old_entry() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    let config = empty(&store).old_entry("a", "one").old_entry("b", "two");
    config.fault("old-delete", "a", "denied").save();

    let output = delete_old(&sandbox);

    let stdout = "a: copied\nb: copied, old entry deleted\n";
    let stderr = "nyckel: entry 'a': access denied\n";
    assert_eq!(result_of(&output), ended(1, stdout, stderr));
    assert_eq!(store.entries(), ["a", "b"]);
    assert_eq!(store.old_entries(), old(&[("a", "one")]));
}

// SC-270
#[test]
fn delete_old_deletes_nothing_when_an_old_name_has_several_items() {
    for second in ["one", "another"] {
        let sandbox = Sandbox::new();
        let store = sandbox.fake_store();
        let config = empty(&store).old_entry("a", "one").old_entry("b", "two");
        config.old_entry("a", second).save();
        let kept = old(&[("a", "one"), ("a", second)]);

        let output = delete_old(&sandbox);

        let stdout = "a: copied\nb: copied, old entry deleted\n";
        assert_eq!(result_of(&output), ended(1, stdout, SEVERAL), "{second}");
        assert_eq!(store.old_entries(), kept);
        assert_eq!(store.count("old-delete", "a"), 0, "{second}");

        // Nothing is left to compare, so the next run reads no secret of `a`.
        let before = secret_operations(&store, &["a"]);
        let next = delete_old(&sandbox);

        assert_eq!(result_of(&next), ended(1, "", SEVERAL), "{second}");
        assert_eq!(store.old_entries(), kept);
        assert_eq!(secret_operations(&store, &["a"]), before, "{second}");
    }
}

// FR-269: the store can change after the listing.
#[test]
fn a_second_old_item_that_appears_during_the_run_keeps_both() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    let config = empty(&store).old_entry("a", "one");
    config.fault("old-read", "a", "twin").save();

    let output = delete_old(&sandbox);

    assert_eq!(result_of(&output), ended(1, "a: copied\n", SEVERAL));
    let kept = old(&[("a", "one"), ("a", "appeared")]);
    assert_eq!(store.old_entries(), kept);
}

// E-86
#[test]
fn an_old_entry_that_vanishes_before_its_deletion_is_reported() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    let config = empty(&store).old_entry("a", "one");
    config.fault("old-delete", "a", "vanishes").save();

    let output = delete_old(&sandbox);

    let stderr = "nyckel: entry 'a': entry not found\n";
    assert_eq!(result_of(&output), ended(1, "a: copied\n", stderr));
    assert_eq!(store.secret_of("a").as_deref(), Some("one"));
}

// E-85: also when the new entry holds the same invalid secret.
#[test]
fn delete_old_keeps_invalid_old_items() {
    let too_long = "x".repeat(1024);
    for secret in ["", &too_long] {
        let sandbox = Sandbox::new();
        let store = sandbox.fake_store();
        let config = empty(&store).entry("a", secret).old_entry("a", secret);
        config.old_entry("a b", "pw").save();

        let output = delete_old(&sandbox);

        let stderr = "nyckel: entry 'a': stored secret has an invalid length\n\
                      nyckel: entry 'a b': invalid entry name\n";
        assert_eq!(result_of(&output), ended(1, "", stderr));
        assert_eq!(store.old_entries(), old(&[("a", secret), ("a b", "pw")]));
    }
}

// E-87, BR-54: the finished copy is still named.
#[test]
fn a_store_that_locks_before_the_comparison_keeps_the_old_entries() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    let config = empty(&store).old_entry("a", "one").old_entry("b", "two");
    // The list, then exists, old read and write of `a`.
    config.mode_after(4, StoreMode::Locked).save();

    let output = delete_old(&sandbox);

    let stderr = "nyckel: backend locked\n";
    assert_eq!(result_of(&output), ended(4, "a: copied\n", stderr));
    assert_eq!(store.entries(), ["a"]);
    assert_eq!(store.old_entries(), old(&[("a", "one"), ("b", "two")]));
}

// E-88
#[test]
fn a_signal_before_the_comparison_keeps_the_old_entry() {
    let sandbox = Sandbox::new();
    let store = sandbox.fake_store();
    let config = empty(&store).old_entry("a", "one");
    config.fault("read", "a", "block").save();
    let child = blocked_in_a_read(&sandbox, &DELETE_OLD, "read", "a");

    send(&child, libc::SIGTERM);

    let stderr = "nyckel: terminated by SIGTERM\n";
    assert_eq!(result_of(&finish(child)), ended(143, "", stderr));
    assert_eq!(store.secret_of("a").as_deref(), Some("one"));
    assert_eq!(store.old_entries(), old(&[("a", "one")]));

    store.release_read();
    let next = delete_old(&sandbox);

    let stdout = "a: already in nyckel, old entry deleted\n";
    assert_eq!(result_of(&next), ended(0, stdout, ""));
}
