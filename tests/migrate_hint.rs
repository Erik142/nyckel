//! A missing entry that is still stored in the old service points to `nyckel migrate`
//! (FR-257, FR-258, BR-53).
#![cfg(feature = "test-backend")]

#[path = "abort/support.rs"]
mod abort_support;
mod common;
#[path = "release/support.rs"]
mod support;

use std::fs;
use std::process::Output;

use abort_support::{assert_ended_by_signal, assert_no_answer_recorded};
use common::fake_store::StoreConfig;
use common::{FakeStore, OLD_NAME, Sandbox, StoreMode, stderr_of, stdout_of};
use support::{PASSWORD_PROMPT, self_bound};

const MISSING: &str = "nyckel: entry 'router' not found";
const RM_MISSING: &str = "nyckel: entry not found";
const RM: &[&str] = &["rm", "router"];

/// Every form that reports a missing entry at pre-flight, or for `rm`.
const FORMS: [&[&str]; 6] = [
    &["--pass", "router", "h"],
    &["h"],
    &["--dry-run", "h"],
    &["--dry-run", "--pass", "router", "h"],
    &["explain", "h"],
    RM,
];

fn hint() -> String {
    format!("; it is still stored under the old name {OLD_NAME}: run 'nyckel migrate'")
}

/// A sandbox whose config names `router` for every host, with a store that `fill` adds to.
fn sandbox_with(fill: impl FnOnce(StoreConfig<'_>) -> StoreConfig<'_>) -> Sandbox {
    let sandbox = Sandbox::new();
    sandbox.catch_all_config("router");
    let store = sandbox.fake_store();
    fill(store.configure().without_router()).save();
    sandbox
}

fn nyckel(sandbox: &Sandbox, args: &[&str]) -> Output {
    sandbox.run(&mut sandbox.nyckel(args))
}

fn missing_line(args: &[&str]) -> &'static str {
    if args == RM { RM_MISSING } else { MISSING }
}

/// Exit 3, exactly `line` on stderr, the report unchanged, and no target.
fn assert_missing(sandbox: &Sandbox, args: &[&str], output: &Output, line: &str) {
    assert_eq!(output.status.code(), Some(3), "{args:?}");
    assert_eq!(stderr_of(output), format!("{line}\n"), "{args:?}");
    let reports = args.contains(&"explain") || args.contains(&"--dry-run");
    let stdout = stdout_of(output);
    assert_eq!(
        stdout.contains("entry status: not found\n"),
        reports,
        "{args:?}: {stdout}"
    );
    let ran = fs::read_to_string(sandbox.records_dir().join("invocations"));
    assert!(!ran.unwrap_or_default().contains("connect"), "{args:?}");
}

/// Every operation on the old service for `router`, and the whole-store ones.
fn old_operations(store: &FakeStore) -> u64 {
    let operations = ["exists", "read", "write", "delete", "unlock"];
    let of_router: u64 = operations
        .iter()
        .map(|o| store.count(&format!("old-{o}"), "router"))
        .sum();
    of_router + store.count("old-list", "*") + store.count("old-unlock", "*")
}

// SC-247
#[test]
fn a_missing_entry_that_exists_under_the_old_name_points_to_migrate() {
    for args in FORMS {
        let sandbox = sandbox_with(|store| store.old_entry("router", "old-secret"));

        let output = nyckel(&sandbox, args);

        let line = format!("{}{}", missing_line(args), hint());
        assert_missing(&sandbox, args, &output, &line);
        let store = sandbox.fake_store();
        assert_eq!(store.count("read", "router"), 0, "{args:?}");
        assert_eq!(store.count("old-read", "router"), 0, "{args:?}");
        assert_eq!(old_operations(&store), 1, "{args:?}");
    }
}

// SC-248
#[test]
fn a_missing_entry_without_an_old_one_gets_no_hint() {
    for args in FORMS {
        let sandbox = sandbox_with(|store| store);

        let output = nyckel(&sandbox, args);

        assert_missing(&sandbox, args, &output, missing_line(args));
        let store = sandbox.fake_store();
        assert_eq!(store.count("old-exists", "router"), 1, "{args:?}");
        assert_eq!(old_operations(&store), 1, "{args:?}");
    }
}

// SC-249
#[test]
fn a_present_entry_causes_no_look_at_the_old_store() {
    let sandbox = sandbox_with(|store| store.entry("router", "new").old_entry("router", "old"));

    let output = nyckel(&sandbox, &["--pass", "router", "h"]);

    assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
    assert_eq!(old_operations(&sandbox.fake_store()), 0);
}

// SC-250
#[test]
fn a_failed_look_at_the_old_store_keeps_the_original_error() {
    // The store mode changes after the one operation that reports the new entry as missing.
    let failures: [fn(StoreConfig<'_>) -> StoreConfig<'_>; 3] = [
        |store| store.fault("old-exists", "router", "denied"),
        |store| store.mode_after(1, StoreMode::Locked),
        |store| store.mode_after(1, StoreMode::Unavailable),
    ];
    for (row, fail) in failures.into_iter().enumerate() {
        for args in [FORMS[0], RM] {
            let sandbox = sandbox_with(|store| fail(store.old_entry("router", "old-secret")));

            let output = nyckel(&sandbox, args);

            assert_missing(&sandbox, args, &output, missing_line(args));
            let store = sandbox.fake_store();
            assert_eq!(store.count("old-exists", "router"), 1, "{row} {args:?}");
        }
    }
}

// SC-251
#[test]
fn askpass_never_looks_at_the_old_store() {
    // The state at prompt time: the entry is gone since the pre-flight, the old one is there.
    let sandbox = sandbox_with(|store| store.old_entry("router", "old-secret"));

    let output = sandbox.run(&mut self_bound(&sandbox, "ssh", PASSWORD_PROMPT));

    assert_ended_by_signal(&output, libc::SIGTERM);
    let stderr = stderr_of(&output);
    assert!(stderr.contains("entry not found"), "{stderr}");
    assert!(!stderr.contains("migrate"), "{stderr}");
    assert_no_answer_recorded(&sandbox, "");
    assert_eq!(old_operations(&sandbox.fake_store()), 0);
}

#[test]
fn a_missing_op_never_looks_at_the_old_store() {
    let sandbox = sandbox_with(|store| store);
    sandbox.remove_op();

    let output = nyckel(&sandbox, &["--pass", "op://Infra/router/password", "h"]);

    assert_eq!(output.status.code(), Some(5), "{}", stderr_of(&output));
    assert_eq!(sandbox.fake_store().total_operations(), 0);
}
