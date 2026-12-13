//! Audit of what the fake `op` was asked (FR-240, FR-217; SC-203). Every `Sandbox` runs it when
//! it is dropped, so every test of the suite is covered without calling anything: the fake `op`
//! may only ever have seen `--version` or `read --no-newline <reference>`.
//!
//! The fake `op` logs one kind per start in `invocations` and the argument list of the n-th
//! start of a kind in `argv_<kind>` (n >= 2: `argv_<kind>.<n>`), NUL-terminated, without
//! `argv[0]`.

use std::fs;
use std::path::Path;

/// What every `op` start of the suite may look like, as a description for failure messages.
const ALLOWED: &str = r#"["--version"] or ["read", "--no-newline", <op:// reference>]"#;

fn argv_of(dir: &Path, kind: &str, nth: usize) -> Option<Vec<String>> {
    let suffix = if nth == 1 {
        String::new()
    } else {
        format!(".{nth}")
    };
    let raw = fs::read(dir.join(format!("argv_{kind}{suffix}"))).ok()?;
    let mut items: Vec<String> = raw
        .split(|b| *b == 0)
        .map(|item| String::from_utf8_lossy(item).into_owned())
        .collect();
    items.pop(); // every item is NUL-terminated
    Some(items)
}

fn is_allowed(kind: &str, argv: &[String]) -> bool {
    match (kind, argv) {
        ("version", [flag]) => flag == "--version",
        ("read", [read, no_newline, reference]) => {
            read == "read" && no_newline == "--no-newline" && reference.starts_with("op://")
        }
        _ => false,
    }
}

/// One line per start of the fake `op` in `records` (its `FAKE_OP_RECORD_DIR`) that is not one of
/// the two allowed argument lists; empty when it never ran or only ran them.
pub fn violations(records: &Path) -> Vec<String> {
    let Ok(log) = fs::read_to_string(records.join("invocations")) else {
        return Vec::new();
    };
    let mut seen = std::collections::HashMap::<&str, usize>::new();
    let mut found = Vec::new();
    for kind in log.lines() {
        let nth = seen.entry(kind).and_modify(|n| *n += 1).or_insert(1);
        match argv_of(records, kind, *nth) {
            Some(argv) if is_allowed(kind, &argv) => {}
            Some(argv) => found.push(format!("start {nth} of kind {kind}: {argv:?}")),
            None => found.push(format!("start {nth} of kind {kind}: argv not recorded")),
        }
    }
    found
}

/// Fails the test when `violations(records)` is not empty.
pub fn assert_allowed(records: &Path) {
    let found = violations(records);
    assert!(
        found.is_empty(),
        "the fake op was started with an argument list outside {ALLOWED} (FR-240): {found:#?}"
    );
}
