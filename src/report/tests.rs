use super::*;
use crate::backend::{BackendError, WriteRequest};
use crate::preflight::HostCheck;
use crate::secret::Secret;

/// Backend that only names itself: `render` must not call anything else.
struct Named;

impl Backend for Named {
    fn exists(&self, _entry: &EntryName) -> Result<bool, BackendError> {
        unreachable!("the report does not look the entry up itself")
    }
    fn read(&self, _entry: &EntryName) -> Result<Secret, BackendError> {
        unreachable!("the report must not read a secret")
    }
    fn write(&self, _request: &WriteRequest<'_>) -> Result<(), BackendError> {
        unreachable!()
    }
    fn delete(&self, _entry: &EntryName) -> Result<(), BackendError> {
        unreachable!()
    }
    fn list(&self) -> Result<Vec<String>, BackendError> {
        unreachable!()
    }
    fn label(&self) -> &'static str {
        "test store"
    }
}

fn trace(lines: &[&str], entry_checked: bool) -> Trace {
    Trace {
        lines: lines.iter().map(|line| (*line).to_owned()).collect(),
        entry_checked,
    }
}

fn plan() -> Plan {
    Plan {
        ssh: PathBuf::from("/usr/bin/ssh"),
        entry: EntryName::parse(OsStr::new("router")).unwrap(),
        host_check: HostCheck::PassOption,
        binding: None,
    }
}

#[test]
fn a_passed_check_adds_the_backend_label_and_the_exists_status_after_the_trace() {
    let trace = trace(&["rule: --pass", "entry: router"], true);

    let text = render(&trace, &Named, &Ok(plan()));

    assert_eq!(
        text,
        "rule: --pass\nentry: router\nbackend: test store\nentry status: exists\n"
    );
}

#[test]
fn backend_failures_and_a_missing_entry_map_to_their_status_words() {
    let cases = [
        (code::ENTRY_NOT_FOUND, "entry status: not found\n"),
        (code::BACKEND_LOCKED, "entry status: locked\n"),
        (code::BACKEND_UNAVAILABLE, "entry status: unavailable\n"),
    ];
    for (exit, expected) in cases {
        let outcome = Err(Failure::new(exit, "x"));

        let text = render(&trace(&["entry: router"], true), &Named, &outcome);

        assert_eq!(
            text,
            format!("entry: router\nbackend: test store\n{expected}")
        );
    }
}

#[test]
fn e58_has_no_host_check_backend_or_status_line() {
    // E-58 ends before step 5: the trace holds `rule:` and `entry:` only.
    let outcome = Err(Failure::new(
        code::NO_ENTRY_FOR_DESTINATION,
        "entry 'router' is bound to no host",
    ));
    let trace = trace(&["rule: --pass", "entry: router"], false);

    let text = render(&trace, &Named, &outcome);

    assert_eq!(text, "rule: --pass\nentry: router\n");
    assert!(!text.contains("host check:"), "{text}");
}

#[test]
fn a_failure_that_does_not_come_from_the_existence_check_adds_no_status() {
    let outcome = Err(Failure::new(code::CONFIG_ERROR, "bad file"));

    let text = render(&trace(&["entry: router"], true), &Named, &outcome);

    assert_eq!(text, "entry: router\n");
}
