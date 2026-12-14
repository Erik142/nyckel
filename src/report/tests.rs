use super::*;
use crate::preflight::Route;

fn trace(lines: &[&str], checked: Option<Checked>) -> Trace {
    Trace {
        lines: lines.iter().map(|line| (*line).to_owned()).collect(),
        checked,
    }
}

fn checked(label: &'static str, status: &'static str) -> Option<Checked> {
    Some(Checked { label, status })
}

fn pass_through_plan() -> Plan {
    Plan {
        ssh: PathBuf::from("/usr/bin/ssh"),
        route: Route::PassThrough,
    }
}

#[test]
fn pass_through_reports_no_backend_or_entry_status_line() {
    let trace = trace(&["rule: none (pass-through)", "entry: none"], None);

    let text = render(&trace);

    assert_eq!(text, "rule: none (pass-through)\nentry: none\n");
}

#[test]
fn the_pass_through_command_line_has_no_prompt_limit() {
    let target = Target::Ssh {
        args: vec!["-p".into(), "2222".into(), "admin@h".into()],
    };

    assert_eq!(
        command_line(&pass_through_plan(), target),
        "/usr/bin/ssh -p 2222 admin@h"
    );
}

#[test]
fn a_passed_check_adds_the_backend_label_and_the_exists_status_after_the_trace() {
    let trace = trace(
        &["rule: --pass", "entry: router"],
        checked("test store", "exists"),
    );

    let text = render(&trace);

    assert_eq!(
        text,
        "rule: --pass\nentry: router\nbackend: test store\nentry status: exists\n"
    );
}

#[test]
fn e58_has_no_host_check_backend_or_status_line() {
    // E-58 ends before step 5: the trace holds `rule:` and `entry:` only.
    let trace = trace(&["rule: --pass", "entry: router"], None);

    let text = render(&trace);

    assert_eq!(text, "rule: --pass\nentry: router\n");
    assert!(!text.contains("host check:"), "{text}");
}

// BR-36 items 7 and 8 for a 1Password entry: the trace carries them, the report does not branch.
#[test]
fn a_1password_check_is_reported_with_the_backend_and_status_it_carries() {
    let trace = trace(
        &["entry: op://a/b/c"],
        checked("1Password", "not checked (1Password)"),
    );

    assert_eq!(
        render(&trace),
        "entry: op://a/b/c\nbackend: 1Password\nentry status: not checked (1Password)\n"
    );
}

#[test]
fn a_trace_without_a_check_outcome_adds_no_status() {
    assert_eq!(render(&trace(&["entry: router"], None)), "entry: router\n");
}
