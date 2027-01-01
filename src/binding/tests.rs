use std::collections::HashMap;

use super::*;

/// One process of the fake table.
struct Proc {
    name: &'static str,
    parent: Pid,
    start: &'static str,
}

#[derive(Default)]
struct Table(HashMap<Pid, Proc>);

impl Table {
    fn with(mut self, pid: Pid, name: &'static str, parent: Pid) -> Self {
        self.0.insert(
            pid,
            Proc {
                name,
                parent,
                start: "100",
            },
        );
        self
    }

    fn get(&self, pid: Pid) -> Result<&Proc, Unreadable> {
        self.0.get(&pid).ok_or(Unreadable)
    }
}

impl Processes for Table {
    fn executable_name(&self, pid: Pid) -> Result<OsString, Unreadable> {
        self.get(pid).map(|p| OsString::from(p.name))
    }
    fn parent_pid(&self, pid: Pid) -> Result<Pid, Unreadable> {
        self.get(pid).map(|p| p.parent)
    }
    fn start_time(&self, pid: Pid) -> Result<StartTime, Unreadable> {
        self.get(pid).map(|p| StartTime::new(p.start.to_owned()))
    }
}

fn claim(pid: Pid, start: &str) -> Claim {
    Claim {
        pid,
        start: start.to_owned(),
    }
}

fn bound(table: &Table, requester: Pid, claim: &Claim) -> Option<String> {
    bound_start_time(table, requester, claim)
        .ok()
        .map(|s| s.as_str().to_owned())
}

fn failed(table: &Table, requester: Pid, claim: &Claim) -> Option<Condition> {
    bound_start_time(table, requester, claim).err()
}

/// Wrapper `scp` (pid 10) -> `chain` processes 11.. -> `ssh` at the end; `steps` parent hops.
fn chain_of(steps: Pid) -> (Table, Pid) {
    let mut table = Table::default().with(10, "scp", 1);
    for hop in 1..steps {
        table = table.with(10 + hop, "chain", 9 + hop);
    }
    let requester = 10 + steps;
    (table.with(requester, "ssh", requester - 1), requester)
}

#[test]
fn wrapper_that_is_the_requesting_ssh_is_bound() {
    let table = Table::default().with(10, "ssh", 1);

    assert_eq!(bound(&table, 10, &claim(10, "100")), Some("100".to_owned()));
}

#[test]
fn descendant_ssh_below_a_non_ssh_wrapper_is_bound() {
    let table = Table::default().with(10, "scp", 1).with(11, "ssh", 10);

    assert_eq!(bound(&table, 11, &claim(10, "100")), Some("100".to_owned()));
}

#[test]
fn requester_not_named_ssh_is_not_bound() {
    for name in ["ssh2", "notssh", "git", "SSH", ""] {
        let table = Table::default().with(10, name, 1);

        assert_eq!(bound(&table, 10, &claim(10, "100")), None, "{name:?}");
    }
}

#[test]
fn nested_ssh_below_the_bound_ssh_is_not_bound() {
    let table = Table::default().with(10, "ssh", 1).with(11, "ssh", 10);

    assert_eq!(bound(&table, 11, &claim(10, "100")), None);
}

#[test]
fn nested_ssh_through_a_shell_is_not_bound() {
    let table = Table::default()
        .with(10, "ssh", 1)
        .with(11, "sh", 10)
        .with(12, "ssh", 11);

    assert_eq!(bound(&table, 12, &claim(10, "100")), None);
}

#[test]
fn parent_chain_of_64_steps_binds_and_65_does_not() {
    let (table, requester) = chain_of(64);
    assert_eq!(
        bound(&table, requester, &claim(10, "100")),
        Some("100".to_owned())
    );

    let (table, requester) = chain_of(65);
    assert_eq!(bound(&table, requester, &claim(10, "100")), None);
}

#[test]
fn wrapper_start_time_that_differs_means_the_pid_was_reused() {
    let table = Table::default().with(10, "scp", 1).with(11, "ssh", 10);

    assert_eq!(bound(&table, 11, &claim(10, "101")), None);
}

#[test]
fn wrapper_that_is_not_an_ancestor_is_not_bound() {
    let table = Table::default()
        .with(10, "scp", 1)
        .with(20, "git", 1)
        .with(21, "ssh", 20);

    assert_eq!(bound(&table, 21, &claim(10, "100")), None);
}

#[test]
fn unreadable_process_information_is_never_bound() {
    // Requester unreadable, middle of the chain unreadable (pid 12 missing), wrapper unreadable.
    let table = Table::default().with(10, "scp", 1).with(11, "ssh", 12);
    assert_eq!(bound(&table, 99, &claim(10, "100")), None);
    assert_eq!(bound(&table, 11, &claim(10, "100")), None);

    let no_wrapper = Table::default().with(11, "ssh", 10);
    assert_eq!(bound(&no_wrapper, 11, &claim(10, "100")), None);
}

#[test]
fn claim_needs_a_decimal_pid_and_a_start_time() {
    let text = |s: &'static str| Some(OsStr::new(s));

    assert_eq!(Claim::parse(text("42"), text("7")), Some(claim(42, "7")));
    for bad in [
        None,
        text(""),
        text("abc"),
        text("+4"),
        text("-4"),
        text("0"),
    ] {
        assert_eq!(Claim::parse(bad, text("7")), None, "{bad:?}");
    }
    assert_eq!(Claim::parse(text("42"), None), None);
}

#[test]
fn the_first_failing_condition_is_named_in_letter_order() {
    let wrapper = claim(10, "100");
    let not_ssh = Table::default().with(10, "scp", 1).with(11, "git", 10);
    let too_far = Table::default()
        .with(1, "init", 1)
        .with(10, "scp", 1)
        .with(20, "ssh", 1);
    let stale = Table::default().with(10, "scp", 1).with(11, "ssh", 10);
    let nested = Table::default().with(10, "ssh", 1).with(11, "ssh", 10);

    assert_eq!(failed(&not_ssh, 11, &wrapper), Some(Condition::A));
    assert_eq!(failed(&too_far, 20, &wrapper), Some(Condition::C));
    assert_eq!(failed(&stale, 11, &claim(10, "101")), Some(Condition::D));
    assert_eq!(failed(&nested, 11, &wrapper), Some(Condition::E));
    assert_eq!(failed(&stale, 99, &wrapper), Some(Condition::F));
}

// BR-71
#[test]
fn only_condition_e_does_not_count_in_a_pick_run() {
    let wrapper = claim(10, "100");
    let start = |table: &Table, requester, claim: &Claim| {
        let start = start_time_at_any_level(table, requester, claim);
        start.map(|start| start.as_str().to_owned())
    };
    let nested = Table::default()
        .with(10, "ssh", 1)
        .with(11, "sh", 10)
        .with(12, "ssh", 11)
        .with(13, "git", 12);
    for requester in [10, 12] {
        assert_eq!(start(&nested, requester, &wrapper), Ok("100".to_owned()));
    }

    let unrelated = Table::default()
        .with(1, "init", 1)
        .with(10, "ssh", 1)
        .with(20, "ssh", 1);
    let rows = [
        (&nested, 13, &wrapper, Condition::A),
        (&unrelated, 20, &wrapper, Condition::C),
        (&nested, 12, &claim(10, "101"), Condition::D),
        (&nested, 99, &wrapper, Condition::F),
    ];
    for (table, requester, claim, condition) in rows {
        assert_eq!(start(table, requester, claim), Err(condition));
    }
}

#[test]
fn an_unbound_requester_reads_as_the_debug_line_of_br35() {
    let unbound = Unbound {
        pid: 41,
        condition: Condition::E,
    };

    assert_eq!(unbound.to_string(), "requester 41: not bound: BR-04 e");
}

/// BR-50 b and c from process 30 with the claim (10, "100").
fn command_of_10(table: &Table, wrapper: StartLookup) -> bool {
    is_command_of(table, 30, &claim(10, "100"), &wrapper)
}

fn found(start: &str) -> StartLookup {
    StartLookup::Found(StartTime::new(start.to_owned()))
}

#[test]
fn br50_a_gone_or_restarted_wrapper_has_no_commands() {
    let table = Table::default().with(10, "scp", 1).with(30, "nyckel", 10);

    assert!(command_of_10(&table, found("100")));
    assert!(command_of_10(&table, StartLookup::Unknown));
    assert!(!command_of_10(&table, found("101")));
    assert!(!command_of_10(&table, StartLookup::Gone));
}

#[test]
fn br50_an_ssh_on_the_way_to_the_wrapper_or_as_the_wrapper_ends_it() {
    let between = Table::default()
        .with(10, "git", 1)
        .with(20, "ssh", 10)
        .with(30, "nyckel", 20);
    let wrapper = Table::default().with(10, "ssh", 1).with(30, "nyckel", 10);

    assert!(!command_of_10(&between, found("100")));
    assert!(!command_of_10(&wrapper, found("100")));
}

#[test]
fn br50_an_unreadable_or_unrelated_parent_chain_counts_as_a_command() {
    // 20 is missing from the table, so the walk cannot pass it.
    let unreadable = Table::default().with(10, "git", 1).with(30, "nyckel", 20);
    let unrelated = Table::default().with(30, "nyckel", 1).with(1, "init", 0);

    assert!(command_of_10(&unreadable, found("100")));
    assert!(command_of_10(&unrelated, found("100")));
}

#[test]
fn br50_the_wrapper_itself_is_a_command_without_a_walk() {
    let claim = claim(30, "100");

    assert!(is_command_of(&Table::default(), 30, &claim, &found("100")));
}
