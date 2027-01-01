use std::cell::Cell;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;

use super::*;
use crate::askpass::Log;
use crate::askpass::hostcheck::tests::{Fake, Reads, World, world};
use crate::delegate::Request;

/// A password prompt that is not for the program of `SSH_ASKPASS`.
fn question<'a>(world: &'a World, reads: &'a Reads, log: Log<'a>) -> Question<'a> {
    Question {
        class: PromptClass::Password,
        request: Request {
            prompt: OsStr::new("Password: "),
            hint: Hint::Absent,
            orig_askpass: None,
        },
        asker: turn::parent(),
        records: &world.store,
        backend: reads,
        log,
    }
}

/// What `judge` decides for the requester of `world` and the config file `config`. `world` keeps
/// the debug lines.
fn judge(world: &World, target: &Fake, config: &str) -> Decision {
    let path = config_path(world);
    fs::write(&path, config).unwrap();
    let reads = Reads::default();
    let log = |line: &str| world.lines.borrow_mut().push(line.to_owned());
    let start = procinfo::start_time(world.pid()).unwrap();
    let requester = Requester::without_handle(world.pid(), start);
    let decision = question(world, &reads, &log).judge(requester, target, Some(&path));
    assert_eq!(reads.0.get(), 0);
    decision
}

fn config_path(world: &World) -> PathBuf {
    world._tmp.path().join("config.toml")
}

fn router() -> EntryName {
    EntryName::parse(OsStr::new("router")).unwrap()
}

fn aborts_with(decision: Decision) -> String {
    match decision {
        Decision::Abort(_, reason) => reason,
        other => panic!("expected an abort, got {other:?}"),
    }
}

/// The reason of BR-75 with which the normal prompt appears.
fn no_picker_because(decision: Decision) -> String {
    match decision {
        Decision::Prompt(Some(reason)) => reason,
        other => panic!("expected a reason without a picker, got {other:?}"),
    }
}

// BR-72 steps 1 to 3
#[test]
fn a_picker_is_due_for_a_first_prompt_of_a_host_without_a_rule() {
    let world = world();
    let target = Fake::resolving_to("admin", "h");

    // The value of `unmatched` is not looked at again.
    let decision = judge(&world, &target, "unmatched = \"ssh\"\n");

    let Decision::Pick(due) = decision else {
        panic!("expected a picker, got {decision:?}");
    };
    assert_eq!(due.requester.pid, world.pid());
    assert_eq!(due.destination.to_string(), "admin@h");
}

// BR-72 step 1, E-113
#[test]
fn a_requester_with_a_release_record_aborts_before_ssh_g() {
    let world = world();
    let requester = &world.requester;
    let store = &world.store;
    store
        .create(requester.pid, &requester.start, &router())
        .unwrap();
    let target = Fake::resolving_to("admin", "h");

    let reason = aborts_with(judge(&world, &target, ""));

    assert_eq!(reason, "password requested again by the same ssh process");
    assert_eq!(target.resolutions.get(), 0);
}

// BR-72 step 1, E-118
#[test]
fn a_failed_record_lookup_aborts_before_ssh_g() {
    let world = world();
    fs::create_dir(&world.dir).unwrap();
    fs::set_permissions(&world.dir, fs::Permissions::from_mode(0o755)).unwrap();
    let target = Fake::resolving_to("admin", "h");

    let reason = aborts_with(judge(&world, &target, ""));

    let expected = "cannot record attempt: record directory grants group or other permission";
    assert_eq!(reason, expected);
    assert_eq!(target.resolutions.get(), 0);
}

// BR-72 steps 2 and 3, BR-75
#[test]
fn an_unknown_destination_a_bad_config_file_and_a_matching_rule_give_no_picker() {
    let world = world();
    let resolved = || Fake::resolving_to("admin", "h");

    let reason = no_picker_because(judge(&world, &Fake::failing_with("timed out"), ""));
    let destination = format!("the destination of ssh process {}", world.pid());
    assert_eq!(reason, format!("cannot determine {destination}: timed out"));

    let reason = no_picker_because(judge(&world, &resolved(), "\nunmatched = 1\n"));
    let path = config_path(&world);
    let expected = format!("{}:2: 'unmatched' has the wrong type", path.display());
    assert_eq!(reason, expected);

    let rule = "unmatched = \"pick\"\n[[host]]\nmatch = \"*@h\"\nentry = \"router\"\n";
    let reason = no_picker_because(judge(&world, &resolved(), rule));
    assert_eq!(reason, "a rule matches admin@h");
}

#[test]
fn only_the_living_parent_gets_the_secret() {
    // SAFETY: getppid cannot fail and takes no arguments.
    let parent = unsafe { libc::getppid() };
    let start = procinfo::start_time(parent).unwrap();
    assert!(is_still_parent(&Requester::without_handle(parent, start)));

    let other_start = procinfo::StartTime::new("0".to_owned());
    let reused = Requester::without_handle(parent, other_start);
    assert!(!is_still_parent(&reused));
    assert!(!is_still_parent(&world().requester), "not the parent");
}

// BR-74
#[test]
fn the_debug_lines_tell_why_no_picker_is_due() {
    let world = world();
    let pid = world.pid();
    let rule = "[[host]]\nmatch = \"*@x\"\nentry = \"other\"\n\
                [[host]]\nmatch = \"*@h\"\nentry = \"router\"\n";
    let bad_config = format!("{}:1:", config_path(&world).display());
    let rows = [
        (Fake::failing_with("a\nb"), "", "undeterminable: a^Jb"),
        (
            Fake::resolving_to("admin", "h"),
            "unmatched = 1\n",
            &format!("undeterminable: {bad_config} 'unmatched' has the wrong type"),
        ),
        (
            Fake::resolving_to("admin", "h"),
            rule,
            "admin@h: rule 2 '*@h' names 'router'",
        ),
    ];
    for (target, config, outcome) in rows {
        world.lines.borrow_mut().clear();

        judge(&world, &target, config);

        let expected = [
            "release record: none".to_owned(),
            format!("destination of {pid}: {outcome}"),
            format!("requester {pid}: bound"),
        ];
        assert_eq!(world.logged(), expected);
    }
}

/// Every test that gets a route with a watched requester holds this: the process has one watch.
static WATCH_TEST_LOCK: Mutex<()> = Mutex::new(());

/// The result of hardening, and the reason that has to follow from it with `failing_install`.
type Setup = (fn() -> io::Result<()>, &'static str);
const FAILED_SETUPS: [Setup; 2] = [
    (
        || Err(io::Error::other("prctl refused")),
        "cannot disable core dumps: prctl refused",
    ),
    (
        || Ok(()),
        "cannot install the signal handlers: sigaction refused",
    ),
];

fn failing_install(_: u8) -> io::Result<SignalGuard> {
    Err(io::Error::other("sigaction refused"))
}

/// The decision for the first password prompt, and for the one after a release.
fn decision(world: &World, has_record: bool) -> Decision {
    let requester = &world.requester;
    if has_record {
        let created = world
            .store
            .create(requester.pid, &requester.start, &router());
        created.unwrap();
    }
    let decision = judge(world, &Fake::resolving_to("admin", "h"), "");
    assert_eq!(matches!(decision, Decision::Abort(..)), has_record);
    decision
}

// SC-349
#[test]
fn failed_hardening_or_handlers_abort_before_the_picker() {
    let rows = FAILED_SETUPS.map(|setup| [(setup, false), (setup, true)]);
    for ((hardening, reason), has_record) in rows.into_iter().flatten() {
        let world = world();
        let decision = decision(&world, has_record);
        let reads = Reads::default();
        let _one = WATCH_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let route =
            question(&world, &reads, &|_| {}).route(decision, hardening(), &failing_install);

        let Route::Abort(requester, given, _) = route else {
            panic!("expected an abort: {reason}, record: {has_record}");
        };
        assert_eq!(requester.pid, world.pid());
        assert_eq!(given, reason, "record: {has_record}");
    }
}

// BR-80: no signal finds the handlers without the process that they have to end
#[test]
fn the_requester_is_watched_before_the_handlers_are_there() {
    for has_record in [false, true] {
        let world = world();
        let decision = decision(&world, has_record);
        let reads = Reads::default();
        let _one = WATCH_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let watched = Cell::new(None);
        let install = |status| {
            watched.set(Some(process_guard::watched_requester()));
            failing_install(status)
        };

        let route = question(&world, &reads, &|_| {}).route(decision, Ok(()), &install);

        assert_eq!(watched.get(), Some(world.pid()), "record: {has_record}");
        // And until the abort ends.
        assert_eq!(process_guard::watched_requester(), world.pid());
        drop(route);
        assert_eq!(process_guard::watched_requester(), 0);
    }
}

// SC-369
#[test]
fn failed_hardening_on_the_way_to_the_normal_prompt_is_exit_1() {
    let world = world();
    let rule = "[[host]]\nmatch = \"*@h\"\nentry = \"router\"\n";
    let reads = Reads::default();
    let log = |line: &str| world.lines.borrow_mut().push(line.to_owned());
    let mut question = question(&world, &reads, &log);
    for (hardening, reason) in FAILED_SETUPS {
        for class in [PromptClass::Other, PromptClass::Password] {
            question.class = class;
            let decision = match class {
                PromptClass::Other => question.decide(),
                PromptClass::Password => judge(&world, &Fake::resolving_to("admin", "h"), rule),
            };
            assert!(matches!(decision, Decision::Prompt(_)), "{decision:?}");
            world.lines.borrow_mut().clear();

            let route = question.route(decision, hardening(), &failing_install);
            let stdout = File::options().write(true).open("/dev/null").unwrap();
            let failure = question.follow(route, stdout).unwrap_err();

            // `/dev/tty` was not opened: without a terminal, that fails with another message.
            assert_eq!((failure.code, failure.message.as_str()), (1, reason));
            // No `picker: none`, which is written together with the line of BR-75.
            assert_eq!(world.logged(), [format!("action: exit 1: {reason}")]);
        }
    }
}

#[test]
fn a_prompt_for_the_program_of_ssh_askpass_needs_no_handlers() {
    let world = world();
    let reads = Reads::default();
    let mut question = question(&world, &reads, &|_| {});
    question.request.hint = Hint::Confirm;
    question.request.orig_askpass = Some(OsStr::new("/opt/operator/askpass"));

    let route = question.route(Decision::Prompt(None), Ok(()), &failing_install);

    assert!(matches!(route, Route::Prompt(None, None)));
}
