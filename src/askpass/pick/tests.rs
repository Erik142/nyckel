use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use super::*;
use crate::askpass::hostcheck::tests::{Fake, Reads, World, world};
use crate::backend::BackendError;
use crate::delegate::Request;

/// What `judge` decides for the requester of `world` and the config file `config`.
fn judge(world: &World, target: &Fake, config: &str) -> Decision {
    let path = config_path(world);
    fs::write(&path, config).unwrap();
    let reads = Reads::default();
    let question = Question {
        class: PromptClass::Password,
        request: Request {
            prompt: OsStr::new("Password: "),
            hint: Hint::Absent,
            orig_askpass: None,
        },
        records: &world.store,
        backend: &reads,
        log: &|_| {},
    };
    let start = procinfo::start_time(world.pid()).unwrap();
    let requester = Requester::without_handle(world.pid(), start);
    let decision = question.judge(requester, target, Some(&path));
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
fn fzf_shows_the_host_above_the_user_and_the_failure_of_the_store() {
    let destination = Destination {
        user: "admin".to_owned(),
        hostname: "h".to_owned(),
    };
    let offer = |list_failure| Offer {
        entries: vec![router()],
        list_failure,
    };

    let header_with = |failure| header(&destination, &offer(failure));

    // The first line is at the bottom.
    assert_eq!(header_with(None), ["user: admin", "host: h"]);
    let failure = "the native entries cannot be listed: backend locked";
    let with_failure = header_with(Some(BackendError::Locked));
    assert_eq!(with_failure, [failure, "user: admin", "host: h"]);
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
