//! Release-record lookup before the host check (SC-156) and the debug lines of a release.

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;

use super::tests::{CANARY, Fake, Reads, World, world};
use super::*;
use crate::askpass::{ReleaseError, log_outcome};
use crate::procinfo::BootId;

const ROUTER_FOR_GOOD: &str = "1\nrouter\tadmin@good";

// SC-156 row 1 and 2: no directory, no record -> the host check runs
#[test]
fn without_a_record_or_directory_the_host_check_runs_once() {
    for create_dir in [false, true] {
        let (world, fake) = (world(), Fake::resolving_to("admin", "good"));
        if create_dir {
            fs::create_dir(&world.dir).unwrap();
            fs::set_permissions(&world.dir, Permissions::from_mode(0o700)).unwrap();
        }

        let verdict = world.check(&fake, Some(ROUTER_FOR_GOOD), "router");

        assert_eq!(verdict, Verdict::Bound);
        assert_eq!(fake.resolutions.get(), 1);
    }
}

// SC-156 row 3: a record exists -> abort with the reason of E-14, no ssh -G
#[test]
fn an_existing_record_skips_the_check_and_the_release_aborts_as_e14() {
    let (world, fake, reads) = (
        world(),
        Fake::resolving_to("admin", "evil"),
        Reads::default(),
    );
    let entry = EntryName::parse(OsStr::new("router")).unwrap();
    world
        .store
        .create(world.pid(), &world.requester.start, &entry)
        .unwrap();

    let verdict = world.check(&fake, Some(ROUTER_FOR_GOOD), "router");
    let released = world.release(&reads, &verdict);

    assert_eq!(verdict, Verdict::Bound);
    assert_eq!(fake.resolutions.get(), 0);
    assert_eq!(world.logged(), ["release record: exists"]);
    assert_eq!(
        released,
        Err(ReleaseError::Abort(
            "password requested again by the same ssh process".to_owned()
        ))
    );
    assert_eq!(reads.0.get(), 0);
}

/// SC-156 rows 4 to 6: the lookup fails -> abort `cannot record attempt`, nothing created or read.
fn assert_failed_lookup_aborts(world: &World) {
    let (fake, reads) = (Fake::resolving_to("admin", "good"), Reads::default());

    let verdict = world.check(&fake, Some(ROUTER_FOR_GOOD), "router");
    let released = world.release(&reads, &verdict);

    let Verdict::RecordUnusable(cause) = verdict else {
        panic!("expected a failed lookup, got {verdict:?}");
    };
    assert_eq!(
        released,
        Err(ReleaseError::Abort(format!(
            "cannot record attempt: {cause}"
        )))
    );
    assert_eq!(fake.resolutions.get(), 0, "no ssh -G after a failed lookup");
    assert_eq!(reads.0.get(), 0);
    assert!(world.logged()[0].starts_with("release record: lookup failed: "));
}

#[test]
fn a_directory_that_fails_br10b_aborts_with_cannot_record_attempt() {
    let world = world();
    fs::create_dir(&world.dir).unwrap();
    fs::set_permissions(&world.dir, Permissions::from_mode(0o777)).unwrap();

    assert_failed_lookup_aborts(&world);

    assert_eq!(fs::read_dir(&world.dir).unwrap().count(), 0);
}

#[test]
fn permission_denied_aborts_with_cannot_record_attempt() {
    // SAFETY: geteuid cannot fail and takes no arguments.
    if unsafe { libc::geteuid() } == 0 {
        return; // a superuser is never denied
    }
    let world = world();
    fs::create_dir(&world.dir).unwrap();
    fs::set_permissions(&world.dir, Permissions::from_mode(0o000)).unwrap();

    assert_failed_lookup_aborts(&world);

    fs::set_permissions(&world.dir, Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn an_io_error_aborts_with_cannot_record_attempt() {
    let mut world = world();
    let file = world._tmp.path().join("file");
    fs::write(&file, "x").unwrap();
    world.dir = file.join("records");
    world.store = RecordStore::at(world.dir.clone(), Some(BootId::new("b".to_owned())));

    assert_failed_lookup_aborts(&world);
}

// FR-163, FR-174: the debug lines of a release name decisions, never the secret or its size
#[test]
fn the_debug_lines_of_a_release_hold_neither_the_secret_nor_its_length() {
    let (world, fake, reads) = (
        world(),
        Fake::resolving_to("admin", "good"),
        Reads::default(),
    );
    let verdict = world.check(&fake, Some(ROUTER_FOR_GOOD), "router");
    let released = world.release(&reads, &verdict);
    let log = |text: &str| world.lines.borrow_mut().push(text.to_owned());

    log_outcome(&released, &log);

    assert_eq!(released, Ok(()));
    assert_eq!(reads.0.get(), 1);
    let lines = world.logged();
    assert_eq!(lines.last().map(String::as_str), Some("action: release"));
    // The requester's PID is a decimal number that may contain the digits by chance.
    let text = lines.join("\n").replace(&world.pid().to_string(), "<pid>");
    assert!(!text.contains("canary"), "{text}");
    assert!(!text.contains(&CANARY.len().to_string()), "{text}");
}
