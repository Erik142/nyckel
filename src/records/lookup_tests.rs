//! The read-only lookup of BR-32 g (SC-156 rows 1 to 6).

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;

use tempfile::TempDir;

use super::*;

fn own_pid() -> Pid {
    Pid::try_from(std::process::id()).expect("pid fits")
}

fn own_start() -> StartTime {
    procinfo::start_time(own_pid()).expect("own start time")
}

fn store_at(dir: PathBuf) -> RecordStore {
    RecordStore::at(dir, Some(BootId::new("boot-a".to_owned())))
}

fn cause_of(result: Result<RecordLookup, RecordError>) -> String {
    match result {
        Err(RecordError::Unusable(cause)) => cause,
        other => panic!("expected an unusable lookup, got {other:?}"),
    }
}

#[test]
fn a_missing_directory_means_no_record_and_is_not_created() {
    let tmp = TempDir::new().unwrap();
    let store = store_at(tmp.path().join("records"));

    let result = store.lookup(own_pid(), &own_start());

    assert_eq!(result, Ok(RecordLookup::Absent));
    assert!(!tmp.path().join("records").exists());
}

#[test]
fn a_directory_without_the_record_means_no_record() {
    let tmp = TempDir::new().unwrap();
    let store = store_at(tmp.path().join("records"));
    store.ensure_dir().unwrap();

    assert_eq!(
        store.lookup(own_pid(), &own_start()),
        Ok(RecordLookup::Absent)
    );
}

#[test]
fn an_existing_record_is_found_and_left_untouched() {
    let tmp = TempDir::new().unwrap();
    let store = store_at(tmp.path().join("records"));
    let entry = EntryName::parse(OsStr::new("router")).unwrap();
    store.create(own_pid(), &own_start(), &entry).unwrap();
    let path = store.record_path(own_pid(), &own_start());
    let before = fs::read(&path).unwrap();

    assert_eq!(
        store.lookup(own_pid(), &own_start()),
        Ok(RecordLookup::Found)
    );

    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn a_record_of_another_start_time_is_not_this_process() {
    let tmp = TempDir::new().unwrap();
    let store = store_at(tmp.path().join("records"));
    let entry = EntryName::parse(OsStr::new("router")).unwrap();
    store.create(own_pid(), &own_start(), &entry).unwrap();

    let other = StartTime::new("other-start".to_owned());

    assert_eq!(store.lookup(own_pid(), &other), Ok(RecordLookup::Absent));
}

#[test]
fn a_directory_that_grants_group_permission_fails_the_lookup() {
    let tmp = TempDir::new().unwrap();
    let store = store_at(tmp.path().join("records"));
    store.ensure_dir().unwrap();
    fs::set_permissions(&store.dir, Permissions::from_mode(0o770)).unwrap();

    let cause = cause_of(store.lookup(own_pid(), &own_start()));

    assert_eq!(cause, "record directory grants group or other permission");
}

#[test]
fn a_directory_that_cannot_be_searched_fails_the_lookup() {
    // A superuser can search any directory, so the failure cannot be provoked there.
    // SAFETY: geteuid cannot fail and takes no arguments.
    assert_ne!(unsafe { libc::geteuid() }, 0, "needs a non-root user");
    let tmp = TempDir::new().unwrap();
    let store = store_at(tmp.path().join("records"));
    store.ensure_dir().unwrap();
    fs::set_permissions(&store.dir, Permissions::from_mode(0o000)).unwrap();

    let result = store.lookup(own_pid(), &own_start());

    fs::set_permissions(&store.dir, Permissions::from_mode(0o700)).unwrap();
    // The mode check of BR-10 b passes (no group or other bits); the record is out of reach.
    let cause = cause_of(result);
    assert!(
        cause.starts_with("cannot examine the release record: "),
        "{cause}"
    );
}

#[test]
fn a_directory_path_below_a_file_is_an_io_failure_not_absence() {
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("file"), "x").unwrap();
    let store = store_at(tmp.path().join("file").join("records"));

    let cause = cause_of(store.lookup(own_pid(), &own_start()));

    assert!(
        cause.starts_with("cannot examine the record directory: "),
        "{cause}"
    );
}
