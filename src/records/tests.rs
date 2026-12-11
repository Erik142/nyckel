use std::os::unix::fs::{PermissionsExt, symlink};

use tempfile::TempDir;

use super::*;

const BOOT: &str = "boot-a";

fn own_pid() -> Pid {
    Pid::try_from(std::process::id()).expect("pid fits")
}

fn own_start() -> StartTime {
    procinfo::start_time(own_pid()).expect("own start time")
}

fn router() -> EntryName {
    EntryName::parse(OsStr::new("router")).unwrap()
}

/// A store whose directory is `<tmp>/records` (not created yet).
fn store_in(tmp: &TempDir) -> RecordStore {
    RecordStore {
        dir: tmp.path().join("records"),
        boot: Some(BootId::new(BOOT.to_owned())),
    }
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().mode() & 0o777
}

fn names_in(store: &RecordStore) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(&store.dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn write_record(store: &RecordStore, name: &str, content: &str) {
    fs::write(store.dir.join(name), content).unwrap();
}

/// A store with an existing, valid directory.
fn store_with_dir(tmp: &TempDir) -> RecordStore {
    let store = store_in(tmp);
    store.ensure_dir().unwrap();
    store
}

#[test]
fn directory_prefers_an_absolute_xdg_runtime_dir() {
    let dir = record_dir(
        Some(OsStr::new("/run/user/7")),
        Some(OsStr::new("/var/tmp")),
        7,
        Path::new("/tmp"),
    );

    assert_eq!(dir, Path::new("/run/user/7/ssh-pass"));
}

#[test]
fn directory_falls_back_to_tmpdir_then_the_system_temp_dir_with_the_uid() {
    let tmpdir = record_dir(None, Some(OsStr::new("/var/tmp")), 501, Path::new("/tmp"));
    let relative_xdg = record_dir(
        Some(OsStr::new("run")),
        Some(OsStr::new("/var/tmp")),
        501,
        Path::new("/tmp"),
    );
    let system = record_dir(None, Some(OsStr::new("rel")), 501, Path::new("/tmp"));
    let empty = record_dir(Some(OsStr::new("")), None, 501, Path::new("/tmp"));

    assert_eq!(tmpdir, Path::new("/var/tmp/ssh-pass-501"));
    assert_eq!(relative_xdg, Path::new("/var/tmp/ssh-pass-501"));
    assert_eq!(system, Path::new("/tmp/ssh-pass-501"));
    assert_eq!(empty, Path::new("/tmp/ssh-pass-501"));
}

#[test]
fn create_makes_the_directory_0700_and_a_0600_record_without_secret() {
    let tmp = TempDir::new().unwrap();
    let store = store_in(&tmp);

    store.create(own_pid(), &own_start(), &router()).unwrap();

    assert_eq!(mode_of(&store.dir), 0o700);
    let name = format!("{}-{}", own_pid(), own_start());
    assert_eq!(names_in(&store), std::slice::from_ref(&name));
    let path = store.dir.join(name);
    assert_eq!(mode_of(&path), 0o600);
    assert_eq!(fs::read_to_string(path).unwrap(), "boot-a\nrouter\n");
}

#[test]
fn second_create_for_the_same_process_is_already_released() {
    let tmp = TempDir::new().unwrap();
    let store = store_in(&tmp);
    store.create(own_pid(), &own_start(), &router()).unwrap();

    let second = store.create(own_pid(), &own_start(), &router());

    assert_eq!(second, Err(RecordError::AlreadyReleased));
    assert_eq!(names_in(&store).len(), 1);
}

#[test]
fn record_of_another_process_does_not_block_this_one() {
    let tmp = TempDir::new().unwrap();
    let store = store_with_dir(&tmp);
    write_record(&store, "999999-1", "boot-a\nrouter\n");

    let created = store.create(own_pid(), &own_start(), &router());

    assert_eq!(created, Ok(()));
}

#[test]
fn unreadable_boot_id_fails_closed() {
    let tmp = TempDir::new().unwrap();
    let mut store = store_in(&tmp);
    store.boot = None;

    let error = store
        .create(own_pid(), &own_start(), &router())
        .unwrap_err();

    assert_eq!(
        error,
        RecordError::Unusable("cannot read the boot ID".to_owned())
    );
}

fn assert_unusable(result: Result<(), RecordError>, expected: &str) {
    match result {
        Err(RecordError::Unusable(text)) => assert!(text.contains(expected), "{text}"),
        other => panic!("expected Unusable({expected:?}), got {other:?}"),
    }
}

#[test]
fn directory_that_is_a_symbolic_link_is_refused_even_to_a_private_directory() {
    let tmp = TempDir::new().unwrap();
    let store = store_in(&tmp);
    let target = tmp.path().join("real");
    fs::create_dir(&target).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&target, &store.dir).unwrap();

    let result = store.create(own_pid(), &own_start(), &router());

    assert_unusable(result, "is a symbolic link");
    assert!(fs::read_dir(&target).unwrap().next().is_none());
}

#[test]
fn directory_open_to_group_or_other_is_refused() {
    for mode in [0o770, 0o707, 0o777] {
        let tmp = TempDir::new().unwrap();
        let store = store_with_dir(&tmp);
        fs::set_permissions(&store.dir, fs::Permissions::from_mode(mode)).unwrap();

        let result = store.create(own_pid(), &own_start(), &router());

        assert_unusable(result, "grants group or other permission");
        assert!(names_in(&store).is_empty(), "mode {mode:o}");
    }
}

#[test]
fn read_only_directory_cannot_take_a_record() {
    let tmp = TempDir::new().unwrap();
    let store = store_with_dir(&tmp);
    fs::set_permissions(&store.dir, fs::Permissions::from_mode(0o500)).unwrap();

    let result = store.create(own_pid(), &own_start(), &router());

    // The superuser writes anywhere, so there is nothing to refuse for it.
    // SAFETY: geteuid cannot fail and takes no arguments.
    if unsafe { libc::geteuid() } != 0 {
        assert_unusable(result, "cannot create the release record");
    }
}

#[test]
fn path_that_is_a_file_is_not_a_record_directory() {
    let tmp = TempDir::new().unwrap();
    let store = store_in(&tmp);
    fs::write(&store.dir, "").unwrap();

    assert_unusable(
        store.create(own_pid(), &own_start(), &router()),
        "is not a directory",
    );
}

#[test]
fn symbolic_link_in_a_parent_component_is_accepted() {
    let tmp = TempDir::new().unwrap();
    let real = tmp.path().join("private");
    fs::create_dir(&real).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
    let link = tmp.path().join("var");
    symlink(&real, &link).unwrap();
    let store = RecordStore {
        dir: link.join("records"),
        boot: Some(BootId::new(BOOT.to_owned())),
    };

    let created = store.create(own_pid(), &own_start(), &router());

    assert_eq!(created, Ok(()));
    assert!(real.join("records").is_dir());
}

#[test]
fn purge_removes_records_of_gone_processes_other_start_times_and_other_boots() {
    let tmp = TempDir::new().unwrap();
    let store = store_with_dir(&tmp);
    let (pid, start) = (own_pid(), own_start());
    write_record(&store, &format!("{}-1", Pid::MAX), "boot-a\nrouter\n");
    write_record(&store, &format!("{pid}-{start}0"), "boot-a\nrouter\n");
    write_record(&store, &format!("{pid}-{start}"), "boot-old\nrouter\n");

    store.purge_stale();

    assert!(names_in(&store).is_empty(), "{:?}", names_in(&store));
}

#[test]
fn purge_keeps_the_record_of_a_live_process_of_this_boot() {
    let tmp = TempDir::new().unwrap();
    let store = store_with_dir(&tmp);
    let name = format!("{}-{}", own_pid(), own_start());
    write_record(&store, &name, "boot-a\nrouter\n");

    store.purge_stale();

    assert_eq!(names_in(&store), [name]);
}

#[test]
fn purge_leaves_foreign_files_and_records_still_being_written() {
    let tmp = TempDir::new().unwrap();
    let store = store_with_dir(&tmp);
    let in_progress = format!("{}-{}", own_pid(), own_start());
    write_record(&store, &in_progress, "");
    write_record(&store, "notes.txt", "x");
    write_record(&store, "-5-1", "x");

    store.purge_stale();

    let mut expected = vec![in_progress, "-5-1".to_owned(), "notes.txt".to_owned()];
    expected.sort();
    assert_eq!(names_in(&store), expected);
}

#[test]
fn purge_does_not_touch_an_unsafe_directory() {
    let tmp = TempDir::new().unwrap();
    let store = store_with_dir(&tmp);
    write_record(&store, &format!("{}-1", Pid::MAX), "boot-a\nrouter\n");
    fs::set_permissions(&store.dir, fs::Permissions::from_mode(0o777)).unwrap();

    store.purge_stale();

    assert_eq!(names_in(&store).len(), 1);
}

#[test]
fn purge_without_a_directory_is_a_no_op() {
    let tmp = TempDir::new().unwrap();

    store_in(&tmp).purge_stale();

    assert!(!tmp.path().join("records").exists());
}

#[test]
fn record_names_split_at_the_first_dash_and_need_a_positive_numeric_pid() {
    assert_eq!(parse_name("12-34.000056"), Some((12, "34.000056")));
    assert_eq!(parse_name("12-3-4"), Some((12, "3-4")));
    for bad in ["", "12", "-12-3", "+12-3", "0-3", "x-3", "99999999999-3"] {
        assert_eq!(parse_name(bad), None, "{bad:?}");
    }
}

/// A process table with fixed answers, so no test depends on which PIDs exist.
fn table(answer: StartLookup) -> impl Fn(Pid) -> StartLookup {
    move |_| match &answer {
        StartLookup::Found(start) => StartLookup::Found(StartTime::new(start.as_str().to_owned())),
        StartLookup::Gone => StartLookup::Gone,
        StartLookup::Unknown => StartLookup::Unknown,
    }
}

fn found(start: &str) -> StartLookup {
    StartLookup::Found(StartTime::new(start.to_owned()))
}

// SC-96
#[test]
fn purge_keeps_the_record_when_the_process_lookup_failed_for_another_reason() {
    let tmp = TempDir::new().unwrap();
    let store = store_with_dir(&tmp);
    write_record(&store, "41-100", "boot-a\nrouter\n");

    store.purge_with(&table(StartLookup::Unknown));

    assert_eq!(names_in(&store), ["41-100"]);
}

#[test]
fn purge_removes_the_record_of_a_process_the_os_reports_gone() {
    let tmp = TempDir::new().unwrap();
    let store = store_with_dir(&tmp);
    write_record(&store, "41-100", "boot-a\nrouter\n");

    store.purge_with(&table(StartLookup::Gone));

    assert!(names_in(&store).is_empty());
}

#[test]
fn purge_removes_the_record_when_the_pid_has_a_definitively_different_start_time() {
    let tmp = TempDir::new().unwrap();
    let store = store_with_dir(&tmp);
    write_record(&store, "41-100", "boot-a\nrouter\n");

    store.purge_with(&table(found("101")));

    assert!(names_in(&store).is_empty());
}

#[test]
fn purge_keeps_the_record_of_a_live_process_with_the_same_start_and_boot() {
    let tmp = TempDir::new().unwrap();
    let store = store_with_dir(&tmp);
    write_record(&store, "41-100", "boot-a\nrouter\n");

    store.purge_with(&table(found("100")));

    assert_eq!(names_in(&store), ["41-100"]);
}

#[test]
fn purge_removes_a_record_of_another_boot_even_when_the_lookup_failed() {
    let tmp = TempDir::new().unwrap();
    let store = store_with_dir(&tmp);
    write_record(&store, "41-100", "boot-old\nrouter\n");

    store.purge_with(&table(StartLookup::Unknown));

    assert!(names_in(&store).is_empty());
}

/// A store whose boot ID cannot be read, with the record of PID 41 (start time "100").
fn store_without_boot_id(tmp: &TempDir) -> RecordStore {
    let mut store = store_with_dir(tmp);
    store.boot = None;
    write_record(&store, "41-100", "boot-a\nrouter\n");
    store
}

// SC-96
#[test]
fn purge_without_a_readable_boot_id_keeps_the_record_of_a_live_process() {
    let tmp = TempDir::new().unwrap();
    let store = store_without_boot_id(&tmp);

    store.purge_with(&table(found("100")));

    assert_eq!(names_in(&store), ["41-100"]);
}

// SC-96
#[test]
fn purge_without_a_readable_boot_id_keeps_the_record_when_the_lookup_failed() {
    let tmp = TempDir::new().unwrap();
    let store = store_without_boot_id(&tmp);

    store.purge_with(&table(StartLookup::Unknown));

    assert_eq!(names_in(&store), ["41-100"]);
}
