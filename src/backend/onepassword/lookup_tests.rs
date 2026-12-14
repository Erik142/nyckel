//! Tests of the lookup of `op` on a `PATH` (BR-45 a, BR-46 a); see `tests.rs` for the fixture.

use std::fs;

use super::tests::fixture;
use super::*;

// BR-46 a, BR-45 a
#[test]
fn find_op_takes_the_first_regular_file_named_op_on_the_path() {
    let f = fixture();
    let (first, second) = (f.dir.path().join("a"), f.dir.path().join("b"));
    for dir in [&first, &second] {
        fs::create_dir(dir).unwrap();
    }
    fs::create_dir(first.join("op")).unwrap();
    fs::write(second.join("op"), "x").unwrap();
    let path = std::env::join_paths([&first, &second]).unwrap();

    assert_eq!(find_op(Some(&path)), Some(second.join("op")));
    assert_eq!(find_op(Some(OsStr::new(""))), None);
    assert_eq!(find_op(None), None);
}

#[test]
fn locate_op_reports_a_missing_and_a_not_executable_file() {
    let f = fixture();
    let path = f.dir.path().as_os_str();
    assert_eq!(locate_op(Some(path)), Err(LookupError::NotFound));
    assert_eq!(LookupError::NotFound.to_string(), "op not found");
    let file = f.dir.path().join("op");
    fs::write(&file, "x").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();

    let error = locate_op(Some(path)).unwrap_err();

    assert_eq!(
        error.to_string(),
        format!(
            "op is not executable: {}",
            display_one_line(file.as_os_str())
        )
    );
    fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(locate_op(Some(path)), Ok(file));
}

// BR-21 h
#[test]
fn the_not_executable_path_is_shown_in_display_form() {
    let f = fixture();
    let dir = f.dir.path().join("a\nb");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("op"), "x").unwrap();
    fs::set_permissions(dir.join("op"), fs::Permissions::from_mode(0o644)).unwrap();

    let error = locate_op(Some(dir.as_os_str())).unwrap_err();

    let text = error.to_string();
    assert!(!text.contains('\n'), "{text}");
    assert!(text.ends_with("a^Jb/op"), "{text}");
}

/// A relative path that names the absolute directory `dir` from the working directory: one
/// `..` per component of the working directory, then `dir` without its leading `/`.
fn relative_to_cwd(dir: &Path) -> PathBuf {
    let cwd = std::env::current_dir().unwrap();
    let up = cwd.components().skip(1).map(|_| "..");
    let mut rel: PathBuf = up.collect();
    rel.push(dir.strip_prefix("/").unwrap());
    assert!(rel.is_relative() && rel.join("op").is_file(), "{rel:?}");
    rel
}

/// `parts` joined into one `PATH` value.
fn path_of(parts: &[&OsStr]) -> OsString {
    let mut value = OsString::new();
    for part in parts {
        value.push(part);
    }
    value
}

// SC-210: BR-46 a, A-81
#[test]
fn find_op_skips_empty_and_relative_path_entries() {
    let f = fixture();
    let dir = f.dir.path();
    fs::write(dir.join("op"), "x").unwrap();
    let rel = relative_to_cwd(dir);
    let (d, r) = (dir.as_os_str(), rel.as_os_str());
    let found = Some(dir.join("op"));
    let rows: [(OsString, Option<PathBuf>); 7] = [
        (path_of(&[r]), None),
        (path_of(&[r, ":".as_ref(), d]), found.clone()),
        (path_of(&["bin:".as_ref(), d]), found.clone()),
        (path_of(&[":".as_ref(), d]), found.clone()),
        (path_of(&[d, ":".as_ref()]), found.clone()),
        (path_of(&[".::".as_ref(), d]), found.clone()),
        (path_of(&[":.:".as_ref()]), None),
    ];

    for (path, want) in rows {
        assert_eq!(find_op(Some(&path)), want, "PATH {path:?}");
    }
    assert_eq!(find_op(None), None, "PATH unset");
}

// SC-211: BR-45 a, E-73, A-81
#[test]
fn locate_op_skips_empty_and_relative_path_entries() {
    let f = fixture();
    let dir = f.dir.path();
    let file = dir.join("op");
    fs::write(&file, "x").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
    let rel = relative_to_cwd(dir);
    let (d, r) = (dir.as_os_str(), rel.as_os_str());

    let not_found = locate_op(Some(r)).unwrap_err();
    assert_eq!(not_found, LookupError::NotFound);
    assert_eq!(not_found.to_string(), "op not found");
    assert_eq!(
        locate_op(Some(&path_of(&[r, ":".as_ref(), d]))),
        Ok(file.clone())
    );
    assert_eq!(
        locate_op(Some(&path_of(&["::".as_ref(), d, ":".as_ref()]))),
        Ok(file)
    );
    assert_eq!(locate_op(None), Err(LookupError::NotFound), "PATH unset");
}
