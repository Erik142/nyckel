//! Does a path value name the running ssh-pass executable (BR-17)? Used to refuse chaining to
//! ourselves as the original askpass (E-32).
#![allow(
    dead_code,
    reason = "used by the wrapper and askpass tasks that follow"
)]

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// True if `value` resolves to the executable of this process. A value without `/` is looked
/// up through `PATH`; every symbolic link is resolved. An empty or unresolvable value is false.
pub fn resolves_to_self(value: &OsStr) -> bool {
    let Ok(own) = std::env::current_exe().and_then(fs::canonicalize) else {
        return false;
    };
    let path_var = std::env::var_os("PATH");
    canonical_target(value, path_var.as_deref()).is_some_and(|target| target == own)
}

/// Canonical path `value` refers to, or `None` if it does not resolve.
fn canonical_target(value: &OsStr, path_var: Option<&OsStr>) -> Option<PathBuf> {
    if value.is_empty() {
        return None;
    }
    if value.as_bytes().contains(&b'/') {
        return fs::canonicalize(value).ok();
    }
    let found = std::env::split_paths(path_var?)
        .map(|dir| dir.join(value))
        .find(|candidate| is_executable_file(candidate))?;
    fs::canonicalize(found).ok()
}

/// Same test a shell applies to a `PATH` candidate: a regular file (after following links)
/// with an execute bit.
fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use tempfile::TempDir;

    use super::*;

    fn own_exe() -> PathBuf {
        std::env::current_exe().expect("current exe")
    }

    fn own_name() -> std::ffi::OsString {
        own_exe().file_name().expect("file name").to_owned()
    }

    fn own_dir_as_path_var() -> std::ffi::OsString {
        own_exe().parent().expect("parent").as_os_str().to_owned()
    }

    fn is_self(value: &OsStr, path_var: Option<&OsStr>) -> bool {
        let own = fs::canonicalize(own_exe()).expect("canonical");
        canonical_target(value, path_var).is_some_and(|t| t == own)
    }

    #[test]
    fn executable_path_resolves_to_self() {
        assert!(resolves_to_self(own_exe().as_os_str()));
    }

    #[test]
    fn symlink_to_executable_resolves_to_self() {
        let dir = TempDir::new().expect("tempdir");
        let link = dir.path().join("alias");
        symlink(own_exe(), &link).expect("symlink");
        let chain = dir.path().join("alias2");
        symlink(&link, &chain).expect("symlink chain");
        assert!(resolves_to_self(link.as_os_str()));
        assert!(resolves_to_self(chain.as_os_str()));
    }

    #[test]
    fn bare_name_found_through_path_resolves_to_self() {
        let path_var = own_dir_as_path_var();
        assert!(is_self(&own_name(), Some(&path_var)));
    }

    #[test]
    fn bare_name_through_path_symlink_resolves_to_self() {
        let dir = TempDir::new().expect("tempdir");
        symlink(own_exe(), dir.path().join("alias")).expect("symlink");
        assert!(is_self(OsStr::new("alias"), Some(dir.path().as_os_str())));
    }

    #[test]
    fn different_program_does_not_resolve_to_self() {
        assert!(!resolves_to_self(OsStr::new("/bin/sh")));
        assert!(!is_self(
            OsStr::new("sh"),
            Some(OsStr::new("/bin:/usr/bin"))
        ));
    }

    #[test]
    fn first_path_match_wins_over_later_self() {
        // A shell would run /bin/sh here, not the self copy later in PATH.
        let dir = TempDir::new().expect("tempdir");
        symlink(own_exe(), dir.path().join("sh")).expect("symlink");
        let path_var =
            std::env::join_paths(["/bin", dir.path().to_str().expect("utf-8")]).expect("join");
        assert!(!is_self(OsStr::new("sh"), Some(&path_var)));
    }

    #[test]
    fn unresolvable_value_does_not_resolve_to_self() {
        let path_var = own_dir_as_path_var();
        assert!(!resolves_to_self(OsStr::new("/nonexistent/ssh-pass-test")));
        assert!(!is_self(OsStr::new("no-such-program-xyz"), Some(&path_var)));
        assert!(!is_self(&own_name(), None));
    }

    #[test]
    fn empty_value_does_not_resolve_to_self() {
        assert!(!resolves_to_self(OsStr::new("")));
        assert!(!is_self(OsStr::new(""), Some(&own_dir_as_path_var())));
    }

    #[test]
    fn non_executable_path_entry_is_skipped() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(dir.path().join("tool"), b"data").expect("write");
        assert_eq!(
            canonical_target(OsStr::new("tool"), Some(dir.path().as_os_str())),
            None
        );
    }
}
