//! Step 5 of BR-14 for a 1Password entry: the availability check of BR-45. It looks `op` up
//! and, in a wrapper run, asks it for its version. It never reads an item (BR-45 e).

use std::ffi::OsStr;

use crate::backend::onepassword::{self, LookupError};
use crate::display::display_one_line;
use crate::error::{Failure, code};

/// How far the availability check goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpCheck {
    /// BR-45 a only: `explain` and `--dry-run` start no `op` (FR-218).
    Lookup,
    /// BR-45 a and b: a wrapper run without `--dry-run` also runs `op --version` (FR-216).
    Version,
}

/// Runs the check on `path_var`. A failure is exit 5 with the line `1Password unavailable:
/// <cause>` (FR-219, FR-220), the cause in display form (BR-21 h). Success returns the debug
/// line of BR-35 a item 7a.
pub fn check_op(path_var: Option<&OsStr>, check: OpCheck) -> Result<String, Failure> {
    let op = onepassword::locate_op(path_var).map_err(|e| unavailable(&lookup_cause(&e)))?;
    let shown = display_one_line(op.as_os_str());
    match check {
        OpCheck::Lookup => Ok(format!("op: {shown}: found, not started")),
        OpCheck::Version => onepassword::check_version(&op)
            .map(|version| format!("op: {shown}: version {version}"))
            .map_err(|e| unavailable(&e.to_string())),
    }
}

/// The cause text of BR-45 a; the path is shown in display form.
fn lookup_cause(error: &LookupError) -> String {
    match error {
        LookupError::NotFound => error.to_string(),
        LookupError::NotExecutable(path) => format!(
            "op is not executable: {}",
            display_one_line(path.as_os_str())
        ),
    }
}

fn unavailable(cause: &str) -> Failure {
    Failure::new(
        code::BACKEND_UNAVAILABLE,
        format!("1Password unavailable: {cause}"),
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn dir_with_op(mode: u32, body: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let op = dir.path().join("op");
        fs::write(&op, body).unwrap();
        fs::set_permissions(&op, fs::Permissions::from_mode(mode)).unwrap();
        dir
    }

    #[test]
    fn no_op_on_the_path_is_exit_5_op_not_found() {
        let empty = tempfile::tempdir().unwrap();

        let failure = check_op(Some(empty.path().as_os_str()), OpCheck::Lookup).unwrap_err();

        assert_eq!(
            failure,
            Failure::new(5, "1Password unavailable: op not found")
        );
    }

    #[test]
    fn a_file_without_execute_bit_names_its_path() {
        let dir = dir_with_op(0o644, "");

        let failure = check_op(Some(dir.path().as_os_str()), OpCheck::Lookup).unwrap_err();

        let expected = format!(
            "1Password unavailable: op is not executable: {}",
            dir.path().join("op").display()
        );
        assert_eq!(failure, Failure::new(5, expected));
    }

    #[test]
    fn the_lookup_starts_no_op() {
        // The file would fail the version check (no `#!` line), so a pass proves no start.
        let dir = dir_with_op(0o755, "not a program");

        assert_eq!(
            check_op(Some(dir.path().as_os_str()), OpCheck::Lookup),
            Ok(format!(
                "op: {}: found, not started",
                dir.path().join("op").display()
            ))
        );
    }
}
