//! What the availability or existence check of step 5 found, as the `backend:` and
//! `entry status:` values of BR-36 items 7 and 8. The plan decides it once, so the report
//! never branches on the kind of entry.

use crate::error::{Failure, code};

/// BR-36 items 7 and 8, known once step 5 ran and reached a reportable result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The backend that served the check.
    pub label: &'static str,
    /// The entry status word.
    pub status: &'static str,
}

/// BR-36 item 8 from the outcome of the existence check (`None` = passed); `None` for a
/// failure that does not come from that check.
pub(super) fn entry_status(failure: Option<&Failure>) -> Option<&'static str> {
    let Some(failure) = failure else {
        return Some("exists");
    };
    match failure.code {
        code::ENTRY_NOT_FOUND => Some("not found"),
        code::BACKEND_LOCKED => Some("locked"),
        code::BACKEND_UNAVAILABLE => Some("unavailable"),
        _ => None,
    }
}

/// BR-36 item 8 for a 1Password entry (changed in 3.0): the item is never read, so a passed
/// check says "not checked" and the only failure is a missing `op` (BR-45 d, e).
pub(super) fn op_status(failure: Option<&Failure>) -> Option<&'static str> {
    match failure {
        None => Some("not checked (1Password)"),
        Some(failure) if failure.code == code::BACKEND_UNAVAILABLE => Some("unavailable"),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failing(exit: u8) -> Failure {
        Failure::new(exit, "x")
    }

    #[test]
    fn backend_failures_and_a_missing_entry_map_to_their_status_words() {
        let cases = [
            (code::ENTRY_NOT_FOUND, "not found"),
            (code::BACKEND_LOCKED, "locked"),
            (code::BACKEND_UNAVAILABLE, "unavailable"),
        ];
        for (exit, expected) in cases {
            assert_eq!(entry_status(Some(&failing(exit))), Some(expected));
        }
        assert_eq!(entry_status(None), Some("exists"));
    }

    #[test]
    fn a_failure_that_does_not_come_from_the_existence_check_has_no_status() {
        assert_eq!(entry_status(Some(&failing(code::CONFIG_ERROR))), None);
    }

    #[test]
    fn a_passed_availability_check_is_not_checked() {
        assert_eq!(op_status(None), Some("not checked (1Password)"));
    }

    #[test]
    fn a_missing_op_is_unavailable() {
        assert_eq!(
            op_status(Some(&failing(code::BACKEND_UNAVAILABLE))),
            Some("unavailable")
        );
    }

    #[test]
    fn a_1password_entry_never_reports_not_found_or_locked() {
        for exit in [code::ENTRY_NOT_FOUND, code::BACKEND_LOCKED] {
            assert_eq!(op_status(Some(&failing(exit))), None);
        }
    }
}
