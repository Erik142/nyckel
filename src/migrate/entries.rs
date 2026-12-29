//! The entries of `migrate`: copy, compare, delete (FR-259 to FR-263, FR-269). An old entry is
//! deleted only after its new entry was read back in the same run and held the same bytes. The
//! parent module protects the process first. The macOS native tests include this file alone.

use std::ffi::OsStr;

use crate::backend::{Backend, BackendError, Deletion, EntryName, WriteMode, WriteRequest};
use crate::display::text_one_line;
use crate::error::Failure;
use crate::mgmt;
use crate::process_guard::{LINE_CAPACITY, ProtectedLine};
use crate::secret::Secret;

/// Why an entry was not migrated.
#[derive(Debug, PartialEq, Eq)]
pub enum Problem {
    /// Concerns this entry only; the text goes to stderr and the run continues (FR-263).
    Entry(String),
    /// Concerns the whole store or process: the run ends (E-87).
    Stop(Failure),
}

impl From<BackendError> for Problem {
    fn from(error: BackendError) -> Self {
        match error {
            BackendError::NotFound | BackendError::Exists | BackendError::AccessDenied => {
                Self::Entry(error.to_string())
            }
            BackendError::Locked | BackendError::Unavailable(_) => {
                Self::Stop(Failure::from(&error))
            }
        }
    }
}

/// The two services of the secret store, and what happens to the old entries.
pub struct Entries<'a> {
    pub current: &'a dyn Backend,
    pub old: &'a dyn Backend,
    pub delete_old: bool,
}

/// Writes one line to stdout.
type Print<'a> = &'a dyn Fn(&str) -> Result<(), Failure>;

impl Entries<'_> {
    /// Entries in ascending byte order, one line each (BR-54). True when none failed; each
    /// failed entry has its own stderr line.
    pub fn migrate_all(&self, print: Print<'_>) -> Result<bool, Failure> {
        let mut names = self.old.list().map_err(|e| Failure::from(&e))?;
        names.sort_unstable();
        if names.is_empty() {
            print("nothing to migrate\n")?;
        }
        let mut complete = true;
        for items in names.chunk_by(|a, b| a == b) {
            match self.migrate(&items[0], items.len() > 1, print) {
                Ok(()) => (),
                Err(Problem::Entry(reason)) => complete = report_failed(&items[0], &reason),
                Err(Problem::Stop(failure)) => return Err(failure),
            }
        }
        Ok(complete)
    }

    /// Migrates one entry and prints its result: also a finished copy whose old entry could then
    /// not be deleted (BR-54). `several`: more than one old item has this name.
    fn migrate(&self, name: &str, several: bool, print: Print<'_>) -> Result<(), Problem> {
        let entry = EntryName::parse_native(OsStr::new(name))
            .map_err(|_| Problem::Entry("invalid entry name".to_owned()))?;
        let copied = self.copy(&entry)?;
        let is_copied = copied.is_some();
        let result = if is_copied {
            "copied"
        } else {
            "already in nyckel"
        };
        let report = |suffix| print(&format!("{name}: {result}{suffix}\n")).map_err(Problem::Stop);
        if !self.delete_old {
            return report("");
        }
        let deletion = self.delete_compared(&entry, copied, several);
        if deletion.is_ok() {
            report(", old entry deleted")?;
        } else if is_copied {
            report("")?;
        }
        deletion
    }

    /// Copies the entry when it is missing in the current service and returns the old secret;
    /// `None` when it was there, and then no secret is read (NFR-27).
    pub fn copy(&self, entry: &EntryName) -> Result<Option<ProtectedLine>, Problem> {
        if self.current.exists(entry)? {
            return Ok(None);
        }
        let secret = protected(self.old.read(entry)?)?;
        self.current.write(&WriteRequest {
            entry,
            secret: secret.as_bytes(),
            mode: WriteMode::CreateOnly,
            label: &mgmt::label(entry),
        })?;
        Ok(Some(secret))
    }

    /// Deletes the old entry when the store returns the same bytes for the new one (FR-262).
    /// `copied` is the old secret when this run has read it already (NFR-27).
    fn delete_compared(
        &self,
        entry: &EntryName,
        copied: Option<ProtectedLine>,
        several: bool,
    ) -> Result<(), Problem> {
        if several {
            return Err(several_items());
        }
        // The new secret comes from the store, never from the write. Both buffers are zeroed at
        // the end of the block, before the deletion.
        let same = {
            let old = match copied {
                Some(secret) => secret,
                None => protected(self.old.read(entry)?)?,
            };
            self.current.read(entry)?.as_bytes() == old.as_bytes()
        };
        if !same {
            let reason = "the two stored passwords differ; old entry kept";
            return Err(Problem::Entry(reason.to_owned()));
        }
        // Counts again: a second item can have appeared since the listing.
        match self.old.delete_single(entry)? {
            Deletion::Deleted => Ok(()),
            Deletion::SeveralItems => Err(several_items()),
        }
    }
}

/// The stderr line of a failed entry (BR-54); returns that the run is not complete.
fn report_failed(name: &str, reason: &str) -> bool {
    let _ = Failure::general(format!("entry '{}': {reason}", text_one_line(name))).report();
    false
}

/// E-92: nobody knows which of the items is the right one.
fn several_items() -> Problem {
    Problem::Entry("more than one old item has this name; old entries kept".to_owned())
}

/// Moves the secret into a buffer that the signal handler zeroes (FR-268); the one it came from
/// is zeroed on drop. Refuses a length that a release would refuse (E-85).
fn protected(secret: Secret) -> Result<ProtectedLine, Problem> {
    let bytes = secret.as_bytes();
    if bytes.is_empty() || bytes.len() >= LINE_CAPACITY {
        let reason = "stored secret has an invalid length";
        return Err(Problem::Entry(reason.to_owned()));
    }
    let mut line =
        ProtectedLine::new().map_err(|e| Problem::Stop(Failure::general(e.to_string())))?;
    line.spare()[..bytes.len()].copy_from_slice(bytes);
    line.advance(bytes.len());
    Ok(line)
}
