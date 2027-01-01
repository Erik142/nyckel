//! Release records (BR-05, BR-10, DN-04): one small file per ssh process that was given the
//! secret. A second password prompt from the same process finds the file and is refused.
//!
//! A record is named `<pid>-<start time>` and holds the boot ID and the entry name, never a
//! secret. It is created with exclusive create, so two askpass runs for the same process cannot
//! both succeed.

use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::backend::EntryName;
use crate::procinfo::{self, BootId, Pid, StartLookup, StartTime};

/// Group and other permission bits; any of them in the directory mode is refused (BR-10 b).
const GROUP_OTHER_BITS: u32 = 0o077;

/// Why a record could not be created.
#[derive(Debug, PartialEq, Eq)]
pub enum RecordError {
    /// A record for this process exists: its release already happened (BR-05).
    AlreadyReleased,
    /// The directory or the file cannot be used. The text never holds a secret.
    Unusable(String),
}

/// What the read-only lookup of BR-32 g found.
#[derive(Debug, PartialEq, Eq)]
pub enum RecordLookup {
    /// A record for this process exists.
    Found,
    /// Neither the record nor the directory exists.
    Absent,
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyReleased => f.write_str("a release record for this process exists"),
            Self::Unusable(cause) => f.write_str(cause),
        }
    }
}

fn unusable(what: &str, error: &io::Error) -> RecordError {
    RecordError::Unusable(format!("{what}: {error}"))
}

fn absolute(value: Option<&OsStr>) -> Option<&Path> {
    value.map(Path::new).filter(|p| p.is_absolute())
}

/// The per-user record directory (BR-10 a, DN-04). A variable counts only when it holds an
/// absolute path.
fn record_dir(
    xdg_runtime_dir: Option<&OsStr>,
    tmpdir: Option<&OsStr>,
    uid: u32,
    system_tmp: &Path,
) -> PathBuf {
    if let Some(xdg) = absolute(xdg_runtime_dir) {
        return xdg.join("nyckel");
    }
    let base = absolute(tmpdir).unwrap_or(system_tmp);
    base.join(format!("nyckel-{uid}"))
}

/// The record directory plus the current boot ID, which separates this boot's records from
/// older ones (BR-18).
pub struct RecordStore {
    dir: PathBuf,
    /// `None` when the boot ID is unreadable: records cannot be created, and no record is
    /// judged stale by its boot ID.
    boot: Option<BootId>,
}

impl RecordStore {
    /// A store in `dir` for the boot `boot`.
    pub fn at(dir: PathBuf, boot: Option<BootId>) -> Self {
        Self { dir, boot }
    }

    pub fn from_env() -> Self {
        // SAFETY: getuid cannot fail and takes no arguments.
        let uid = unsafe { libc::getuid() };
        let dir = record_dir(
            std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
            std::env::var_os("TMPDIR").as_deref(),
            uid,
            &std::env::temp_dir(),
        );
        Self::at(dir, procinfo::boot_id().ok())
    }

    /// Deletes the records of earlier boots, of processes that are gone and of PIDs that now
    /// belong to another process (BR-10 d). Best effort: an unusable directory is left alone,
    /// because creating a record then fails on its own.
    pub fn purge_stale(&self) {
        self.purge_with(&procinfo::start_lookup);
    }

    /// `purge_stale` with the process table injected. A record goes only on proof that it is
    /// stale; a query that merely failed keeps it, since deleting the record of a live process
    /// would allow a second release (BR-05).
    fn purge_with(&self, lookup: &dyn Fn(Pid) -> StartLookup) {
        if self.check_dir().is_err() {
            return;
        }
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        let stale: Vec<PathBuf> = entries
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
            .map(|entry| entry.path())
            .filter(|path| self.is_stale(path, lookup))
            .collect();
        for path in stale {
            // A concurrent askpass may have removed it already.
            let _ = fs::remove_file(path);
        }
    }

    /// Creates the record of a release (FR-22): before the backend is read, so a crash between
    /// the two leaves the attempt on record (fail closed).
    pub fn create(
        &self,
        pid: Pid,
        start: &StartTime,
        entry: &EntryName,
    ) -> Result<(), RecordError> {
        let boot = self
            .boot
            .as_ref()
            .ok_or_else(|| RecordError::Unusable("cannot read the boot ID".to_owned()))?;
        self.ensure_dir()?;
        let path = self.record_path(pid, start);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| match e.kind() {
                io::ErrorKind::AlreadyExists => RecordError::AlreadyReleased,
                _ => unusable("cannot create the release record", &e),
            })?;
        file.write_all(format!("{boot}\n{entry}\n").as_bytes())
            .map_err(|e| {
                // A half-written record would block this process for good.
                let _ = fs::remove_file(&path);
                unusable("cannot write the release record", &e)
            })
    }

    /// Read-only lookup for the host check (BR-32 g, FR-166): creates, changes and deletes
    /// nothing. `Absent` only when the directory or the record does not exist; every other
    /// failure is an error, so the caller can fail closed (FR-185).
    pub fn lookup(&self, pid: Pid, start: &StartTime) -> Result<RecordLookup, RecordError> {
        match fs::symlink_metadata(&self.dir) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(RecordLookup::Absent),
            Err(e) => return Err(unusable("cannot examine the record directory", &e)),
        }
        self.check_dir()?;
        match fs::symlink_metadata(self.record_path(pid, start)) {
            Ok(_) => Ok(RecordLookup::Found),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(RecordLookup::Absent),
            Err(e) => Err(unusable("cannot examine the release record", &e)),
        }
    }

    /// Opens the file `name` for a lock, and makes it when it does not exist. A name that is not
    /// that of a record is never purged: another process may wait for the lock.
    pub fn open_lock_file(&self, name: &str) -> Result<File, RecordError> {
        self.ensure_dir()?;
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.dir.join(name))
            .map_err(|e| unusable("cannot open the lock file", &e))
    }

    fn record_path(&self, pid: Pid, start: &StartTime) -> PathBuf {
        self.dir.join(format!("{pid}-{start}"))
    }

    /// Creates the directory with mode 0700 when it does not exist, then checks it.
    fn ensure_dir(&self) -> Result<(), RecordError> {
        match fs::symlink_metadata(&self.dir) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => self.create_dir()?,
            Err(e) => return Err(unusable("cannot examine the record directory", &e)),
        }
        self.check_dir()
    }

    fn create_dir(&self) -> Result<(), RecordError> {
        match DirBuilder::new().mode(0o700).create(&self.dir) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
                Err(unusable("cannot create the record directory", &e))
            }
            // Another askpass run created it first; the checks that follow still apply.
            _ => Ok(()),
        }
    }

    /// The final path component is examined without following a symbolic link; links in parent
    /// components are fine (BR-10 b).
    fn check_dir(&self) -> Result<(), RecordError> {
        let meta = fs::symlink_metadata(&self.dir)
            .map_err(|e| unusable("cannot examine the record directory", &e))?;
        let refuse = |why: &str| Err(RecordError::Unusable(format!("record directory {why}")));
        // SAFETY: geteuid cannot fail and takes no arguments.
        let operator = unsafe { libc::geteuid() };
        if meta.file_type().is_symlink() {
            refuse("is a symbolic link")
        } else if !meta.is_dir() {
            refuse("is not a directory")
        } else if meta.uid() != operator {
            refuse("is not owned by the operator")
        } else if meta.mode() & GROUP_OTHER_BITS != 0 {
            refuse("grants group or other permission")
        } else {
            Ok(())
        }
    }

    /// A record is stale when its process is gone, the PID has a new start time, or it
    /// belongs to another boot. A file that does not parse or is still empty is left alone, and
    /// so is a record whose process could not be looked up (nothing proves it stale).
    fn is_stale(&self, path: &Path, lookup: &dyn Fn(Pid) -> StartLookup) -> bool {
        let Some((pid, start)) = path
            .file_name()
            .and_then(OsStr::to_str)
            .and_then(parse_name)
        else {
            return false;
        };
        match lookup(pid) {
            StartLookup::Gone => return true,
            StartLookup::Found(current) if current.as_str() != start => return true,
            // The same process, or unknown: only the boot ID can still prove it stale.
            StartLookup::Found(_) | StartLookup::Unknown => {}
        }
        let recorded_boot = fs::read_to_string(path)
            .ok()
            .and_then(|text| text.lines().next().map(str::to_owned))
            .filter(|boot| !boot.is_empty());
        match (&self.boot, recorded_boot) {
            (Some(current), Some(recorded)) => recorded != current.as_str(),
            _ => false,
        }
    }
}

/// `<pid>-<start time>`; the start time is everything after the first `-`.
fn parse_name(name: &str) -> Option<(Pid, &str)> {
    let (pid, start) = name.split_once('-')?;
    let numeric = !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit());
    let pid = pid.parse::<Pid>().ok().filter(|p| numeric && *p > 0)?;
    Some((pid, start))
}

#[cfg(test)]
mod lookup_tests;
#[cfg(test)]
mod tests;
