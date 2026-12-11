//! Fake backend for tests (NFR-05: compiled only with the `test-backend` feature).
//!
//! State file format: one line per entry, `<name>TAB<secret>LF`. A missing state file means
//! the preloaded state: entry `router` holding the canary. Every operation holds an exclusive
//! advisory lock on `<state file>.lock`, so several ssh-pass processes can share one file.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::{Backend, BackendError, EntryName, WriteRequest};
use crate::secret::Secret;

const PRELOADED_STATE: &[u8] = b"router\tcanary-7f3a9c\n";

pub struct FakeBackend {
    state_file: PathBuf,
}

/// Exclusive advisory lock, released when the file is closed on drop.
struct StateLock(File);

impl StateLock {
    fn acquire(state_file: &Path) -> io::Result<Self> {
        let mut path = state_file.to_path_buf().into_os_string();
        path.push(".lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)?;
        // SAFETY: `file` owns a valid open descriptor for the whole call; flock reads no memory.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(file))
    }
}

impl FakeBackend {
    pub fn new(state_file: PathBuf) -> Self {
        Self { state_file }
    }

    /// Reads the whole state under the lock. The buffer holds secrets, so it is preallocated
    /// to avoid reallocation (which would leave unzeroed copies) and zeroed on drop.
    fn load(&self) -> Result<Zeroizing<Vec<u8>>, BackendError> {
        let _lock = StateLock::acquire(&self.state_file).map_err(unavailable)?;
        match File::open(&self.state_file) {
            Ok(mut file) => {
                let size = file.metadata().map_err(unavailable)?.len();
                let capacity = usize::try_from(size).unwrap_or(0) + 1;
                let mut buf = Zeroizing::new(Vec::with_capacity(capacity));
                file.read_to_end(&mut buf).map_err(unavailable)?;
                Ok(buf)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Ok(Zeroizing::new(PRELOADED_STATE.to_vec()))
            }
            Err(e) => Err(unavailable(e)),
        }
    }
}

fn unavailable(e: io::Error) -> BackendError {
    BackendError::Unavailable(format!("fake backend state file: {e}"))
}

fn not_implemented<T>(operation: &str) -> Result<T, BackendError> {
    Err(BackendError::Unavailable(format!(
        "fake backend: {operation} not implemented yet"
    )))
}

/// Returns the secret bytes of `entry` in `state`, if present.
fn find_secret<'a>(state: &'a [u8], entry: &EntryName) -> Option<&'a [u8]> {
    state.split(|b| *b == b'\n').find_map(|line| {
        let tab = line.iter().position(|b| *b == b'\t')?;
        (&line[..tab] == entry.as_str().as_bytes()).then(|| &line[tab + 1..])
    })
}

impl Backend for FakeBackend {
    fn exists(&self, entry: &EntryName) -> Result<bool, BackendError> {
        Ok(find_secret(&self.load()?, entry).is_some())
    }

    fn read(&self, entry: &EntryName) -> Result<Secret, BackendError> {
        let state = self.load()?;
        let secret = find_secret(&state, entry).ok_or(BackendError::NotFound)?;
        Ok(Secret::new(secret.to_vec()))
    }

    fn write(&self, _request: &WriteRequest<'_>) -> Result<(), BackendError> {
        not_implemented("write")
    }

    fn delete(&self, _entry: &EntryName) -> Result<(), BackendError> {
        not_implemented("delete")
    }

    fn list(&self) -> Result<Vec<String>, BackendError> {
        not_implemented("list")
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::fs;

    use super::*;

    fn entry(name: &str) -> EntryName {
        EntryName::parse(OsStr::new(name)).unwrap()
    }

    fn backend_with(dir: &tempfile::TempDir, content: &[u8]) -> FakeBackend {
        let path = dir.path().join("state");
        fs::write(&path, content).unwrap();
        FakeBackend::new(path)
    }

    #[test]
    fn missing_state_file_is_preloaded_with_router_canary() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeBackend::new(dir.path().join("absent"));

        assert_eq!(
            backend.read(&entry("router")).unwrap().as_bytes(),
            b"canary-7f3a9c"
        );
    }

    #[test]
    fn exists_distinguishes_present_and_absent_entries() {
        let dir = tempfile::tempdir().unwrap();
        let backend = backend_with(&dir, b"a\tone\nb\ttwo\n");

        assert_eq!(backend.exists(&entry("b")), Ok(true));
        assert_eq!(backend.exists(&entry("c")), Ok(false));
    }

    #[test]
    fn read_of_missing_entry_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let backend = backend_with(&dir, b"a\tone\n");

        assert_eq!(
            backend.read(&entry("b")).err(),
            Some(BackendError::NotFound)
        );
    }

    #[test]
    fn read_keeps_tabs_inside_the_secret_and_does_not_match_name_prefixes() {
        let dir = tempfile::tempdir().unwrap();
        let backend = backend_with(&dir, b"ab\twrong\na\tx\ty\n");

        assert_eq!(backend.read(&entry("a")).unwrap().as_bytes(), b"x\ty");
    }

    #[test]
    fn unreadable_state_file_is_unavailable() {
        let dir = tempfile::tempdir().unwrap();
        // A directory in place of the state file cannot be read as a file.
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();
        let backend = FakeBackend::new(state);

        assert!(matches!(
            backend.exists(&entry("a")),
            Err(BackendError::Unavailable(_))
        ));
    }
}
