//! Fake backend for tests (NFR-05: compiled only with the `test-backend` feature).
//!
//! State file, one record per line, fields separated by TAB:
//! - `<name>TAB<secret>`: an entry in the `nyckel` namespace;
//! - `!oldTAB<name>TAB<secret>`: an entry of the old service (it has no label here);
//! - `!labelTAB<name>TAB<label>`: item label of an entry (default `nyckel: <name>`);
//! - `!foreignTAB<service>TAB<account>TAB<secret>`: an item of another service (invisible);
//! - `!modeTAB<unlocked|locked-unlock-succeeds|locked-unlock-cancelled|locked|unavailable>`;
//! - `!afterTAB<n>TAB<mode>`: the store changes to this mode after `n` more operations;
//! - `!faultTAB<operation>TAB<entry>TAB<kind>`: see `fault.rs`;
//! - `!block-read`: `read` waits until the file `<state file>.go` exists;
//! - `!countTAB<operation>TAB<entry>TAB<n>`: operations seen so far (`list` and a whole-store
//!   `unlock` use the entry `*`). An operation on the old service is counted, and named in a
//!   `!fault`, as `old-<operation>`.
//!
//! A missing state file means the preloaded state: entry `router` holding the canary. Every
//! operation holds an exclusive advisory lock on `<state file>.lock`, so several nyckel
//! processes can share one file. Test-only code: secrets are zeroed where cheap, not everywhere.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use zeroize::Zeroizing;

use super::{Backend, BackendError, EntryName, Service, WriteMode, WriteRequest};
use crate::secret::Secret;
use state::{Item, Op, Operation, State};

mod fault;
mod state;
#[cfg(test)]
mod tests;

const PRELOADED_STATE: &[u8] = b"router\tcanary-7f3a9c\n";
const GO_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Counter key for operations that do not name an entry (`list`, whole-store unlock).
const WHOLE_STORE: &str = "*";

pub struct FakeBackend {
    state_file: PathBuf,
    service: Service,
}

/// Exclusive advisory lock, released when the file is closed on drop.
struct StateLock(
    #[allow(dead_code, reason = "held only so that dropping it releases the flock")] File,
);

impl StateLock {
    fn acquire(state_file: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(sibling(state_file, ".lock"))?;
        // SAFETY: `file` owns a valid open descriptor for the whole call; flock reads no memory.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(file))
    }
}

fn sibling(state_file: &Path, suffix: &str) -> PathBuf {
    let mut path = state_file.to_path_buf().into_os_string();
    path.push(suffix);
    path.into()
}

fn unavailable(e: io::Error) -> BackendError {
    BackendError::Unavailable(format!("fake backend state file: {e}"))
}

impl FakeBackend {
    pub fn new(state_file: PathBuf, service: Service) -> Self {
        Self {
            state_file,
            service,
        }
    }

    fn load(&self) -> Result<State, BackendError> {
        match fs::read(&self.state_file) {
            Ok(raw) => Ok(State::parse(&Zeroizing::new(raw))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(State::parse(PRELOADED_STATE)),
            Err(e) => Err(unavailable(e)),
        }
    }

    /// Replaces the state file atomically (write a sibling, then rename).
    fn save(&self, state: &State) -> Result<(), BackendError> {
        let tmp = sibling(&self.state_file, ".tmp");
        fs::write(&tmp, state.render().as_slice()).map_err(unavailable)?;
        fs::rename(&tmp, &self.state_file).map_err(unavailable)
    }

    /// One locked, counted operation: gate, run `body`, persist counters and changes. The
    /// operation is counted even when it fails.
    fn transact<T>(
        &self,
        op: Op,
        entry: &str,
        body: impl FnOnce(&mut State) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let _lock = StateLock::acquire(&self.state_file).map_err(unavailable)?;
        let mut state = self.load()?;
        let operation = Operation {
            service: self.service,
            op,
            entry,
        };
        state.count(&operation);
        let result = state.gate(&operation).and_then(|()| body(&mut state));
        self.save(&state)?;
        result
    }

    /// Waits for `<state file>.go`, without holding the lock so other processes can proceed.
    fn wait_for_go(&self) {
        let go = sibling(&self.state_file, ".go");
        while !go.exists() {
            thread::sleep(GO_POLL_INTERVAL);
        }
    }
}

impl Backend for FakeBackend {
    fn exists(&self, entry: &EntryName) -> Result<bool, BackendError> {
        self.transact(Op::Exists, entry.as_str(), |s| {
            Ok(s.position(self.service, entry).is_some())
        })
    }

    fn read(&self, entry: &EntryName) -> Result<Secret, BackendError> {
        let block = self.transact(Op::Read, entry.as_str(), |s| {
            Ok(s.blocks_read(self.service, entry))
        })?;
        if block {
            self.wait_for_go();
        }
        let _lock = StateLock::acquire(&self.state_file).map_err(unavailable)?;
        let state = self.load()?;
        let index = state
            .position(self.service, entry)
            .ok_or(BackendError::NotFound)?;
        Ok(Secret::new(state.items[index].secret.to_vec()))
    }

    fn write(&self, request: &WriteRequest<'_>) -> Result<(), BackendError> {
        let entry = request.entry;
        self.transact(Op::Write, entry.as_str(), |s| {
            let item = Item {
                service: self.service,
                name: entry.as_str().to_owned(),
                secret: Zeroizing::new(request.secret.to_vec()),
                label: Some(request.label.to_owned()),
            };
            match (s.position(self.service, entry), request.mode) {
                (Some(_), WriteMode::CreateOnly) => return Err(BackendError::Exists),
                (Some(index), WriteMode::Replace) => s.items[index] = item,
                (None, _) => s.items.push(item),
            }
            Ok(())
        })
    }

    fn delete(&self, entry: &EntryName) -> Result<(), BackendError> {
        self.transact(Op::Delete, entry.as_str(), |s| {
            let index = s
                .position(self.service, entry)
                .ok_or(BackendError::NotFound)?;
            s.items.remove(index);
            Ok(())
        })
    }

    fn list(&self) -> Result<Vec<String>, BackendError> {
        self.transact(Op::List, WHOLE_STORE, |s| {
            let own = s.items.iter().filter(|i| i.service == self.service);
            Ok(own.map(|i| i.name.clone()).collect())
        })
    }

    fn label(&self) -> &'static str {
        "test"
    }
}
