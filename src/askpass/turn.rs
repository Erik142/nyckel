//! The turn of a pick run at its terminal: a picker or a prompt there waits until no other pick run
//! uses the terminal (FR-310, BR-73).
//!
//! The turn is a lock on a file in the record directory, which only the operator can enter. The
//! system ends it together with the process, also after SIGKILL. The file is named after the
//! session, because `/dev/tty` looks the same for every terminal and a session has one at most.

use std::fmt;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::thread::sleep;
use std::time::{Duration, Instant};

use crate::procinfo::Pid;
use crate::records::{RecordError, RecordStore};

/// The longest wait (D-9): half of the time that an OpenSSH server gives a login.
const LIMIT: Duration = Duration::from_secs(60);
/// Test-backend builds only: milliseconds that replace `LIMIT`.
#[cfg(feature = "test-backend")]
const TEST_LIMIT_VARIABLE: &str = "NYCKEL_TEST_LOCK_TIMEOUT_MS";
/// Short against the 1 s in which nyckel has to notice that `ssh` has ended (FR-311).
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// The terminal is ours until this is dropped.
#[derive(Debug)]
pub struct Turn(#[allow(dead_code, reason = "closing the file is what ends the lock")] File);

/// Why there is no turn. The text is the reason of BR-75.
#[derive(Debug, PartialEq, Eq)]
pub enum NoTurn {
    /// The process that asked has ended, so nobody waits for an answer.
    AskerEnded,
    TimedOut,
    Unusable(String),
}

impl fmt::Display for NoTurn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AskerEnded => f.write_str("the process that asked has ended"),
            // The text of the limit does not follow a scaled one.
            Self::TimedOut => {
                f.write_str("another question on this terminal took longer than 60 s")
            }
            Self::Unusable(cause) => write!(f, "cannot lock the terminal: {cause}"),
        }
    }
}

fn limit() -> Duration {
    #[cfg(feature = "test-backend")]
    if let Some(millis) = std::env::var(TEST_LIMIT_VARIABLE)
        .ok()
        .and_then(|text| text.parse().ok())
    {
        return Duration::from_millis(millis);
    }
    LIMIT
}

/// Waits for the turn on behalf of `asker`, the parent process.
pub fn wait(records: &RecordStore, asker: Pid) -> Result<Turn, NoTurn> {
    wait_for(records, asker, limit())
}

/// The turn, if no other run has it now.
pub fn take_if_free(records: &RecordStore) -> Option<Turn> {
    let file = lock_file(records).ok()?;
    matches!(try_lock(&file), Ok(true)).then_some(Turn(file))
}

/// The lock file of this terminal.
fn lock_file(records: &RecordStore) -> Result<File, RecordError> {
    // SAFETY: getsid takes a PID, 0 for this process; it cannot fail for that one.
    let session = unsafe { libc::getsid(0) };
    records.open_lock_file(&format!("tty-{session}.lock"))
}

fn wait_for(records: &RecordStore, asker: Pid, limit: Duration) -> Result<Turn, NoTurn> {
    let file = lock_file(records).map_err(|e| NoTurn::Unusable(e.to_string()))?;
    let deadline = Instant::now() + limit;
    loop {
        // First, so that no picker opens for an `ssh` that has ended.
        if parent() != asker {
            return Err(NoTurn::AskerEnded);
        }
        if try_lock(&file).map_err(|e| NoTurn::Unusable(e.to_string()))? {
            return Ok(Turn(file));
        }
        if Instant::now() >= deadline {
            return Err(NoTurn::TimedOut);
        }
        sleep(POLL_INTERVAL);
    }
}

/// False while another process has the lock.
fn try_lock(file: &File) -> io::Result<bool> {
    // SAFETY: flock takes an open descriptor and flags; no memory is involved.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(false),
        _ => Err(error),
    }
}

/// The parent process. A process whose parent ends gets another one at once.
pub fn parent() -> Pid {
    // SAFETY: getppid cannot fail and takes no arguments.
    unsafe { libc::getppid() }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use tempfile::TempDir;

    use super::*;

    const SHORT: Duration = Duration::from_millis(1);

    fn store(tmp: &TempDir) -> RecordStore {
        RecordStore::at(tmp.path().join("records"), None)
    }

    #[test]
    fn a_turn_lasts_until_it_is_dropped() {
        let tmp = TempDir::new().unwrap();
        let store = store(&tmp);

        let turn = wait_for(&store, parent(), SHORT).unwrap();
        let second = wait_for(&store, parent(), SHORT);
        assert_eq!(second.unwrap_err(), NoTurn::TimedOut);
        assert!(take_if_free(&store).is_none());
        store.purge_stale();
        let after_purge = wait_for(&store, parent(), SHORT);
        assert_eq!(after_purge.unwrap_err(), NoTurn::TimedOut);

        drop(turn);
        wait_for(&store, parent(), SHORT).unwrap();
        take_if_free(&store).unwrap();
    }

    // FR-311
    #[test]
    fn nobody_waits_for_an_asker_that_has_ended() {
        let tmp = TempDir::new().unwrap();
        let store = store(&tmp);
        let _turn = wait_for(&store, parent(), SHORT).unwrap();
        let ended = parent() + 1;

        assert_eq!(
            wait_for(&store, ended, LIMIT).unwrap_err(),
            NoTurn::AskerEnded
        );
    }

    #[test]
    fn a_link_or_a_directory_that_others_can_enter_gives_no_turn() {
        let tmp = TempDir::new().unwrap();
        let store = store(&tmp);
        drop(wait_for(&store, parent(), SHORT).unwrap());
        let dir = tmp.path().join("records");
        let lock = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
        assert_eq!(
            fs::metadata(&lock).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_file(&lock).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("target"), &lock).unwrap();

        let through_link = wait_for(&store, parent(), SHORT).unwrap_err().to_string();
        let start = "cannot lock the terminal: cannot open the lock file: ";
        assert!(through_link.starts_with(start), "{through_link}");
        assert!(!tmp.path().join("target").exists());

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
        let expected = "record directory grants group or other permission".to_owned();
        let open_to_others = wait_for(&store, parent(), SHORT);
        assert_eq!(open_to_others.unwrap_err(), NoTurn::Unusable(expected));
    }
}
