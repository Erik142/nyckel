//! The sshd log files, read as "what was logged since this test started".
//!
//! The suite runs its tests one after the other (`World` holds a process-wide lock), so the
//! lines appended after the starting offset belong to the test that took the mark.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use super::{E2eEnv, Server};

const PATIENCE: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(50);
/// sshd logs from its own process, so a line can trail the client's exit. A line that must
/// not appear is only believed after this quiet period; there is no event to wait for.
const SETTLE: Duration = Duration::from_millis(500);

pub struct SshdLog {
    path: PathBuf,
    start: u64,
}

impl SshdLog {
    /// Marks the current end of the log of `server`.
    pub fn mark(env: &E2eEnv, server: Server) -> Self {
        let path = env.log_dir.join(format!("{}.log", server.name()));
        let start = File::open(&path)
            .and_then(|f| f.metadata())
            .unwrap_or_else(|e| {
                panic!(
                    "cannot read {}: {e}. The log must be readable by the test user \
                     (e2e/entrypoint.sh creates it as root)",
                    path.display()
                )
            })
            .len();
        Self { path, start }
    }

    /// Everything logged since the mark.
    pub fn new_lines(&self) -> String {
        let mut file = File::open(&self.path).expect("open sshd log");
        let len = file.metadata().expect("stat sshd log").len();
        // A log that was truncated in between (`run.sh reset-logs`) restarts at its beginning.
        let from = if len < self.start { 0 } else { self.start };
        file.seek(SeekFrom::Start(from)).expect("seek sshd log");
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).expect("read sshd log");
        String::from_utf8_lossy(&bytes).into_owned()
    }

    pub fn count(&self, needle: &str) -> usize {
        self.new_lines()
            .lines()
            .filter(|l| l.contains(needle))
            .count()
    }

    /// Waits for every needle that must occur, then for the quiet period, then asserts the
    /// exact number of lines containing each needle (zero for the ones that must not occur).
    pub fn assert_counts(&self, expected: &[(&str, usize)]) {
        for (needle, wanted) in expected.iter().filter(|(_, n)| *n > 0) {
            self.wait_for(needle, *wanted);
        }
        thread::sleep(SETTLE);
        for (needle, wanted) in expected {
            assert_eq!(
                self.count(needle),
                *wanted,
                "lines containing {needle:?} in {}; log since the test started:\n{}",
                self.path.display(),
                self.new_lines()
            );
        }
    }

    fn wait_for(&self, needle: &str, at_least: usize) {
        let deadline = Instant::now() + PATIENCE;
        while self.count(needle) < at_least && Instant::now() < deadline {
            thread::sleep(POLL);
        }
    }
}
