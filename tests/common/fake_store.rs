//! Test-side view of the fake backend's state file (format: see `src/backend/fake.rs`).
//! Configures the store before a run and reads counters and contents after it. Reading goes
//! through the file, not through product code, so it also checks what other processes wrote.

use std::fs;
use std::path::{Path, PathBuf};

use super::CANARY;

#[derive(Debug, Clone, Copy)]
pub enum StoreMode {
    Unlocked,
    LockedUnlockSucceeds,
    LockedUnlockCancelled,
    /// Stays locked, reported the way the native stores do.
    Locked,
    Unavailable,
}

impl StoreMode {
    fn name(self) -> &'static str {
        match self {
            Self::Unlocked => "unlocked",
            Self::LockedUnlockSucceeds => "locked-unlock-succeeds",
            Self::LockedUnlockCancelled => "locked-unlock-cancelled",
            Self::Locked => "locked",
            Self::Unavailable => "unavailable",
        }
    }
}

pub struct FakeStore {
    state_file: PathBuf,
}

/// Builder for the initial state. Starts with the preloaded entry `router` = canary.
pub struct StoreConfig<'a> {
    store: &'a FakeStore,
    lines: Vec<String>,
}

impl FakeStore {
    pub fn new(state_file: &Path) -> Self {
        Self {
            state_file: state_file.to_owned(),
        }
    }

    pub fn configure(&self) -> StoreConfig<'_> {
        StoreConfig {
            store: self,
            lines: vec![format!("router\t{CANARY}")],
        }
    }

    /// Lets a `read` that is blocked by `StoreConfig::block_read` proceed.
    pub fn release_read(&self) {
        fs::write(format!("{}.go", self.state_file.display()), b"").expect("create .go file");
    }

    fn lines(&self) -> Vec<String> {
        let raw = fs::read(&self.state_file).expect("fake backend state file");
        String::from_utf8_lossy(&raw)
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// How often `operation` (`exists`, `read`, `write`, `delete`, `list`, `unlock`) ran for
    /// `entry` (`*` for `list` and whole-store unlocks). Zero when the file does not exist yet.
    /// Operations on the old service have the prefix `old-`.
    pub fn count(&self, operation: &str, entry: &str) -> u64 {
        if !self.state_file.exists() {
            return 0;
        }
        let prefix = format!("!count\t{operation}\t{entry}\t");
        let found = self
            .lines()
            .into_iter()
            .find_map(|l| l.strip_prefix(&prefix).map(str::to_owned));
        found.map_or(0, |n| n.parse().expect("counter is a number"))
    }

    /// Sum of all counters: 0 means no operation reached the backend.
    pub fn total_operations(&self) -> u64 {
        if !self.state_file.exists() {
            return 0;
        }
        let counts = self
            .lines()
            .into_iter()
            .filter(|l| l.starts_with("!count\t"));
        counts
            .map(|l| {
                l.rsplit('\t')
                    .next()
                    .and_then(|n| n.parse::<u64>().ok())
                    .unwrap_or(0)
            })
            .sum()
    }

    /// Names of the entries in the `nyckel` namespace, in file order.
    pub fn entries(&self) -> Vec<String> {
        let lines = self.lines();
        let plain = lines.iter().filter(|l| !l.starts_with('!'));
        plain
            .filter_map(|l| l.split('\t').next().map(str::to_owned))
            .collect()
    }

    pub fn secret_of(&self, entry: &str) -> Option<String> {
        let prefix = format!("{entry}\t");
        self.lines()
            .into_iter()
            .find_map(|l| l.strip_prefix(&prefix).map(str::to_owned))
    }

    /// The entries of the old service with their secrets, in file order.
    pub fn old_entries(&self) -> Vec<(String, String)> {
        let lines = self.lines();
        let old = lines.iter().filter_map(|l| l.strip_prefix("!old\t"));
        old.filter_map(|l| l.split_once('\t'))
            .map(|(name, secret)| (name.to_owned(), secret.to_owned()))
            .collect()
    }

    pub fn label_of(&self, entry: &str) -> Option<String> {
        let prefix = format!("!label\t{entry}\t");
        self.lines()
            .into_iter()
            .find_map(|l| l.strip_prefix(&prefix).map(str::to_owned))
    }
}

impl StoreConfig<'_> {
    /// Removes the preloaded `router`.
    pub fn without_router(mut self) -> Self {
        self.lines.clear();
        self
    }

    pub fn entry(mut self, name: &str, secret: &str) -> Self {
        self.lines.push(format!("{name}\t{secret}"));
        self
    }

    /// An entry of the old service.
    pub fn old_entry(mut self, name: &str, secret: &str) -> Self {
        self.lines.push(format!("!old\t{name}\t{secret}"));
        self
    }

    /// Makes `operation` (as in `FakeStore::count`) on `entry` go wrong: `denied`, `block` (a
    /// read waits for `FakeStore::release_read`), or, just before the operation, another program
    /// writes the entry (`appears`), adds a second item of that name (`twin`) or deletes the
    /// entry (`vanishes`).
    pub fn fault(mut self, operation: &str, entry: &str, kind: &str) -> Self {
        self.lines
            .push(format!("!fault\t{operation}\t{entry}\t{kind}"));
        self
    }

    /// The store changes to `mode` after `operations` more operations.
    pub fn mode_after(mut self, operations: u64, mode: StoreMode) -> Self {
        self.lines
            .push(format!("!after\t{operations}\t{}", mode.name()));
        self
    }

    pub fn labelled_entry(self, name: &str, secret: &str, label: &str) -> Self {
        let mut config = self.entry(name, secret);
        config.lines.push(format!("!label\t{name}\t{label}"));
        config
    }

    /// An item of another service: invisible to `list`, `exists` and `read`.
    pub fn foreign(mut self, service: &str, account: &str, secret: &str) -> Self {
        self.lines
            .push(format!("!foreign\t{service}\t{account}\t{secret}"));
        self
    }

    pub fn mode(mut self, mode: StoreMode) -> Self {
        self.lines.push(format!("!mode\t{}", mode.name()));
        self
    }

    /// `read` blocks until `FakeStore::release_read`.
    pub fn block_read(mut self) -> Self {
        self.lines.push("!block-read".to_owned());
        self
    }

    pub fn save(self) {
        let mut text = self.lines.join("\n");
        text.push('\n');
        fs::write(&self.store.state_file, text).expect("write fake backend state file");
    }
}
