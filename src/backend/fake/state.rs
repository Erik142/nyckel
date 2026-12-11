//! Parsed state file of the fake backend: entries, store mode and operation counters.
//! The line format is documented in the parent module.

use zeroize::Zeroizing;

use crate::backend::{BackendError, EntryName};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Unlocked,
    LockedUnlockSucceeds,
    LockedUnlockCancelled,
    Unavailable,
}

const MODES: [(&str, Mode); 4] = [
    ("unlocked", Mode::Unlocked),
    ("locked-unlock-succeeds", Mode::LockedUnlockSucceeds),
    ("locked-unlock-cancelled", Mode::LockedUnlockCancelled),
    ("unavailable", Mode::Unavailable),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Op {
    Exists,
    Read,
    Write,
    Delete,
    List,
    Unlock,
}

impl Op {
    fn name(self) -> &'static str {
        match self {
            Self::Exists => "exists",
            Self::Read => "read",
            Self::Write => "write",
            Self::Delete => "delete",
            Self::List => "list",
            Self::Unlock => "unlock",
        }
    }
}

pub(super) struct Item {
    pub(super) name: String,
    pub(super) secret: Zeroizing<Vec<u8>>,
    pub(super) label: Option<String>,
}

/// Parsed state file. Foreign items are kept as raw lines: nothing reads them, they only
/// have to survive a rewrite.
pub(super) struct State {
    mode: Mode,
    pub(super) block_read: bool,
    pub(super) items: Vec<Item>,
    foreign: Vec<Vec<u8>>,
    counts: Vec<(String, String, u64)>,
}

fn text(field: &[u8]) -> String {
    String::from_utf8_lossy(field).into_owned()
}

impl State {
    pub(super) fn parse(raw: &[u8]) -> Self {
        let mut state = State {
            mode: Mode::Unlocked,
            block_read: false,
            items: Vec::new(),
            foreign: Vec::new(),
            counts: Vec::new(),
        };
        for line in raw.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
            state.parse_line(line);
        }
        state
    }

    fn parse_line(&mut self, line: &[u8]) {
        let fields: Vec<&[u8]> = line.splitn(4, |b| *b == b'\t').collect();
        match (fields[0], &fields[1..]) {
            (b"!mode", [mode]) => {
                let found = MODES.iter().find(|(name, _)| name.as_bytes() == *mode);
                self.mode = found.map_or(Mode::Unavailable, |(_, mode)| *mode);
            }
            (b"!block-read", _) => self.block_read = true,
            (b"!foreign", _) => self.foreign.push(line.to_vec()),
            (b"!label", [name, label]) => self.set_label(name, label),
            (b"!count", [op, entry, n]) => {
                let n = text(n).parse().unwrap_or(0);
                self.counts.push((text(op), text(entry), n));
            }
            (name, _) => {
                // Not `fields[1]`: a secret may itself contain tabs.
                let secret = line.get(name.len() + 1..).unwrap_or_default();
                self.items.push(Item {
                    name: text(name),
                    secret: Zeroizing::new(secret.to_vec()),
                    label: None,
                });
            }
        }
    }

    fn set_label(&mut self, name: &[u8], label: &[u8]) {
        let item = self.items.iter_mut().find(|i| i.name.as_bytes() == name);
        if let Some(item) = item {
            item.label = Some(text(label));
        }
    }

    pub(super) fn render(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::new());
        if let Some((name, _)) = MODES.iter().find(|(_, mode)| *mode == self.mode) {
            out.extend_from_slice(format!("!mode\t{name}\n").as_bytes());
        }
        if self.block_read {
            out.extend_from_slice(b"!block-read\n");
        }
        for item in &self.items {
            out.extend_from_slice(item.name.as_bytes());
            out.push(b'\t');
            out.extend_from_slice(&item.secret);
            out.push(b'\n');
            let label = item.label.as_ref();
            let line = label.map(|l| format!("!label\t{}\t{l}\n", item.name));
            out.extend_from_slice(line.unwrap_or_default().as_bytes());
        }
        for line in &self.foreign {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
        for (op, entry, n) in &self.counts {
            out.extend_from_slice(format!("!count\t{op}\t{entry}\t{n}\n").as_bytes());
        }
        out
    }

    pub(super) fn count(&mut self, op: Op, entry: &str) {
        let slot = self
            .counts
            .iter_mut()
            .find(|(o, e, _)| o == op.name() && e == entry);
        match slot {
            Some((_, _, n)) => *n += 1,
            None => self.counts.push((op.name().into(), entry.into(), 1)),
        }
    }

    /// Applies the configured store state to one operation: unavailable fails, a locked store
    /// is unlocked (counted) or the unlock is refused.
    pub(super) fn gate(&mut self, entry: &str) -> Result<(), BackendError> {
        match self.mode {
            Mode::Unlocked => Ok(()),
            Mode::Unavailable => Err(BackendError::Unavailable(
                "fake backend: unavailable".into(),
            )),
            Mode::LockedUnlockSucceeds => {
                self.count(Op::Unlock, entry);
                self.mode = Mode::Unlocked;
                Ok(())
            }
            Mode::LockedUnlockCancelled => {
                self.count(Op::Unlock, entry);
                Err(BackendError::AccessDenied)
            }
        }
    }

    pub(super) fn position(&self, entry: &EntryName) -> Option<usize> {
        self.items.iter().position(|i| i.name == entry.as_str())
    }
}
