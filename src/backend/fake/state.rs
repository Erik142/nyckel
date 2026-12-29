//! Parsed state file of the fake backend: entries, store mode and operation counters.
//! The line format is documented in the parent module.

use zeroize::Zeroizing;

use super::fault::{Fault, Faults};
use crate::backend::{BackendError, EntryName, Service};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Unlocked,
    LockedUnlockSucceeds,
    LockedUnlockCancelled,
    /// Stays locked, with the error of the native stores.
    Locked,
    Unavailable,
}

const MODES: [(&str, Mode); 5] = [
    ("unlocked", Mode::Unlocked),
    ("locked-unlock-succeeds", Mode::LockedUnlockSucceeds),
    ("locked-unlock-cancelled", Mode::LockedUnlockCancelled),
    ("locked", Mode::Locked),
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

/// One operation as the counters and faults name it.
pub(super) struct Operation<'a> {
    pub(super) service: Service,
    pub(super) op: Op,
    pub(super) entry: &'a str,
}

impl Operation<'_> {
    pub(super) fn key(&self) -> String {
        match self.service {
            Service::Current => self.op.name().to_owned(),
            Service::Old => format!("old-{}", self.op.name()),
        }
    }
}

pub(super) struct Item {
    pub(super) service: Service,
    pub(super) name: String,
    pub(super) secret: Zeroizing<Vec<u8>>,
    pub(super) label: Option<String>,
}

/// Parsed state file. Foreign items are kept as raw lines: nothing reads them, they only
/// have to survive a rewrite.
pub(super) struct State {
    mode: Mode,
    /// Operations left before the store changes to this mode.
    mode_after: Option<(u64, Mode)>,
    block_read: bool,
    faults: Faults,
    pub(super) items: Vec<Item>,
    foreign: Vec<Vec<u8>>,
    counts: Vec<(String, String, u64)>,
}

fn text(field: &[u8]) -> String {
    String::from_utf8_lossy(field).into_owned()
}

fn mode_named(raw: &[u8]) -> Mode {
    let found = MODES.iter().find(|(name, _)| name.as_bytes() == raw);
    found.map_or(Mode::Unavailable, |(_, mode)| *mode)
}

fn mode_name(wanted: Mode) -> &'static str {
    let found = MODES.iter().find(|(_, mode)| *mode == wanted);
    found.map_or("unavailable", |(name, _)| *name)
}

impl State {
    pub(super) fn parse(raw: &[u8]) -> Self {
        let mut state = State {
            mode: Mode::Unlocked,
            mode_after: None,
            block_read: false,
            faults: Faults::default(),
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
            (b"!mode", [mode]) => self.mode = mode_named(mode),
            (b"!after", [n, mode]) => {
                self.mode_after = Some((text(n).parse().unwrap_or(0), mode_named(mode)));
            }
            (b"!fault", [key, entry, kind]) => self.faults.add(text(key), text(entry), kind),
            (b"!block-read", _) => self.block_read = true,
            (b"!foreign", _) => self.foreign.push(line.to_vec()),
            (b"!label", [name, label]) => self.set_label(name, label),
            (b"!count", [op, entry, n]) => {
                let n = text(n).parse().unwrap_or(0);
                self.counts.push((text(op), text(entry), n));
            }
            (b"!old", _) => self.add_item(Service::Old, &line[b"!old\t".len()..]),
            _ => self.add_item(Service::Current, line),
        }
    }

    /// `record` is `<name>TAB<secret>`; only the first TAB separates, a secret may hold more.
    fn add_item(&mut self, service: Service, record: &[u8]) {
        let mut fields = record.splitn(2, |b| *b == b'\t');
        let name = text(fields.next().unwrap_or_default());
        let secret = fields.next().unwrap_or_default().to_vec();
        self.items.push(Item {
            service,
            name,
            secret: Zeroizing::new(secret),
            label: None,
        });
    }

    fn set_label(&mut self, name: &[u8], label: &[u8]) {
        let mut current = self.items.iter_mut();
        let item = current.find(|i| i.service == Service::Current && i.name.as_bytes() == name);
        if let Some(item) = item {
            item.label = Some(text(label));
        }
    }

    pub(super) fn render(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::new());
        out.extend_from_slice(format!("!mode\t{}\n", mode_name(self.mode)).as_bytes());
        if let Some((n, mode)) = self.mode_after {
            out.extend_from_slice(format!("!after\t{n}\t{}\n", mode_name(mode)).as_bytes());
        }
        out.extend_from_slice(self.faults.render().as_bytes());
        if self.block_read {
            out.extend_from_slice(b"!block-read\n");
        }
        for item in &self.items {
            out.extend_from_slice(match item.service {
                Service::Current => b"",
                Service::Old => b"!old\t",
            });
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

    pub(super) fn count(&mut self, operation: &Operation<'_>) {
        let (key, entry) = (operation.key(), operation.entry);
        let slot = self
            .counts
            .iter_mut()
            .find(|(o, e, _)| *o == key && e == entry);
        match slot {
            Some((_, _, n)) => *n += 1,
            None => self.counts.push((key, entry.into(), 1)),
        }
    }

    /// Applies the configured store state to one operation: unavailable fails, a locked store
    /// is unlocked (counted) or the unlock is refused. Then the faults of the operation apply.
    pub(super) fn gate(&mut self, operation: &Operation<'_>) -> Result<(), BackendError> {
        self.mode_after = match self.mode_after {
            Some((0, mode)) => {
                self.mode = mode;
                None
            }
            later => later.map(|(n, mode)| (n - 1, mode)),
        };
        self.check_mode(operation)?;
        let present = |i: &Item| i.service == operation.service && i.name == operation.entry;
        match self.faults.of(operation) {
            Some(Fault::Denied) => return Err(BackendError::AccessDenied),
            Some(Fault::Appears) if !self.items.iter().any(present) => self.add_foreign(operation),
            Some(Fault::Twin) => self.add_foreign(operation),
            Some(Fault::Vanishes) => self.items.retain(|i| !present(i)),
            Some(Fault::Appears | Fault::Block) | None => {}
        }
        Ok(())
    }

    /// What another program would do: writes an item with the name of `operation`.
    fn add_foreign(&mut self, operation: &Operation<'_>) {
        let label = "written by another program".to_owned();
        self.items.push(Item {
            service: operation.service,
            name: operation.entry.to_owned(),
            secret: Zeroizing::new(b"appeared".to_vec()),
            label: (operation.service == Service::Current).then_some(label),
        });
    }

    fn check_mode(&mut self, operation: &Operation<'_>) -> Result<(), BackendError> {
        let unlock = Operation {
            op: Op::Unlock,
            ..*operation
        };
        match self.mode {
            Mode::Unlocked => Ok(()),
            Mode::Unavailable => Err(BackendError::Unavailable(
                "fake backend: unavailable".into(),
            )),
            Mode::LockedUnlockSucceeds => {
                self.count(&unlock);
                self.mode = Mode::Unlocked;
                Ok(())
            }
            Mode::LockedUnlockCancelled => {
                self.count(&unlock);
                Err(BackendError::AccessDenied)
            }
            Mode::Locked => {
                self.count(&unlock);
                Err(BackendError::Locked)
            }
        }
    }

    pub(super) fn position(&self, service: Service, entry: &EntryName) -> Option<usize> {
        let wanted = |i: &Item| i.service == service && i.name == entry.as_str();
        self.items.iter().position(wanted)
    }

    /// True when a read of `entry` has to wait for the `.go` file.
    pub(super) fn blocks_read(&self, service: Service, entry: &EntryName) -> bool {
        let read = Operation {
            service,
            op: Op::Read,
            entry: entry.as_str(),
        };
        self.block_read || self.faults.of(&read) == Some(Fault::Block)
    }
}
