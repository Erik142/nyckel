//! Faults of single operations of the fake backend: `!faultTAB<operation>TAB<entry>TAB<kind>`.

use super::state::Operation;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    /// The operation fails with `AccessDenied`, like a refused dialog.
    Denied,
    /// A read waits until the file `<state file>.go` exists.
    Block,
    /// Another program writes the entry just before the operation.
    Appears,
    /// Another program adds a second item of the same name just before the operation.
    Twin,
    /// Another program deletes the entry just before the operation.
    Vanishes,
}

const FAULTS: [(&str, Fault); 5] = [
    ("denied", Fault::Denied),
    ("block", Fault::Block),
    ("appears", Fault::Appears),
    ("twin", Fault::Twin),
    ("vanishes", Fault::Vanishes),
];

/// The configured faults: operation key, entry and what happens.
#[derive(Default)]
pub(super) struct Faults(Vec<(String, String, &'static (&'static str, Fault))>);

impl Faults {
    pub(super) fn add(&mut self, key: String, entry: String, kind: &[u8]) {
        let fault = FAULTS.iter().find(|(name, _)| name.as_bytes() == kind);
        // Test-only code: a misspelt fault must not make a test pass.
        let fault = fault.expect("known fault kind");
        self.0.push((key, entry, fault));
    }

    pub(super) fn of(&self, operation: &Operation<'_>) -> Option<Fault> {
        let key = operation.key();
        let mut rows = self.0.iter();
        rows.find(|(k, entry, _)| *k == key && entry == operation.entry)
            .map(|(_, _, (_, fault))| *fault)
    }

    pub(super) fn render(&self) -> String {
        let line = |(key, entry, (kind, _)): &(String, String, &(&str, Fault))| {
            format!("!fault\t{key}\t{entry}\t{kind}\n")
        };
        self.0.iter().map(line).collect()
    }
}
