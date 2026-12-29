//! `nyckel migrate`: copies the entries of the old service to the current one (FR-259 to
//! FR-264, BR-54 to BR-56). It never overwrites a current entry, and changes an old one only to
//! delete it after a comparison (`--delete-old`), so a run that ends early loses nothing and the
//! next one continues.

use std::io;
use std::process::ExitCode;

use crate::backend::Backend;
use crate::error::{Failure, code};
use crate::mgmt;
use crate::process_guard::{self, SignalGuard};
use entries::Entries;

mod entries;
#[cfg(test)]
mod tests;

pub struct Migration<'a> {
    entries: Entries<'a>,
}

impl<'a> Migration<'a> {
    pub fn new(current: &'a dyn Backend, old: &'a dyn Backend, delete_old: bool) -> Self {
        Self {
            entries: Entries {
                current,
                old,
                delete_old,
            },
        }
    }

    /// Exit status 0, or 1 when an entry failed; each failed entry has its own stderr line.
    pub fn run(&self) -> Result<ExitCode, Failure> {
        self.run_protected(process_guard::limit_core_dump, || {
            SignalGuard::install(process_guard::SIGINT_STATUS)
        })
    }

    /// Hardening, then the signal handlers, then the store (FR-264, FR-267). The handlers stay
    /// until the last store operation has returned (BR-56). Injected so tests can fail a step.
    fn run_protected(
        &self,
        harden: impl FnOnce() -> io::Result<()>,
        install: impl FnOnce() -> io::Result<SignalGuard>,
    ) -> Result<ExitCode, Failure> {
        let _guard = mgmt::protect(harden, install)?;
        let complete = self.entries.migrate_all(&crate::print_stdout)?;
        Ok(if complete {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(code::FAILURE)
        })
    }
}
