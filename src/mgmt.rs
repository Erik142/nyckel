//! Entry management commands (`add`, `set`, `rm`, `ls`; FR-31 to FR-34, BR-19).

mod input;

use std::io::Write;

use crate::backend::{self, Backend, BackendError, EntryName, WriteMode, WriteRequest};
use crate::cli::MgmtCommand;
use crate::error::{Failure, code};
use crate::process_guard::{self, SignalGuard};

/// Item label shown in Keychain Access or a Secret Service browser (FR-38).
fn label(entry: &EntryName) -> String {
    format!("ssh-pass: {entry}")
}

fn failure(message: impl Into<String>) -> Failure {
    Failure::new(code::FAILURE, message)
}

fn backend_failure(error: BackendError) -> Failure {
    Failure::from(&error)
}

pub fn run(command: MgmtCommand) -> Result<(), Failure> {
    let backend = backend::open();
    match command {
        MgmtCommand::Add(entry) => store(backend.as_ref(), &entry, WriteMode::CreateOnly),
        MgmtCommand::Set(entry) => store(backend.as_ref(), &entry, WriteMode::Replace),
        MgmtCommand::Rm(entry) => backend.delete(&entry).map_err(backend_failure),
        MgmtCommand::Ls => list(backend.as_ref()),
    }
}

/// Reads the secret and writes it. Core dumps are off before the first byte is read (FR-48) and
/// the signal guard is installed before any buffer exists, so a signal zeroes the buffers,
/// restores the terminal and stores nothing (FR-70 to FR-72).
fn store(backend: &dyn Backend, entry: &EntryName, mode: WriteMode) -> Result<(), Failure> {
    process_guard::limit_core_dump()
        .map_err(|e| failure(format!("cannot disable core dumps: {e}")))?;
    let _guard = SignalGuard::install(process_guard::SIGINT_STATUS)
        .map_err(|e| failure(format!("cannot install the signal handlers: {e}")))?;
    // The answer stays in its signal-registered buffer until the write returns, so a signal
    // during an unlock dialog inside the backend still zeroes it (A-18 b).
    let answer = input::read_secret(entry)?;
    backend
        .write(&WriteRequest {
            entry,
            secret: answer.as_bytes(),
            mode,
            label: &label(entry),
        })
        .map_err(backend_failure)
}

fn list(backend: &dyn Backend) -> Result<(), Failure> {
    let listing = render_listing(backend.list().map_err(backend_failure)?);
    std::io::stdout()
        .write_all(listing.as_bytes())
        .map_err(|e| failure(format!("cannot write to stdout: {e}")))
}

/// One name per line, LF-terminated, in ascending byte order (FR-34).
fn render_listing(mut names: Vec<String>) -> String {
    names.sort_unstable();
    names.iter().map(|name| format!("{name}\n")).collect()
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;

    #[test]
    fn label_is_the_prefix_and_the_entry_name() {
        let entry = EntryName::parse(OsStr::new("sw1")).unwrap();

        assert_eq!(label(&entry), "ssh-pass: sw1");
    }

    #[test]
    fn listing_is_sorted_by_byte_value_one_name_per_line() {
        let names = ["b", "A", "a.1"].map(String::from).to_vec();

        assert_eq!(render_listing(names), "A\na.1\nb\n");
    }

    #[test]
    fn empty_listing_is_empty_text() {
        assert_eq!(render_listing(Vec::new()), "");
    }
}
