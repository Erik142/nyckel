//! Entry management commands (`add`, `set`, `rm`, `ls`; FR-31 to FR-34, BR-19).

mod input;

use std::io;

use crate::backend::{self, Backend, BackendError, EntryName, WriteMode, WriteRequest};
use crate::cli::MgmtCommand;
use crate::error::Failure;
use crate::process_guard::{self, SignalGuard};

/// Item label shown in Keychain Access or a Secret Service browser (FR-38).
pub fn label(entry: &EntryName) -> String {
    format!("nyckel: {entry}")
}

fn backend_failure(error: BackendError) -> Failure {
    Failure::from(&error)
}

pub fn run(command: MgmtCommand, backend: &dyn Backend) -> Result<(), Failure> {
    match command {
        MgmtCommand::Add(entry) => store(backend, &entry, WriteMode::CreateOnly),
        MgmtCommand::Set(entry) => store(backend, &entry, WriteMode::Replace),
        MgmtCommand::Rm(entry) => remove(backend, &entry),
        MgmtCommand::Ls => list(backend),
    }
}

fn remove(backend: &dyn Backend, entry: &EntryName) -> Result<(), Failure> {
    backend.delete(entry).map_err(|error| {
        backend_failure(error).with_migrate_hint(entry, backend::open_old().as_ref())
    })
}

/// Hardening, then signal handlers, both before any prompt or input (FR-92, E-43). The first
/// failure ends the run with exit 1 and the second step is not tried. Injected so tests can
/// fail either step.
pub fn protect(
    harden: impl FnOnce() -> io::Result<()>,
    install: impl FnOnce() -> io::Result<SignalGuard>,
) -> Result<SignalGuard, Failure> {
    harden().map_err(|e| Failure::general(format!("cannot disable core dumps: {e}")))?;
    install().map_err(|e| Failure::general(process_guard::install_failure(&e)))
}

/// Reads the secret and writes it. Core dumps are off before the first byte is read (FR-48) and
/// the signal guard is installed before any buffer exists, so a signal zeroes the buffers,
/// restores the terminal and stores nothing (FR-70 to FR-72).
fn store(backend: &dyn Backend, entry: &EntryName, mode: WriteMode) -> Result<(), Failure> {
    let _guard = protect(process_guard::limit_core_dump, || {
        SignalGuard::install(process_guard::SIGINT_STATUS)
    })?;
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
    crate::print_stdout(&listing)
}

/// One name per line, LF-terminated, in ascending byte order (FR-34). A name that several items
/// have is listed once.
fn render_listing(mut names: Vec<String>) -> String {
    names.sort_unstable();
    names.dedup();
    names.iter().map(|name| format!("{name}\n")).collect()
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;

    #[test]
    fn failed_hardening_is_exit_1_with_the_core_dump_line_and_no_handler_setup() {
        // E-43
        let tried = std::cell::Cell::new(false);

        let result = protect(
            || Err(io::Error::other("prctl refused")),
            || {
                tried.set(true);
                SignalGuard::install(process_guard::SIGINT_STATUS)
            },
        );

        let failure = result.err().expect("a failure");
        assert_eq!(failure.code, 1);
        assert_eq!(failure.message, "cannot disable core dumps: prctl refused");
        assert!(!tried.get(), "no handler setup after a failed hardening");
    }

    #[test]
    fn failed_handler_setup_is_exit_1_with_the_handler_line() {
        // E-43
        let result = protect(|| Ok(()), || Err(io::Error::other("sigaction refused")));

        let failure = result.err().expect("a failure");
        assert_eq!(failure.code, 1);
        assert_eq!(
            failure.message,
            "cannot install the signal handlers: sigaction refused"
        );
    }

    #[test]
    fn label_is_the_prefix_and_the_entry_name() {
        let entry = EntryName::parse(OsStr::new("sw1")).unwrap();

        assert_eq!(label(&entry), "nyckel: sw1");
    }

    #[test]
    fn listing_is_sorted_by_byte_value_one_name_per_line() {
        let names = ["b", "A", "a.1"].map(String::from).to_vec();

        assert_eq!(render_listing(names), "A\na.1\nb\n");
    }

    #[test]
    fn listing_names_an_entry_with_several_items_once() {
        let names = ["b", "a", "b"].map(String::from).to_vec();

        assert_eq!(render_listing(names), "a\nb\n");
    }

    #[test]
    fn empty_listing_is_empty_text() {
        assert_eq!(render_listing(Vec::new()), "");
    }
}
