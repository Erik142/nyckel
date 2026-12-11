//! Askpass mode. A password prompt from the bound ssh process gets exactly one release from
//! the backend; every other prompt is delegated to the operator.
//!
//! Order for a password prompt (BR-04, FR-22): classify, bind the requester, remove stale
//! records, create the release record, read the secret, write it in one call.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;

use crate::abort;
use crate::backend::{self, Backend, BackendError, EntryName};
use crate::binding::{self, Requester};
use crate::classify::{Hint, PromptClass, classify};
use crate::delegate::{Request, delegate};
use crate::error::{Failure, code};
use crate::process_guard::{self, LINE_CAPACITY, ProtectedLine, SignalGuard};
use crate::records::{RecordError, RecordStore};
use crate::secret::Secret;

fn failure(message: impl Into<String>) -> Failure {
    Failure::new(code::FAILURE, message)
}

/// Why a release did not happen.
#[derive(Debug, PartialEq, Eq)]
enum ReleaseError {
    /// The connection must be aborted (BR-13); the text is the reason.
    Abort(String),
    /// The answer could not be delivered; the ssh process then reads an empty answer.
    Failed(Failure),
}

fn abort(reason: impl Into<String>) -> ReleaseError {
    ReleaseError::Abort(reason.into())
}

/// Unbuffered handle to stdout: the secret goes to the file descriptor in one `write`, and
/// no standard-library buffer keeps a copy of it.
fn raw_stdout() -> io::Result<File> {
    io::stdout().as_fd().try_clone_to_owned().map(File::from)
}

/// The requester's release: its record, the backend and where the answer goes.
struct Release<'a> {
    requester: &'a Requester,
    records: &'a RecordStore,
    backend: &'a dyn Backend,
}

impl Release<'_> {
    /// Record first (FR-22), then read, then one write of the secret and one LF (FR-21, FR-66).
    /// Every refusal before the read leaves the backend untouched (FR-23, FR-58, E-18).
    fn run(&self, entry: &OsStr, out: &mut impl Write) -> Result<(), ReleaseError> {
        let entry = EntryName::parse(entry).map_err(|_| abort("invalid entry name"))?;
        self.records
            .create(self.requester.pid, &self.requester.start, &entry)
            .map_err(|e| match e {
                RecordError::AlreadyReleased => {
                    abort("password requested again by the same ssh process")
                }
                RecordError::Unusable(cause) => abort(format!("cannot record attempt: {cause}")),
            })?;
        let secret = self
            .backend
            .read(&entry)
            .map_err(|e| abort(read_failure_reason(&e)))?;
        let line = stage(&secret)?;
        drop(secret);
        out.write_all(line.as_bytes()).map_err(|e| {
            ReleaseError::Failed(failure(format!("cannot write the answer to stdout: {e}")))
        })
    }
}

/// The abort reason for a failed read (E-15 to E-17).
fn read_failure_reason(error: &BackendError) -> String {
    match error {
        BackendError::NotFound => "entry not found".to_owned(),
        BackendError::Locked | BackendError::AccessDenied => {
            "backend locked or access denied".to_owned()
        }
        other => other.to_string(),
    }
}

/// Copies the secret and its LF into a buffer the signal handler zeroes (FR-70, FR-72). The
/// copy is what gets written, so from here on the only live copy of the secret that a signal
/// has to reach is this one; the `Secret` it came from is zeroed on drop.
fn stage(secret: &Secret) -> Result<ProtectedLine, ReleaseError> {
    let bytes = secret.as_bytes();
    // BR-07: 1 to 1023 bytes. The LF makes the answer fit the 1024-byte buffer exactly.
    if bytes.is_empty() || bytes.len() >= LINE_CAPACITY {
        return Err(abort("stored secret has an invalid length"));
    }
    let mut line =
        ProtectedLine::new().map_err(|e| ReleaseError::Failed(failure(e.to_string())))?;
    line.spare()[..bytes.len()].copy_from_slice(bytes);
    line.advance(bytes.len());
    line.finish_with_lf();
    Ok(line)
}

/// Ends the process with the original askpass program's status when it is not 0 (FR-51). The
/// status is relayed silently (BR-09), which a `Failure` cannot do because it always writes a
/// diagnostic. Nothing is buffered on our side, so exiting here loses no output.
fn relay(status: u8) -> Result<(), Failure> {
    match status {
        0 => Ok(()),
        other => std::process::exit(i32::from(other)),
    }
}

/// Releases the secret to the bound `requester`, or aborts its connection.
fn release_to_bound(
    requester: &Requester,
    entry: &OsStr,
    records: &RecordStore,
    mut out: File,
) -> Result<(), Failure> {
    // Installed before the backend read, so a signal zeroes and exits cleanly (FR-70).
    let _guard = SignalGuard::install(process_guard::SIGINT_STATUS)
        .map_err(|e| failure(format!("cannot install the signal handlers: {e}")))?;
    let backend = backend::open();
    let release = Release {
        requester,
        records,
        backend: backend.as_ref(),
    };
    match release.run(entry, &mut out) {
        Ok(()) => Ok(()),
        Err(ReleaseError::Failed(failure)) => Err(failure),
        Err(ReleaseError::Abort(reason)) => {
            // Our own copy of stdout goes first, so that the abort closes the last one (BR-13 b).
            drop(out);
            abort::abort_connection(requester, entry, &reason)
        }
    }
}

fn delegate_prompt(prompt: &OsStr, hint: Hint, out: &mut File) -> Result<(), Failure> {
    let orig_askpass = std::env::var_os("SSH_PASS_ORIG_ASKPASS");
    let request = Request {
        prompt,
        hint,
        orig_askpass: orig_askpass.as_deref(),
    };
    relay(delegate(&request, out)?)
}

/// Routing (FR-19, FR-20): a password prompt from the bound ssh process is released from the
/// backend; every other prompt, and every prompt from another process, is delegated.
pub fn run(entry: &OsStr, prompt: &OsStr) -> Result<(), Failure> {
    process_guard::limit_core_dump()
        .map_err(|e| failure(format!("cannot disable core dumps: {e}")))?;
    let hint = Hint::from_env(std::env::var_os("SSH_ASKPASS_PROMPT").as_deref());
    let mut stdout = raw_stdout().map_err(|e| failure(format!("cannot open stdout: {e}")))?;
    let records = RecordStore::from_env();
    // Every run, delegated or not (BR-10 d).
    records.purge_stale();
    let requester = match classify(prompt, hint) {
        PromptClass::Password => binding::bind(),
        PromptClass::Other => None,
    };
    match requester {
        Some(requester) => release_to_bound(&requester, entry, &records, stdout),
        None => delegate_prompt(prompt, hint, &mut stdout),
    }
}

#[cfg(test)]
mod tests;
