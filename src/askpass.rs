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
use crate::backend::{Backend, BackendError, EntryName};
use crate::binding::{self, Requester};
use crate::classify::{Hint, PromptClass, classify};
use crate::delegate::{Request, delegate};
use crate::error::Failure;
use crate::process_guard::{self, LINE_CAPACITY, ProtectedLine, SignalGuard};
use crate::records::{RecordError, RecordStore};
use crate::secret::Secret;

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
            ReleaseError::Failed(Failure::general(format!(
                "cannot write the answer to stdout: {e}"
            )))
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
        ProtectedLine::new().map_err(|e| ReleaseError::Failed(Failure::general(e.to_string())))?;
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

/// The release under the signal handlers of BR-22 a. Without them nothing is created or read:
/// ssh would send an empty password (C-07), so the connection is aborted instead (FR-88). The
/// caller passes the result of the installation and keeps the guard alive until the abort ends.
fn release_guarded(
    guard: &io::Result<SignalGuard>,
    release: &Release<'_>,
    entry: &OsStr,
    out: &mut impl Write,
) -> Result<(), ReleaseError> {
    if let Err(e) = guard {
        return Err(abort(process_guard::install_failure(e)));
    }
    release.run(entry, out)
}

/// Releases the secret to the bound `requester`, or aborts its connection.
fn release_to_bound(release: &Release<'_>, entry: &OsStr, mut out: File) -> Result<(), Failure> {
    // Installed before the backend read, so a signal zeroes and exits cleanly (FR-70).
    // A signal ends the bound ssh process too, before askpass exits (see `RequesterWatch`).
    let _watch =
        process_guard::watch_requester(release.requester.pid, release.requester.raw_pidfd());
    let guard = SignalGuard::install(process_guard::SIGINT_STATUS);
    match release_guarded(&guard, release, entry, &mut out) {
        Ok(()) => Ok(()),
        Err(ReleaseError::Failed(failure)) => Err(failure),
        Err(ReleaseError::Abort(reason)) => {
            // Our own copy of stdout goes first, so that the abort closes the last one (BR-13 b).
            drop(out);
            abort::abort_connection(release.requester, entry, &reason)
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

/// Where a prompt goes, once the process hardening (FR-48, FR-75) and the binding are known.
#[derive(Debug)]
enum Route {
    /// A password prompt from the bound ssh process: release the secret once.
    Release(Requester),
    /// Hardening failed on a bound prompt: abort (BR-13) with this reason. Exiting 1 without
    /// the abort would let ssh send an empty password (C-07) and break "at most one attempt"
    /// (A-04); the stored secret is not read, so nothing is lost by stopping here.
    Abort(Requester, String),
    /// Any other prompt, or a prompt from another process: ask the operator.
    Delegate,
    /// Hardening failed on a delegated prompt: exit 1 before anything is asked.
    Fail(Failure),
}

fn route(hardening: io::Result<()>, requester: Option<Requester>) -> Route {
    let failure = |e: io::Error| format!("cannot disable core dumps: {e}");
    match (hardening, requester) {
        (Ok(()), Some(requester)) => Route::Release(requester),
        (Ok(()), None) => Route::Delegate,
        (Err(e), Some(requester)) => Route::Abort(requester, failure(e)),
        (Err(e), None) => Route::Fail(Failure::general(failure(e))),
    }
}

/// Routing (FR-19, FR-20): a password prompt from the bound ssh process is released from the
/// backend; every other prompt, and every prompt from another process, is delegated.
pub fn run(entry: &OsStr, prompt: &OsStr, backend: &dyn Backend) -> Result<(), Failure> {
    // Applied before anything else, but judged only once the prompt is classified: its failure
    // means abort for a bound password prompt and exit 1 for the rest (see `Route`).
    let hardening = process_guard::limit_core_dump();
    let hint = Hint::from_env(std::env::var_os("SSH_ASKPASS_PROMPT").as_deref());
    let mut stdout =
        raw_stdout().map_err(|e| Failure::general(format!("cannot open stdout: {e}")))?;
    let records = RecordStore::from_env();
    // Every run, delegated or not (BR-10 d).
    records.purge_stale();
    let requester = match classify(prompt, hint) {
        PromptClass::Password => binding::bind(),
        PromptClass::Other => None,
    };
    match route(hardening, requester) {
        Route::Release(requester) => {
            let release = Release {
                requester: &requester,
                records: &records,
                backend,
            };
            release_to_bound(&release, entry, stdout)
        }
        Route::Abort(requester, reason) => {
            // Our copy of stdout goes first, so that the abort closes the last one (BR-13 b).
            drop(stdout);
            abort::abort_connection(&requester, entry, &reason)
        }
        Route::Delegate => delegate_prompt(prompt, hint, &mut stdout),
        Route::Fail(failure) => Err(failure),
    }
}

#[cfg(test)]
mod tests;
