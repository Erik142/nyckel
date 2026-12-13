//! Askpass mode. A password prompt from the bound ssh process gets exactly one release from
//! the backend; every other prompt is delegated to the operator.
//!
//! Order for a password prompt (BR-04, BR-24, FR-22, FR-148): classify, bind the requester,
//! host check (`hostcheck`), then in the release state: entry name, release record, backend
//! read, one write of the answer.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsFd;

use crate::abort;
use crate::backend::onepassword::{self, ReadError, ReadSpec};
use crate::backend::{Backend, BackendError, EntryName, Source};
use crate::binding::{self, Requester};
use crate::classify::{Hint, PromptClass, classify};
use crate::debug::DebugLog;
use crate::delegate::{Request, delegate, usable_original};
use crate::display::{display_one_line, text_one_line};
use crate::error::Failure;
use crate::process_guard::{self, LINE_CAPACITY, ProtectedLine, SignalGuard};
use crate::records::{RecordError, RecordStore};
use crate::secret::Secret;
use hostcheck::{HostCheck, Live, Verdict};

mod hostcheck;

/// Where a decision is written as a debug line (BR-35 b); a closure so tests can capture it.
type Log<'a> = &'a dyn Fn(&str);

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
    /// The cause of a failed release-record lookup (BR-32 g): step 4 then fails (FR-184).
    lookup_failure: Option<&'a str>,
    /// Receives the debug lines of the 1Password read (BR-35 b item 5a).
    log: Log<'a>,
}

impl Release<'_> {
    /// Record first (FR-22), then read, then one write of the secret and one LF (FR-21, FR-66).
    /// Every refusal before the read leaves the backend untouched (FR-23, FR-58, E-18).
    fn run(&self, entry: &OsStr, out: &mut impl Write) -> Result<(), ReleaseError> {
        let entry = EntryName::parse(entry).map_err(|_| abort("invalid entry name"))?;
        self.create_record(&entry)?;
        let line = self.read_line(&entry)?;
        out.write_all(line.as_bytes()).map_err(|e| {
            ReleaseError::Failed(Failure::general(format!(
                "cannot write the answer to stdout: {e}"
            )))
        })
    }
}

impl Release<'_> {
    /// Step 5 of BR-24: the secret and its LF in a buffer the signal handler zeroes. The form of
    /// the entry name selects the backend, once and without fallback (BR-44).
    fn read_line(&self, entry: &EntryName) -> Result<ProtectedLine, ReleaseError> {
        match entry.source() {
            Source::OnePassword => read_reference(entry, self.log),
            Source::Native => {
                let secret = self
                    .backend
                    .read(entry)
                    .map_err(|e| abort(read_failure_reason(&e)))?;
                stage(&secret)
            }
        }
    }

    /// Step 4 of BR-24. A failed lookup counts as a failed creation (FR-184): the record cannot
    /// be trusted to be creatable either, and nothing is created.
    fn create_record(&self, entry: &EntryName) -> Result<(), ReleaseError> {
        if let Some(cause) = self.lookup_failure {
            return Err(abort(format!("cannot record attempt: {cause}")));
        }
        self.records
            .create(self.requester.pid, &self.requester.start, entry)
            .map_err(|e| match e {
                RecordError::AlreadyReleased => {
                    abort("password requested again by the same ssh process")
                }
                RecordError::Unusable(cause) => abort(format!("cannot record attempt: {cause}")),
            })
    }
}

/// The 1Password read (BR-46): `op` is found through the `PATH` of this process (BR-46 a) and
/// writes the secret straight into the registered buffer.
fn read_reference(entry: &EntryName, log: Log<'_>) -> Result<ProtectedLine, ReleaseError> {
    let path_var = std::env::var_os("PATH");
    let op = onepassword::find_op(path_var.as_deref()).ok_or_else(|| {
        log("1Password: op not found");
        abort(ReadError::NotFound.to_string())
    })?;
    let mut line =
        ProtectedLine::new().map_err(|e| ReleaseError::Failed(Failure::general(e.to_string())))?;
    let spec = ReadSpec {
        op: &op,
        reference: entry.as_str(),
        timeout: onepassword::read_timeout(),
    };
    let len = onepassword::read_into(line.spare(), &spec, log).map_err(|e| abort(e.to_string()))?;
    line.advance(len);
    line.finish_with_lf();
    Ok(line)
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
fn release_to_bound(
    release: &Release<'_>,
    entry: &OsStr,
    mut out: File,
    log: Log<'_>,
) -> Result<(), Failure> {
    // Installed before the backend read, so a signal zeroes and exits cleanly (FR-70).
    // A signal ends the bound ssh process too, before askpass exits (see `RequesterWatch`).
    let _watch =
        process_guard::watch_requester(release.requester.pid, release.requester.raw_pidfd());
    let guard = SignalGuard::install(process_guard::SIGINT_STATUS);
    let result = release_guarded(&guard, release, entry, &mut out);
    log_outcome(&result, log);
    match result {
        Ok(()) => Ok(()),
        Err(ReleaseError::Failed(failure)) => Err(failure),
        Err(ReleaseError::Abort(reason)) => {
            // Our own copy of stdout goes first, so that the abort closes the last one (BR-13 b).
            drop(out);
            abort::abort_connection(release.requester, entry, &reason)
        }
    }
}

/// The `action:` line of a release attempt (BR-35 b item 6). Reasons and messages never hold a
/// secret, and no length or other property of it is written (FR-163, FR-174).
fn log_outcome(result: &Result<(), ReleaseError>, log: Log<'_>) {
    match result {
        Ok(()) => log("action: release"),
        Err(ReleaseError::Abort(reason)) => {
            log(&format!("action: abort: {}", text_one_line(reason)));
        }
        Err(ReleaseError::Failed(failure)) => log_exit(failure, log),
    }
}

fn log_exit(failure: &Failure, log: Log<'_>) {
    log(&format!(
        "action: exit {}: {}",
        failure.code,
        text_one_line(&failure.message)
    ));
}

/// The debug line for the delegation that `delegate` performs (BR-35 b item 6).
fn delegation_action(orig_askpass: Option<&OsStr>, hint: Hint) -> &'static str {
    let original = usable_original(orig_askpass).is_some();
    match (original, hint) {
        (true, _) => "action: delegate: original askpass",
        (false, Hint::Notify) => "action: notify: terminal",
        (false, _) => "action: delegate: terminal",
    }
}

fn logged_exit(failure: Failure, log: Log<'_>) -> Failure {
    log_exit(&failure, log);
    failure
}

fn delegate_prompt(
    prompt: &OsStr,
    hint: Hint,
    out: &mut File,
    log: Log<'_>,
) -> Result<(), Failure> {
    let orig_askpass = std::env::var_os("SSH_PASS_ORIG_ASKPASS");
    let request = Request {
        prompt,
        hint,
        orig_askpass: orig_askpass.as_deref(),
    };
    let status = delegate(&request, out).map_err(|failure| logged_exit(failure, log))?;
    log(delegation_action(orig_askpass.as_deref(), hint));
    relay(status)
}

/// A requester that passed BR-04 a to g, with the failure of its record lookup if any.
#[derive(Debug)]
struct Bound {
    requester: Requester,
    lookup_failure: Option<String>,
}

/// The binding decision for a prompt (BR-04, BR-32).
#[derive(Debug)]
enum Decision {
    Bound(Bound),
    /// Not bound, or not a password prompt. `notice` is the stderr line of a failed host check
    /// (FR-145, FR-146).
    Delegate {
        notice: Option<String>,
    },
}

/// Where a prompt goes, once the process hardening (FR-48, FR-75) and the binding are known.
#[derive(Debug)]
enum Route {
    /// A password prompt from the bound ssh process: release the secret once.
    Release(Bound),
    /// Hardening failed on a bound prompt: abort (BR-13) with this reason. Exiting 1 without
    /// the abort would let ssh send an empty password (C-07) and break "at most one attempt"
    /// (A-04); the stored secret is not read, so nothing is lost by stopping here.
    Abort(Requester, String),
    /// Any other prompt, or a prompt from another process: ask the operator, after the notice.
    Delegate(Option<String>),
    /// Hardening failed on a delegated prompt: exit 1 before anything is asked, and without
    /// the notice (FR-87).
    Fail(Failure),
}

fn route(hardening: io::Result<()>, decision: Decision) -> Route {
    let failure = |e: io::Error| format!("cannot disable core dumps: {e}");
    match (hardening, decision) {
        (Ok(()), Decision::Bound(bound)) => Route::Release(bound),
        (Ok(()), Decision::Delegate { notice }) => Route::Delegate(notice),
        (Err(e), Decision::Bound(bound)) => Route::Abort(bound.requester, failure(e)),
        (Err(e), Decision::Delegate { .. }) => Route::Fail(Failure::general(failure(e))),
    }
}

/// BR-04 for one prompt: only a password prompt is bound, and only when a to f hold and the
/// host check passes. Writes the debug lines of BR-35 b items 2 to 5.
fn decide(class: PromptClass, check: &HostCheck<'_>, entry: &OsStr) -> Decision {
    let not_bound = |notice| Decision::Delegate { notice };
    if class == PromptClass::Other {
        return not_bound(None);
    }
    let requester = match binding::bind() {
        Ok(requester) => requester,
        Err(unbound) => {
            (check.log)(&unbound.to_string());
            return not_bound(None);
        }
    };
    let pid = requester.pid;
    let lookup_failure = match check.run(&requester, entry) {
        Verdict::Bound => None,
        Verdict::RecordUnusable(cause) => Some(cause),
        Verdict::Delegate(notice) => {
            (check.log)(&format!("requester {pid}: not bound: BR-04 g"));
            return not_bound(Some(notice));
        }
    };
    (check.log)(&format!("requester {pid}: bound"));
    Decision::Bound(Bound {
        requester,
        lookup_failure,
    })
}

/// The stderr line of FR-145 or FR-146; a closed stderr changes nothing.
fn write_notice(line: &str) {
    drop(writeln!(io::stderr(), "ssh-pass: {line}"));
}

fn prompt_line(class: PromptClass, prompt: &OsStr) -> String {
    let kind = match class {
        PromptClass::Password => "password",
        PromptClass::Other => "other",
    };
    format!("prompt: {kind} prompt: {}", display_one_line(prompt))
}

/// Routing (FR-19, FR-20): a password prompt from the bound ssh process is released from the
/// backend; every other prompt, and every prompt from another process, is delegated. A prompt
/// of generic mode or of mapping mode with a matched rule is bound only to a destination that
/// the entry is bound to (BR-32), decided before anything is created or read (FR-148).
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
    let debug = DebugLog::new(std::env::var_os("SSH_PASS_VERBOSE").is_some_and(|v| v == "1"));
    let log = |text: &str| debug.line(text);
    let class = classify(prompt, hint);
    log(&prompt_line(class, prompt));
    let binding_data = std::env::var_os("SSH_PASS_BINDING");
    let check = HostCheck {
        target: &Live,
        records: &records,
        binding: binding_data.as_deref(),
        log: &log,
    };
    let decision = decide(class, &check, entry);
    match route(hardening, decision) {
        Route::Release(bound) => {
            let release = Release {
                requester: &bound.requester,
                records: &records,
                backend,
                lookup_failure: bound.lookup_failure.as_deref(),
                log: &log,
            };
            release_to_bound(&release, entry, stdout, &log)
        }
        Route::Abort(requester, reason) => {
            log(&format!("action: abort: {}", text_one_line(&reason)));
            // Our copy of stdout goes first, so that the abort closes the last one (BR-13 b).
            drop(stdout);
            abort::abort_connection(&requester, entry, &reason)
        }
        Route::Delegate(notice) => {
            notice.iter().for_each(|line| write_notice(line));
            delegate_prompt(prompt, hint, &mut stdout, &log)
        }
        Route::Fail(failure) => Err(logged_exit(failure, &log)),
    }
}

#[cfg(test)]
mod tests;
