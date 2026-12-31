//! A prompt of a pick run (BR-69): no rule matched the destination, so the operator chooses the
//! entry in `fzf` and the bound ssh process gets its secret once. Every other prompt, and a picker
//! that was left, leads to the normal prompt on the terminal.
//!
//! Order for a password prompt (BR-72): release record, destination of the requester, config
//! file, hardening and signal handlers, list of entries, picker, release.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::path::Path;

use super::delegation::{delegate_prompt, logged_exit, write_notice};
use super::hostcheck::{self, Live, Target};
use super::{ALREADY_RELEASED, Question, Release, record_failure};
use super::{hardening_failure, release_to_bound};
use crate::abort::abort_connection;
use crate::backend::EntryName;
use crate::binding::{self, Requester};
use crate::classify::{Hint, PromptClass};
use crate::config::{self, Config};
use crate::destination::Destination;
use crate::display::text_one_line;
use crate::error::Failure;
use crate::picker::{self, Offer};
use crate::process_guard::{self, SignalGuard};
use crate::procinfo;
use crate::records::RecordLookup;
use crate::tty::Tty;

/// `NYCKEL_ENTRY` of a pick run (BR-70); not a valid entry name.
pub const PICK_ENTRY: &str = "?";

/// A picker is due: who gets the secret, for which host, and what the config file says.
#[derive(Debug)]
struct Due {
    requester: Requester,
    destination: Destination,
    config: Config,
}

/// What steps 1 to 3 of BR-72 decided.
#[derive(Debug)]
enum Decision {
    /// The normal prompt; a reason of BR-75 when a picker was due.
    Prompt(Option<String>),
    /// The requester had its release, or whether it had one is unknown.
    Abort(Requester, String),
    Pick(Due),
}

/// `hardening` is judged only here: its failure means abort where a stored secret could follow,
/// and exit 1 for the normal prompt (BR-72 step 4).
pub(super) fn answer(
    mut question: Question<'_>,
    hardening: io::Result<()>,
    mut stdout: File,
) -> Result<(), Failure> {
    if question.request.hint == Hint::Absent {
        // On the terminal, where ssh itself would ask (D-4, FR-309).
        question.request.orig_askpass = None;
    }
    let failure = hardening.err().map(|e| hardening_failure(&e));
    match (question.decide(), failure) {
        (Decision::Prompt(reason), None) => question.prompt(reason, &mut stdout),
        (Decision::Prompt(_), Some(failure)) => {
            Err(logged_exit(Failure::general(failure), question.log))
        }
        (Decision::Abort(requester, _) | Decision::Pick(Due { requester, .. }), Some(failure)) => {
            question.abort(&requester, &failure, stdout)
        }
        (Decision::Abort(requester, reason), None) => question.abort(&requester, &reason, stdout),
        (Decision::Pick(due), None) => question.pick(&due, stdout),
    }
}

impl Question<'_> {
    fn decide(&self) -> Decision {
        if self.class == PromptClass::Other {
            return Decision::Prompt(None);
        }
        match binding::bind() {
            Ok(requester) => self.judge(requester, &Live, config::location_from_env().as_deref()),
            Err(unbound) => {
                (self.log)(&unbound.to_string());
                Decision::Prompt(None)
            }
        }
    }

    /// Steps 1 to 3 of BR-72 for a bound requester.
    fn judge(
        &self,
        requester: Requester,
        target: &dyn Target,
        config_location: Option<&Path>,
    ) -> Decision {
        match self.records.lookup(requester.pid, &requester.start) {
            Ok(RecordLookup::Absent) => {}
            Ok(RecordLookup::Found) => {
                return Decision::Abort(requester, ALREADY_RELEASED.to_owned());
            }
            Err(error) => return Decision::Abort(requester, record_failure(&error.to_string())),
        }
        let pid = requester.pid;
        let destination = match hostcheck::destination_of(target, pid) {
            Ok(destination) => destination,
            Err(cause) => {
                let what = format!("cannot determine the destination of ssh process {pid}");
                return Decision::Prompt(Some(format!("{what}: {cause}")));
            }
        };
        match config::load(config_location) {
            Err(failure) => Decision::Prompt(Some(failure.message)),
            Ok(config) if config.select(&destination).is_some() => {
                Decision::Prompt(Some(format!("a rule matches {destination}")))
            }
            Ok(config) => Decision::Pick(Due {
                requester,
                destination,
                config,
            }),
        }
    }

    fn pick(&self, due: &Due, mut stdout: File) -> Result<(), Failure> {
        let requester = &due.requester;
        // A signal now has to end ssh too, which would send an empty password (C-07).
        let watch = process_guard::watch_requester(requester.pid, requester.raw_pidfd());
        let _guard = match SignalGuard::install(process_guard::SIGINT_STATUS) {
            Ok(guard) => guard,
            Err(e) => self.abort(requester, &process_guard::install_failure(&e), stdout),
        };
        match self.choose(&due.destination, &due.config) {
            Ok(Some(entry)) => self.release(requester, &entry, stdout),
            not_chosen => {
                // At the normal prompt a signal ends nyckel only.
                drop(watch);
                self.prompt(not_chosen.err(), &mut stdout)
            }
        }
    }

    /// Steps 5 and 6 of BR-72. `None`: the picker was left. The error is a reason of BR-75.
    fn choose(
        &self,
        destination: &Destination,
        config: &Config,
    ) -> Result<Option<EntryName>, String> {
        let fzf = picker::find_program("fzf").ok_or("fzf not found in PATH")?;
        let mut offer = picker::offer(self.backend.list(), config).map_err(|f| f.message)?;
        let items: Vec<String> = offer
            .entries
            .iter()
            .map(|entry| picker::item(entry, config))
            .collect();
        // Not the stderr of ssh, which can be a file (FR-303).
        let terminal = Tty::open().map_err(|e| format!("fzf failed: {e}"))?;
        let mut fzf = picker::command(&fzf);
        // A stopped `fzf` would leave ssh and nyckel waiting for it.
        fzf.arg("--bind=ctrl-z:ignore").stderr(terminal);
        let position = picker::choose(fzf, &header(destination, &offer), &items);
        let position = position.map_err(|f| f.message)?;
        Ok(position.map(|position| offer.entries.swap_remove(position)))
    }

    /// Step 7 of BR-72.
    fn release(
        &self,
        requester: &Requester,
        entry: &EntryName,
        stdout: File,
    ) -> Result<(), Failure> {
        if !is_still_parent(requester) {
            let ended = format!("ssh process {} has ended", requester.pid);
            return Err(logged_exit(Failure::general(ended), self.log));
        }
        let release = Release {
            requester,
            records: self.records,
            backend: self.backend,
            lookup_failure: None,
            log: self.log,
        };
        release_to_bound(&release, OsStr::new(entry.as_str()), stdout, self.log)
    }

    /// The normal prompt, after the line of BR-75 if a picker was due.
    fn prompt(&self, reason: Option<String>, stdout: &mut File) -> Result<(), Failure> {
        if let Some(reason) = reason {
            let reason = text_one_line(&reason);
            write_notice(&format!("no picker: {reason}; prompt delegated"));
        }
        delegate_prompt(&self.request, stdout, self.log)
    }

    fn abort(&self, requester: &Requester, reason: &str, stdout: File) -> ! {
        (self.log)(&format!("action: abort: {}", text_one_line(reason)));
        // Our copy of stdout goes first, so that the abort closes the last one (BR-13 b).
        drop(stdout);
        abort_connection(requester, OsStr::new(PICK_ENTRY), reason)
    }
}

/// The destination and, when the store cannot be listed, why (FR-300, FR-291). `fzf` shows the
/// first header line at the bottom, so the lines are in reverse order.
fn header(destination: &Destination, offer: &Offer) -> Vec<String> {
    let mut lines = vec![
        format!("host: {}", destination.hostname),
        format!("user: {}", destination.user),
    ];
    lines.extend(offer.unlisted_line());
    lines.reverse();
    lines
}

/// The process that asked still waits for the answer.
fn is_still_parent(requester: &Requester) -> bool {
    // SAFETY: getppid cannot fail and takes no arguments.
    let parent = unsafe { libc::getppid() };
    parent == requester.pid
        && procinfo::start_time(parent).is_ok_and(|start| start == requester.start)
}

#[cfg(test)]
mod tests;
