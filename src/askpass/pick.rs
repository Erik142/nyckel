//! A prompt of a pick run (BR-69): no rule matched the destination, so the operator chooses the
//! entry in `fzf` and the bound ssh process gets its secret once. Every other prompt, and a picker
//! that was left, leads to the normal prompt on the terminal.
//!
//! Order for a password prompt (BR-72): release record, destination of the requester, config
//! file, hardening and signal handlers, list of entries, picker, release.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::iter;
use std::path::Path;

use super::delegation::{delegate_prompt, logged_exit, write_notice};
use super::hostcheck::{
    Live, Target, destination_line, destination_of, record_line, undeterminable_line,
};
use super::{ALREADY_RELEASED, Question, Release, record_failure};
use super::{hardening_failure, release_to_bound};
use crate::abort::abort_connection;
use crate::backend::EntryName;
use crate::binding::{self, Requester};
use crate::classify::{Hint, PromptClass};
use crate::config::{self, Config};
use crate::delegate::usable_original;
use crate::destination::Destination;
use crate::display::text_one_line;
use crate::error::{Failure, code};
use crate::picker::{self, Offer};
use crate::process_guard::{self, SignalGuard};
use crate::procinfo;
use crate::records::RecordLookup;
use crate::tty::Tty;

/// `NYCKEL_ENTRY` of a pick run (BR-70); not a valid entry name.
pub const PICK_ENTRY: &str = "?";

/// The first line of the picker, on which it opens: a stray Enter chooses no entry (FR-315).
const TYPE_IT_LINE: &str = "(type the password yourself)";

/// Installs the signal handlers with this exit status for SIGINT; tests let it fail.
type Install<'a> = &'a dyn Fn(u8) -> io::Result<SignalGuard>;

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

/// Where the prompt goes once hardening and the signal handlers are judged (BR-72 step 4).
enum Route {
    /// With the handlers, unless the program of `SSH_ASKPASS` gets the prompt.
    Prompt(Option<String>, Option<SignalGuard>),
    Abort(Requester, String),
    Pick(Due, Option<SignalGuard>),
    /// Exit 1 before anything is asked, and without the line of BR-75 (E-44, E-46).
    Fail(Failure),
}

pub(super) fn answer(
    mut question: Question<'_>,
    hardening: io::Result<()>,
    stdout: File,
) -> Result<(), Failure> {
    if question.request.hint == Hint::Absent {
        // On the terminal, where ssh itself would ask (D-4, FR-309).
        question.request.orig_askpass = None;
    }
    let decision = question.decide();
    let route = question.route(decision, hardening, &SignalGuard::install);
    question.follow(route, stdout)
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
        let pid = requester.pid;
        let lookup = self.records.lookup(pid, &requester.start);
        (self.log)(&record_line(&lookup));
        let decision = match lookup {
            Ok(RecordLookup::Absent) => self.judge_destination(requester, target, config_location),
            Ok(RecordLookup::Found) => Decision::Abort(requester, ALREADY_RELEASED.to_owned()),
            Err(error) => Decision::Abort(requester, record_failure(&error.to_string())),
        };
        (self.log)(&format!("requester {pid}: bound"));
        decision
    }

    /// Steps 2 and 3 of BR-72.
    fn judge_destination(
        &self,
        requester: Requester,
        target: &dyn Target,
        config_location: Option<&Path>,
    ) -> Decision {
        let pid = requester.pid;
        let undeterminable = |cause: &str| (self.log)(&undeterminable_line(pid, cause));
        let destination = match destination_of(target, pid) {
            Ok(destination) => destination,
            Err(cause) => {
                undeterminable(&cause);
                let what = format!("cannot determine the destination of ssh process {pid}");
                return Decision::Prompt(Some(format!("{what}: {cause}")));
            }
        };
        let config = match config::load(config_location) {
            Ok(config) => config,
            Err(failure) => {
                undeterminable(&failure.message);
                return Decision::Prompt(Some(failure.message));
            }
        };
        (self.log)(&destination_line(pid, &destination, config.rules()));
        if config.select(&destination).is_some() {
            return Decision::Prompt(Some(format!("a rule matches {destination}")));
        }
        Decision::Pick(Due {
            requester,
            destination,
            config,
        })
    }

    /// Step 4 of BR-72: a failure of `hardening` or `install` means exit 1 on the way to a prompt,
    /// and else an abort, also in place of the abort of step 1.
    fn route(&self, decision: Decision, hardening: io::Result<()>, install: Install<'_>) -> Route {
        let sigint_status = match &decision {
            // The program of SSH_ASKPASS runs without the handlers.
            Decision::Prompt(_) if usable_original(self.request.orig_askpass).is_some() => None,
            Decision::Prompt(_) => Some(code::FAILURE),
            Decision::Abort(..) | Decision::Pick(_) => Some(process_guard::SIGINT_STATUS),
        };
        let handlers = hardening.map_err(|e| hardening_failure(&e)).and_then(|()| {
            let guard = sigint_status.map(install).transpose();
            guard.map_err(|e| process_guard::install_failure(&e))
        });
        match (decision, handlers) {
            (Decision::Prompt(reason), Ok(handlers)) => Route::Prompt(reason, handlers),
            (Decision::Prompt(_), Err(failure)) => Route::Fail(Failure::general(failure)),
            (Decision::Pick(due), Ok(handlers)) => Route::Pick(due, handlers),
            (Decision::Abort(requester, reason), Ok(_)) => Route::Abort(requester, reason),
            (
                Decision::Abort(requester, _) | Decision::Pick(Due { requester, .. }),
                Err(failure),
            ) => Route::Abort(requester, failure),
        }
    }

    fn follow(&self, route: Route, mut stdout: File) -> Result<(), Failure> {
        match route {
            Route::Prompt(reason, _guard) => self.prompt(reason, &mut stdout),
            Route::Abort(requester, reason) => self.abort(&requester, &reason, stdout),
            Route::Pick(due, _guard) => self.pick(&due, stdout),
            Route::Fail(failure) => Err(logged_exit(failure, self.log)),
        }
    }

    fn pick(&self, due: &Due, mut stdout: File) -> Result<(), Failure> {
        let requester = &due.requester;
        // A signal now has to end ssh too, which would send an empty password (C-07).
        let watch = process_guard::watch_requester(requester.pid, requester.raw_pidfd());
        let reason = match self.choose(&due.destination, &due.config) {
            Ok(Some(entry)) => {
                (self.log)(&format!(
                    "picker: chose '{}'",
                    text_one_line(entry.as_str())
                ));
                return self.release(requester, &entry, stdout);
            }
            Ok(None) => {
                (self.log)("picker: left");
                None
            }
            Err(reason) => Some(reason),
        };
        // At the normal prompt a signal ends nyckel only.
        drop(watch);
        self.prompt(reason, &mut stdout)
    }

    /// Steps 5 and 6 of BR-72. `None`: the picker was left, or its first line was chosen. The error
    /// is a reason of BR-75.
    fn choose(
        &self,
        destination: &Destination,
        config: &Config,
    ) -> Result<Option<EntryName>, String> {
        let fzf = picker::find_program("fzf").ok_or("fzf not found in PATH")?;
        let mut offer = picker::offer(self.backend.list(), config).map_err(|f| f.message)?;
        let entries = offer.entries.iter().map(|e| picker::item(e, config));
        let items: Vec<String> = iter::once(TYPE_IT_LINE.to_owned()).chain(entries).collect();
        // Not the stderr of ssh, which can be a file (FR-303).
        let terminal = Tty::open().map_err(|e| format!("fzf failed: {e}"))?;
        let mut fzf = picker::command(&fzf);
        // A stopped `fzf` would leave ssh and nyckel waiting for it.
        fzf.arg("--bind=ctrl-z:ignore").stderr(terminal);
        let position = picker::choose(fzf, &header(destination, &offer), &items);
        let position = position.map_err(|f| f.message)?;
        let position = position.and_then(|position| position.checked_sub(1));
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
            (self.log)(&format!("picker: none: {reason}"));
            write_notice(&format!("no picker: {reason}; prompt delegated"));
        }
        delegate_prompt(&self.request, stdout, self.log)
    }

    fn abort(&self, requester: &Requester, reason: &str, stdout: File) -> ! {
        (self.log)(&format!("action: abort: {}", text_one_line(reason)));
        // Our copy of stdout goes first, so that the abort closes the last one (BR-13 b).
        drop(stdout);
        abort_connection(requester, None, reason)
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
