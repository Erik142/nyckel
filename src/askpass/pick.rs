//! A prompt of a pick run (BR-69): no rule matched the destination, so the operator chooses the
//! entry in `fzf` and the bound ssh process gets its secret once. Every other prompt, and a picker
//! that was left, leads to the normal prompt on the terminal.
//!
//! Order for a password prompt (BR-72): release record, destination of the requester, config
//! file, hardening and signal handlers, list of entries, turn at the terminal, picker, release.
//! After the release the operator sees the rule that skips the picker (FR-313).

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::iter;
use std::mem;
use std::path::{Path, PathBuf};

use super::delegation::{delegate_prompt, logged_exit, write_notice};
use super::hostcheck::{
    Live, Target, destination_line, destination_of, record_line, undeterminable_line,
};
use super::turn::{self, NoTurn, Turn};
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
use crate::picker::{self, Choice, Header, Offer};
use crate::process_guard::{self, RequesterWatch, SignalGuard};
use crate::procinfo;
use crate::records::RecordLookup;
use crate::tty::Tty;

mod rule_hint;

/// `NYCKEL_ENTRY` of a pick run (BR-70); not a valid entry name.
pub const PICK_ENTRY: &str = "?";

/// The first line of the picker, on which it opens: a stray Enter chooses no entry (FR-315).
const TYPE_IT_LINE: &str = "(type the password yourself)";

/// The reason of BR-75 when the operator could not see the whole destination (BR-79).
const TOO_SMALL: &str = "the terminal is too small to show the destination";

/// Installs the signal handlers with this exit status for SIGINT; tests let it fail.
type Install<'a> = &'a dyn Fn(u8) -> io::Result<SignalGuard>;

/// A picker is due: who gets the secret, for which host, and what the config file says.
#[derive(Debug)]
struct Due {
    requester: Requester,
    destination: Destination,
    config: Config,
    /// The file that `config` is from.
    config_location: Option<PathBuf>,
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

/// What a signal does from step 4 of BR-72 on: it ends nyckel, and the requester too, which would
/// send an empty password (C-07).
struct OnSignal {
    /// `None` when they could not be installed.
    _handlers: Option<SignalGuard>,
    requester: RequesterWatch,
}

/// Where the prompt goes once hardening and the signal handlers are judged (BR-72 step 4).
enum Route {
    /// With the handlers, unless the program of `SSH_ASKPASS` gets the prompt.
    Prompt(Option<String>, Option<SignalGuard>),
    Abort(Requester, String, OnSignal),
    Pick(Due, OnSignal),
    /// Exit 1 before anything is asked, and without the line of BR-75 (E-44, E-46).
    Fail(Failure),
}

/// Whether this process may use the terminal (BR-73).
enum Terminal {
    NotAskedFor,
    Ours(Turn),
    /// The wait has ended without a turn: a prompt appears all the same.
    Shared,
}

/// What steps 5 and 6 of BR-72 led to.
enum Outcome {
    /// The turn has ended: the release needs no terminal.
    Chose(EntryName),
    /// The operator left the picker, or chose its first line.
    Left(Turn),
    /// With a reason of BR-75.
    NoPicker(String, Terminal),
    AskerEnded,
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
        match binding::bind_in_pick_run() {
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
            config_location: config_location.map(Path::to_owned),
        })
    }

    /// Step 4 of BR-72: a failure of `hardening` or `install` means exit 1 on the way to a prompt,
    /// and else an abort, also in place of the abort of step 1.
    fn route(&self, decision: Decision, hardening: io::Result<()>, install: Install<'_>) -> Route {
        let set_up = |sigint_status: Option<u8>| {
            hardening.map_err(|e| hardening_failure(&e))?;
            let guard = sigint_status.map(install).transpose();
            guard.map_err(|e| process_guard::install_failure(&e))
        };
        // The watch is first: a signal that finds the handlers finds the requester too (BR-80).
        let watch = |r: &Requester| process_guard::watch_requester(r.pid, r.raw_pidfd());
        let on_signal = |_handlers, requester| OnSignal {
            _handlers,
            requester,
        };
        match decision {
            Decision::Prompt(reason) => {
                // The program of SSH_ASKPASS runs without the handlers.
                let on_terminal = usable_original(self.request.orig_askpass).is_none();
                match set_up(on_terminal.then_some(code::FAILURE)) {
                    Ok(handlers) => Route::Prompt(reason, handlers),
                    Err(failure) => Route::Fail(Failure::general(failure)),
                }
            }
            Decision::Abort(requester, reason) => {
                let watch = watch(&requester);
                match set_up(Some(process_guard::SIGINT_STATUS)) {
                    Ok(handlers) => Route::Abort(requester, reason, on_signal(handlers, watch)),
                    Err(failure) => Route::Abort(requester, failure, on_signal(None, watch)),
                }
            }
            Decision::Pick(due) => {
                let watch = watch(&due.requester);
                match set_up(Some(process_guard::SIGINT_STATUS)) {
                    Ok(handlers) => Route::Pick(due, on_signal(handlers, watch)),
                    Err(failure) => Route::Abort(due.requester, failure, on_signal(None, watch)),
                }
            }
        }
    }

    fn follow(&self, route: Route, mut stdout: File) -> Result<(), Failure> {
        match route {
            Route::Prompt(reason, _guard) => {
                self.prompt(reason, Terminal::NotAskedFor, &mut stdout)
            }
            Route::Abort(requester, reason, _on_signal) => self.abort(&requester, &reason, stdout),
            Route::Pick(due, on_signal) => self.pick(due, on_signal, stdout),
            Route::Fail(failure) => Err(logged_exit(failure, self.log)),
        }
    }

    fn pick(&self, due: Due, on_signal: OnSignal, mut stdout: File) -> Result<(), Failure> {
        let (reason, terminal) = match self.choose(&due) {
            Outcome::Chose(entry) => {
                let shown = text_one_line(entry.as_str());
                (self.log)(&format!("picker: chose '{shown}'"));
                let released = self.release(&due, &entry, stdout);
                // ssh reads the exit status too, so this has to last until nyckel has ended.
                mem::forget((due, on_signal));
                return released;
            }
            Outcome::AskerEnded => return Err(self.asker_ended()),
            Outcome::Left(turn) => {
                (self.log)("picker: left");
                (None, Terminal::Ours(turn))
            }
            Outcome::NoPicker(reason, terminal) => (Some(reason), terminal),
        };
        // From here on a signal ends nyckel only, as at every prompt (BR-80).
        process_guard::set_sigint_status(code::FAILURE);
        drop(on_signal.requester);
        self.prompt(reason, terminal, &mut stdout)
    }

    /// Steps 5 and 6 of BR-72.
    fn choose(&self, due: &Due) -> Outcome {
        let (fzf, offer) = match self.prepare(&due.config) {
            Ok(prepared) => prepared,
            Err(reason) => return Outcome::NoPicker(reason, Terminal::NotAskedFor),
        };
        let turn = match turn::wait(self.records, self.asker) {
            Ok(turn) => turn,
            Err(NoTurn::AskerEnded) => return Outcome::AskerEnded,
            Err(no_turn) => return Outcome::NoPicker(no_turn.to_string(), Terminal::Shared),
        };
        let choice = self.show_picker(&fzf, due, &offer);
        if turn::parent() != self.asker {
            return Outcome::AskerEnded;
        }
        match choice {
            // The first line is no entry.
            Ok(Choice::Item(position @ 1..)) => Outcome::Chose(offer.entries[position - 1].clone()),
            Ok(Choice::Item(_) | Choice::Left) => Outcome::Left(turn),
            Ok(Choice::Ended) => Outcome::AskerEnded,
            Err(reason) => Outcome::NoPicker(reason, Terminal::Ours(turn)),
        }
    }

    /// Step 5 of BR-72: `fzf` and the entries. The error is a reason of BR-75.
    fn prepare(&self, config: &Config) -> Result<(PathBuf, Offer), String> {
        let fzf = picker::find_program("fzf").ok_or("fzf not found in PATH")?;
        let offer = picker::offer(self.backend.list(), config).map_err(|f| f.message)?;
        Ok((fzf, offer))
    }

    /// Shows the picker until the operator or the end of ssh closes it. The error is a reason of
    /// BR-75.
    fn show_picker(&self, fzf: &Path, due: &Due, offer: &Offer) -> Result<Choice, String> {
        let entries = offer.entries.iter().map(|e| picker::item(e, &due.config));
        let items: Vec<String> = iter::once(TYPE_IT_LINE.to_owned()).chain(entries).collect();
        let failed = |e: io::Error| format!("fzf failed: {e}");
        let terminal = Tty::open().map_err(failed)?;
        let is_wanted = || turn::parent() == self.asker;
        terminal.discard_typing(&is_wanted).map_err(failed)?;
        if !is_wanted() {
            return Ok(Choice::Ended);
        }
        // Not before the discard, which lasts as long as the operator types.
        let size = terminal.size().map_err(|_| TOO_SMALL)?;
        let header = Header::fitting(&due.destination, offer, size).ok_or(TOO_SMALL)?;
        let _watch = terminal.watch().map_err(failed)?;
        let mut fzf = picker::command(fzf);
        // Not the stderr of ssh, which can be a file (FR-303). A stopped `fzf` would leave ssh and
        // nyckel waiting for it.
        fzf.arg("--bind=ctrl-z:ignore")
            .stderr(Tty::open().map_err(failed)?);
        let choice = picker::choose_while(fzf, &header.fzf_lines(), &items, &is_wanted);
        match choice.map_err(|f| f.message)? {
            // The operator may have chosen without the whole destination in sight.
            Choice::Item(1..) if !terminal.size().is_ok_and(|size| header.fits(size)) => {
                Err(TOO_SMALL.to_owned())
            }
            choice => Ok(choice),
        }
    }

    /// Step 7 of BR-72.
    fn release(&self, due: &Due, entry: &EntryName, stdout: File) -> Result<(), Failure> {
        let requester = &due.requester;
        if !is_still_parent(requester) {
            return Err(self.asker_ended());
        }
        let release = Release {
            requester,
            records: self.records,
            backend: self.backend,
            lookup_failure: None,
            log: self.log,
        };
        release_to_bound(&release, OsStr::new(entry.as_str()), stdout, self.log)?;
        rule_hint::show_rule(due, entry, self.records);
        Ok(())
    }

    /// The normal prompt, after the line of BR-75 if a picker was due.
    fn prompt(
        &self,
        reason: Option<String>,
        terminal: Terminal,
        stdout: &mut File,
    ) -> Result<(), Failure> {
        let _turn = match terminal {
            Terminal::Ours(turn) => Some(turn),
            Terminal::NotAskedFor if usable_original(self.request.orig_askpass).is_none() => {
                match turn::wait(self.records, self.asker) {
                    Ok(turn) => Some(turn),
                    Err(NoTurn::AskerEnded) => return Err(self.asker_ended()),
                    // The question matters more than a clean screen (E-119).
                    Err(NoTurn::TimedOut | NoTurn::Unusable(_)) => None,
                }
            }
            Terminal::NotAskedFor | Terminal::Shared => None,
        };
        if let Some(reason) = reason {
            let reason = text_one_line(&reason);
            (self.log)(&format!("picker: none: {reason}"));
            write_notice(&format!("no picker: {reason}; prompt delegated"));
        }
        delegate_prompt(&self.request, stdout, self.log)
    }

    fn asker_ended(&self) -> Failure {
        let ended = format!("ssh process {} has ended", self.asker);
        logged_exit(Failure::general(ended), self.log)
    }

    fn abort(&self, requester: &Requester, reason: &str, stdout: File) -> ! {
        (self.log)(&format!("action: abort: {}", text_one_line(reason)));
        // Our copy of stdout goes first, so that the abort closes the last one (BR-13 b).
        drop(stdout);
        abort_connection(requester, None, reason)
    }
}

/// The process that asked still waits for the answer.
fn is_still_parent(requester: &Requester) -> bool {
    let parent = turn::parent();
    parent == requester.pid
        && procinfo::start_time(parent).is_ok_and(|start| start == requester.start)
}

#[cfg(test)]
mod tests;
