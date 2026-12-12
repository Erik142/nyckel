//! The host check of BR-32: is the entry bound to the destination that the requesting ssh
//! process connects to? The destination comes from the process's own arguments (A-29), never
//! from the prompt.
//!
//! Order (BR-32 b, g): release-record lookup, then the arguments of R, then `ssh -G` with R's
//! executable, then the binding data. It runs before the release state, so no secret is in
//! memory while the `ssh -G` child exists (FR-148), and keeps no state between prompts (BR-32 f).

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::Log;
use crate::backend::EntryName;
use crate::binding::Requester;
use crate::config::Rule;
use crate::config::binding_data;
use crate::destination::{self, Destination};
use crate::display::{display_one_line, text_one_line};
use crate::error::Failure;
use crate::procinfo::args::{self, ArgsError};
use crate::procinfo::{self, Pid};
use crate::records::{RecordLookup, RecordStore};

/// Start of the message of a failed `ssh -G` (`destination::resolve`); the rest is the cause of
/// BR-27 d, which BR-32 d repeats.
const RESOLVE_PREFIX: &str = "cannot resolve the destination with ssh -G: ";
const NO_BINDING_DATA: &str = "no binding data";

/// What the host check decided for a password prompt of a requester for which BR-04 a to f hold.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Condition g of BR-04 holds: the check passed, a record exists (FR-167) or no check is
    /// due. The release steps of BR-24 follow.
    Bound,
    /// The record lookup failed (FR-185): BR-24 step 4 fails with this cause (FR-184).
    RecordUnusable(String),
    /// Not bound or undeterminable: delegate after writing this line (FR-145, FR-146).
    Delegate(String),
}

/// The operating system and `ssh -G`, as far as the check reads them (IO boundary).
pub trait Target {
    fn executable(&self, pid: Pid) -> Result<PathBuf, ArgsError>;
    /// The argument list including argv[0], valid while `pid` is still our parent (BR-33).
    fn args(&self, pid: Pid) -> Result<Vec<OsString>, ArgsError>;
    /// `ssh -G` with `ssh` and `args`; the failure is the cause text of BR-27 d.
    fn resolve(&self, ssh: &Path, args: &[OsString]) -> Result<Destination, String>;
}

pub struct Live;

impl Target for Live {
    fn executable(&self, pid: Pid) -> Result<PathBuf, ArgsError> {
        procinfo::executable_path(pid)
            .map_err(|_| ArgsError::Read("cannot read the executable path".to_owned()))
    }

    fn args(&self, pid: Pid) -> Result<Vec<OsString>, ArgsError> {
        args::read_args(pid)
    }

    fn resolve(&self, ssh: &Path, args: &[OsString]) -> Result<Destination, String> {
        destination::resolve(ssh, args).map_err(resolve_cause)
    }
}

fn resolve_cause(failure: Failure) -> String {
    failure
        .message
        .strip_prefix(RESOLVE_PREFIX)
        .map_or(failure.message.clone(), str::to_owned)
}

/// The destination of R and the binding data it is judged against.
struct Resolved {
    destination: Destination,
    rules: Vec<Rule>,
}

pub struct HostCheck<'a> {
    pub target: &'a dyn Target,
    pub records: &'a RecordStore,
    /// Raw `SSH_PASS_BINDING`; `None` when the variable is not set (an empty value is `Some`).
    pub binding: Option<&'a OsStr>,
    pub log: Log<'a>,
}

impl HostCheck<'_> {
    /// BR-32 a: a check is due when the wrapper handed over binding data, or R is not W.
    fn due(&self, requester: &Requester) -> bool {
        self.binding.is_some() || requester.pid != requester.wrapper
    }

    /// Decides condition g of BR-04 for `entry` (the raw `SSH_PASS_ENTRY`).
    pub fn run(&self, requester: &Requester, entry: &OsStr) -> Verdict {
        if !self.due(requester) {
            return Verdict::Bound;
        }
        // The lookup is the first thing that happens (BR-32 g): a failure must not be followed
        // by an `ssh -G` that costs up to 5 s for a prompt that is aborted anyway.
        match self.records.lookup(requester.pid, &requester.start) {
            Ok(RecordLookup::Found) => {
                (self.log)("release record: exists");
                Verdict::Bound
            }
            Err(error) => {
                let cause = error.to_string();
                (self.log)(&format!(
                    "release record: lookup failed: {}",
                    text_one_line(&cause)
                ));
                Verdict::RecordUnusable(cause)
            }
            Ok(RecordLookup::Absent) => {
                (self.log)("release record: none");
                self.judge(requester, entry)
            }
        }
    }

    fn judge(&self, requester: &Requester, entry: &OsStr) -> Verdict {
        let pid = requester.pid;
        match self.destination_and_rules(pid) {
            Ok(resolved) => self.compare(pid, entry, &resolved),
            Err(cause) => self.undeterminable(pid, &cause),
        }
    }

    /// BR-32 c: bound, or not bound with the line of FR-145.
    fn compare(&self, pid: Pid, entry: &OsStr, resolved: &Resolved) -> Verdict {
        let Resolved { destination, rules } = resolved;
        self.log_destination(pid, destination, rules);
        if is_bound(rules, entry, destination) {
            return Verdict::Bound;
        }
        Verdict::Delegate(format!(
            "entry '{}' is not bound to {destination}; prompt delegated",
            display_one_line(entry)
        ))
    }

    /// BR-32 d: the line of FR-146.
    fn undeterminable(&self, pid: Pid, cause: &str) -> Verdict {
        let cause = text_one_line(cause);
        (self.log)(&format!("destination of {pid}: undeterminable: {cause}"));
        Verdict::Delegate(format!(
            "cannot determine the destination of ssh process {pid}: {cause}; prompt delegated"
        ))
    }

    /// R's own executable and arguments give the destination (BR-27 a, BR-33); the binding data
    /// is read last (BR-32 b).
    fn destination_and_rules(&self, pid: Pid) -> Result<Resolved, String> {
        // PID 0 and 1 are never R (a requester that died before this read leaves ssh-pass
        // with parent 1): decided before anything about the process is read.
        if pid <= 1 {
            return Err(ArgsError::Gone.to_string());
        }
        let executable = self.target.executable(pid).map_err(|e| e.to_string())?;
        let arguments = self.arguments(pid).map_err(|e| e.to_string())?;
        let destination = self.target.resolve(&executable, &arguments[1..])?;
        Ok(Resolved {
            destination,
            rules: self.rules()?,
        })
    }

    /// The arguments of R, at least argv[0].
    fn arguments(&self, pid: Pid) -> Result<Vec<OsString>, ArgsError> {
        let arguments = self.target.args(pid)?;
        if arguments.is_empty() {
            return Err(ArgsError::Read("unexpected argument data".to_owned()));
        }
        Ok(arguments)
    }

    fn rules(&self) -> Result<Vec<Rule>, String> {
        let value = self.binding.ok_or(NO_BINDING_DATA)?;
        binding_data::decode(value.as_bytes()).map_err(|e| e.to_string())
    }

    fn log_destination(&self, pid: Pid, destination: &Destination, rules: &[Rule]) {
        let first = rules
            .iter()
            .enumerate()
            .find(|(_, rule)| rule.matches(destination));
        let outcome = match first {
            Some((index, rule)) => format!(
                "rule {} '{}' names '{}'",
                index + 1,
                text_one_line(rule.pattern()),
                rule.entry
            ),
            None => "no rule matches".to_owned(),
        };
        (self.log)(&format!("destination of {pid}: {destination}: {outcome}"));
    }
}

/// BR-32 c: the entry, compared byte for byte, is the one the first matching rule names. An
/// entry name that violates BR-02 is bound to nothing (E-59).
fn is_bound(rules: &[Rule], entry: &OsStr, destination: &Destination) -> bool {
    EntryName::parse(entry).is_ok_and(|entry| binding_data::is_bound(rules, &entry, destination))
}

#[cfg(test)]
mod record_tests;
#[cfg(test)]
mod tests;
