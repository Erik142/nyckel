//! The plan of a wrapper run (plain `--pass`, generic and mapping mode): what the pre-flight of
//! BR-14 steps 2 to 5 decided. Exec, `--dry-run` and `explain` all read it, so they cannot
//! disagree.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use super::{check_entry_exists, check_ssh};
use crate::backend::{Backend, EntryName};
use crate::config::{self, Config, Selection, binding_data};
use crate::debug::DebugLog;
use crate::destination::{self, Destination};
use crate::display::display_one_line;
use crate::error::{Failure, code};

/// Whether the host check runs at each password prompt (BR-36 item 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostCheck {
    /// A rule matched: BR-32 decides each release.
    EachPrompt,
    /// The default entry was used: no binding data, no host check.
    DefaultEntry,
    /// Plain wrapper mode with `--pass`: the requester is the wrapper itself.
    PassOption,
}

impl fmt::Display for HostCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EachPrompt => "each password prompt",
            Self::DefaultEntry => "none (default entry)",
            Self::PassOption => "none (--pass)",
        })
    }
}

impl From<&Selection<'_>> for HostCheck {
    fn from(selection: &Selection<'_>) -> Self {
        match selection {
            Selection::Rule { .. } => Self::EachPrompt,
            Selection::Default(_) => Self::DefaultEntry,
        }
    }
}

/// The outcome of the wrapper pre-flight.
#[derive(Debug)]
pub struct Plan {
    /// The `ssh` that passed the version check; the one to exec in plain and mapping mode.
    pub ssh: PathBuf,
    /// Mapping mode only: the others do not ask `ssh -G`.
    #[allow(
        dead_code,
        reason = "the report prints the trace lines, not this field; kept for later tasks"
    )]
    pub destination: Option<Destination>,
    pub entry: EntryName,
    pub host_check: HostCheck,
    /// `SSH_PASS_BINDING` for the target (FR-142, FR-168); `None` removes the variable (FR-143).
    pub binding: Option<String>,
}

/// What the pre-flight determined before it ended, as the `key: value` lines of BR-36 items 1
/// to 6 (display form). `explain` and `--dry-run` print them, so they cannot disagree with `-v`.
#[derive(Debug, Default)]
pub struct Trace {
    pub lines: Vec<String>,
    /// The existence check (step 5) ran, so BR-36 items 7 and 8 are known.
    pub entry_checked: bool,
}

/// The debug log and the trace of one pre-flight run; a line goes to both.
struct Run<'a> {
    log: &'a DebugLog,
    trace: Trace,
}

impl<'a> Run<'a> {
    fn new(log: &'a DebugLog) -> Self {
        Self {
            log,
            trace: Trace::default(),
        }
    }

    /// A debug line that is also a report line.
    fn line(&mut self, text: String) {
        self.log.line(&text);
        self.trace.lines.push(text);
    }

    /// A report line that has no debug line.
    fn report_only(&mut self, text: &str) {
        self.trace.lines.push(text.to_owned());
    }
}

/// Step 2 of BR-14 with its debug line.
fn checked_ssh(log: &DebugLog) -> Result<PathBuf, Failure> {
    let ssh = check_ssh(std::env::var_os("PATH").as_deref())?;
    log.line(&format!(
        "ssh: {}: OpenSSH {}",
        display_one_line(ssh.path.as_os_str()),
        ssh.version
    ));
    Ok(ssh.path)
}

/// The entry, host check and binding data that BR-29 picks for a destination.
struct Choice {
    entry: EntryName,
    host_check: HostCheck,
    binding: Option<String>,
}

/// BR-29 with its debug lines; E-52 when no rule and no default apply.
fn choose(
    config: &Config,
    destination: &Destination,
    run: &mut Run<'_>,
) -> Result<Choice, Failure> {
    let Some(selection) = config.select(destination) else {
        run.report_only("rule: none");
        run.report_only("entry: none");
        return Err(config.no_entry(destination));
    };
    run.line(format!("rule: {}", config.rule_text(&selection)));
    if let Some(warning) = config.warning_text(&selection) {
        run.line(warning);
    }
    let binding = match selection {
        Selection::Rule { .. } => Some(binding_data::encode(config.rules_through(&selection))),
        Selection::Default(_) => None,
    };
    Ok(Choice {
        entry: selection.entry().clone(),
        host_check: HostCheck::from(&selection),
        binding,
    })
}

/// E-58: no rule names the generic-mode entry.
fn bound_to_no_host(entry: &EntryName, location: Option<&Path>) -> Failure {
    let tail = location.map_or_else(
        || ": no config file location".to_owned(),
        |path| format!(" in {}", display_one_line(path.as_os_str())),
    );
    Failure::new(
        code::NO_ENTRY_FOR_DESTINATION,
        format!("entry '{entry}' is bound to no host{tail}"),
    )
}

/// The `binding:` debug lines (BR-35 a 4), one per rule naming `entry`, each followed by its
/// warning. Returns how many rules name it.
fn log_bindings(config: &Config, entry: &EntryName, run: &mut Run<'_>) -> usize {
    let naming = config
        .rules()
        .iter()
        .enumerate()
        .filter(|(_, rule)| &rule.entry == entry);
    let mut count = 0;
    for (index, rule) in naming {
        let selection = Selection::Rule { index, rule };
        run.line(format!("binding: {}", config.rule_text(&selection)));
        if let Some(warning) = config.warning_text(&selection) {
            run.line(warning);
        }
        count += 1;
    }
    if count == 0 {
        // BR-35 a 4 debug line only: BR-36 has no `binding:` line without a rule.
        run.log.line("binding: none");
    }
    count
}

impl Plan {
    /// BR-14 for plain wrapper mode with `--pass` (steps 2 and 5): the config file is never
    /// read (FR-132).
    pub fn pass(entry: &EntryName, backend: &dyn Backend, log: &DebugLog) -> Result<Self, Failure> {
        Self::pass_traced(entry, backend, log).0
    }

    /// `pass`, and the report lines determined on the way (also when it fails).
    pub fn pass_traced(
        entry: &EntryName,
        backend: &dyn Backend,
        log: &DebugLog,
    ) -> (Result<Self, Failure>, Trace) {
        let mut run = Run::new(log);
        let planned = Self::pass_in(entry, backend, &mut run);
        (planned, run.trace)
    }

    fn pass_in(
        entry: &EntryName,
        backend: &dyn Backend,
        run: &mut Run<'_>,
    ) -> Result<Self, Failure> {
        let ssh = checked_ssh(run.log)?;
        run.log.line("config: not read (--pass)");
        run.line("rule: --pass".to_owned());
        Self {
            ssh,
            destination: None,
            entry: entry.clone(),
            host_check: HostCheck::PassOption,
            binding: None,
        }
        .confirmed(backend, run)
    }

    /// BR-14 for generic mode (steps 2, 3, 4, 5): some rule must name the entry (FR-141); the
    /// target gets every rule as binding data (FR-142).
    pub fn generic(
        entry: &EntryName,
        backend: &dyn Backend,
        log: &DebugLog,
    ) -> Result<Self, Failure> {
        Self::generic_traced(entry, backend, log).0
    }

    /// `generic`, and the report lines determined on the way (also when it fails).
    pub fn generic_traced(
        entry: &EntryName,
        backend: &dyn Backend,
        log: &DebugLog,
    ) -> (Result<Self, Failure>, Trace) {
        let mut run = Run::new(log);
        let planned = Self::generic_in(entry, backend, &mut run);
        (planned, run.trace)
    }

    fn generic_in(
        entry: &EntryName,
        backend: &dyn Backend,
        run: &mut Run<'_>,
    ) -> Result<Self, Failure> {
        let ssh = checked_ssh(run.log)?;
        let location = config::location_from_env();
        let config = config::load(location.as_deref())?;
        run.log.line(&format!("config: {}", config.summary()));
        run.report_only("rule: --pass");
        let bound = log_bindings(&config, entry, run);
        if bound == 0 {
            // FR-156: the entry is known, so the report names it; -v has no line for it here.
            run.report_only(&format!("entry: {entry}"));
            return Err(bound_to_no_host(entry, location.as_deref()));
        }
        Self {
            ssh,
            destination: None,
            entry: entry.clone(),
            host_check: HostCheck::EachPrompt,
            binding: Some(binding_data::encode(config.rules())),
        }
        .confirmed(backend, run)
    }

    /// BR-14 for mapping mode: version check, config file, `ssh -G` with entry selection,
    /// existence check. A failure at one step prevents all later steps; each step reached
    /// writes its debug line (BR-35 a).
    pub fn mapping(
        ssh_args: &[OsString],
        backend: &dyn Backend,
        log: &DebugLog,
    ) -> Result<Self, Failure> {
        Self::mapping_traced(ssh_args, backend, log).0
    }

    /// `mapping`, and the report lines determined on the way (also when it fails).
    pub fn mapping_traced(
        ssh_args: &[OsString],
        backend: &dyn Backend,
        log: &DebugLog,
    ) -> (Result<Self, Failure>, Trace) {
        let mut run = Run::new(log);
        let planned = Self::mapping_in(ssh_args, backend, &mut run);
        (planned, run.trace)
    }

    fn mapping_in(
        ssh_args: &[OsString],
        backend: &dyn Backend,
        run: &mut Run<'_>,
    ) -> Result<Self, Failure> {
        let ssh = checked_ssh(run.log)?;
        let config = config::load(config::location_from_env().as_deref())?;
        run.log.line(&format!("config: {}", config.summary()));
        let destination = destination::resolve(&ssh, ssh_args)?;
        run.line(format!("destination: {destination}"));
        let choice = choose(&config, &destination, run)?;
        Self {
            ssh,
            destination: Some(destination),
            entry: choice.entry,
            host_check: choice.host_check,
            binding: choice.binding,
        }
        .confirmed(backend, run)
    }

    /// Step 5 of BR-14 after the `entry:` and `host check:` debug lines.
    fn confirmed(self, backend: &dyn Backend, run: &mut Run<'_>) -> Result<Self, Failure> {
        run.line(format!("entry: {}", self.entry));
        run.line(format!("host check: {}", self.host_check));
        run.trace.entry_checked = true;
        check_entry_exists(&self.entry, backend)?;
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_check_text_follows_the_selection() {
        // BR-36 item 6.
        assert_eq!(HostCheck::EachPrompt.to_string(), "each password prompt");
        assert_eq!(HostCheck::DefaultEntry.to_string(), "none (default entry)");
        assert_eq!(HostCheck::PassOption.to_string(), "none (--pass)");
    }

    #[test]
    fn refusal_names_the_entry_and_the_path() {
        let entry = EntryName::parse(std::ffi::OsStr::new("router")).unwrap();

        let failure = bound_to_no_host(&entry, Some(Path::new("/c/config.toml")));

        assert_eq!(failure.code, 9);
        assert_eq!(
            failure.message,
            "entry 'router' is bound to no host in /c/config.toml"
        );
    }

    #[test]
    fn refusal_without_a_location_says_so() {
        let entry = EntryName::parse(std::ffi::OsStr::new("router")).unwrap();

        let failure = bound_to_no_host(&entry, None);

        assert_eq!(failure.code, 9);
        assert_eq!(
            failure.message,
            "entry 'router' is bound to no host: no config file location"
        );
    }
}
