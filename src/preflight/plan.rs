//! The plan of a wrapper run (plain `--pass`, generic and mapping mode): what the pre-flight of
//! BR-14 steps 2 to 5 decided. Exec, `--dry-run` and `explain` all read it, so they cannot
//! disagree.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};

use super::{SshCheck, check_entry_exists, check_ssh};
use crate::backend::{Backend, EntryName};
use crate::cli::Target;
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

/// What the pre-flight reads from the process environment: `PATH` (BR-14 step 2) and the config
/// file location (BR-25).
struct Env {
    path: Option<OsString>,
    config_location: Option<PathBuf>,
}

impl Env {
    fn of_process() -> Self {
        Self {
            path: std::env::var_os("PATH"),
            config_location: config::location_from_env(),
        }
    }
}

/// The two `ssh` runs of the pre-flight (IO boundary: tests answer without spawning `ssh`).
trait Probe {
    /// Step 2 of BR-14: finds `ssh` in `path_var` and checks its version.
    fn check_ssh(&self, path_var: Option<&OsStr>) -> Result<SshCheck, Failure>;
    /// Step 4 of BR-14: `ssh -G` with `ssh` and `args`.
    fn resolve(&self, ssh: &Path, args: &[OsString]) -> Result<Destination, Failure>;
}

/// The real `ssh`.
struct Live;

impl Probe for Live {
    fn check_ssh(&self, path_var: Option<&OsStr>) -> Result<SshCheck, Failure> {
        check_ssh(path_var)
    }

    fn resolve(&self, ssh: &Path, args: &[OsString]) -> Result<Destination, Failure> {
        destination::resolve(ssh, args)
    }
}

/// The debug log, the inputs and the trace of one pre-flight run; a line goes to both log and
/// trace.
struct Run<'a> {
    log: &'a DebugLog,
    env: &'a Env,
    probe: &'a dyn Probe,
    trace: Trace,
}

impl<'a> Run<'a> {
    fn new(log: &'a DebugLog, env: &'a Env, probe: &'a dyn Probe) -> Self {
        Self {
            log,
            env,
            probe,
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

    /// Step 2 of BR-14 with its debug line.
    fn checked_ssh(&self) -> Result<PathBuf, Failure> {
        let ssh = self.probe.check_ssh(self.env.path.as_deref())?;
        self.log.line(&format!(
            "ssh: {}: OpenSSH {}",
            display_one_line(ssh.path.as_os_str()),
            ssh.version
        ));
        Ok(ssh.path)
    }
}

/// Runs one planning step with a fresh `Run` on the process environment and the real `ssh`.
fn traced(
    log: &DebugLog,
    plan_in: impl FnOnce(&mut Run<'_>) -> Result<Plan, Failure>,
) -> (Result<Plan, Failure>, Trace) {
    let env = Env::of_process();
    let mut run = Run::new(log, &env, &Live);
    let planned = plan_in(&mut run);
    (planned, run.trace)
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
    /// BR-14 for a wrapper run: plain wrapper mode with `--pass` for an ssh target, generic mode
    /// for another command. Also returns the report lines determined on the way (also when it
    /// fails).
    pub fn for_target(
        target: &Target,
        entry: &EntryName,
        backend: &dyn Backend,
        log: &DebugLog,
    ) -> (Result<Self, Failure>, Trace) {
        traced(log, |run| match target {
            Target::Ssh { .. } => Self::pass_in(entry, backend, run),
            Target::Command { .. } => Self::generic_in(entry, backend, run),
        })
    }

    /// BR-14 for mapping mode: version check, config file, `ssh -G` with entry selection,
    /// existence check. A failure at one step prevents all later steps; each step reached
    /// writes its debug line (BR-35 a). Also returns the report lines determined on the way
    /// (also when it fails).
    pub fn mapping_traced(
        ssh_args: &[OsString],
        backend: &dyn Backend,
        log: &DebugLog,
    ) -> (Result<Self, Failure>, Trace) {
        traced(log, |run| Self::mapping_in(ssh_args, backend, run))
    }

    /// Plain wrapper mode with `--pass` (steps 2 and 5): the config file is never read
    /// (FR-132).
    fn pass_in(
        entry: &EntryName,
        backend: &dyn Backend,
        run: &mut Run<'_>,
    ) -> Result<Self, Failure> {
        let ssh = run.checked_ssh()?;
        run.log.line("config: not read (--pass)");
        run.line("rule: --pass".to_owned());
        Self {
            ssh,
            entry: entry.clone(),
            host_check: HostCheck::PassOption,
            binding: None,
        }
        .confirmed(backend, run)
    }

    /// Generic mode (steps 2, 3, 4, 5): some rule must name the entry (FR-141); the target gets
    /// every rule as binding data (FR-142).
    fn generic_in(
        entry: &EntryName,
        backend: &dyn Backend,
        run: &mut Run<'_>,
    ) -> Result<Self, Failure> {
        let ssh = run.checked_ssh()?;
        let location = run.env.config_location.as_deref();
        let config = config::load(location)?;
        run.log.line(&format!("config: {}", config.summary()));
        run.report_only("rule: --pass");
        let bound = log_bindings(&config, entry, run);
        if bound == 0 {
            // FR-156: the entry is known, so the report names it; -v has no line for it here.
            run.report_only(&format!("entry: {entry}"));
            return Err(bound_to_no_host(entry, location));
        }
        Self {
            ssh,
            entry: entry.clone(),
            host_check: HostCheck::EachPrompt,
            binding: Some(binding_data::encode(config.rules())),
        }
        .confirmed(backend, run)
    }

    fn mapping_in(
        ssh_args: &[OsString],
        backend: &dyn Backend,
        run: &mut Run<'_>,
    ) -> Result<Self, Failure> {
        let ssh = run.checked_ssh()?;
        let config = config::load(run.env.config_location.as_deref())?;
        run.log.line(&format!("config: {}", config.summary()));
        let destination = run.probe.resolve(&ssh, ssh_args)?;
        run.line(format!("destination: {destination}"));
        let choice = choose(&config, &destination, run)?;
        Self {
            ssh,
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
mod tests;
