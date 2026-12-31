//! The plan of a wrapper run (plain `--pass`, generic and mapping mode): what the pre-flight of
//! BR-14 steps 2 to 5 decided: a selected entry, a pick run (BR-69) or pass-through (BR-40). Exec,
//! `--dry-run` and `explain` all read it, so they cannot disagree.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use super::checked::{Checked, entry_status, op_status};
use super::{OpCheck, check_entry_exists, check_op};
use crate::backend::onepassword;
use crate::backend::{Backend, EntryName, Source};
use crate::cli::Target;
use crate::config::{self, Config, Selection, Unmatched, binding_data};
use crate::debug::DebugLog;
use crate::destination::Destination;
use crate::display::display_one_line;
use crate::error::{Failure, code};
pub use host_check::HostCheck;
use inputs::{Env, Live, Probe};

mod host_check;
mod inputs;
#[cfg(test)]
mod tests;

/// The entry, host check and binding data that BR-29 (or `--pass`) picks.
#[derive(Debug)]
pub struct Choice {
    pub entry: EntryName,
    pub host_check: HostCheck,
    /// `NYCKEL_BINDING` for the target (FR-142, FR-168); `None` removes the variable (FR-143).
    pub binding: Option<String>,
}

/// How the target is started.
#[derive(Debug)]
pub enum Route {
    /// The target gets the askpass environment of `Choice`.
    Entry(Choice),
    /// BR-69: the operator chooses the entry at the password prompt. No backend access; the target
    /// gets the askpass environment of BR-70 and no added argument.
    Pick,
    /// BR-40: no entry, no backend access; the target gets the environment of this process
    /// unchanged and no added argument.
    PassThrough,
}

/// The outcome of the wrapper pre-flight.
#[derive(Debug)]
pub struct Plan {
    /// The `ssh` that passed the version check; the one to exec in plain and mapping mode.
    pub ssh: PathBuf,
    pub route: Route,
}

/// Who asks for a mapping-mode plan. `explain` always runs `ssh -G` (FR-150); a run, also with
/// `--dry-run`, skips it when the config file selects nothing (FR-194).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Run,
    Explain,
}

/// What the pre-flight determined before it ended, as the `key: value` lines of BR-36 items 1
/// to 6 (display form). `explain` and `--dry-run` print them, so they cannot disagree with `-v`.
#[derive(Debug, Default)]
pub struct Trace {
    pub lines: Vec<String>,
    /// The outcome of the check of step 5 (existence, or availability of `op`), so BR-36 items
    /// 7 and 8 are known; `None` when it did not run or its failure is not reportable.
    pub checked: Option<Checked>,
}

/// The debug log, the inputs and the trace of one pre-flight run; a line goes to both log and
/// trace.
struct Run<'a> {
    log: &'a DebugLog,
    env: &'a Env,
    probe: &'a dyn Probe,
    /// How far step 5 goes for a 1Password entry.
    op_check: OpCheck,
    trace: Trace,
}

impl<'a> Run<'a> {
    fn new(log: &'a DebugLog, env: &'a Env, probe: &'a dyn Probe, op_check: OpCheck) -> Self {
        Self {
            log,
            env,
            probe,
            op_check,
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

    /// BR-40: no entry applies. The report lines are also debug lines (BR-35 a 4, 6).
    fn pass_through(&mut self, ssh: PathBuf) -> Plan {
        self.line("rule: none (pass-through)".to_owned());
        self.line("entry: none".to_owned());
        Plan {
            ssh,
            route: Route::PassThrough,
        }
    }

    /// BR-69, once a. to c. hold: a pick run, or pass-through when nobody can be asked on a
    /// terminal. The lines are those of BR-74.
    fn pick(&mut self, ssh: PathBuf) -> Plan {
        if let Some(why) = self.probe.picker_off() {
            self.log.line(&format!("picker: off: {why}"));
            return self.pass_through(ssh);
        }
        self.line("rule: none (picker)".to_owned());
        self.line("entry: chosen at the prompt".to_owned());
        self.line("host check: none (chosen at the prompt)".to_owned());
        Plan {
            ssh,
            route: Route::Pick,
        }
    }

    /// Step 5 of BR-14: the existence check, or the availability check for a 1Password entry
    /// (BR-45: `op` is looked up, never asked for the item, A-59). The result is recorded in the
    /// trace also when it fails.
    fn check_entry(&mut self, entry: &EntryName, backend: &dyn Backend) -> Result<(), Failure> {
        type StatusOf = fn(Option<&Failure>) -> Option<&'static str>;
        let (label, outcome, status_of) = match entry.source() {
            Source::OnePassword => (
                onepassword::LABEL,
                self.op_available(),
                op_status as StatusOf,
            ),
            Source::Native => (
                backend.label(),
                check_entry_exists(entry, backend).map_err(|missing| {
                    missing.with_migrate_hint(entry, self.probe.old_store().as_ref())
                }),
                entry_status as StatusOf,
            ),
        };
        self.trace.checked =
            status_of(outcome.as_ref().err()).map(|status| Checked { label, status });
        outcome
    }

    fn op_available(&self) -> Result<(), Failure> {
        let found = check_op(self.env.path.as_deref(), self.op_check)?;
        self.log.line(&found);
        Ok(())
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
    op_check: OpCheck,
    plan_in: impl FnOnce(&mut Run<'_>) -> Result<Plan, Failure>,
) -> (Result<Plan, Failure>, Trace) {
    let env = Env::of_process();
    let mut run = Run::new(log, &env, &Live, op_check);
    let planned = plan_in(&mut run);
    (planned, run.trace)
}

/// BR-29 with its debug lines; `None` when no rule applies (BR-40 a 4).
fn choose(config: &Config, destination: &Destination, run: &mut Run<'_>) -> Option<Choice> {
    let selection = config.select(destination)?;
    run.line(format!("rule: {}", config.rule_text(&selection)));
    if let Some(warning) = config.warning_text(&selection) {
        run.line(warning);
    }
    Some(Choice {
        entry: selection.rule.entry.clone(),
        host_check: HostCheck::EachPrompt,
        binding: Some(binding_data::encode(config.rules_through(&selection))),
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
        let selection = Selection { index, rule };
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
    /// fails). A 1Password entry is only looked up, `op` is not started (FR-218): this is the
    /// plan of `--dry-run`.
    pub fn for_target(
        target: &Target,
        entry: &EntryName,
        backend: &dyn Backend,
        log: &DebugLog,
    ) -> (Result<Self, Failure>, Trace) {
        traced(log, OpCheck::Lookup, |run| {
            Self::target_in(target, entry, backend, run)
        })
    }

    /// `for_target` for a run that execs the target: a 1Password entry also gets its
    /// `op --version` check (FR-216).
    pub fn for_exec(
        target: &Target,
        entry: &EntryName,
        backend: &dyn Backend,
        log: &DebugLog,
    ) -> Result<Self, Failure> {
        traced(log, OpCheck::Version, |run| {
            Self::target_in(target, entry, backend, run)
        })
        .0
    }

    fn target_in(
        target: &Target,
        entry: &EntryName,
        backend: &dyn Backend,
        run: &mut Run<'_>,
    ) -> Result<Self, Failure> {
        match target {
            Target::Ssh { .. } => Self::pass_in(entry, backend, run),
            Target::Command { .. } => Self::generic_in(entry, backend, run),
        }
    }

    /// BR-14 for mapping mode: version check, config file, `ssh -G` with entry selection,
    /// existence check; a pick run (BR-69) or pass-through (BR-40) when no entry applies;
    /// pass-through when this process is a command of a wrapper (BR-50). A failure at one step
    /// prevents all later steps and is never turned into a pass-through (FR-195, FR-205); each
    /// step reached writes its debug line (BR-35 a). Also returns the report lines determined on
    /// the way (also when it fails).
    pub fn mapping_traced(
        ssh_args: &[OsString],
        purpose: Purpose,
        backend: &dyn Backend,
        log: &DebugLog,
    ) -> (Result<Self, Failure>, Trace) {
        traced(log, OpCheck::Lookup, |run| {
            Self::mapping_in(ssh_args, purpose, backend, run)
        })
    }

    /// `mapping_traced` for a run that execs the target: a 1Password entry also gets its
    /// `op --version` check (FR-216).
    pub fn mapping_for_exec(
        ssh_args: &[OsString],
        backend: &dyn Backend,
        log: &DebugLog,
    ) -> Result<Self, Failure> {
        traced(log, OpCheck::Version, |run| {
            Self::mapping_in(ssh_args, Purpose::Run, backend, run)
        })
        .0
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
        let choice = Choice {
            entry: entry.clone(),
            host_check: HostCheck::PassOption,
            binding: None,
        };
        Self::confirmed(ssh, choice, backend, run)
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
        let choice = Choice {
            entry: entry.clone(),
            host_check: HostCheck::EachPrompt,
            binding: Some(binding_data::encode(config.rules())),
        };
        Self::confirmed(ssh, choice, backend, run)
    }

    fn mapping_in(
        ssh_args: &[OsString],
        purpose: Purpose,
        backend: &dyn Backend,
        run: &mut Run<'_>,
    ) -> Result<Self, Failure> {
        let ssh = run.checked_ssh()?;
        // Before the config file: the outer wrapper's binding stays in charge (BR-50).
        if let Some(wrapper) = run.probe.outer_wrapper() {
            run.log
                .line(&format!("pass-through: command of wrapper {wrapper}"));
            return Ok(run.pass_through(ssh));
        }
        let config = config::load(run.env.config_location.as_deref())?;
        run.log.line(&format!("config: {}", config.summary()));
        // After the config file (E-68), before `ssh -G`: no arguments name no destination
        // (FR-193), and a run with no rule needs none (FR-194).
        if ssh_args.is_empty() || (purpose == Purpose::Run && config.selects_nothing()) {
            return Ok(run.pass_through(ssh));
        }
        let Some(destination) = run.probe.resolve(&ssh, ssh_args)? else {
            return Ok(run.pass_through(ssh));
        };
        run.line(format!("destination: {destination}"));
        match choose(&config, &destination, run) {
            Some(choice) => Self::confirmed(ssh, choice, backend, run),
            None => Ok(match config.unmatched {
                Unmatched::Pick => run.pick(ssh),
                Unmatched::Ssh => run.pass_through(ssh),
            }),
        }
    }

    /// Step 5 of BR-14 after the `entry:` and `host check:` debug lines: the existence check, or
    /// the availability check for a 1Password entry.
    fn confirmed(
        ssh: PathBuf,
        choice: Choice,
        backend: &dyn Backend,
        run: &mut Run<'_>,
    ) -> Result<Self, Failure> {
        run.line(format!("entry: {}", choice.entry));
        run.line(format!("host check: {}", choice.host_check));
        run.check_entry(&choice.entry, backend)?;
        Ok(Self {
            ssh,
            route: Route::Entry(choice),
        })
    }
}
