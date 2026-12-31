//! Wrapper mode: pre-flight, then replaces the process with the target under the askpass
//! environment contract (FR-09 to FR-18, FR-56, FR-57, FR-67, BR-14).

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use crate::askpass::PICK_ENTRY;
use crate::backend::{Backend, EntryName};
use crate::cli::{Options, Target};
use crate::debug::DebugLog;
use crate::display::display_one_line;
use crate::error::{Failure, code};
use crate::preflight::{Plan, Route};
use crate::{procinfo, selfpath};

const ORIG_ASKPASS_VAR: &str = "NYCKEL_ORIG_ASKPASS";
const BINDING_VAR: &str = "NYCKEL_BINDING";
const VERBOSE_VAR: &str = "NYCKEL_VERBOSE";

/// What the target environment gets for `NYCKEL_ORIG_ASKPASS` (FR-15 to FR-17).
#[derive(Debug, PartialEq, Eq)]
enum OrigAskpass {
    /// The operator's own askpass program.
    Set(OsString),
    /// No askpass to chain to: drop any stale value.
    Remove,
    /// The inherited `SSH_ASKPASS` is nyckel itself (nested wrapper): keep the value an
    /// outer wrapper already stored.
    Keep,
}

impl OrigAskpass {
    fn from_inherited(
        inherited: Option<OsString>,
        resolves_to_self: impl Fn(&OsStr) -> bool,
    ) -> Self {
        match inherited.filter(|value| !value.is_empty()) {
            None => Self::Remove,
            Some(value) if resolves_to_self(&value) => Self::Keep,
            Some(value) => Self::Set(value),
        }
    }
}

/// The variables the wrapper sets for the target (FR-11 to FR-17, FR-67, FR-142, FR-143, FR-159,
/// FR-160, FR-168). Everything else is inherited unchanged (FR-18).
struct AskpassEnv {
    askpass: PathBuf,
    entry: String,
    pid: u32,
    start: procinfo::StartTime,
    orig: OrigAskpass,
    /// `NYCKEL_BINDING`; `None` removes an inherited value.
    binding: Option<String>,
    /// `-v`: `NYCKEL_VERBOSE=1`, else the variable is removed.
    verbose: bool,
}

impl AskpassEnv {
    /// `entry` is the value of `NYCKEL_ENTRY`.
    fn of_this_process(entry: &str, binding: Option<&str>, verbose: bool) -> Result<Self, Failure> {
        let internal = |what: String| Failure::new(code::FAILURE, what);
        let askpass = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|e| internal(format!("cannot resolve own executable path: {e}")))?;
        let pid = std::process::id();
        let start = libc::pid_t::try_from(pid)
            .ok()
            .and_then(|pid| procinfo::start_time(pid).ok())
            .ok_or_else(|| internal("cannot read own process start time".to_owned()))?;
        let inherited = std::env::var_os("SSH_ASKPASS");
        Ok(Self {
            askpass,
            entry: entry.to_owned(),
            pid,
            start,
            orig: OrigAskpass::from_inherited(inherited, selfpath::resolves_to_self),
            binding: binding.map(str::to_owned),
            verbose,
        })
    }

    fn apply(&self, command: &mut Command) {
        command
            .env("SSH_ASKPASS", &self.askpass)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("NYCKEL_ENTRY", &self.entry)
            .env("NYCKEL_WRAPPER_PID", self.pid.to_string())
            .env("NYCKEL_WRAPPER_START", self.start.as_str());
        match &self.orig {
            OrigAskpass::Set(value) => command.env(ORIG_ASKPASS_VAR, value),
            OrigAskpass::Remove => command.env_remove(ORIG_ASKPASS_VAR),
            OrigAskpass::Keep => command,
        };
        match &self.binding {
            Some(value) => command.env(BINDING_VAR, value),
            None => command.env_remove(BINDING_VAR),
        };
        if self.verbose {
            command.env(VERBOSE_VAR, "1");
        } else {
            command.env_remove(VERBOSE_VAR);
        }
    }
}

/// Program and arguments to exec for `target` (FR-56, FR-57). `plan.ssh` is the executable that
/// passed the version check. In pass-through and in a pick run the ssh arguments stay exactly as
/// given (FR-189, FR-296).
pub(crate) fn program_and_args(target: Target, plan: &Plan) -> (OsString, Vec<OsString>) {
    match (target, &plan.route) {
        (Target::Ssh { args }, Route::PassThrough | Route::Pick) => {
            (plan.ssh.clone().into_os_string(), args)
        }
        (Target::Ssh { args }, Route::Entry(_)) => {
            let mut full: Vec<OsString> = vec!["-o".into(), "NumberOfPasswordPrompts=1".into()];
            full.extend(args);
            (plan.ssh.clone().into_os_string(), full)
        }
        (Target::Command { program, args }, _) => (program, args),
    }
}

/// Maps an exec error to the exit status of BR-09 (E-12, E-13).
fn exec_failure(program: &OsStr, error: &io::Error) -> Failure {
    let name = program.to_string_lossy();
    match error.kind() {
        io::ErrorKind::NotFound => Failure::new(code::NOT_FOUND, format!("{name}: not found")),
        io::ErrorKind::PermissionDenied => {
            Failure::new(code::NOT_EXECUTABLE, format!("{name}: {error}"))
        }
        _ => Failure::new(code::FAILURE, format!("{name}: {error}")),
    }
}

/// The words of the command as the `exec:` debug line shows them: a word that is empty or holds
/// a space, TAB, `"`, `'` or `\` is enclosed in `"`, with `"` and `\` preceded by `\` (BR-36
/// item 9), in display form (BR-21 h).
pub(crate) fn command_words(program: &OsStr, args: &[OsString]) -> String {
    let quote = |word: &OsStr| {
        let shown = display_one_line(word);
        if shown.is_empty() || shown.contains([' ', '\t', '"', '\'', '\\']) {
            format!("\"{}\"", shown.replace('\\', "\\\\").replace('"', "\\\""))
        } else {
            shown
        }
    };
    let words = std::iter::once(program).chain(args.iter().map(OsString::as_os_str));
    words.map(quote).collect::<Vec<_>>().join(" ")
}

/// Replaces this process with `program`. Returns only when that fails. Without `env` (pass-through)
/// the target inherits the environment as it is.
fn replace_process(program: &OsStr, args: &[OsString], env: Option<&AskpassEnv>) -> Failure {
    let mut command = Command::new(program);
    command.args(args);
    if let Some(env) = env {
        env.apply(&mut command);
    }
    exec_failure(program, &command.exec())
}

/// Replaces this process with the target as `plan` decided, after the `exec:` debug line.
/// Returns only when that fails.
fn exec_plan(plan: Plan, target: Target, options: Options, log: &DebugLog) -> Failure {
    let env = match &plan.route {
        Route::Entry(choice) => Some((choice.entry.as_str(), choice.binding.as_deref())),
        Route::Pick => Some((PICK_ENTRY, None)),
        Route::PassThrough => None,
    };
    let env =
        env.map(|(entry, binding)| AskpassEnv::of_this_process(entry, binding, options.verbose));
    let env = match env.transpose() {
        Ok(env) => env,
        Err(failure) => return failure,
    };
    let (program, args) = program_and_args(target, &plan);
    log.line(&format!("exec: {}", command_words(&program, &args)));
    replace_process(&program, &args, env.as_ref())
}

/// Plain wrapper mode and generic mode: replaces this process with the target. Returns only
/// when that fails.
pub fn exec(options: Options, entry: &EntryName, target: Target, backend: &dyn Backend) -> Failure {
    let log = DebugLog::new(options.verbose);
    match Plan::for_exec(&target, entry, backend, &log) {
        Ok(plan) => exec_plan(plan, target, options, &log),
        Err(failure) => failure,
    }
}

/// Mapping mode: the config file and `ssh -G` decide between an entry, a pick run and
/// pass-through, then this process is replaced by `ssh`. Returns only when that fails.
pub fn exec_mapping(options: Options, ssh_args: Vec<OsString>, backend: &dyn Backend) -> Failure {
    let log = DebugLog::new(options.verbose);
    match Plan::mapping_for_exec(&ssh_args, backend, &log) {
        Ok(plan) => exec_plan(plan, Target::Ssh { args: ssh_args }, options, &log),
        Err(failure) => failure,
    }
}

#[cfg(test)]
mod tests;
