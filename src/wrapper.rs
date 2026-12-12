//! Wrapper mode: pre-flight, then replaces the process with the target under the askpass
//! environment contract (FR-09 to FR-18, FR-56, FR-57, FR-67, BR-14).

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use crate::backend::{Backend, EntryName};
use crate::cli::Target;
use crate::debug::DebugLog;
use crate::display::display_one_line;
use crate::error::{Failure, code};
use crate::preflight::Plan;
use crate::{preflight, procinfo, selfpath};

const ORIG_ASKPASS_VAR: &str = "SSH_PASS_ORIG_ASKPASS";

/// What the target environment gets for `SSH_PASS_ORIG_ASKPASS` (FR-15 to FR-17).
#[derive(Debug, PartialEq, Eq)]
enum OrigAskpass {
    /// The operator's own askpass program.
    Set(OsString),
    /// No askpass to chain to: drop any stale value.
    Remove,
    /// The inherited `SSH_ASKPASS` is ssh-pass itself (nested wrapper): keep the value an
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

/// The variables the wrapper sets for the target (FR-11 to FR-17, FR-67). Everything else is
/// inherited unchanged (FR-18).
struct AskpassEnv {
    askpass: PathBuf,
    entry: String,
    pid: u32,
    start: procinfo::StartTime,
    orig: OrigAskpass,
}

impl AskpassEnv {
    fn of_this_process(entry: &EntryName) -> Result<Self, Failure> {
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
            entry: entry.as_str().to_owned(),
            pid,
            start,
            orig: OrigAskpass::from_inherited(inherited, selfpath::resolves_to_self),
        })
    }

    fn apply(&self, command: &mut Command) {
        command
            .env("SSH_ASKPASS", &self.askpass)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("SSH_PASS_ENTRY", &self.entry)
            .env("SSH_PASS_WRAPPER_PID", self.pid.to_string())
            .env("SSH_PASS_WRAPPER_START", self.start.as_str());
        match &self.orig {
            OrigAskpass::Set(value) => command.env(ORIG_ASKPASS_VAR, value),
            OrigAskpass::Remove => command.env_remove(ORIG_ASKPASS_VAR),
            OrigAskpass::Keep => command,
        };
    }
}

/// Program and arguments to exec for `target` (FR-56, FR-57). `ssh` is the executable that
/// passed the version check.
fn program_and_args(target: Target, ssh: PathBuf) -> (OsString, Vec<OsString>) {
    match target {
        Target::Ssh { args } => {
            let mut full: Vec<OsString> = vec!["-o".into(), "NumberOfPasswordPrompts=1".into()];
            full.extend(args);
            (ssh.into_os_string(), full)
        }
        Target::Command { program, args } => (program, args),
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

/// Pre-flight of plain wrapper mode and generic mode (BR-14 steps 2 and 5); returns the `ssh`
/// to exec and the target environment.
fn prepare(entry: &EntryName, backend: &dyn Backend) -> Result<(PathBuf, AskpassEnv), Failure> {
    let path_var = std::env::var_os("PATH");
    let ssh = preflight::run(entry, backend, path_var.as_deref())?;
    Ok((ssh, AskpassEnv::of_this_process(entry)?))
}

/// The words of the command as the `exec:` debug line shows them: a word that is empty or holds
/// a space, TAB, `"`, `'` or `\` is enclosed in `"`, with `"` and `\` preceded by `\` (BR-36
/// item 9), in display form (BR-21 h).
fn command_words(program: &OsStr, args: &[OsString]) -> String {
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

/// Replaces this process with `program`. Returns only when that fails.
fn replace_process(program: &OsStr, args: &[OsString], env: &AskpassEnv) -> Failure {
    let mut command = Command::new(program);
    command.args(args);
    env.apply(&mut command);
    exec_failure(program, &command.exec())
}

/// Plain wrapper mode and generic mode: replaces this process with the target. Returns only
/// when that fails.
pub fn exec(entry: &EntryName, target: Target, backend: &dyn Backend) -> Failure {
    match prepare(entry, backend) {
        Ok((ssh, env)) => {
            let (program, args) = program_and_args(target, ssh);
            replace_process(&program, &args, &env)
        }
        Err(failure) => failure,
    }
}

/// Mapping mode: the config file and `ssh -G` pick the entry, then this process is replaced by
/// `ssh`. Returns only when that fails.
pub fn exec_mapping(ssh_args: Vec<OsString>, backend: &dyn Backend, log: &DebugLog) -> Failure {
    let plan = match Plan::mapping(&ssh_args, backend, log) {
        Ok(plan) => plan,
        Err(failure) => return failure,
    };
    let env = match AskpassEnv::of_this_process(&plan.entry) {
        Ok(env) => env,
        Err(failure) => return failure,
    };
    let (program, args) = program_and_args(Target::Ssh { args: ssh_args }, plan.ssh);
    log.line(&format!("exec: {}", command_words(&program, &args)));
    replace_process(&program, &args, &env)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    fn env_of(command: &Command) -> Vec<(String, Option<String>)> {
        let text = |s: &OsStr| s.to_string_lossy().into_owned();
        let mut vars: Vec<_> = command
            .get_envs()
            .map(|(k, v)| (text(k), v.map(text)))
            .collect();
        vars.sort();
        vars
    }

    fn sample_env(orig: OrigAskpass) -> AskpassEnv {
        AskpassEnv {
            askpass: "/opt/bin/ssh-pass".into(),
            entry: "router".into(),
            pid: 4242,
            start: procinfo::StartTime::new("12345".into()),
            orig,
        }
    }

    #[test]
    fn plain_mode_execs_the_checked_ssh_with_prompt_limit_first() {
        let (program, args) = program_and_args(
            Target::Ssh {
                args: os(&["-p", "22", "admin@h"]),
            },
            "/opt/bin/ssh".into(),
        );

        assert_eq!(program, "/opt/bin/ssh");
        assert_eq!(
            args,
            os(&["-o", "NumberOfPasswordPrompts=1", "-p", "22", "admin@h"])
        );
    }

    #[test]
    fn generic_mode_adds_no_argument_and_ignores_the_checked_ssh() {
        let target = Target::Command {
            program: "scp".into(),
            args: os(&["a", "", "b c"]),
        };

        let (program, args) = program_and_args(target, "/opt/bin/ssh".into());

        assert_eq!(program, "scp");
        assert_eq!(args, os(&["a", "", "b c"]));
    }

    #[test]
    fn missing_program_is_127_and_names_it() {
        let failure = exec_failure(OsStr::new("nosuch"), &io::ErrorKind::NotFound.into());

        assert_eq!(failure.code, 127);
        assert_eq!(failure.message, "nosuch: not found");
    }

    #[test]
    fn non_executable_program_is_126() {
        let failure = exec_failure(OsStr::new("x"), &io::ErrorKind::PermissionDenied.into());

        assert_eq!(failure.code, 126);
        assert!(failure.message.starts_with("x: "));
    }

    #[test]
    fn other_exec_errors_are_status_1() {
        let failure = exec_failure(OsStr::new("x"), &io::ErrorKind::OutOfMemory.into());

        assert_eq!(failure.code, 1);
    }

    #[test]
    fn foreign_askpass_is_kept_as_original() {
        let orig = OrigAskpass::from_inherited(Some("/usr/local/bin/my-askpass".into()), |_| false);

        assert_eq!(orig, OrigAskpass::Set("/usr/local/bin/my-askpass".into()));
    }

    #[test]
    fn unset_or_empty_askpass_removes_the_original() {
        for inherited in [None, Some(OsString::new())] {
            let orig = OrigAskpass::from_inherited(inherited, |_| panic!("no lookup for no value"));

            assert_eq!(orig, OrigAskpass::Remove);
        }
    }

    #[test]
    fn askpass_that_is_ssh_pass_keeps_the_stored_original() {
        let orig = OrigAskpass::from_inherited(Some("/link/to/ssh-pass".into()), |v| {
            v == "/link/to/ssh-pass"
        });

        assert_eq!(orig, OrigAskpass::Keep);
    }

    #[test]
    fn apply_sets_the_contract_variables_and_the_original() {
        let mut command = Command::new("ssh");

        sample_env(OrigAskpass::Set("/my/askpass".into())).apply(&mut command);

        let some = |k: &str, v: &str| (k.to_owned(), Some(v.to_owned()));
        assert_eq!(
            env_of(&command),
            [
                some("SSH_ASKPASS", "/opt/bin/ssh-pass"),
                some("SSH_ASKPASS_REQUIRE", "force"),
                some("SSH_PASS_ENTRY", "router"),
                some("SSH_PASS_ORIG_ASKPASS", "/my/askpass"),
                some("SSH_PASS_WRAPPER_PID", "4242"),
                some("SSH_PASS_WRAPPER_START", "12345"),
            ]
        );
    }

    #[test]
    fn apply_removes_a_stale_original() {
        let mut command = Command::new("ssh");

        sample_env(OrigAskpass::Remove).apply(&mut command);

        assert!(env_of(&command).contains(&("SSH_PASS_ORIG_ASKPASS".to_owned(), None)));
    }

    #[test]
    fn apply_leaves_the_original_alone_for_a_nested_wrapper() {
        let mut command = Command::new("ssh");

        sample_env(OrigAskpass::Keep).apply(&mut command);

        assert!(
            env_of(&command)
                .iter()
                .all(|(k, _)| k != "SSH_PASS_ORIG_ASKPASS")
        );
    }
}
