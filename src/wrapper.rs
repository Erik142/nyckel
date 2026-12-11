//! Wrapper mode: sets the askpass environment and replaces the process with the target
//! (FR-09 to FR-14, FR-56, FR-57). Minimal: no pre-flight and no original-askpass handling yet.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use crate::backend::EntryName;
use crate::cli::Target;
use crate::error::{Failure, code};

/// Program and arguments to exec for `target` (FR-56, FR-57).
fn program_and_args(target: Target) -> (OsString, Vec<OsString>) {
    match target {
        Target::Ssh { args } => {
            let mut full: Vec<OsString> = vec!["-o".into(), "NumberOfPasswordPrompts=1".into()];
            full.extend(args);
            ("ssh".into(), full)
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

fn own_canonical_path() -> io::Result<PathBuf> {
    std::env::current_exe()?.canonicalize()
}

/// Replaces this process with the target. Returns only when that fails.
pub fn exec(entry: &EntryName, target: Target) -> Failure {
    let askpass = match own_canonical_path() {
        Ok(path) => path,
        Err(e) => {
            return Failure::new(
                code::FAILURE,
                format!("cannot resolve own executable path: {e}"),
            );
        }
    };
    let (program, args) = program_and_args(target);
    let error = Command::new(&program)
        .args(&args)
        .env("SSH_ASKPASS", askpass)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("SSH_PASS_ENTRY", entry.as_str())
        .env("SSH_PASS_WRAPPER_PID", std::process::id().to_string())
        .exec();
    exec_failure(&program, &error)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn plain_mode_prepends_prompt_limit_and_keeps_order() {
        let (program, args) = program_and_args(Target::Ssh {
            args: os(&["-p", "22", "admin@h"]),
        });

        assert_eq!(program, "ssh");
        assert_eq!(
            args,
            os(&["-o", "NumberOfPasswordPrompts=1", "-p", "22", "admin@h"])
        );
    }

    #[test]
    fn generic_mode_adds_no_argument() {
        let target = Target::Command {
            program: "scp".into(),
            args: os(&["a", "", "b c"]),
        };

        let (program, args) = program_and_args(target);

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
}
