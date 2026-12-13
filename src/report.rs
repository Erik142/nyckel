//! The report of `explain` and `--dry-run` (BR-36): `<key>: <value>` lines on stdout. It is a
//! prediction made when the command runs; nothing here reads a secret or starts the target.

use std::ffi::{CString, OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::backend::{Backend, EntryName, onepassword};
use crate::cli::{Options, Target};
use crate::debug::DebugLog;
use crate::display::display_one_line;
use crate::error::{Failure, code};
use crate::preflight::{Plan, Purpose, Trace};
use crate::wrapper::{command_words, program_and_args};

/// BR-36 item 8 from the outcome of the existence check; `None` for a failure that does not
/// come from that check.
fn entry_status(outcome: &Result<Plan, Failure>) -> Option<&'static str> {
    match outcome {
        Ok(_) => Some("exists"),
        Err(failure) => match failure.code {
            code::ENTRY_NOT_FOUND => Some("not found"),
            code::BACKEND_LOCKED => Some("locked"),
            code::BACKEND_UNAVAILABLE => Some("unavailable"),
            _ => None,
        },
    }
}

/// BR-36 item 8 for a 1Password entry (changed in 3.0): the item is never read, so a passed
/// check says "not checked" and the only failure is a missing `op` (BR-45 d, e).
fn op_status(outcome: &Result<Plan, Failure>) -> Option<&'static str> {
    match outcome {
        Ok(_) => Some("not checked (1Password)"),
        Err(failure) if failure.code == code::BACKEND_UNAVAILABLE => Some("unavailable"),
        Err(_) => None,
    }
}

/// BR-36 items 1 to 8: what the pre-flight determined, then the backend and entry status once
/// the existence or availability check ran. Nothing when the run ended before any value was
/// determined.
fn render(trace: &Trace, backend: &dyn Backend, outcome: &Result<Plan, Failure>) -> String {
    let mut lines = trace.lines.clone();
    let (label, status) = if trace.one_password {
        (onepassword::LABEL, op_status(outcome))
    } else {
        (backend.label(), entry_status(outcome))
    };
    if let Some(status) = status.filter(|_| trace.entry_checked) {
        lines.push(format!("backend: {label}"));
        lines.push(format!("entry status: {status}"));
    }
    lines.iter().map(|line| format!("{line}\n")).collect()
}

/// Writes the report and returns the pre-flight outcome (FR-152).
pub fn explain(
    trace: &Trace,
    backend: &dyn Backend,
    outcome: Result<Plan, Failure>,
) -> Result<(), Failure> {
    crate::print_stdout(&render(trace, backend, &outcome))?;
    outcome.map(drop)
}

/// `execvp` would run this candidate: `access(2)` grants execute (as for the effective user,
/// not the mode bits) and it is not a directory.
fn runs(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated string that outlives the call.
    let granted = unsafe { libc::access(c_path.as_ptr(), libc::X_OK) } == 0;
    granted && !path.is_dir()
}

/// FR-170: the program `execvp` would pick from `path_var`, without running it. 127 when no
/// candidate exists, 126 when some exists (a file, a directory) but none can be run.
fn look_up(program: &OsStr, path_var: Option<&OsStr>) -> Result<(), Failure> {
    let name = display_one_line(program);
    let candidates: Vec<PathBuf> = if program.as_encoded_bytes().contains(&b'/') {
        vec![PathBuf::from(program)]
    } else {
        let dirs = path_var.map(std::env::split_paths).into_iter().flatten();
        dirs.map(|dir| dir.join(program)).collect()
    };
    if candidates.iter().any(|path| runs(path)) {
        return Ok(());
    }
    if candidates
        .iter()
        .any(|path| std::fs::metadata(path).is_ok())
    {
        let denied = std::io::Error::from_raw_os_error(libc::EACCES);
        return Err(Failure::new(
            code::NOT_EXECUTABLE,
            format!("{name}: {denied}"),
        ));
    }
    Err(Failure::new(code::NOT_FOUND, format!("{name}: not found")))
}

/// BR-36 item 9: the words the wrapper would execute. `plan.ssh` is the executable that passed
/// the version check.
fn command_line(plan: &Plan, target: Target) -> String {
    let (program, args) = program_and_args(target, plan);
    command_words(&program, &args)
}

/// Writes the report with its `command:` line when every step passed (and, for a generic
/// command, the lookup of FR-170), and returns the outcome of the pre-flight (FR-157).
fn dry_run(
    trace: &Trace,
    backend: &dyn Backend,
    outcome: Result<Plan, Failure>,
    target: Target,
) -> Result<(), Failure> {
    let mut text = render(trace, backend, &outcome);
    let outcome = outcome.and_then(|plan| {
        if let Target::Command { program, .. } = &target {
            look_up(program, std::env::var_os("PATH").as_deref())?;
        }
        text.push_str(&format!("command: {}\n", command_line(&plan, target)));
        Ok(())
    });
    crate::print_stdout(&text)?;
    outcome
}

/// `--dry-run` with `--pass`: plain wrapper mode or generic mode, by the target.
pub fn dry_run_wrapper(
    options: Options,
    entry: &EntryName,
    target: Target,
    backend: &dyn Backend,
) -> Result<(), Failure> {
    let log = DebugLog::new(options.verbose);
    let (outcome, trace) = Plan::for_target(&target, entry, backend, &log);
    dry_run(&trace, backend, outcome, target)
}

/// `--dry-run` in mapping mode.
pub fn dry_run_mapping(
    options: Options,
    ssh_args: Vec<OsString>,
    backend: &dyn Backend,
) -> Result<(), Failure> {
    let log = DebugLog::new(options.verbose);
    let (outcome, trace) = Plan::mapping_traced(&ssh_args, Purpose::Run, backend, &log);
    dry_run(&trace, backend, outcome, Target::Ssh { args: ssh_args })
}

#[cfg(test)]
mod tests;
