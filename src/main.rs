//! ssh-pass: supplies SSH passwords from the OS secret store through `SSH_ASKPASS`.

mod abort;
mod askpass;
mod backend;
mod binding;
mod classify;
mod cli;
mod config;
mod debug;
mod delegate;
mod destination;
mod display;
mod error;
mod explain;
mod mgmt;
mod preflight;
mod process_guard;
mod procinfo;
mod records;
mod report;
mod secret;
mod selfpath;
mod tty;
mod wrapper;

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

use cli::{Mode, Options};
use error::Failure;

fn print_stdout(text: &str) -> Result<(), Failure> {
    std::io::stdout()
        .write_all(text.as_bytes())
        .map_err(|e| Failure::general(format!("cannot write to stdout: {e}")))
}

/// `--dry-run` has no report yet; running the program instead would break the promise of the
/// option, so it stops here.
fn reject_dry_run(options: Options) -> Result<(), Failure> {
    if options.dry_run {
        return Err(Failure::general("--dry-run is not available yet"));
    }
    Ok(())
}

fn run(mode: Mode) -> Result<(), Failure> {
    match mode {
        Mode::Help => print_stdout(cli::USAGE),
        Mode::Version => print_stdout(concat!("ssh-pass ", env!("CARGO_PKG_VERSION"), "\n")),
        Mode::Wrapper {
            options,
            entry,
            target,
        } => {
            reject_dry_run(options)?;
            Err(wrapper::exec(
                options,
                &entry,
                target,
                backend::open().as_ref(),
            ))
        }
        Mode::Mapping { options, ssh_args } => {
            reject_dry_run(options)?;
            Err(wrapper::exec_mapping(
                options,
                ssh_args,
                backend::open().as_ref(),
            ))
        }
        Mode::Explain { .. } => Err(Failure::general("explain is not available yet")),
        Mode::Askpass { entry, prompt } => askpass::run(&entry, &prompt, backend::open().as_ref()),
        Mode::Management(command) => mgmt::run(command, backend::open().as_ref()),
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let entry = std::env::var_os("SSH_PASS_ENTRY");
    match cli::parse(&args, entry.as_deref()).and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => failure.report(),
    }
}
