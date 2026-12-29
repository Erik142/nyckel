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
mod shell_init;
#[cfg(test)]
mod test_support;
mod tty;
mod wrapper;

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

use cli::Mode;
use error::Failure;

/// The version that CI computed for this build, else the one in Cargo.toml.
const VERSION: &str = match option_env!("SSH_PASS_BUILD_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

fn print_stdout(text: &str) -> Result<(), Failure> {
    std::io::stdout()
        .write_all(text.as_bytes())
        .map_err(|e| Failure::general(format!("cannot write to stdout: {e}")))
}

fn run(mode: Mode) -> Result<(), Failure> {
    match mode {
        Mode::Help => print_stdout(cli::USAGE),
        Mode::Version => print_stdout(&format!("ssh-pass {VERSION}\n")),
        Mode::Eval { shell, git } => print_stdout(&shell.code(git)),
        Mode::Wrapper {
            options,
            entry,
            target,
        } => {
            let backend = backend::open();
            if options.dry_run {
                return report::dry_run_wrapper(options, &entry, target, backend.as_ref());
            }
            Err(wrapper::exec(options, &entry, target, backend.as_ref()))
        }
        Mode::Mapping { options, ssh_args } => {
            let backend = backend::open();
            if options.dry_run {
                return report::dry_run_mapping(options, ssh_args, backend.as_ref());
            }
            Err(wrapper::exec_mapping(options, ssh_args, backend.as_ref()))
        }
        Mode::Explain { verbose, ssh_args } => {
            explain::run(verbose, &ssh_args, backend::open().as_ref())
        }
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
