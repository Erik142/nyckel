//! nyckel: supplies SSH passwords from the OS secret store through `SSH_ASKPASS`.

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
mod fill;
mod mgmt;
mod migrate;
mod picker;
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
use migrate::Migration;

/// The version that CI computed for this build, else the one in Cargo.toml.
const VERSION: &str = match option_env!("NYCKEL_BUILD_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

fn print_stdout(text: &str) -> Result<(), Failure> {
    std::io::stdout()
        .write_all(text.as_bytes())
        .map_err(|e| Failure::general(format!("cannot write to stdout: {e}")))
}

fn run(mode: Mode) -> Result<ExitCode, Failure> {
    let done = match mode {
        Mode::Help => print_stdout(cli::USAGE),
        Mode::Version => print_stdout(&format!("nyckel {VERSION}\n")),
        Mode::Eval { shell, git } => print_stdout(&shell.code(git)),
        Mode::Wrapper {
            options,
            entry,
            target,
        } => {
            let backend = backend::open();
            if options.dry_run {
                report::dry_run_wrapper(options, &entry, target, backend.as_ref())
            } else {
                Err(wrapper::exec(options, &entry, target, backend.as_ref()))
            }
        }
        Mode::Mapping { options, ssh_args } => {
            let backend = backend::open();
            if options.dry_run {
                report::dry_run_mapping(options, ssh_args, backend.as_ref())
            } else {
                Err(wrapper::exec_mapping(options, ssh_args, backend.as_ref()))
            }
        }
        Mode::Explain { verbose, ssh_args } => {
            explain::run(verbose, &ssh_args, backend::open().as_ref())
        }
        Mode::Askpass { entry, prompt } => askpass::run(&entry, &prompt, backend::open().as_ref()),
        Mode::Management(command) => mgmt::run(command, backend::open().as_ref()),
        Mode::Fill(request) => fill::run(&request, backend::open().as_ref()),
        Mode::Migrate { delete_old } => {
            let (current, old) = (backend::open(), backend::open_old());
            return Migration::new(current.as_ref(), old.as_ref(), delete_old).run();
        }
    };
    done.map(|()| ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let entry = std::env::var_os("NYCKEL_ENTRY");
    match cli::parse(&args, entry.as_deref()).and_then(run) {
        Ok(status) => status,
        Err(failure) => failure.report(),
    }
}
