//! ssh-pass: supplies SSH passwords from the OS secret store through `SSH_ASKPASS`.

mod abort;
mod askpass;
mod backend;
mod binding;
mod classify;
mod cli;
mod delegate;
mod error;
mod mgmt;
mod preflight;
mod process_guard;
mod procinfo;
mod records;
mod secret;
mod selfpath;
mod tty;
mod wrapper;

use std::ffi::OsString;
use std::io::Write;
use std::process::ExitCode;

use cli::Mode;
use error::{Failure, code};

fn print_stdout(text: &str) -> Result<(), Failure> {
    std::io::stdout()
        .write_all(text.as_bytes())
        .map_err(|e| Failure::new(code::FAILURE, format!("cannot write to stdout: {e}")))
}

fn run(mode: Mode) -> Result<(), Failure> {
    match mode {
        Mode::Help => print_stdout(cli::USAGE),
        Mode::Version => print_stdout(concat!("ssh-pass ", env!("CARGO_PKG_VERSION"), "\n")),
        Mode::Wrapper { entry, target } => Err(wrapper::exec(&entry, target)),
        Mode::Askpass { entry, prompt } => askpass::run(&entry, &prompt),
        Mode::Management { command, args } => Err(mgmt::run(command, &args)),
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
