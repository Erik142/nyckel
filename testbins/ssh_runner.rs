//! Test program that stands in for any program run in generic mode: it starts `ssh` (found
//! through `PATH`, normally fake-ssh) once per argument group, one after another, and waits for
//! each. Test-only; it must not use `src/`.
//!
//! `ssh-runner [--wait <file>] [--chdir <dir>] [--unset <VAR>] [--set <VAR>=<value>]
//! [--exe <path>] <args> [--next <args>]...`
//!
//! - `--wait <file>`: before the first start, create the marker `<file>.waiting`, then wait
//!   until `<file>` exists (at most 25 s).
//! - `--chdir <dir>`: working directory of the started processes.
//! - `--unset <VAR>` / `--set <VAR>=<value>`: change their environment (both may repeat).
//! - `--exe <path>`: start this executable instead of `ssh`.
//! - Options come first; everything after them is the first argument group; `--next` starts the
//!   next group. An empty group starts the program without arguments.
//!
//! Exit status: that of the last process (128 + signal when a signal ended it), 1 on a
//! fixture error, 127 when the program cannot be started.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::thread;
use std::time::{Duration, Instant};

const WAIT_LIMIT: Duration = Duration::from_secs(25);
const POLL: Duration = Duration::from_millis(10);

#[derive(Default)]
struct Plan {
    wait: Option<PathBuf>,
    chdir: Option<PathBuf>,
    unset: Vec<OsString>,
    set: Vec<(String, OsString)>,
    exe: Option<OsString>,
    groups: Vec<Vec<OsString>>,
}

fn next_value(args: &mut impl Iterator<Item = OsString>, option: &str) -> Result<OsString, String> {
    args.next().ok_or(format!("{option} needs a value"))
}

impl Plan {
    /// Applies one of `OPTIONS` with its value.
    fn apply(&mut self, option: &str, value: OsString) -> Result<(), String> {
        match option {
            "--wait" => self.wait = Some(value.into()),
            "--chdir" => self.chdir = Some(value.into()),
            "--unset" => self.unset.push(value),
            "--exe" => self.exe = Some(value),
            _ => self.set.push(split_assignment(&value)?),
        }
        Ok(())
    }
}

const OPTIONS: [&str; 5] = ["--wait", "--chdir", "--unset", "--set", "--exe"];

fn parse(args: Vec<OsString>) -> Result<Plan, String> {
    let mut plan = Plan::default();
    let mut args = args.into_iter().peekable();
    while let Some(option) = args
        .peek()
        .and_then(|a| a.to_str())
        .filter(|a| OPTIONS.contains(a))
        .map(str::to_owned)
    {
        args.next();
        let value = next_value(&mut args, &option)?;
        plan.apply(&option, value)?;
    }
    let mut group = Vec::new();
    for arg in args {
        if arg == "--next" {
            plan.groups.push(std::mem::take(&mut group));
        } else {
            group.push(arg);
        }
    }
    plan.groups.push(group);
    Ok(plan)
}

fn split_assignment(value: &OsString) -> Result<(String, OsString), String> {
    let text = value.to_string_lossy();
    let (name, rest) = text
        .split_once('=')
        .ok_or("--set needs VAR=value".to_owned())?;
    Ok((name.to_owned(), rest.into()))
}

fn wait_for(file: &Path) -> Result<(), String> {
    // Tells a test that the runner is here: a wrapper has already turned into it.
    let mut marker = file.as_os_str().to_owned();
    marker.push(".waiting");
    fs::write(&marker, "").map_err(|e| format!("cannot write the marker of {file:?}: {e}"))?;
    let deadline = Instant::now() + WAIT_LIMIT;
    while !file.exists() {
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {}", file.display()));
        }
        thread::sleep(POLL);
    }
    Ok(())
}

fn command(plan: &Plan, group: &[OsString]) -> Command {
    let mut command = Command::new(plan.exe.as_deref().unwrap_or("ssh".as_ref()));
    command.args(group);
    if let Some(dir) = &plan.chdir {
        command.current_dir(dir);
    }
    for name in &plan.unset {
        command.env_remove(name);
    }
    for (name, value) in &plan.set {
        command.env(name, value);
    }
    command
}

fn run() -> Result<u8, String> {
    let plan = parse(env::args_os().skip(1).collect())?;
    if let Some(file) = &plan.wait {
        wait_for(file)?;
    }
    let mut code = 0;
    for group in &plan.groups {
        let status = match command(&plan, group).status() {
            Ok(status) => status,
            Err(e) => {
                eprintln!("ssh-runner: cannot start ssh: {e}");
                return Ok(127);
            }
        };
        code = status
            .code()
            .or(status.signal().map(|s| 128 + s))
            .unwrap_or(1) as u8;
    }
    Ok(code)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("ssh-runner: {message}");
            ExitCode::from(1)
        }
    }
}
