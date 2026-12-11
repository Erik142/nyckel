//! `chain N <program> [args...]`: starts itself N times nested, then replaces the innermost
//! process with `<program>`. The program therefore has N - 1 chain processes as its nearest
//! ancestors (parent first), then whatever started the outermost chain: N parent steps in all. Used for the
//! ancestor-chain rule BR-04 c. Each level waits for the next one and exits with its status
//! (128 + signal number when it was killed).

use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::Command;

fn usage() -> ! {
    eprintln!("usage: chain <depth> <program> [args...]");
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(depth), Some(program)) = (
        args.first().and_then(|d| d.parse::<u32>().ok()),
        args.get(1),
    ) else {
        usage()
    };
    let program_args = &args[2..];
    if depth == 0 {
        let error = Command::new(program).args(program_args).exec();
        eprintln!("chain: cannot run {program}: {error}");
        std::process::exit(127);
    }
    let own_exe = std::env::current_exe().unwrap_or_else(|e| {
        eprintln!("chain: current_exe: {e}");
        std::process::exit(1);
    });
    let status = Command::new(own_exe)
        .arg((depth - 1).to_string())
        .arg(program)
        .args(program_args)
        .status();
    match status {
        Ok(s) => std::process::exit(s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0))),
        Err(e) => {
            eprintln!("chain: cannot start next level: {e}");
            std::process::exit(1);
        }
    }
}
