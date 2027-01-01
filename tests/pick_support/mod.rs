//! Helpers shared by the `pick_*` test crates (each declares `mod pick_support`): the config of a
//! pick run, an `fzf` stand-in that keeps a record of each start, and a terminal with a size.
//!
//! A run with `unmatched = "pick"` asks on its controlling terminal, so every test starts it on a
//! pseudo-terminal of its own and never on the terminal of the developer.
#![allow(
    dead_code,
    reason = "each pick test crate uses a different subset of the support"
)]

use std::cell::Cell;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::common::pty::{Pty, WAIT, poll_until};
use crate::common::tmux;
use crate::common::{CANARY, ORIG_ASKPASS_EXE, Sandbox, nyckel_exe};

pub mod together;

/// The option, and one rule that the destination `admin@h` does not match.
pub const PICK_CONFIG: &str =
    "unmatched = \"pick\"\n[[host]]\nmatch = \"admin@other\"\nentry = \"other\"\n";
pub const PASSWORD_PROMPT: &str = "admin@h's password: ";
pub const OTHER_SECRET: &str = "secret-of-other";
/// The first line of the picker (FR-315).
pub const TYPE_IT_LINE: &str = "(type the password yourself)";

/// The columns and lines of a terminal.
pub type Size = (u16, u16);
const USUAL_SIZE: Size = (80, 24);

/// The start of a debug line.
pub const DEBUG: &str = "nyckel: debug: ";

/// What the `fzf` stand-in does at one start.
#[derive(Clone, Copy)]
pub enum Pick<'a> {
    /// Chooses the line of this entry, wherever it is in the list.
    Entry(&'a str),
    /// Ends with this status and no output.
    Exit(u8),
}

/// `$dir` is set before this text. The start number `n` has its records in `$dir/<n>`, runs the
/// commands of `PickWorld::while_picking` and does what line `n` of the plan says; a start that is
/// not planned ends with 99.
const FZF_STAND_IN: &str = r#"
n=1
until mkdir "$dir/$n" 2>/dev/null; do n=$((n + 1)); done
for argument in "$@"; do printf '%s\0' "$argument"; done > "$dir/$n/argv"
env > "$dir/$n/env"
cat > "$dir/$n/stdin.tmp"
mv "$dir/$n/stdin.tmp" "$dir/$n/stdin"
if [ -f "$dir/while-picking" ]; then . "$dir/while-picking"; fi
kind=exit value=99
{ read -r kind value; } <<PLAN
$(sed -n "${n}p" "$dir/plan")
PLAN
if [ "$kind" = exit ]; then exit "$value"; fi
awk -F '\t' -v entry="$value" \
    '$1 != "" && ($2 == entry || index($2, entry "  ") == 1) { print; found = 1 }
    END { exit !found }' "$dir/$n/stdin" > "$dir/$n/stdout" || exit
cat "$dir/$n/stdout"
"#;

/// A sandbox with the config `PICK_CONFIG`, the entries `router` (the canary) and `other`, and
/// the `fzf` stand-in. The program of `SSH_ASKPASS` is `orig-askpass`.
pub struct PickWorld {
    pub sandbox: Sandbox,
    /// How many terminals `on_one_terminal` has made.
    sessions: Cell<usize>,
}

impl PickWorld {
    pub fn new(sandbox: Sandbox) -> Self {
        let world = Self {
            sandbox,
            sessions: Cell::new(0),
        };
        let store = world.sandbox.fake_store();
        store.configure().entry("other", OTHER_SECRET).save();
        world.sandbox.write_config(PICK_CONFIG);
        world.sandbox.install("orig-askpass", ORIG_ASKPASS_EXE);
        fs::create_dir(world.fzf_dir()).unwrap();
        let stand_in = format!("dir='{}'\n{FZF_STAND_IN}", world.fzf_dir().display());
        world.sandbox.install_script("fzf", &stand_in);
        world.plan(&[]);
        world
    }

    fn fzf_dir(&self) -> PathBuf {
        self.sandbox.records_dir().join("fzf")
    }

    /// What `fzf` does at its first, second, ... start.
    pub fn plan(&self, picks: &[Pick<'_>]) {
        let line = |pick: &Pick<'_>| match pick {
            Pick::Entry(name) => format!("entry {name}\n"),
            Pick::Exit(status) => format!("exit {status}\n"),
        };
        let text: String = picks.iter().map(line).collect();
        fs::write(self.fzf_dir().join("plan"), text).unwrap();
    }

    /// Shell commands that `fzf` runs while it is open, before the choice.
    pub fn while_picking(&self, commands: &str) {
        fs::write(self.fzf_dir().join("while-picking"), commands).unwrap();
    }

    /// `nyckel` with `args`, another program in `SSH_ASKPASS`, and `prompts` (separated by LF) for
    /// the fake `ssh`.
    pub fn nyckel(&self, args: &[&str], prompts: &str) -> Command {
        let mut cmd = self.sandbox.nyckel(args);
        cmd.env("SSH_ASKPASS", self.sandbox.bin_dir().join("orig-askpass"))
            .env("FAKE_SSH_PROMPTS", prompts);
        cmd
    }

    /// The fake `ssh` in `bin/<program>`, started without the wrapper in the environment of a pick
    /// run. The caller says who the wrapper is.
    pub fn unwrapped_ssh(&self, program: &str, prompts: &str) -> Command {
        let bin = self.sandbox.bin_dir();
        let mut cmd = self.sandbox.command(bin.join(program));
        cmd.arg("admin@h")
            .env("SSH_ASKPASS", nyckel_exe())
            .env("NYCKEL_ORIG_ASKPASS", bin.join("orig-askpass"))
            .env("NYCKEL_ENTRY", "?")
            .env("FAKE_SSH_PROMPTS", prompts);
        cmd
    }

    /// Runs `cmd` on a terminal of 80 by 24. A shell leads the session, so that the end of `ssh`
    /// does not hang up the terminal, and the size is set before `cmd` starts.
    pub fn on_terminal(&self, cmd: &Command) -> Pty {
        self.on_terminal_after(USUAL_SIZE, "", cmd)
    }

    /// `on_terminal` with the stderr of `cmd` in a file, which `stderr` reads.
    pub fn on_terminal_with_stderr(&self, cmd: &Command) -> Pty {
        self.on_terminal_of(USUAL_SIZE, cmd)
    }

    /// `on_terminal_with_stderr` on a terminal of this size.
    pub fn on_terminal_of(&self, size: Size, cmd: &Command) -> Pty {
        let setup = format!("exec 2>'{}'; ", self.stderr_file().display());
        self.on_terminal_after(size, &setup, cmd)
    }

    fn on_terminal_after(&self, (columns, lines): Size, setup: &str, cmd: &Command) -> Pty {
        let mut shell = self.sandbox.command("/bin/sh");
        // The `PATH` of `cmd` can lack `stty`.
        let size = format!("PATH=/usr/bin:/bin stty rows {lines} cols {columns}");
        shell
            .arg("-c")
            .arg(format!(r#"{size}; {setup}"$0" "$@"; exit $?"#))
            .arg(cmd.get_program())
            .args(cmd.get_args())
            .env("TERM", "xterm-256color");
        for (name, value) in cmd.get_envs() {
            match value {
                Some(value) => shell.env(name, value),
                None => shell.env_remove(name),
            };
        }
        Pty::spawn(&mut shell)
    }

    /// Puts the real `fzf` in the place of the stand-in. False: skip the test.
    pub fn use_real_fzf(&self) -> bool {
        tmux::use_real_fzf(&self.sandbox)
    }

    pub fn stderr_file(&self) -> PathBuf {
        self.sandbox.records_dir().join("stderr")
    }

    /// The lines of nyckel in the stderr of `on_terminal_with_stderr`. The shell can add its own.
    pub fn stderr(&self) -> Vec<String> {
        nyckel_lines(&self.stderr_file())
    }

    /// The debug lines of askpass in `stderr`; those of the wrapper come before.
    pub fn askpass_debug_lines(&self) -> Vec<String> {
        let lines = self.stderr().into_iter();
        let debug = lines.filter_map(|line| line.strip_prefix(DEBUG).map(str::to_owned));
        debug
            .skip_while(|line| !line.starts_with("prompt: "))
            .collect()
    }

    /// Makes a record directory that others can read, which nyckel refuses.
    pub fn make_open_record_directory(&self) {
        let dir = self.sandbox.release_record_dir();
        DirBuilder::new().mode(0o755).create(dir).unwrap();
    }

    /// How often `fzf` was started.
    pub fn picker_starts(&self) -> usize {
        let entries = fs::read_dir(self.fzf_dir()).unwrap().flatten();
        entries.filter(|entry| entry.path().is_dir()).count()
    }

    /// The lines that `fzf` got at start number `start`.
    pub fn picker_input(&self, start: usize) -> Vec<String> {
        let text = self.picker_record(start, "stdin");
        text.lines().map(str::to_owned).collect()
    }

    /// `argv`, `env`, `stdin` or, after a choice, `stdout` of `fzf` at start number `start`.
    pub fn picker_record(&self, start: usize, name: &str) -> String {
        let path = self.fzf_dir().join(start.to_string()).join(name);
        fs::read_to_string(path).unwrap()
    }

    /// The names of the release records; other files in the directory do not count.
    pub fn release_records(&self) -> Vec<String> {
        let Ok(entries) = fs::read_dir(self.sandbox.release_record_dir()) else {
            return Vec::new();
        };
        let names = entries
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned());
        // `<pid>-<start time>`
        let is_record = |name: &String| name.starts_with(|c: char| c.is_ascii_digit());
        names.filter(is_record).collect()
    }

    /// No secret was read, and no `ssh` has a release record.
    pub fn assert_no_read(&self) {
        let store = self.sandbox.fake_store();
        for entry in ["router", "other"] {
            assert_eq!(store.count("read", entry), 0, "{entry}");
        }
        let op = self.sandbox.op_invocations();
        assert!(!op.contains(&"read".to_owned()), "{op:?}");
        assert_eq!(self.release_records(), [""; 0]);
    }

    /// The program of `SSH_ASKPASS` was not started.
    pub fn assert_original_askpass_unused(&self) {
        let records = fs::read_dir(self.sandbox.records_dir().join("orig")).unwrap();
        assert_eq!(records.count(), 0, "the original askpass was started");
    }
}

/// The lines of nyckel in the file `stderr`, to which a shell can add its own.
fn nyckel_lines(stderr: &Path) -> Vec<String> {
    let text = fs::read_to_string(stderr).unwrap();
    let of_nyckel = text.lines().filter(|line| line.starts_with("nyckel: "));
    of_nyckel.map(str::to_owned).collect()
}

/// Waits until the terminal has shown `text` `count` times.
pub fn wait_for_count(pty: &Pty, text: &str, count: usize) {
    let shown = || pty.output().matches(text).count() >= count;
    assert!(poll_until(WAIT, shown), "{text:?}: {:?}", pty.output());
}

/// Waits for the end of the run, which has to succeed without a secret on the terminal.
pub fn finish(pty: &mut Pty) {
    let status = pty.wait_exit(WAIT).expect("the run ends");
    let output = pty.output();
    assert_eq!(status.code(), Some(0), "{output:?}");
    for secret in [CANARY, crate::common::OP_CANARY, OTHER_SECRET] {
        assert!(!output.contains(secret), "{output:?}");
    }
}
