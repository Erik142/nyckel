//! Mode dispatch (FR-01 to FR-05, FR-120 to FR-124, BR-12, BR-26, BR-38). Pure: arguments and
//! `NYCKEL_ENTRY` in, `Mode` out.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

use crate::backend::{EntryName, onepassword};
use crate::error::{Failure, code};
use crate::fill::{self, PaneId};
use crate::shell_init::Shell;

pub const USAGE: &str = "\
Usage:
  nyckel [-v] [--dry-run] <ssh arguments...>    mapping mode: the config file picks the entry
  nyckel [-v] [--dry-run] --ssh [<ssh arguments...>]
                                                mapping mode; every word after --ssh goes to ssh
  nyckel [-v] explain <ssh arguments...>        show which entry and rule ssh would use
  nyckel [-v] [--dry-run] --pass <entry> <ssh arguments...>
                                                run ssh with the password of <entry>
  nyckel [-v] [--dry-run] --pass <entry> -- <command> [args...]
                                                run <command> (scp, sftp, git, ...)
  nyckel add <entry>                            store a new entry
  nyckel set <entry>                            store or replace an entry
  nyckel rm <entry>                             delete an entry
  nyckel ls                                     list entries
  nyckel migrate [--delete-old]                 copy the entries stored by ssh-pass
  nyckel fill --pane <pane_id> [--no-enter]     type a password into a tmux pane
  nyckel --eval <fish|bash|zsh> [--no-git]      print shell setup code
  nyckel --help | --version

  -v         write debug lines (nyckel: debug: ...) to stderr
  --dry-run  run the checks and report; do not start the program
";

/// Words that never select askpass mode (BR-12).
const RESERVED_WORDS: [&str; 7] = ["ls", "-h", "--help", "-V", "--version", "--ssh", "--eval"];

/// Words that no nyckel option may precede (BR-26 a) and that are never destinations.
const STANDALONE_WORDS: [&str; 10] = [
    "-h",
    "--help",
    "-V",
    "--version",
    "add",
    "set",
    "rm",
    "ls",
    "migrate",
    "fill",
];

/// A nyckel option in the leading position (BR-26).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flag {
    Verbose,
    DryRun,
}

impl Flag {
    fn parse(arg: &OsStr) -> Option<Self> {
        match arg.to_str()? {
            "-v" => Some(Self::Verbose),
            "--dry-run" => Some(Self::DryRun),
            _ => None,
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::Verbose => "-v",
            Self::DryRun => "--dry-run",
        }
    }
}

/// The nyckel options of an invocation (FR-120).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Options {
    pub verbose: bool,
    pub dry_run: bool,
}

/// A management command with its validated arguments (FR-37, E-02).
#[derive(Debug, PartialEq, Eq)]
pub enum MgmtCommand {
    Add(EntryName),
    Set(EntryName),
    Rm(EntryName),
    Ls,
}

/// What the wrapper replaces itself with.
#[derive(Debug, PartialEq, Eq)]
pub enum Target {
    /// Plain wrapper mode: `ssh -o NumberOfPasswordPrompts=1 <args>`.
    Ssh { args: Vec<OsString> },
    /// Generic mode: the command after `--`.
    Command {
        program: OsString,
        args: Vec<OsString>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Mode {
    Askpass {
        /// Raw value of `NYCKEL_ENTRY`; validated by askpass mode (E-18).
        entry: OsString,
        prompt: OsString,
    },
    /// `--pass <entry>`: plain wrapper mode or generic mode.
    Wrapper {
        options: Options,
        entry: EntryName,
        target: Target,
    },
    /// The entry comes from the config file and `ssh -G` (FR-121).
    Mapping {
        options: Options,
        ssh_args: Vec<OsString>,
    },
    /// `explain` accepts `-v` only (BR-26 d).
    Explain {
        verbose: bool,
        ssh_args: Vec<OsString>,
    },
    Management(MgmtCommand),
    /// `migrate [--delete-old]`: copy the entries of the old service (FR-259).
    Migrate {
        delete_old: bool,
    },
    /// `fill --pane <pane_id> [--no-enter]`: type a chosen secret into a tmux pane (FR-270).
    Fill(fill::Request),
    /// `--eval <shell> [--no-git]`: print the shell setup code (FR-247).
    Eval {
        shell: Shell,
        git: bool,
    },
    Help,
    Version,
}

fn usage_error(message: &str) -> Failure {
    Failure::new(code::USAGE, format!("{message}\n{USAGE}"))
}

fn is_reserved(word: &OsStr) -> bool {
    word.to_str().is_some_and(|w| RESERVED_WORDS.contains(&w))
}

/// FR-01: a non-empty `NYCKEL_ENTRY` plus exactly one non-reserved argument means askpass.
fn askpass_mode(args: &[OsString], askpass_entry: Option<&OsStr>) -> Option<Mode> {
    match (askpass_entry.filter(|e| !e.is_empty()), args) {
        (Some(entry), [prompt]) if !is_reserved(prompt) => Some(Mode::Askpass {
            entry: entry.to_owned(),
            prompt: prompt.clone(),
        }),
        _ => None,
    }
}

/// Splits the leading nyckel options (each at most once) from the rest (BR-26). Also returns
/// the first option, which names the culprit in "cannot be used with" (BR-38).
fn split_options(args: &[OsString]) -> Result<(Options, Option<Flag>, &[OsString]), Failure> {
    let mut options = Options::default();
    let mut first = None;
    let mut rest = args;
    while let Some((flag, tail)) = rest
        .split_first()
        .and_then(|(arg, tail)| Some((Flag::parse(arg)?, tail)))
    {
        let seen = match flag {
            Flag::Verbose => &mut options.verbose,
            Flag::DryRun => &mut options.dry_run,
        };
        if std::mem::replace(seen, true) {
            return Err(usage_error(&format!("option {} given twice", flag.text())));
        }
        first.get_or_insert(flag);
        rest = tail;
    }
    Ok((options, first, rest))
}

fn wrapper_mode(options: Options, entry: &OsStr, rest: &[OsString]) -> Result<Mode, Failure> {
    let entry = EntryName::parse(entry).map_err(|e| usage_error(&e.to_string()))?;
    let target = match rest {
        [] => return Err(usage_error("no ssh arguments after the entry name")),
        [first, ..] if first == "--eval" => {
            return Err(usage_error("--pass cannot be used with --eval"));
        }
        [separator, command @ ..] if separator == "--" => match command {
            [] => return Err(usage_error("no command after --")),
            [program, args @ ..] => Target::Command {
                program: program.clone(),
                args: args.to_vec(),
            },
        },
        args => Target::Ssh {
            args: args.to_vec(),
        },
    };
    Ok(Mode::Wrapper {
        options,
        entry,
        target,
    })
}

fn explain_mode(options: Options, ssh_args: &[OsString]) -> Result<Mode, Failure> {
    if options.dry_run {
        return Err(usage_error("--dry-run cannot be used with explain"));
    }
    if ssh_args.is_empty() {
        return Err(usage_error("explain needs ssh arguments"));
    }
    Ok(Mode::Explain {
        verbose: options.verbose,
        ssh_args: ssh_args.to_vec(),
    })
}

fn is_eval(word: &OsStr) -> bool {
    word == "--eval" || word.as_bytes().starts_with(b"--eval=")
}

/// `--eval` in the leading position (BR-26 g, E-82). `flag` is the first nyckel option.
fn eval_mode(flag: Option<Flag>, head: &OsStr, tail: &[OsString]) -> Result<Mode, Failure> {
    const NEEDS_SHELL: &str = "--eval needs a shell: fish, bash or zsh";
    if let Some(flag) = flag {
        let reason = format!("{} cannot be used with --eval", flag.text());
        return Err(usage_error(&reason));
    }
    let shell = tail.first().and_then(|word| Shell::parse(word));
    let Some(shell) = shell.filter(|_| head == "--eval") else {
        return Err(usage_error(NEEDS_SHELL));
    };
    let git = match &tail[1..] {
        [] => true,
        [word] if word == "--no-git" => false,
        _ => return Err(usage_error("--eval takes a shell and at most --no-git")),
    };
    Ok(Mode::Eval { shell, git })
}

/// Reason for a reference given to `add`, `set` or `rm` (FR-237, BR-38).
const READ_ONLY_REASON: &str = "1Password entries are read-only; manage them in 1Password";

/// `add`, `set` and `rm` write the native store, so they take native names only (BR-42). A
/// reference, valid or not, is refused with its own reason (FR-236, E-80).
fn entry_argument(raw: &OsStr) -> Result<EntryName, Failure> {
    if onepassword::is_reference(raw) {
        return Err(usage_error(READ_ONLY_REASON));
    }
    EntryName::parse_native(raw).map_err(|e| usage_error(&e.to_string()))
}

/// `add`, `set` and `rm` take exactly one entry name, `ls` none (FR-37, FR-113). The message
/// names the command, never the surplus arguments (E-30).
fn management_mode(verb: &str, args: &[OsString]) -> Result<Mode, Failure> {
    let command = match (verb, args) {
        ("ls", []) => MgmtCommand::Ls,
        ("add", [entry]) => MgmtCommand::Add(entry_argument(entry)?),
        ("set", [entry]) => MgmtCommand::Set(entry_argument(entry)?),
        ("rm", [entry]) => MgmtCommand::Rm(entry_argument(entry)?),
        ("ls", _) => return Err(usage_error("ls takes no arguments")),
        _ => return Err(usage_error(&format!("{verb} takes exactly one entry name"))),
    };
    Ok(Mode::Management(command))
}

fn migrate_mode(args: &[OsString]) -> Result<Mode, Failure> {
    let delete_old = match args {
        [] => false,
        [flag] if flag == "--delete-old" => true,
        _ => return Err(usage_error("migrate takes at most --delete-old")),
    };
    Ok(Mode::Migrate { delete_old })
}

/// `--pane <pane_id>` once and `--no-enter` at most once, in any order (BR-57, E-93).
fn fill_mode(args: &[OsString]) -> Result<Mode, Failure> {
    let (mut pane, mut no_enter) = (None, false);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let given_before = match arg.to_str() {
            Some("--pane") => {
                let id = args.next().and_then(|raw| PaneId::parse(raw));
                let needs_id = || usage_error("--pane needs a tmux pane ID such as %3");
                pane.replace(id.ok_or_else(needs_id)?).is_some()
            }
            Some("--no-enter") => std::mem::replace(&mut no_enter, true),
            _ => {
                let reason = "fill takes only --pane <pane_id> and --no-enter";
                return Err(usage_error(reason));
            }
        };
        if given_before {
            let option = arg.to_string_lossy();
            return Err(usage_error(&format!("option {option} given twice")));
        }
    }
    let pane = pane.ok_or_else(|| usage_error("fill needs --pane <pane_id>"))?;
    Ok(Mode::Fill(fill::Request {
        pane,
        enter: !no_enter,
    }))
}

/// The forms without nyckel options (BR-26 a): help, version, management, migration and fill.
fn standalone_mode(verb: &str, rest: &[OsString]) -> Result<Mode, Failure> {
    match (verb, rest) {
        ("--help" | "-h", []) => Ok(Mode::Help),
        ("--version" | "-V", []) => Ok(Mode::Version),
        ("--help" | "-h" | "--version" | "-V", _) => Err(usage_error("unrecognised arguments")),
        ("migrate", _) => migrate_mode(rest),
        ("fill", _) => fill_mode(rest),
        _ => management_mode(verb, rest),
    }
}

/// Chooses the mode. `askpass_entry` is the value of `NYCKEL_ENTRY`, if set.
/// Diagnostics never echo the arguments, which may be surplus input (E-30).
pub fn parse(args: &[OsString], askpass_entry: Option<&OsStr>) -> Result<Mode, Failure> {
    if let Some(mode) = askpass_mode(args, askpass_entry) {
        return Ok(mode);
    }
    let (options, first_option, rest) = split_options(args)?;
    let Some((head, tail)) = rest.split_first() else {
        return Err(usage_error(match first_option {
            Some(_) => "no destination after the options",
            None => "no arguments",
        }));
    };
    if is_eval(head) {
        return eval_mode(first_option, head, tail);
    }
    let word = head.to_str();
    let standalone = word.filter(|w| STANDALONE_WORDS.contains(w));
    if let (Some(flag), Some(word)) = (first_option, standalone) {
        return Err(usage_error(&format!(
            "{} cannot be used with {word}",
            flag.text()
        )));
    }
    if let Some(entry) = head.as_bytes().strip_prefix(b"--pass=") {
        return wrapper_mode(options, OsStr::from_bytes(entry), tail);
    }
    match (word, standalone, tail) {
        (Some("--pass"), _, [entry, rest @ ..]) => wrapper_mode(options, entry, rest),
        (Some("--pass"), _, []) => Err(usage_error("--pass needs an entry name")),
        (Some("explain"), _, _) => explain_mode(options, tail),
        (Some("--ssh"), _, _) => Ok(Mode::Mapping {
            options,
            ssh_args: tail.to_vec(),
        }),
        (Some("--"), _, _) => Err(usage_error("generic mode needs --pass <entry>")),
        (_, Some(verb), _) => standalone_mode(verb, tail),
        _ => Ok(Mode::Mapping {
            options,
            ssh_args: rest.to_vec(),
        }),
    }
}

#[cfg(test)]
mod tests;
