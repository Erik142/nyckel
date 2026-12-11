//! Mode dispatch (FR-01 to FR-05, BR-12). Pure: arguments and `SSH_PASS_ENTRY` in, `Mode` out.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

use crate::backend::EntryName;
use crate::error::{Failure, code};

pub const USAGE: &str = "\
Usage:
  ssh-pass --pass <entry> <ssh arguments...>     run ssh with the password of <entry>
  ssh-pass --pass <entry> -- <command> [args...]  run <command> (scp, sftp, git, ...)
  ssh-pass add <entry>                            store a new entry
  ssh-pass set <entry>                            store or replace an entry
  ssh-pass rm <entry>                             delete an entry
  ssh-pass ls                                     list entries
  ssh-pass --help | --version
";

/// Words that never select askpass mode (BR-12).
const RESERVED_WORDS: [&str; 5] = ["ls", "-h", "--help", "-V", "--version"];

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
        /// Raw value of `SSH_PASS_ENTRY`; validated by askpass mode (E-18).
        entry: OsString,
        prompt: OsString,
    },
    Wrapper {
        entry: EntryName,
        target: Target,
    },
    Management(MgmtCommand),
    Help,
    Version,
}

fn usage_error(message: &str) -> Failure {
    Failure::new(code::USAGE, format!("{message}\n{USAGE}"))
}

fn is_reserved(word: &OsStr) -> bool {
    word.to_str().is_some_and(|w| RESERVED_WORDS.contains(&w))
}

/// FR-01: a non-empty `SSH_PASS_ENTRY` plus exactly one non-reserved argument means askpass.
fn askpass_mode(args: &[OsString], askpass_entry: Option<&OsStr>) -> Option<Mode> {
    match (askpass_entry.filter(|e| !e.is_empty()), args) {
        (Some(entry), [prompt]) if !is_reserved(prompt) => Some(Mode::Askpass {
            entry: entry.to_owned(),
            prompt: prompt.clone(),
        }),
        _ => None,
    }
}

fn wrapper_mode(entry: &OsStr, rest: &[OsString]) -> Result<Mode, Failure> {
    let entry = EntryName::parse(entry).map_err(|e| usage_error(&e.to_string()))?;
    let target = match rest {
        [] => return Err(usage_error("no ssh arguments after the entry name")),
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
    Ok(Mode::Wrapper { entry, target })
}

fn entry_argument(raw: &OsStr) -> Result<EntryName, Failure> {
    EntryName::parse(raw).map_err(|e| usage_error(&e.to_string()))
}

/// `add`, `set` and `rm` take exactly one entry name, `ls` none (FR-37). The message names the
/// command, never the surplus arguments (E-30).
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

/// Chooses the mode. `askpass_entry` is the value of `SSH_PASS_ENTRY`, if set.
/// Diagnostics never echo the arguments, which may be surplus input (E-30).
pub fn parse(args: &[OsString], askpass_entry: Option<&OsStr>) -> Result<Mode, Failure> {
    if let Some(mode) = askpass_mode(args, askpass_entry) {
        return Ok(mode);
    }
    let Some((first, rest)) = args.split_first() else {
        return Err(usage_error("no arguments"));
    };
    if let Some(entry) = first.as_bytes().strip_prefix(b"--pass=") {
        return wrapper_mode(OsStr::from_bytes(entry), rest);
    }
    match (first.to_str(), rest) {
        (Some("--help" | "-h"), []) => Ok(Mode::Help),
        (Some("--version" | "-V"), []) => Ok(Mode::Version),
        (Some("--pass"), [entry, rest @ ..]) => wrapper_mode(entry, rest),
        (Some("--pass"), []) => Err(usage_error("--pass needs an entry name")),
        (Some(verb @ ("add" | "set" | "rm" | "ls")), _) => management_mode(verb, rest),
        _ => Err(usage_error("unrecognised arguments")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    fn entry(name: &str) -> EntryName {
        EntryName::parse(OsStr::new(name)).unwrap()
    }

    fn parse_with(list: &[&str], askpass_entry: Option<&str>) -> Result<Mode, Failure> {
        parse(&args(list), askpass_entry.map(OsStr::new))
    }

    #[test]
    fn askpass_when_entry_is_set_and_one_prompt_argument() {
        let mode = parse_with(&["admin@h's password: "], Some("router")).unwrap();

        assert_eq!(
            mode,
            Mode::Askpass {
                entry: "router".into(),
                prompt: "admin@h's password: ".into()
            }
        );
    }

    #[test]
    fn reserved_words_never_select_askpass_even_with_entry_set() {
        let cases = [
            ("ls", Mode::Management(MgmtCommand::Ls)),
            ("-h", Mode::Help),
            ("--help", Mode::Help),
            ("-V", Mode::Version),
            ("--version", Mode::Version),
        ];
        for (word, expected) in cases {
            assert_eq!(
                parse_with(&[word], Some("router")).unwrap(),
                expected,
                "{word}"
            );
        }
    }

    #[test]
    fn empty_entry_variable_does_not_select_askpass() {
        let failure = parse_with(&["prompt"], Some("")).unwrap_err();

        assert_eq!(
            failure,
            Failure::new(code::USAGE, format!("unrecognised arguments\n{USAGE}"))
        );
    }

    #[test]
    fn two_arguments_with_entry_set_are_not_askpass() {
        let failure = parse_with(&["ls", "extra"], Some("router")).unwrap_err();

        assert_eq!(failure.message, format!("ls takes no arguments\n{USAGE}"));
    }

    #[test]
    fn help_and_version_without_entry() {
        assert_eq!(parse_with(&["--help"], None).unwrap(), Mode::Help);
        assert_eq!(parse_with(&["-V"], None).unwrap(), Mode::Version);
    }

    #[test]
    fn help_with_extra_argument_is_a_usage_error() {
        let failure = parse_with(&["--help", "x"], None).unwrap_err();

        assert_eq!(
            failure,
            Failure::new(code::USAGE, format!("unrecognised arguments\n{USAGE}"))
        );
    }

    #[test]
    fn plain_wrapper_keeps_ssh_arguments_in_order() {
        let mode = parse_with(&["--pass", "router", "-p", "22", "admin@h"], None).unwrap();

        assert_eq!(
            mode,
            Mode::Wrapper {
                entry: entry("router"),
                target: Target::Ssh {
                    args: args(&["-p", "22", "admin@h"])
                }
            }
        );
    }

    #[test]
    fn equals_form_selects_wrapper_mode() {
        let mode = parse_with(&["--pass=router", "admin@h"], None).unwrap();

        assert_eq!(
            mode,
            Mode::Wrapper {
                entry: entry("router"),
                target: Target::Ssh {
                    args: args(&["admin@h"])
                }
            }
        );
    }

    #[test]
    fn generic_mode_splits_program_and_arguments() {
        let mode = parse_with(&["--pass", "router", "--", "scp", "a", "b"], None).unwrap();

        assert_eq!(
            mode,
            Mode::Wrapper {
                entry: entry("router"),
                target: Target::Command {
                    program: "scp".into(),
                    args: args(&["a", "b"])
                }
            }
        );
    }

    #[test]
    fn management_commands_carry_their_validated_entry() {
        let cases = [
            ("add", MgmtCommand::Add(entry("router"))),
            ("set", MgmtCommand::Set(entry("router"))),
            ("rm", MgmtCommand::Rm(entry("router"))),
        ];
        for (verb, expected) in cases {
            let mode = parse_with(&[verb, "router"], None).unwrap();

            assert_eq!(mode, Mode::Management(expected), "{verb}");
        }
        assert_eq!(
            parse_with(&["ls"], None).unwrap(),
            Mode::Management(MgmtCommand::Ls)
        );
    }

    #[test]
    fn management_commands_reject_wrong_argument_counts_without_echoing_them() {
        let cases: [&[&str]; 7] = [
            &["add"],
            &["set"],
            &["rm"],
            &["add", "a", "hunter2"],
            &["set", "a", "hunter2"],
            &["rm", "a", "hunter2"],
            &["ls", "hunter2"],
        ];
        for case in cases {
            let failure = parse_with(case, None).unwrap_err();

            assert_eq!(failure.code, code::USAGE, "{case:?}");
            assert!(!failure.message.contains("hunter2"), "{case:?}");
        }
    }

    #[test]
    fn management_commands_reject_invalid_entry_names() {
        for case in [["set", ""], ["add", "-x"], ["rm", "a\tb"]] {
            let failure = parse_with(&case, None).unwrap_err();

            assert_eq!(failure.code, code::USAGE, "{case:?}");
            assert!(
                failure.message.starts_with("invalid entry name"),
                "{case:?}"
            );
        }
    }

    #[test]
    fn usage_errors_exit_2_and_do_not_echo_arguments() {
        let cases: [&[&str]; 7] = [
            &[],
            &["foo-secret-arg"],
            &["--pass"],
            &["--pass", "router"],
            &["--pass", "router", "--"],
            &["--pass", "-bad", "x"],
            &["get", "router"],
        ];
        for case in cases {
            let failure = parse_with(case, None).unwrap_err();
            assert_eq!(failure.code, code::USAGE, "{case:?}");
            assert!(!failure.message.contains("foo-secret-arg"), "{case:?}");
        }
    }
}
