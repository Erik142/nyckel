use super::*;

const NONE: Options = Options {
    verbose: false,
    dry_run: false,
};
const VERBOSE: Options = Options {
    verbose: true,
    dry_run: false,
};
const DRY_RUN: Options = Options {
    verbose: false,
    dry_run: true,
};

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

fn entry(name: &str) -> EntryName {
    EntryName::parse(OsStr::new(name)).unwrap()
}

fn parse_with(list: &[&str], askpass_entry: Option<&str>) -> Result<Mode, Failure> {
    parse(&args(list), askpass_entry.map(OsStr::new))
}

fn usage(reason: &str) -> Failure {
    Failure::new(code::USAGE, format!("{reason}\n{USAGE}"))
}

fn mapping(options: Options, ssh_args: &[&str]) -> Mode {
    Mode::Mapping {
        options,
        ssh_args: args(ssh_args),
    }
}

fn plain(options: Options, name: &str, ssh_args: &[&str]) -> Mode {
    Mode::Wrapper {
        options,
        entry: entry(name),
        target: Target::Ssh {
            args: args(ssh_args),
        },
    }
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
    let mode = parse_with(&["prompt"], Some("")).unwrap();

    assert_eq!(mode, mapping(NONE, &["prompt"]));
}

#[test]
fn two_arguments_with_entry_set_are_not_askpass() {
    let failure = parse_with(&["ls", "extra"], Some("router")).unwrap_err();

    assert_eq!(failure, usage("ls takes no arguments"));
}

#[test]
fn help_and_version_without_entry() {
    assert_eq!(parse_with(&["--help"], None).unwrap(), Mode::Help);
    assert_eq!(parse_with(&["-V"], None).unwrap(), Mode::Version);
}

#[test]
fn help_and_version_followed_by_an_argument_are_e01() {
    for word in ["-h", "--help", "-V", "--version"] {
        let failure = parse_with(&[word, "x"], None).unwrap_err();

        assert_eq!(failure, usage("unrecognised arguments"), "{word}");
    }
}

#[test]
fn plain_wrapper_keeps_ssh_arguments_in_order() {
    let mode = parse_with(&["--pass", "router", "-p", "22", "admin@h"], None).unwrap();

    assert_eq!(mode, plain(NONE, "router", &["-p", "22", "admin@h"]));
}

#[test]
fn equals_form_selects_wrapper_mode() {
    let mode = parse_with(&["--pass=router", "admin@h"], None).unwrap();

    assert_eq!(mode, plain(NONE, "router", &["admin@h"]));
}

#[test]
fn generic_mode_splits_program_and_arguments() {
    let mode = parse_with(&["--pass", "router", "--", "scp", "a", "b"], None).unwrap();

    assert_eq!(
        mode,
        Mode::Wrapper {
            options: NONE,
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
fn migrate_takes_the_delete_old_flag() {
    for (list, delete_old) in [
        (&["migrate"][..], false),
        (&["migrate", "--delete-old"], true),
    ] {
        let mode = parse_with(list, None).unwrap();

        assert_eq!(mode, Mode::Migrate { delete_old }, "{list:?}");
    }
}

#[test]
fn fill_takes_a_pane_and_no_enter_in_any_order() {
    let cases: [(&[&str], bool); 3] = [
        (&["fill", "--pane", "%3"], true),
        (&["fill", "--pane", "%3", "--no-enter"], false),
        (&["fill", "--no-enter", "--pane", "%3"], false),
    ];
    for (list, enter) in cases {
        let pane = PaneId::parse(OsStr::new("%3")).unwrap();
        let expected = Mode::Fill(fill::Request { pane, enter });

        assert_eq!(parse_with(list, None).unwrap(), expected, "{list:?}");
    }
}

#[test]
fn management_commands_without_an_entry_name_are_e49() {
    for verb in ["add", "set", "rm"] {
        let failure = parse_with(&[verb], None).unwrap_err();

        assert_eq!(
            failure,
            usage(&format!("{verb} takes exactly one entry name")),
            "{verb}"
        );
    }
}

#[test]
fn management_commands_reject_wrong_argument_counts_without_echoing_them() {
    let cases: [&[&str]; 4] = [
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
fn mapping_mode_takes_every_argument_as_an_ssh_argument() {
    let cases: [(&[&str], Mode); 7] = [
        (&["admin@h"], mapping(NONE, &["admin@h"])),
        (
            &["-p", "2222", "admin@h", "uptime"],
            mapping(NONE, &["-p", "2222", "admin@h", "uptime"]),
        ),
        (&["-vv", "admin@h"], mapping(NONE, &["-vv", "admin@h"])),
        (
            &["-v", "admin@h", "-v"],
            mapping(VERBOSE, &["admin@h", "-v"]),
        ),
        (&["--dry-run", "h"], mapping(DRY_RUN, &["h"])),
        (
            &["-v", "--dry-run", "h"],
            mapping(
                Options {
                    verbose: true,
                    dry_run: true,
                },
                &["h"],
            ),
        ),
        (&["get", "router"], mapping(NONE, &["get", "router"])),
    ];
    for (list, expected) in cases {
        assert_eq!(parse_with(list, None).unwrap(), expected, "{list:?}");
    }
}

#[test]
fn proxy_form_takes_the_words_after_nyckel_options_and_ssh() {
    let both = Options {
        verbose: true,
        dry_run: true,
    };
    let cases: [(&[&str], Mode); 5] = [
        (&["--ssh"], mapping(NONE, &[])),
        (&["--ssh", "h"], mapping(NONE, &["h"])),
        (&["-v", "--ssh", "h"], mapping(VERBOSE, &["h"])),
        (&["--dry-run", "--ssh", "h"], mapping(DRY_RUN, &["h"])),
        (&["-v", "--dry-run", "--ssh"], mapping(both, &[])),
    ];
    for (list, expected) in cases {
        assert_eq!(parse_with(list, None).unwrap(), expected, "{list:?}");
    }
}

#[test]
fn after_ssh_every_word_is_an_ssh_argument_never_a_mode_or_a_usage_error() {
    let words = [
        "-v",
        "--dry-run",
        "ls",
        "rm",
        "add",
        "set",
        "explain",
        "--pass",
        "--pass=x",
        "--",
        "-h",
        "--help",
        "-V",
        "--version",
        "--ssh",
    ];
    for word in words {
        let list = ["--ssh", word, "x"];

        assert_eq!(
            parse_with(&list, None).unwrap(),
            mapping(NONE, &[word, "x"]),
            "{word}"
        );
        assert_eq!(
            parse_with(&["--ssh", word], None).unwrap(),
            mapping(NONE, &[word]),
            "{word} alone"
        );
    }
}

#[test]
fn the_bare_form_keeps_ssh_after_the_first_argument_as_an_ssh_argument() {
    assert_eq!(
        parse_with(&["h", "--ssh"], None).unwrap(),
        mapping(NONE, &["h", "--ssh"])
    );
}

#[test]
fn ssh_is_reserved_so_a_single_ssh_argument_is_never_askpass() {
    assert_eq!(
        parse_with(&["--ssh"], Some("router")).unwrap(),
        mapping(NONE, &[])
    );
    // Two arguments never select askpass mode either (FR-01).
    assert_eq!(
        parse_with(&["--ssh", "myhost"], Some("router")).unwrap(),
        mapping(NONE, &["myhost"])
    );
}

#[test]
fn nyckel_options_precede_the_pass_forms() {
    assert_eq!(
        parse_with(&["-v", "--pass", "router", "h"], None).unwrap(),
        plain(VERBOSE, "router", &["h"])
    );
    assert_eq!(
        parse_with(&["--dry-run", "--pass=router", "h"], None).unwrap(),
        plain(DRY_RUN, "router", &["h"])
    );
    assert_eq!(
        parse_with(&["--dry-run", "--pass", "router", "--", "scp", "f"], None).unwrap(),
        Mode::Wrapper {
            options: DRY_RUN,
            entry: entry("router"),
            target: Target::Command {
                program: "scp".into(),
                args: args(&["f"])
            }
        }
    );
}

#[test]
fn explain_takes_the_remaining_arguments_and_accepts_only_v() {
    assert_eq!(
        parse_with(&["explain", "-p", "22", "h"], None).unwrap(),
        Mode::Explain {
            verbose: false,
            ssh_args: args(&["-p", "22", "h"])
        }
    );
    assert_eq!(
        parse_with(&["-v", "explain", "h"], None).unwrap(),
        Mode::Explain {
            verbose: true,
            ssh_args: args(&["h"])
        }
    );
}

fn assert_reasons(cases: &[(&[&str], &str)]) {
    for (list, reason) in cases {
        assert_eq!(
            parse_with(list, None).unwrap_err(),
            usage(reason),
            "{list:?}"
        );
    }
}

#[test]
fn option_errors_carry_the_reason_of_br38() {
    assert_reasons(&[
        (&[], "no arguments"),
        (&["-v"], "no destination after the options"),
        (&["--dry-run"], "no destination after the options"),
        (&["-v", "--dry-run"], "no destination after the options"),
        (&["-v", "-v", "h"], "option -v given twice"),
        (
            &["--dry-run", "-v", "--dry-run", "h"],
            "option --dry-run given twice",
        ),
        (&["-v", "ls"], "-v cannot be used with ls"),
        (
            &["--dry-run", "add", "sw1"],
            "--dry-run cannot be used with add",
        ),
        (&["-v", "--help"], "-v cannot be used with --help"),
        (
            &["--dry-run", "-v", "-V"],
            "--dry-run cannot be used with -V",
        ),
    ]);
}

#[test]
fn form_errors_carry_the_reason_of_br38() {
    assert_reasons(&[
        (
            &["--dry-run", "explain", "h"],
            "--dry-run cannot be used with explain",
        ),
        (&["explain"], "explain needs ssh arguments"),
        (
            &["--", "scp", "f", "h:/tmp/"],
            "generic mode needs --pass <entry>",
        ),
        (
            &["-v", "--", "scp", "f"],
            "generic mode needs --pass <entry>",
        ),
        (&["--pass"], "--pass needs an entry name"),
        (
            &["--pass", "router"],
            "no ssh arguments after the entry name",
        ),
        (&["--pass", "router", "--"], "no command after --"),
    ]);
}

#[test]
fn invalid_entry_after_pass_is_a_usage_error_naming_the_rule() {
    let failure = parse_with(&["--pass", "-bad", "x"], None).unwrap_err();

    assert_eq!(failure.code, code::USAGE);
    assert!(failure.message.starts_with("invalid entry name"));
}

#[test]
fn usage_text_lists_every_form() {
    for word in [
        "mapping mode",
        "explain",
        "-v",
        "--dry-run",
        "--pass",
        "--ssh",
        "add <entry>",
    ] {
        assert!(USAGE.contains(word), "{word}");
    }
}
