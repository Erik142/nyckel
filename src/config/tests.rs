//! Unit tests of the config file: location, schema diagnostics with lines (the proof of spike
//! S1: the TOML crate gives a line for every error of BR-28 g) and entry selection.

use std::os::unix::fs::symlink;

use super::*;

const PATH: &str = "/cfg/config.toml";

fn parse_text(text: &str) -> Result<Config, Failure> {
    parse(text.as_bytes(), Path::new(PATH))
}

fn rejected(text: &str) -> String {
    let failure = parse_text(text).unwrap_err();
    assert_eq!(failure.code, code::CONFIG_ERROR, "{text:?}");
    failure.message
}

fn destination(user: &str, hostname: &str) -> Destination {
    Destination {
        user: user.to_owned(),
        hostname: hostname.to_owned(),
    }
}

#[test]
fn location_prefers_an_absolute_xdg_config_home() {
    let found = location(Some(OsStr::new("/xdg")), Some(OsStr::new("/home/u")));

    assert_eq!(found, Some(PathBuf::from("/xdg/nyckel/config.toml")));
}

#[test]
fn location_falls_back_to_home_when_xdg_is_unset_or_relative() {
    for xdg in [None, Some(OsStr::new("rel")), Some(OsStr::new(""))] {
        let found = location(xdg, Some(OsStr::new("/home/u")));

        assert_eq!(
            found,
            Some(PathBuf::from("/home/u/.config/nyckel/config.toml")),
            "{xdg:?}"
        );
    }
}

#[test]
fn location_is_none_without_an_absolute_variable() {
    assert_eq!(location(None, None), None);
    assert_eq!(
        location(Some(OsStr::new("x")), Some(OsStr::new("home"))),
        None
    );
}

// BR-52: a link to a missing file is no config file, at the old path as at the new one.
#[test]
fn an_old_path_that_is_a_link_to_a_missing_file_is_no_old_config_file() {
    let base = tempfile::tempdir().unwrap();
    let new = base.path().join(DIR).join(FILE);
    let old = base.path().join(OLD_DIR).join(FILE);
    let gone = base.path().join("gone.toml");
    std::fs::create_dir(old.parent().unwrap()).unwrap();
    symlink(&gone, &old).unwrap();

    assert_eq!(or_old_location(new.clone()), new, "nothing at the new path");

    std::fs::create_dir(new.parent().unwrap()).unwrap();
    symlink(&gone, &new).unwrap();
    assert_eq!(or_old_location(new.clone()), new, "links at both paths");
    assert_eq!(load(Some(&new)).unwrap().source, Source::Missing(new));
}

#[test]
fn an_empty_file_and_a_file_without_hosts_pass() {
    for text in ["", "default = \"router\"\n"] {
        assert_eq!(parse_text(text).unwrap().rules, [], "{text:?}");
    }
}

#[test]
fn rules_keep_file_order_and_the_first_exact_match_wins() {
    let config = parse_text(
        "[[host]]\nmatch = \"admin@h\"\nentry = \"first\"\n\
         [[host]]\nmatch = \"admin@h\"\nentry = \"second\"\n\
         [[host]]\nmatch = \"root@h\"\nentry = \"third\"\n",
    )
    .unwrap();

    let admin = config.select(&destination("admin", "h")).unwrap();
    let root = config.select(&destination("root", "h")).unwrap();

    assert_eq!(admin.entry().as_str(), "first");
    assert_eq!(root.entry().as_str(), "third");
    assert_eq!(config.select(&destination("bob", "h")), None);
}

#[test]
fn a_missing_file_and_no_location_are_empty_configs() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("config.toml");

    let from_missing = load(Some(&missing)).unwrap();
    let from_nothing = load(None).unwrap();

    assert_eq!(from_missing.source, Source::Missing(missing));
    assert_eq!(from_nothing.source, Source::NoLocation);
}

#[test]
fn a_file_is_read_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "[[host]]\nmatch = \"h\"\nentry = \"router\"\n").unwrap();

    let config = load(Some(&path)).unwrap();

    assert_eq!(config.rules.len(), 1);
    assert_eq!(config.source, Source::Read(path));
}

#[test]
fn a_path_that_cannot_be_opened_is_a_config_error_without_a_line() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("plain");
    std::fs::write(&file, "").unwrap();
    // A file in the middle of the path: ENOTDIR, not "does not exist".
    let path = file.join("config.toml");

    let failure = load(Some(&path)).unwrap_err();

    assert_eq!(failure.code, code::CONFIG_ERROR);
    assert!(
        failure
            .message
            .starts_with(&format!("{}: cannot read: ", path.display())),
        "{}",
        failure.message
    );
}

#[test]
fn a_directory_is_not_a_regular_file() {
    let dir = tempfile::tempdir().unwrap();

    let failure = load(Some(dir.path())).unwrap_err();

    assert_eq!(failure.code, code::CONFIG_ERROR);
    assert_eq!(
        failure.message,
        format!("{}: not a regular file", dir.path().display())
    );
}

#[test]
fn invalid_utf8_names_the_line_of_the_first_bad_byte() {
    let failure = parse(b"a = 1\nb = \"\xff\"\n", Path::new(PATH)).unwrap_err();

    assert_eq!(failure.message, format!("{PATH}:2: not valid UTF-8"));
}

#[test]
fn invalid_toml_names_the_line_the_parser_reports() {
    assert_eq!(
        rejected("default = \"a\"\n\nbroken = = 1\n"),
        format!("{PATH}:3: not valid TOML")
    );
}

#[test]
fn toml_1_1_syntax_is_not_valid_toml() {
    // Newline inside an inline table is TOML 1.1; BR-28 e asks for 1.0.
    assert_eq!(
        rejected("t = { a = 1,\n b = 2 }\n"),
        format!("{PATH}:1: not valid TOML")
    );
}

#[test]
fn unknown_keys_and_tables_name_the_line_of_the_key() {
    assert_eq!(
        rejected("a = 1\nextra = 2\n"),
        format!("{PATH}:1: unknown key")
    );
    assert_eq!(
        rejected("[[host]]\nmatch = \"h\"\nentry = \"r\"\n\nbogus = 1\n"),
        format!("{PATH}:5: unknown key")
    );
    assert_eq!(
        rejected("[other]\nx = 1\n"),
        format!("{PATH}:1: unknown key")
    );
}

#[test]
fn wrong_value_types_name_the_key_and_its_line() {
    let cases = [
        ("\ndefault = 1\n", "2: 'default' has the wrong type"),
        ("host = 3\n", "1: 'host' has the wrong type"),
        ("[host.x]\nmatch = \"a\"\n", "1: 'host' has the wrong type"),
        (
            "[[host]]\nmatch = 5\nentry = \"r\"\n",
            "2: 'match' has the wrong type",
        ),
        (
            "[[host]]\nmatch = \"h\"\n\nentry = [\"r\"]\n",
            "4: 'entry' has the wrong type",
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(rejected(text), format!("{PATH}:{expected}"), "{text:?}");
    }
}

#[test]
fn a_host_table_without_a_key_names_the_line_of_its_header() {
    assert_eq!(
        rejected("[[host]]\nmatch = \"a\"\nentry = \"r\"\n\n[[host]]\nentry = \"r\"\n"),
        format!("{PATH}:5: [[host]] without 'match'")
    );
    assert_eq!(
        rejected("default = \"d\"\n[[host]]\nmatch = \"a\"\n"),
        format!("{PATH}:2: [[host]] without 'entry'")
    );
}

#[test]
fn a_bad_match_value_names_the_key_line() {
    let long = "a".repeat(256);
    let cases = [
        ("", "'match' is empty"),
        (long.as_str(), "'match' is longer than 255 bytes"),
        ("a\\u0007b", "'match' contains a control character"),
        ("a\\u007fb", "'match' contains a control character"),
    ];
    for (value, reason) in cases {
        let text = format!("[[host]]\nentry = \"r\"\nmatch = \"{value}\"\n");

        assert_eq!(rejected(&text), format!("{PATH}:3: {reason}"), "{reason}");
    }
}

#[test]
fn a_match_of_exactly_255_bytes_passes() {
    let text = format!("[[host]]\nmatch = \"{}\"\nentry = \"r\"\n", "a".repeat(255));

    assert_eq!(parse_text(&text).unwrap().rules.len(), 1);
}

#[test]
fn invalid_entry_names_name_the_key_line() {
    assert_eq!(
        rejected("default = \"-bad\"\n"),
        format!("{PATH}:1: 'default' is not a valid entry name")
    );
    assert_eq!(
        rejected("[[host]]\nmatch = \"h\"\nentry = \"has space\"\n"),
        format!("{PATH}:3: 'entry' is not a valid entry name")
    );
}

#[test]
fn the_1001st_rule_names_the_line_of_its_header() {
    let rule = "[[host]]\nmatch = \"h\"\nentry = \"r\"\n";

    assert!(parse_text(&rule.repeat(1000)).is_ok());
    assert_eq!(
        rejected(&rule.repeat(1001)),
        format!("{PATH}:{}: more than 1000 [[host]] rules", 3 * 1000 + 1)
    );
}

#[test]
fn diagnostics_never_quote_file_content() {
    let message = rejected("[[host]]\nmatch = \"h\"\nentry = \"r\"\nsecretkey = \"hunter2\"\n");

    assert!(!message.contains("secretkey"), "{message}");
    assert!(!message.contains("hunter2"), "{message}");
}

#[test]
fn a_config_without_rules_and_default_selects_nothing() {
    let none = parse_text("# no rules\n").unwrap();
    let default_only = parse_text("default = \"d\"\n").unwrap();
    let rule_only = parse_text("[[host]]\nmatch = \"h\"\nentry = \"r\"\n").unwrap();

    assert!(none.selects_nothing());
    assert!(Config::empty(Source::NoLocation).selects_nothing());
    assert!(!default_only.selects_nothing());
    assert!(!rule_only.selects_nothing());
}

#[test]
fn a_control_character_in_the_path_is_shown_in_display_form() {
    // BR-21 h: the path is operator-controlled text on a terminal.
    let path = PathBuf::from("/cfg/\x1b[2Jx/config.toml");

    let missing = Config::empty(Source::Missing(path.clone())).summary();
    let broken = parse(b"[[host]]\nmatch = \"h\"\n", &path).unwrap_err();

    assert_eq!(missing, "/cfg/^[[2Jx/config.toml: not found");
    assert!(
        broken.message.starts_with("/cfg/^[[2Jx/config.toml:"),
        "{}",
        broken.message
    );
}

fn rule_entries(rules: &[Rule]) -> Vec<(&str, &str)> {
    rules
        .iter()
        .map(|r| (r.pattern(), r.entry.as_str()))
        .collect()
}

const TWO_RULES_AND_DEFAULT: &str = "default = \"fallback\"\n\
    [[host]]\nmatch = \"admin@evil\"\nentry = \"other\"\n\
    [[host]]\nmatch = \"*.lan\"\nentry = \"lan\"\n";

#[test]
fn selection_prefers_the_first_matching_rule_over_the_default() {
    let config = parse_text(TWO_RULES_AND_DEFAULT).unwrap();

    let selection = config.select(&destination("bob", "sw1.LAN")).unwrap();

    assert!(matches!(selection, Selection::Rule { index: 1, .. }));
    assert_eq!(selection.entry().as_str(), "lan");
}

#[test]
fn selection_falls_back_to_the_default_entry() {
    let config = parse_text(TWO_RULES_AND_DEFAULT).unwrap();

    let selection = config.select(&destination("bob", "elsewhere")).unwrap();

    assert!(matches!(selection, Selection::Default(_)));
    assert_eq!(selection.entry().as_str(), "fallback");
}

#[test]
fn selection_is_none_without_a_match_and_without_a_default() {
    let config = parse_text("[[host]]\nmatch = \"h\"\nentry = \"r\"\n").unwrap();

    assert_eq!(config.select(&destination("u", "other")), None);
}

#[test]
fn binding_rules_run_from_the_first_rule_through_the_matched_one() {
    let config = parse_text(TWO_RULES_AND_DEFAULT).unwrap();
    let matched = config.select(&destination("bob", "sw1.lan")).unwrap();
    let first = config.select(&destination("admin", "evil")).unwrap();
    let default = config.select(&destination("bob", "elsewhere")).unwrap();

    assert_eq!(
        rule_entries(config.rules_through(&matched)),
        [("admin@evil", "other"), ("*.lan", "lan")]
    );
    assert_eq!(
        rule_entries(config.rules_through(&first)),
        [("admin@evil", "other")]
    );
    assert_eq!(config.rules_through(&default), []);
    assert_eq!(config.rules().len(), 2);
}

#[test]
fn a_file_without_hosts_and_with_a_default_selects_the_default() {
    let config = parse_text("default = \"router\"\n").unwrap();

    let selection = config.select(&destination("u", "h")).unwrap();

    assert_eq!(selection.entry().as_str(), "router");
}

#[test]
fn the_summary_names_what_was_read() {
    let with_default = parse_text("default = \"fb\"\n[[host]]\nmatch = \"h\"\nentry = \"r\"\n");
    let without = parse_text("[[host]]\nmatch = \"h\"\nentry = \"r\"\n");

    assert_eq!(
        with_default.unwrap().summary(),
        "/cfg/config.toml: 1 rules, default 'fb'"
    );
    assert_eq!(
        without.unwrap().summary(),
        "/cfg/config.toml: 1 rules, no default"
    );
    assert_eq!(Config::empty(Source::NoLocation).summary(), "no location");
    assert_eq!(
        Config::empty(Source::Missing("/x/c.toml".into())).summary(),
        "/x/c.toml: not found"
    );
}

#[test]
fn the_rule_text_has_the_header_line_and_the_pattern_or_is_default() {
    let config = parse_text(
        "default = \"fb\"\n# c\n[[host]]\nmatch = \"a@h\"\nentry = \"r\"\n\
         [[host]]\nmatch = \"*.lan\"\nentry = \"l\"\n",
    )
    .unwrap();
    let rule = config.select(&destination("bob", "x.lan")).unwrap();
    let default = config.select(&destination("bob", "zzz")).unwrap();

    assert_eq!(config.rule_text(&rule), "/cfg/config.toml:6 *.lan");
    assert_eq!(config.rule_text(&default), "default");
}

#[test]
fn the_warning_text_is_only_for_a_rule_whose_host_pattern_needs_it() {
    let config = parse_text(
        "[[host]]\nmatch = \"admin@10.0.0.*\"\nentry = \"r\"\n\
         [[host]]\nmatch = \"*.corp\"\nentry = \"c\"\n",
    )
    .unwrap();
    let warned = config.select(&destination("admin", "10.0.0.7")).unwrap();
    let quiet = config.select(&destination("bob", "a.corp")).unwrap();

    let text = config.warning_text(&warned).unwrap();
    assert_eq!(
        text,
        "warning: host pattern '10.0.0.*' has a '*' that is not followed by '.', so it also \
         matches hostnames in other domains; prefer an exact hostname or a suffix pattern that \
         starts with '*.', such as '*.corp.example'"
    );
    assert_eq!(config.warning_text(&quiet), None);
}

// SC-307
#[test]
fn entry_tables_are_checked() {
    let long = format!(
        "[[entry]]\nname = \"a\"\ndescription = \"{}\"\n",
        "x".repeat(256)
    );
    let cases = [
        ("entry = 1\n", "1: 'entry' has the wrong type"),
        ("[entry]\nname = \"a\"\n", "1: 'entry' has the wrong type"),
        ("[[entry]]\nname = \"a\"\nhost = \"b\"\n", "3: unknown key"),
        ("[[entry]]\nname = 1\n", "2: 'name' has the wrong type"),
        (
            "[[entry]]\nname = \"hunter two\"\n",
            "2: 'name' is not a valid entry name",
        ),
        (
            "[[entry]]\nname = \"op://hunter\"\n",
            "2: 'name' is not a valid 1Password reference",
        ),
        (
            "\n[[entry]]\ndescription = \"hunter\"\n",
            "2: [[entry]] without 'name'",
        ),
        (
            "[[entry]]\nname = \"a\"\ndescription = [\"hunter\"]\n",
            "3: 'description' has the wrong type",
        ),
        (
            "[[entry]]\nname = \"a\"\ndescription = \"\"\n",
            "3: 'description' is empty",
        ),
        (&long, "3: 'description' is longer than 255 bytes"),
        (
            "[[entry]]\nname = \"hunter\"\n[[entry]]\ndescription = \"x\"\nname = \"hunter\"\n",
            "5: 'name' is the same as in an earlier [[entry]]",
        ),
    ];
    for (text, expected) in cases {
        let message = rejected(text);
        assert_eq!(message, format!("{PATH}:{expected}"), "{text:?}");
        assert!(!message.contains("hunter"), "{message}");
    }
}

// SC-307
#[test]
fn valid_entry_tables_keep_their_descriptions() {
    // 255 bytes, not characters.
    let longest = format!("{}x", "\u{e9}".repeat(127));
    let text = format!(
        "[[entry]]\nname = \"a\"\ndescription = \"{longest}\"\n\
         [[entry]]\nname = \"b\"\n\
         [[entry]]\nname = \"op://V/i/f\"\ndescription = \"x\\u001b\\ty\"\n"
    );

    let config = parse_text(&text).unwrap();

    let description = |name: &str| {
        let entry = EntryName::parse(OsStr::new(name)).unwrap();
        config.description(&entry).map(str::to_owned)
    };
    assert_eq!(description("a"), Some(longest));
    assert_eq!(description("b"), None);
    assert_eq!(description("op://V/i/f"), Some("x\u{1b}\ty".to_owned()));
    assert_eq!(description("unknown"), None);
    assert!(config.selects_nothing(), "FR-275");
}

// SC-307
#[test]
fn the_1001st_entry_table_names_the_line_of_its_header() {
    let tables = |count| -> String {
        (1..=count)
            .map(|n| format!("[[entry]]\nname = \"e{n}\"\n"))
            .collect()
    };

    assert!(parse_text(&tables(1000)).is_ok());
    assert_eq!(
        rejected(&tables(1001)),
        format!("{PATH}:2001: more than 1000 [[entry]] tables")
    );
}

// BR-59
#[test]
fn the_references_of_every_table_are_given_once_in_byte_order() {
    let config = parse_text(
        "default = \"op://V/b/f\"\n\
         [[host]]\nmatch = \"h\"\nentry = \"op://V/c/f\"\n\
         [[host]]\nmatch = \"g\"\nentry = \"native\"\n\
         [[host]]\nmatch = \"i\"\nentry = \"op://V/a/f\"\n\
         [[entry]]\nname = \"op://V/B/f\"\n\
         [[entry]]\nname = \"op://V/c/f\"\n\
         [[entry]]\nname = \"other\"\n",
    )
    .unwrap();

    let references: Vec<&str> = config.references().iter().map(|r| r.as_str()).collect();

    assert_eq!(
        references,
        ["op://V/B/f", "op://V/a/f", "op://V/b/f", "op://V/c/f"]
    );
    assert!(
        parse_text("default = \"a\"\n")
            .unwrap()
            .references()
            .is_empty()
    );
}
