//! 1Password references in the config file and in the binding data (BR-28 f/g, BR-31, BR-34,
//! BR-43, DN-12; SC-187 to SC-190, SC-199). A reference is stored and compared as the raw
//! string, never normalised.

use super::*;
use crate::backend::Source;
use crate::config::binding_data::{decode, encode, is_bound};

const PATH: &str = "/cfg/config.toml";
const REFERENCE: &str = "op://Infra/router/password";
const SPACED: &str = "op://Private/Core switch/admin/password";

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

fn entry(name: &str) -> EntryName {
    EntryName::parse(OsStr::new(name)).unwrap()
}

fn rule(pattern: &str, name: &str) -> Rule {
    Rule {
        pattern: pattern.to_owned(),
        entry: entry(name),
    }
}

// SC-188
#[test]
fn a_rule_and_the_default_select_their_reference_as_the_entry() {
    let text =
        format!("default = \"{SPACED}\"\n[[host]]\nmatch = \"admin@h\"\nentry = \"{REFERENCE}\"\n");
    let config = parse_text(&text).unwrap();

    let by_rule = config.select(&destination("admin", "h")).unwrap();
    let by_default = config.select(&destination("bob", "other")).unwrap();

    assert!(matches!(by_rule, Selection::Rule { index: 0, .. }));
    assert_eq!(by_rule.entry().as_str(), REFERENCE);
    assert!(by_rule.entry().source() == Source::OnePassword);
    assert!(matches!(by_default, Selection::Default(_)));
    assert_eq!(by_default.entry().as_str(), SPACED);
    assert!(by_default.entry().source() == Source::OnePassword);
}

#[test]
fn a_native_entry_next_to_a_reference_stays_native() {
    let text = format!(
        "[[host]]\nmatch = \"a@h\"\nentry = \"router\"\n[[host]]\nmatch = \"b@h\"\nentry = \"{REFERENCE}\"\n"
    );
    let config = parse_text(&text).unwrap();

    let flags: Vec<bool> = config
        .rules()
        .iter()
        .map(|r| r.entry.source() == Source::OnePassword)
        .collect();

    assert_eq!(flags, [false, true]);
}

// SC-190, E-57
#[test]
fn an_invalid_reference_names_the_key_and_line_with_the_reference_reason() {
    for bad in [
        "op://vault/x",
        "op://Infra/router/password?attribute=otp",
        "op://",
        "op://a//c",
    ] {
        assert_eq!(
            rejected(&format!("default = \"{bad}\"\n")),
            format!("{PATH}:1: 'default' is not a valid 1Password reference"),
            "{bad}"
        );
        assert_eq!(
            rejected(&format!("[[host]]\nmatch = \"h\"\nentry = \"{bad}\"\n")),
            format!("{PATH}:3: 'entry' is not a valid 1Password reference"),
            "{bad}"
        );
    }
}

#[test]
fn the_reference_reason_never_holds_the_value_and_other_forms_keep_the_entry_name_reason() {
    let message = rejected("default = \"op://secret-vault/x\"\n");
    assert!(!message.contains("secret-vault"), "{message}");
    for bad in [
        "OP://Infra/router/password",
        "op:/Infra/router/password",
        "-x",
        "a b",
    ] {
        assert_eq!(
            rejected(&format!("default = \"{bad}\"\n")),
            format!("{PATH}:1: 'default' is not a valid entry name"),
            "{bad}"
        );
    }
}

// SC-199, DN-12
#[test]
fn binding_data_stores_a_reference_unchanged_and_decodes_it_back() {
    let rules = [rule("admin@h", REFERENCE), rule("*.lan", SPACED)];

    let value = encode(&rules);

    assert_eq!(value, format!("1\n{REFERENCE}\tadmin@h\n{SPACED}\t*.lan"));
    assert_eq!(decode(value.as_bytes()), Ok(rules.to_vec()));
}

#[test]
fn binding_data_with_an_invalid_reference_is_invalid() {
    for bad in [
        "op://vault/x",
        "OP://Infra/router/password",
        "op://Infra/router/pass\tword",
    ] {
        let value = format!("1\n{bad}\tadmin@h");
        assert!(decode(value.as_bytes()).is_err(), "{bad}");
    }
}

// SC-187, SC-189, E-58
#[test]
fn a_reference_is_bound_only_to_the_destination_of_its_first_matching_rule() {
    let rules = [rule("admin@good", REFERENCE), rule("*", "other")];
    let good = destination("admin", "good");
    let evil = destination("admin", "evil");

    assert!(is_bound(&rules, &entry(REFERENCE), &good));
    assert!(!is_bound(&rules, &entry(REFERENCE), &evil));
    assert!(is_bound(&rules, &entry("other"), &evil));
}

#[test]
fn references_differing_only_in_case_or_a_trailing_byte_are_different_entries() {
    let rules = [rule("admin@h", REFERENCE)];
    let admin = destination("admin", "h");
    for other in [
        "op://infra/router/password",
        "op://Infra/Router/password",
        "op://Infra/router/Password",
        "op://Infra/router/password2",
    ] {
        assert!(!is_bound(&rules, &entry(other), &admin), "{other}");
    }
}

#[test]
fn a_reference_is_not_bound_when_a_rule_names_the_native_entry_it_resembles() {
    let rules = [rule("admin@h", "router")];

    assert!(!is_bound(
        &rules,
        &entry(REFERENCE),
        &destination("admin", "h")
    ));
}
