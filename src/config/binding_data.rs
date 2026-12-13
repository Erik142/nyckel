//! `SSH_PASS_BINDING`: encoding, parsing and the binding rule (BR-31, BR-34, DN-12).
//!
//! Format: the version character, then per rule an LF, the entry name, a TAB and the pattern. The
//! version is `2` when a rule is a CIDR rule (BR-39) and `1` otherwise, so that a reader that
//! knows only `1` rejects data it would read wrongly (A-54). Entry names and 1Password references
//! hold no TAB or LF (BR-02, BR-43) and patterns no control character (BR-28 f), so it is
//! unambiguous. The value is at
//! most 65536 + 2 x 1000 + 1 bytes because every pattern and entry name also occurs in the config
//! file.

use std::ffi::OsStr;
use std::fmt;

use super::{Rule, pattern};
use crate::backend::EntryName;
use crate::destination::Destination;

const GLOB_ONLY: char = '1';
const WITH_CIDR: char = '2';

/// The value does not follow DN-12 (BR-32 d: `invalid binding data`).
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidBindingData;

impl fmt::Display for InvalidBindingData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid binding data")
    }
}

/// DN-12: the value for `SSH_PASS_BINDING`, rules in the given order.
pub fn encode(rules: &[Rule]) -> String {
    let version = if rules
        .iter()
        .any(|rule| pattern::is_cidr_rule(&rule.pattern))
    {
        WITH_CIDR
    } else {
        GLOB_ONLY
    };
    let mut value = String::from(version);
    for rule in rules {
        value.push('\n');
        value.push_str(rule.entry.as_str());
        value.push('\t');
        value.push_str(&rule.pattern);
    }
    value
}

/// Parses a value written by `encode`. Rejects a value that does not start with `1` or `2`, a
/// record without TAB, an entry name that violates BR-02, a pattern that violates BR-28 f or BR-39
/// a and b, and a CIDR rule in version `1` data (a 2.0 glob, A-54). Version `2` without a CIDR
/// rule is accepted (DN-12).
pub fn decode(value: &[u8]) -> Result<Vec<Rule>, InvalidBindingData> {
    let text = std::str::from_utf8(value).map_err(|_| InvalidBindingData)?;
    let mut chars = text.chars();
    let allows_cidr = match chars.next() {
        Some(GLOB_ONLY) => false,
        Some(WITH_CIDR) => true,
        _ => return Err(InvalidBindingData),
    };
    let records = match chars.as_str() {
        "" => return Ok(Vec::new()),
        rest => rest.strip_prefix('\n').ok_or(InvalidBindingData)?,
    };
    let rules: Vec<Rule> = records
        .split('\n')
        .map(decode_record)
        .collect::<Result<_, _>>()?;
    if !allows_cidr
        && rules
            .iter()
            .any(|rule| pattern::is_cidr_rule(&rule.pattern))
    {
        return Err(InvalidBindingData);
    }
    Ok(rules)
}

fn decode_record(record: &str) -> Result<Rule, InvalidBindingData> {
    let (entry, pattern) = record.split_once('\t').ok_or(InvalidBindingData)?;
    pattern::validate(pattern).map_err(|_| InvalidBindingData)?;
    Ok(Rule {
        pattern: pattern.to_owned(),
        entry: EntryName::parse(OsStr::new(entry)).map_err(|_| InvalidBindingData)?,
    })
}

/// BR-31: `entry` is bound to `destination` if and only if the first rule that matches the
/// destination names `entry`.
pub fn is_bound(rules: &[Rule], entry: &EntryName, destination: &Destination) -> bool {
    rules
        .iter()
        .find(|rule| rule.matches(destination))
        .is_some_and(|rule| rule.entry == *entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> EntryName {
        EntryName::parse(OsStr::new(name)).unwrap()
    }

    fn rule(pattern: &str, name: &str) -> Rule {
        Rule {
            pattern: pattern.to_owned(),
            entry: entry(name),
        }
    }

    fn destination(user: &str, hostname: &str) -> Destination {
        Destination {
            user: user.to_owned(),
            hostname: hostname.to_owned(),
        }
    }

    #[test]
    fn encoding_is_the_version_then_one_lf_tab_record_per_rule() {
        let rules = [rule("admin@h", "router"), rule("*.lan", "lan")];

        assert_eq!(encode(&rules), "1\nrouter\tadmin@h\nlan\t*.lan");
        assert_eq!(encode(&[]), "1");
    }

    #[test]
    fn decoding_inverts_encoding() {
        let sets = [
            vec![],
            vec![rule("*", "router")],
            vec![
                rule("a b@h?", "r@x/y+z.1"),
                rule("é*", "second"),
                rule("*", "x"),
            ],
        ];
        for rules in sets {
            assert_eq!(decode(encode(&rules).as_bytes()), Ok(rules));
        }
    }

    #[test]
    fn decoding_rejects_every_malformed_value() {
        let cases: [&[u8]; 11] = [
            b"",
            b"3\nr\tp",
            b"0",
            b"1x",
            b"1\n",
            b"1\nrouter",
            b"1\nbad name\tp",
            b"1\n-lead\tp",
            b"1\nr\t",
            b"1\nr\tp\x01q",
            b"1\nr\tp\xff",
        ];
        for value in cases {
            assert_eq!(decode(value), Err(InvalidBindingData), "{value:?}");
        }
    }

    // SC-174, rows in the order of the scenario.
    #[test]
    fn the_version_is_2_exactly_when_an_encoded_rule_is_a_cidr_rule() {
        let cidr = rule("root@10.0.5.0/24", "router");

        assert_eq!(
            encode(std::slice::from_ref(&cidr)),
            "2\nrouter\troot@10.0.5.0/24"
        );
        assert_eq!(
            encode(&[cidr.clone(), rule("*", "other")]),
            "2\nrouter\troot@10.0.5.0/24\nother\t*"
        );
        assert_eq!(
            encode(&[rule("root@*.lab", "router")]),
            "1\nrouter\troot@*.lab"
        );
        // mapping mode writes the rules up to the matched one: a later CIDR rule is not written
        assert_eq!(encode(&[rule("*", "other")]), "1\nother\t*");
        assert_eq!(encode(&[rule("a/b@h", "r")]), "1\nr\ta/b@h");
    }

    #[test]
    fn a_cidr_rule_in_version_2_data_binds_numeric_addresses_only() {
        let rules = decode(b"2\nrouter\troot@10.0.5.0/24").unwrap();

        assert!(is_bound(
            &rules,
            &entry("router"),
            &destination("root", "10.0.5.7")
        ));
        assert!(!is_bound(
            &rules,
            &entry("router"),
            &destination("root", "10.0.5.7.attacker.example")
        ));
        assert_eq!(decode(encode(&rules).as_bytes()), Ok(rules));
    }

    #[test]
    fn an_ipv6_cidr_rule_binds_addresses_in_the_range_only() {
        let rules = decode(b"2\nrouter\troot@2001:db8::/32").unwrap();
        let router = entry("router");

        assert!(is_bound(
            &rules,
            &router,
            &destination("root", "2001:db8::9")
        ));
        assert!(!is_bound(&rules, &router, &destination("root", "fe80::1")));
        assert!(!is_bound(&rules, &router, &destination("root", "10.0.5.7")));
    }

    #[test]
    fn decoding_rejects_a_bad_range_a_cidr_rule_in_version_1_and_an_unknown_version() {
        let cases: [&[u8]; 6] = [
            b"2\nrouter\troot@10.0.5.7/24",
            b"2\nrouter\t10.0.5.0/33",
            b"2\nrouter\tdb/1",
            b"1\nrouter\troot@10.0.5.0/24",
            b"1\nrouter\tdb/1",
            b"3\nrouter\troot@10.0.5.0/24",
        ];
        for value in cases {
            assert_eq!(decode(value), Err(InvalidBindingData), "{value:?}");
        }
    }

    #[test]
    fn version_2_without_a_cidr_rule_is_accepted() {
        assert_eq!(decode(b"2\nr\t*.lab"), Ok(vec![rule("*.lab", "r")]));
        assert_eq!(decode(b"2"), Ok(vec![]));
    }

    #[test]
    fn decoding_accepts_a_255_byte_pattern_and_rejects_256() {
        let ok = format!("1\nr\t{}", "a".repeat(255));
        let too_long = format!("1\nr\t{}", "a".repeat(256));

        assert!(decode(ok.as_bytes()).is_ok());
        assert_eq!(decode(too_long.as_bytes()), Err(InvalidBindingData));
    }

    #[test]
    fn decoding_rejects_an_empty_record_between_two_rules() {
        assert_eq!(decode(b"1\nr\tp\n\nr\tq"), Err(InvalidBindingData));
    }

    #[test]
    fn a_tab_in_the_pattern_is_rejected_so_the_split_stays_unambiguous() {
        assert_eq!(decode(b"1\nr\ta\tb"), Err(InvalidBindingData));
    }

    #[test]
    fn the_encoding_of_a_file_of_1000_rules_stays_below_the_documented_bound() {
        // A file of 1000 rules that fills most of the 65536 bytes; escapes decode to fewer
        // bytes than they take in the file, so the value cannot outgrow the file by more than
        // the LF and TAB of each record and the version character (DN-12).
        let rule_text = format!(
            "[[host]]\nmatch = \"{}\\u0041\"\nentry = \"e1234567\"\n",
            "p".repeat(20)
        );
        let file = rule_text.repeat(1000);
        let rules = crate::config::schema::parse_document(file.as_bytes())
            .unwrap()
            .rules;

        let value = encode(&rules);

        assert!(file.len() <= 65536, "{}", file.len());
        assert_eq!(rules.len(), 1000);
        assert!(value.len() <= file.len() + 2 * 1000 + 1, "{}", value.len());
        assert_eq!(decode(value.as_bytes()).unwrap(), rules);
    }

    #[test]
    fn the_first_matching_rule_decides_whether_an_entry_is_bound() {
        let rules = [
            rule("admin@evil", "other"),
            rule("*", "router"),
            rule("admin@h", "late"),
        ];
        let good = destination("admin", "good");
        let evil = destination("admin", "evil");

        assert!(is_bound(&rules, &entry("router"), &good));
        assert!(!is_bound(&rules, &entry("router"), &evil));
        assert!(is_bound(&rules, &entry("other"), &evil));
        assert!(!is_bound(
            &rules,
            &entry("late"),
            &destination("admin", "h")
        ));
    }

    #[test]
    fn an_unnamed_entry_or_an_unmatched_destination_is_not_bound() {
        let rules = [rule("admin@h", "router")];
        let admin = destination("admin", "h");

        assert!(!is_bound(
            &rules,
            &entry("router"),
            &destination("root", "h")
        ));
        assert!(!is_bound(&rules, &entry("unknown"), &admin));
        assert!(!is_bound(&[], &entry("router"), &admin));
    }
}
