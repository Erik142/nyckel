//! Patterns of `match` (BR-28 f, BR-30) and the wildcard warning predicate (FR-171).

use super::MAX_MATCH_LEN;
use super::cidr::{self, RangeProblem};

pub(super) use super::cidr::is_cidr_rule;

/// Why a `match` value is not a valid pattern (BR-28 f, BR-39 a, b).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PatternProblem {
    Empty,
    TooLong,
    ControlCharacter,
    NotAnAddressRange,
    InvalidPrefixLength,
    HostBitsSet,
}

impl From<RangeProblem> for PatternProblem {
    fn from(problem: RangeProblem) -> Self {
        match problem {
            RangeProblem::NotAnAddressRange => Self::NotAnAddressRange,
            RangeProblem::InvalidPrefixLength => Self::InvalidPrefixLength,
            RangeProblem::HostBitsSet => Self::HostBitsSet,
        }
    }
}

/// BR-28 f: 1 to 255 bytes, no control character (U+0000 to U+001F, U+007F), and a host part
/// with `/` is a valid address range (BR-39 a, b).
pub(super) fn validate(pattern: &str) -> Result<(), PatternProblem> {
    if pattern.is_empty() {
        Err(PatternProblem::Empty)
    } else if pattern.len() > MAX_MATCH_LEN {
        Err(PatternProblem::TooLong)
    } else if pattern.chars().any(|c| c < ' ' || c == '\u{7f}') {
        Err(PatternProblem::ControlCharacter)
    } else if is_cidr_rule(pattern) {
        cidr::validate_host_part(cidr::host_part(pattern)).map_err(PatternProblem::from)
    } else {
        Ok(())
    }
}

/// BR-30, BR-39 d: whether `pattern` matches the destination. The user is compared
/// case-sensitively, the hostname ASCII-case-insensitively; the host part of a CIDR rule matches
/// numeric addresses only. Bytes that are not UTF-8 match no pattern.
pub(super) fn matches(pattern: &str, user: &[u8], hostname: &[u8]) -> bool {
    let (Ok(user), Ok(hostname)) = (std::str::from_utf8(user), std::str::from_utf8(hostname))
    else {
        return false;
    };
    let (user_pattern, host_pattern) = match pattern.rsplit_once('@') {
        Some((user_pattern, host_pattern)) => (Some(user_pattern), host_pattern),
        None => (None, pattern),
    };
    let host_matches = if host_pattern.contains('/') {
        cidr::host_matches(host_pattern, hostname)
    } else {
        glob(host_pattern, hostname, |a, b| a.eq_ignore_ascii_case(b))
    };
    host_matches && user_pattern.is_none_or(|p| glob(p, user, |a, b| a == b))
}

/// `*` matches any sequence, `?` one character, everything else itself (`same`), whole string.
/// Iterative with one backtrack point, so the time is bounded by the product of the lengths.
fn glob(pattern: &str, text: &str, same: fn(&char, &char) -> bool) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    let (mut p, mut t) = (0, 0);
    let mut backtrack: Option<(usize, usize)> = None;
    while t < text.len() {
        if pattern.get(p) == Some(&'*') {
            backtrack = Some((p, t));
            p += 1;
        } else if pattern
            .get(p)
            .is_some_and(|c| *c == '?' || same(c, &text[t]))
        {
            p += 1;
            t += 1;
        } else if let Some((star, resume)) = backtrack {
            p = star + 1;
            t = resume + 1;
            backtrack = Some((star, resume + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

/// FR-171: the host pattern has a character other than `*` and a `*` that is not directly
/// followed by `.` (a `*` at the end counts), so it can match hostnames of other domains.
pub fn needs_wildcard_warning(pattern: &str) -> bool {
    // A CIDR rule matches no name, so there is nothing to warn about (A-53).
    if is_cidr_rule(pattern) {
        return false;
    }
    let host_pattern: Vec<char> = pattern
        .rsplit_once('@')
        .map_or(pattern, |(_, host)| host)
        .chars()
        .collect();
    host_pattern.iter().any(|c| *c != '*')
        && host_pattern
            .iter()
            .enumerate()
            .any(|(i, c)| *c == '*' && host_pattern.get(i + 1) != Some(&'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    // SC-141, rows in the order of the scenario.
    #[test]
    fn matching_follows_the_scenario_table() {
        let cases: [(&str, &[u8], &[u8], bool); 13] = [
            ("admin@10.0.0.*", b"admin", b"10.0.0.7", true),
            ("admin@10.0.0.*", b"root", b"10.0.0.7", false),
            ("*.LAN", b"bob", b"sw1.lan", true),
            ("Admin@h", b"admin", b"h", false),
            ("admin@H", b"admin", b"h", true),
            ("alice@corp@h", b"alice@corp", b"h", true),
            ("*", b"u", b"any.host", true),
            ("?@h", b"a", b"h", true),
            ("?@h", b"ab", b"h", false),
            ("h", b"x", b"hh", false),
            ("caf?", b"u", "café".as_bytes(), true),
            ("*", b"\xff", b"h", false),
            (
                "admin@10.0.0.*",
                b"admin",
                b"10.0.0.1.attacker.example",
                true,
            ),
        ];
        for (pattern, user, host, expected) in cases {
            assert_eq!(
                matches(pattern, user, host),
                expected,
                "{pattern} {user:?} {host:?}"
            );
        }
    }

    // SC-168, user and hostname rows (the host-part rows are in cidr.rs).
    #[test]
    fn cidr_rules_match_the_user_as_a_case_sensitive_glob() {
        let rows: [(&str, &[u8], &[u8], bool); 6] = [
            ("root@10.0.5.0/24", b"root", b"10.0.5.7", true),
            ("root@10.0.5.0/24", b"admin", b"10.0.5.7", false),
            ("root@10.0.5.0/24", b"Root", b"10.0.5.7", false),
            ("*@10.0.5.0/24", b"x", b"10.0.5.255", true),
            ("10.0.5.0/24", b"x", b"10.0.5.0", true),
            (
                "root@10.0.5.0/24",
                b"root",
                b"10.0.5.7.attacker.example",
                false,
            ),
        ];
        for (pattern, user, host, expected) in rows {
            assert_eq!(
                matches(pattern, user, host),
                expected,
                "{pattern} {user:?} {host:?}"
            );
        }
    }

    #[test]
    fn a_slash_in_the_user_part_only_is_still_a_glob_rule() {
        assert!(matches("a/b@h", b"a/b", b"h"));
        assert!(!matches("a/b@h", b"a", b"h"));
        assert!(matches("a/*@10.0.0.*", b"a/x", b"10.0.0.7"));
    }

    #[test]
    fn a_host_part_with_a_slash_is_never_matched_as_a_glob() {
        // validated rules never get here, but matching must not fall back to the glob
        assert!(!matches("h/1", b"u", b"h/1"));
        assert!(!matches("10.0.5.0/24", b"u", b"10.0.5.0/24"));
    }

    #[test]
    fn a_hostname_that_is_not_utf8_matches_no_cidr_rule() {
        assert!(!matches("0.0.0.0/0", b"u", b"1.2.3.4\xff"));
    }

    #[test]
    fn validate_reports_the_cidr_problem_of_the_host_part() {
        assert_eq!(validate("root@10.0.5.0/24"), Ok(()));
        assert_eq!(
            validate("root@10.0.5.7/24"),
            Err(PatternProblem::HostBitsSet)
        );
        assert_eq!(
            validate("10.0.5.0/33"),
            Err(PatternProblem::InvalidPrefixLength)
        );
        assert_eq!(validate("a/b@db/1"), Err(PatternProblem::NotAnAddressRange));
        assert_eq!(validate("a/b@h"), Ok(()));
    }

    #[test]
    fn a_hostname_that_is_not_utf8_matches_nothing() {
        assert!(!matches("*", b"u", b"h\xff"));
    }

    #[test]
    fn only_ascii_letters_are_folded_in_the_hostname() {
        assert!(!matches("CAFÉ", b"u", "café".as_bytes()));
        assert!(matches("CAFé", b"u", "café".as_bytes()));
    }

    #[test]
    fn a_question_mark_is_one_scalar_value_not_one_byte() {
        assert!(matches("caf?", b"u", "café".as_bytes()));
        assert!(!matches("caf??", b"u", "café".as_bytes()));
    }

    #[test]
    fn stars_backtrack_and_match_the_empty_sequence() {
        assert!(matches("a*b*c", b"u", b"aXbYbZc"));
        assert!(matches("a*b*c", b"u", b"abc"));
        assert!(!matches("a*b*c", b"u", b"aXbYbZ"));
        assert!(matches("**", b"u", b""));
        assert!(!matches("a?", b"u", b"a"));
    }

    #[test]
    fn the_user_pattern_is_matched_whole_and_case_sensitively() {
        assert!(!matches("ad@h", b"admin", b"h"));
        assert!(matches("ad*@h", b"admin", b"h"));
        assert!(!matches("ADMIN@h", b"admin", b"h"));
    }

    #[test]
    fn validate_accepts_the_length_boundaries_and_rejects_the_rest() {
        assert_eq!(validate("a"), Ok(()));
        assert_eq!(validate(&"a".repeat(255)), Ok(()));
        assert_eq!(validate(&"a".repeat(256)), Err(PatternProblem::TooLong));
        assert_eq!(validate(""), Err(PatternProblem::Empty));
        for control in ["a\tb", "a\nb", "a\u{0}b", "a\u{1f}b", "a\u{7f}b"] {
            assert_eq!(validate(control), Err(PatternProblem::ControlCharacter));
        }
        assert_eq!(validate("a b"), Ok(()));
    }

    // SC-148 table.
    #[test]
    fn the_warning_predicate_follows_the_scenario_table() {
        let cases = [
            ("admin@10.0.0.*", true),
            ("10.0.0.*", true),
            ("*corp.example", true),
            ("admin@10.0.0.7", false),
            ("*.corp.example", false),
            ("db*.corp.example", false),
            ("admin@*", false),
        ];
        for (pattern, expected) in cases {
            assert_eq!(needs_wildcard_warning(pattern), expected, "{pattern}");
        }
    }

    #[test]
    fn a_cidr_rule_gets_no_warning() {
        for pattern in [
            "*@10.0.5.0/24",
            "10.0.5.0/24",
            "root@::/0",
            "a*b@2001:db8::/32",
        ] {
            assert!(!needs_wildcard_warning(pattern), "{pattern}");
        }
    }

    #[test]
    fn the_warning_predicate_looks_only_at_the_host_pattern() {
        assert!(!needs_wildcard_warning("ad*@h.example"));
        assert!(!needs_wildcard_warning("*"));
        assert!(needs_wildcard_warning("a*b.example"));
        assert!(needs_wildcard_warning("*.a.*"));
    }
}
