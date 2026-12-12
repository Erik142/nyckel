//! Patterns of `match` (BR-28 f, BR-30) and the wildcard warning predicate (FR-171).

use super::MAX_MATCH_LEN;

/// Why a `match` value is not a valid pattern (BR-28 f).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PatternProblem {
    Empty,
    TooLong,
    ControlCharacter,
}

/// BR-28 f: 1 to 255 bytes, no control character (U+0000 to U+001F, U+007F).
pub(super) fn validate(pattern: &str) -> Result<(), PatternProblem> {
    if pattern.is_empty() {
        Err(PatternProblem::Empty)
    } else if pattern.len() > MAX_MATCH_LEN {
        Err(PatternProblem::TooLong)
    } else if pattern.chars().any(|c| c < ' ' || c == '\u{7f}') {
        Err(PatternProblem::ControlCharacter)
    } else {
        Ok(())
    }
}

/// BR-30: whether `pattern` matches the destination. The user is compared case-sensitively,
/// the hostname ASCII-case-insensitively. Bytes that are not UTF-8 match no pattern.
pub(super) fn matches(pattern: &str, user: &[u8], hostname: &[u8]) -> bool {
    let (Ok(user), Ok(hostname)) = (std::str::from_utf8(user), std::str::from_utf8(hostname))
    else {
        return false;
    };
    let host_matches =
        |host_pattern: &str| glob(host_pattern, hostname, |a, b| a.eq_ignore_ascii_case(b));
    match pattern.rsplit_once('@') {
        Some((user_pattern, host_pattern)) => {
            glob(user_pattern, user, |a, b| a == b) && host_matches(host_pattern)
        }
        None => host_matches(pattern),
    }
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
    fn the_warning_predicate_looks_only_at_the_host_pattern() {
        assert!(!needs_wildcard_warning("ad*@h.example"));
        assert!(!needs_wildcard_warning("*"));
        assert!(needs_wildcard_warning("a*b.example"));
        assert!(needs_wildcard_warning("*.a.*"));
    }
}
