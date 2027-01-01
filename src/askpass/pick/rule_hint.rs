//! The rule that spares the operator the picker next time (FR-313, BR-76). nyckel shows it and never
//! writes the config file.

use std::path::Path;

use crate::backend::EntryName;
use crate::config;
use crate::destination::Destination;
use crate::display::display_one_line;

/// What the operator can add to the file at `config` so that `entry` is used for `destination`.
/// `None` when no such rule would match exactly this destination.
pub fn rule_hint(destination: &Destination, entry: &EntryName, config: &Path) -> Option<String> {
    let Destination { user, hostname } = destination;
    // No wildcard, and nothing that would need an escape in TOML or on the terminal.
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "._-+:@".contains(c);
    if !user.chars().chain(hostname.chars()).all(is_plain) {
        return None;
    }
    let rule = format!("[[host]]\nmatch = \"{user}@{hostname}\"\nentry = \"{entry}\"\n");
    // A pattern can be too long, and one for a hostname with `@` is split at the wrong place.
    config::parse(rule.as_bytes(), config)
        .ok()?
        .select(destination)?;
    let path = display_one_line(config.as_os_str());
    Some(format!(
        "nyckel: if this password was right, this rule in {path} skips the picker:\n{rule}"
    ))
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;

    fn hint(user: &str, hostname: &str, entry: &str) -> Option<String> {
        let destination = Destination {
            user: user.to_owned(),
            hostname: hostname.to_owned(),
        };
        let entry = EntryName::parse(OsStr::new(entry)).unwrap();
        rule_hint(&destination, &entry, Path::new("/c\n/config.toml"))
    }

    #[test]
    fn the_rule_names_the_destination_and_the_entry() {
        let rows = [
            ("admin", "h", "router"),
            ("a.b_c-d+e:f@corp", "Sw-1.lan", "lab/r@1"),
            ("root", "fe80::1", "op://Infra/core switch/password"),
        ];
        for (user, hostname, entry) in rows {
            let expected = format!(
                "nyckel: if this password was right, this rule in /c^J/config.toml skips the \
                 picker:\n[[host]]\nmatch = \"{user}@{hostname}\"\nentry = \"{entry}\"\n"
            );
            assert_eq!(hint(user, hostname, entry), Some(expected));
        }
    }

    #[test]
    fn a_destination_that_the_rule_would_not_match_exactly_gets_none() {
        let rows = [
            ("admin", "fe80::1%en0"),
            ("admin", "a@b"),
            ("admin", "10.0.0.0/8"),
            ("admin", "*"),
            ("admi?", "h"),
            ("ad\"min", "h"),
            ("ad\\min", "h"),
            ("ad min", "h"),
            ("admin", "h\u{f6}st"),
            ("\u{430}dmin", "h"),
        ];
        for (user, hostname) in rows {
            assert_eq!(hint(user, hostname, "router"), None, "{user}@{hostname}");
        }
    }

    #[test]
    fn the_pattern_has_at_most_255_bytes() {
        assert!(hint("admin", &"x".repeat(249), "router").is_some());
        assert_eq!(hint("admin", &"x".repeat(250), "router"), None);
    }
}
