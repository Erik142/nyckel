//! Address ranges in `match` values (BR-39, DN-16): parsing, host-bit check and matching.
//!
//! The address text is parsed by `std::net`, whose grammar agrees with BR-39 a (no zone index, no
//! brackets, no leading zero in an IPv4 number, `::` once, IPv4 form only in the last 32 bits);
//! the unit tests pin every row of BR-39 a. The prefix length is checked here because Rust's
//! integer parser also accepts a sign.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Why the host part of a CIDR rule is not valid (BR-39 a, b), in the order of the checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RangeProblem {
    NotAnAddressRange,
    InvalidPrefixLength,
    HostBitsSet,
}

/// A numeric address as a number, so letter case and compression of IPv6 do not matter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Address {
    V4(u32),
    V6(u128),
}

impl Address {
    /// BR-39 c: the IPv4 or the IPv6 form of BR-39 a; anything else is a name.
    fn parse(text: &str) -> Option<Self> {
        Ipv4Addr::from_str(text)
            .map(|a| Self::V4(a.into()))
            .or_else(|_| Ipv6Addr::from_str(text).map(|a| Self::V6(a.into())))
            .ok()
    }

    fn width(self) -> u32 {
        match self {
            Self::V4(_) => 32,
            Self::V6(_) => 128,
        }
    }
}

/// An address and a prefix length, valid for its family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Range {
    address: Address,
    prefix: u32,
}

impl Range {
    /// BR-39 a, b on the host part of a rule.
    fn parse(host_part: &str) -> Result<Self, RangeProblem> {
        let (address, prefix) = host_part
            .split_once('/')
            .ok_or(RangeProblem::NotAnAddressRange)?;
        let address = Address::parse(address).ok_or(RangeProblem::NotAnAddressRange)?;
        let range = Self {
            address,
            prefix: parse_prefix(prefix, address.width())?,
        };
        if range.mask(address) == address {
            Ok(range)
        } else {
            Err(RangeProblem::HostBitsSet)
        }
    }

    /// `address` with every bit after the prefix cleared. A `/0` mask is 0: shifting by the full
    /// width overflows, so `checked_shl` yields `None` there.
    fn mask(self, address: Address) -> Address {
        let cleared = address.width() - self.prefix;
        match address {
            Address::V4(a) => Address::V4(a & u32::MAX.checked_shl(cleared).unwrap_or(0)),
            Address::V6(a) => Address::V6(a & u128::MAX.checked_shl(cleared).unwrap_or(0)),
        }
    }

    /// BR-39 d: same family and equal first `prefix` bits.
    fn contains(self, address: Address) -> bool {
        let same_family = matches!(
            (self.address, address),
            (Address::V4(_), Address::V4(_)) | (Address::V6(_), Address::V6(_))
        );
        same_family && self.mask(address) == self.address
    }
}

/// BR-39 a: digits only (no sign), no leading zero unless the text is `0`, at most `width`.
fn parse_prefix(text: &str, width: u32) -> Result<u32, RangeProblem> {
    let well_formed = (1..=3).contains(&text.len())
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    text.parse::<u32>()
        .ok()
        .filter(|prefix| well_formed && *prefix <= width)
        .ok_or(RangeProblem::InvalidPrefixLength)
}

/// FR-196: a rule is a CIDR rule when its host part (after the last `@`) contains `/`.
pub(in crate::config) fn is_cidr_rule(pattern: &str) -> bool {
    host_part(pattern).contains('/')
}

/// The part of a `match` value after its last `@`, or all of it.
pub(super) fn host_part(pattern: &str) -> &str {
    pattern.rsplit_once('@').map_or(pattern, |(_, host)| host)
}

/// BR-28 f: the host part of a CIDR rule is a valid range.
pub(super) fn validate_host_part(host_part: &str) -> Result<(), RangeProblem> {
    Range::parse(host_part).map(|_| ())
}

/// BR-39 d: whether the CIDR host part matches `hostname`. A host part that is not a valid range
/// (rejected when the config is read) and a hostname that is a name match nothing.
pub(super) fn host_matches(host_part: &str, hostname: &str) -> bool {
    match (Range::parse(host_part), Address::parse(hostname)) {
        (Ok(range), Some(address)) => range.contains(address),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // SC-168, rows in the order of the scenario (the user part is tested in pattern.rs).
    #[test]
    fn host_parts_match_numeric_addresses_per_the_scenario_table() {
        let rows = [
            ("10.0.5.0/24", "10.0.5.7", true),
            ("10.0.5.0/24", "10.0.6.1", false),
            ("10.0.5.0/24", "10.0.5.7.attacker.example", false),
            ("10.0.5.0/24", "10.0.5.255", true),
            ("10.0.5.0/24", "10.0.5.0", true),
            ("10.0.5.7/32", "10.0.5.7", true),
            ("10.0.5.7/32", "10.0.5.8", false),
            ("0.0.0.0/0", "192.0.2.1", true),
            ("0.0.0.0/0", "db.example", false),
            ("2001:DB8::/32", "2001:db8::7", true),
            ("2001:db8::/32", "2001:DB8:0:0:0:0:0:7", true),
            ("10.0.5.0/24", "::ffff:10.0.5.7", false),
            ("::ffff:10.0.5.0/120", "::ffff:10.0.5.7", true),
            ("::/0", "2001:db8::1", true),
            ("::/0", "10.0.5.7", false),
            ("2001:db8::/33", "2001:db8:7fff::1", true),
            ("2001:db8::/33", "2001:db8:8000::1", false),
            ("fe80::/10", "fe80::1", true),
            ("fe80::/10", "fe80::1%en0", false),
            ("10.0.5.0/24", "010.0.5.7", false),
            ("10.0.5.0/24", "[10.0.5.7]", false),
        ];
        for (host_part, hostname, expected) in rows {
            assert_eq!(
                host_matches(host_part, hostname),
                expected,
                "{host_part} {hostname}"
            );
        }
    }

    // SC-169 rows, host part only; address problems come before prefix problems (BR-39 a).
    #[test]
    fn invalid_host_parts_get_the_reason_of_the_scenario_table() {
        use RangeProblem::{HostBitsSet, InvalidPrefixLength, NotAnAddressRange};
        let rows = [
            ("10.0.5.7/24", HostBitsSet),
            ("2001:db8::1/64", HostBitsSet),
            ("10.0.5.0/33", InvalidPrefixLength),
            ("10.0.5.0/", InvalidPrefixLength),
            ("10.0.5.0/024", InvalidPrefixLength),
            ("10.0.5.0/24/8", InvalidPrefixLength),
            ("2001:db8::/129", InvalidPrefixLength),
            ("10.0.5.*/24", NotAnAddressRange),
            ("010.0.5.0/24", NotAnAddressRange),
            ("[2001:db8::]/32", NotAnAddressRange),
            ("fe80::%en0/64", NotAnAddressRange),
            ("db/1", NotAnAddressRange),
            ("12345::/16", NotAnAddressRange),
            ("::1::/64", NotAnAddressRange),
            ("1:2:3:4:5:6:7:8:9/64", NotAnAddressRange),
            ("10.0.5.0/+24", InvalidPrefixLength),
            ("10.0.5.0/-1", InvalidPrefixLength),
        ];
        for (host_part, problem) in rows {
            assert_eq!(validate_host_part(host_part), Err(problem), "{host_part}");
        }
    }

    #[test]
    fn prefix_lengths_are_plain_digits_within_the_family_width() {
        for ok in [
            "0.0.0.0/0",
            "10.0.5.7/32",
            "::/0",
            "::1/128",
            "2001:db8::/33",
        ] {
            assert_eq!(validate_host_part(ok), Ok(()), "{ok}");
        }
        let bad = [
            "10.0.5.0/00",
            "10.0.5.0/ 24",
            "10.0.5.0/24 ",
            "10.0.5.0/2_4",
            "10.0.5.0/\u{662}\u{664}",
            "10.0.5.0/0000",
            "10.0.5.0/99999999999999999999",
            "::/129",
            "::/0129",
        ];
        for host_part in bad {
            assert_eq!(
                validate_host_part(host_part),
                Err(RangeProblem::InvalidPrefixLength),
                "{host_part}"
            );
        }
    }

    // BR-39 a: the address grammar, the place where `std::net` must agree with the spec (R9).
    #[test]
    fn valid_address_texts_parse() {
        let valid = [
            "0.0.0.0",
            "255.255.255.255",
            "::",
            "::1",
            "1::",
            "1:2:3:4:5:6:7:8",
            "1:2:3:4:5:6:7::",
            "::2:3:4:5:6:7:8",
            "1::8",
            "ABCD:ef01::",
            "::ffff:10.0.5.7",
            "1:2:3:4:5:6:1.2.3.4",
            "::1.2.3.4",
        ];
        for text in valid {
            assert!(Address::parse(text).is_some(), "{text}");
        }
    }

    #[test]
    fn invalid_address_texts_do_not_parse() {
        let invalid = [
            "",
            "10.0.5",
            "10.0.5.7.8",
            "256.0.0.1",
            "010.0.5.7",
            "10.0.5.007",
            "00.0.0.0",
            "+1.0.0.0",
            "0x0a.0.5.7",
            "10.5",
            "167773447",
            " 10.0.5.7",
            "10.0.5.7 ",
            "10.0.5.7.",
            "[10.0.5.7]",
        ];
        for text in invalid {
            assert!(Address::parse(text).is_none(), "{text:?}");
        }
    }

    #[test]
    fn invalid_ipv6_texts_do_not_parse() {
        let invalid = [
            "1:2:3:4:5:6:7:8:9",
            "1:2:3:4:5:6:7:8::",
            "::1:2:3:4:5:6:7:8",
            "1::2:3:4:5:6:7:8",
            "1:2:3:4:5:6:7",
            ":1:2:3:4:5:6:7",
            "1:2:3:4:5:6:7:",
            "1:::2",
            "::1::",
            "12345::",
            "g::",
            "fe80::1%en0",
            "fe80::%en0",
            "[::1]",
            "::ffff:010.0.5.7",
            "::1.2.3",
            "1.2.3.4::",
            "1:2:3:4:5:6:7:1.2.3.4",
            "::1.2.3.4:1",
            ":::",
            "1:2",
            "-1::",
            "+1::",
        ];
        for text in invalid {
            assert!(Address::parse(text).is_none(), "{text:?}");
        }
    }

    #[test]
    fn a_rule_is_a_cidr_rule_only_when_the_host_part_has_a_slash() {
        let rows = [
            ("10.0.5.0/24", true),
            ("root@10.0.5.0/24", true),
            ("a@b@h/x", true),
            ("a/b@h", false),
            ("a/b@10.0.0.*", false),
            ("*", false),
            ("root@*.lab", false),
        ];
        for (pattern, expected) in rows {
            assert_eq!(is_cidr_rule(pattern), expected, "{pattern}");
        }
    }

    #[test]
    fn a_host_part_that_is_not_a_range_matches_nothing() {
        assert!(!host_matches("10.0.5.7/24", "10.0.5.7"));
        assert!(!host_matches("db/1", "db"));
    }
}
