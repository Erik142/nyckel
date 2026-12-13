//! The 1Password reference grammar (BR-43), a strict subset of `op`'s own (C-23).

use std::ffi::OsStr;
use std::fmt;
use std::os::unix::ffi::OsStrExt;

/// Every reference starts with these five bytes (BR-42). Matched byte for byte, so `OP://` is
/// a native entry name that BR-02 then rejects.
const PREFIX: &str = "op://";
/// Longest valid reference in bytes, scheme included (BR-43 e).
const MAX_LEN: usize = 512;

/// The value starts with `op://` and violates BR-43. Its text is the usage reason of E-72; it
/// never repeats the value, which may be surplus input.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidReference;

impl fmt::Display for InvalidReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid 1Password reference: use op://<vault>/<item>/<field> or \
             op://<vault>/<item>/<section>/<field>, each part made of A-Z a-z 0-9 - _ . and \
             single spaces between them, at most {MAX_LEN} bytes"
        )
    }
}

/// Whether `raw` names a 1Password entry (BR-42): it starts with `op://`, valid or not.
pub fn is_reference(raw: &OsStr) -> bool {
    raw.as_bytes().starts_with(PREFIX.as_bytes())
}

/// Checks `raw` against BR-43 and returns it as text.
pub fn validate(raw: &OsStr) -> Result<&str, InvalidReference> {
    let text = raw.to_str().ok_or(InvalidReference)?;
    let rest = text.strip_prefix(PREFIX).ok_or(InvalidReference)?;
    let segments = rest.split('/').count();
    let valid =
        text.len() <= MAX_LEN && (3..=4).contains(&segments) && rest.split('/').all(valid_segment);
    if valid {
        Ok(text)
    } else {
        Err(InvalidReference)
    }
}

/// 1 or more of `A-Z a-z 0-9 - _ .` and single inner spaces (BR-43 c, d).
fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && !segment.starts_with(' ')
        && !segment.ends_with(' ')
        && !segment.contains("  ")
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b' '))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(value: &str) -> bool {
        validate(OsStr::new(value)).is_ok()
    }

    // SC-177
    #[test]
    fn accepts_the_valid_examples() {
        for value in [
            "op://Infra/router/password",
            "op://a/b/c",
            "op://Private/Core switch/admin/password",
            "op://V-1_x.y/I.2/f_3-z",
            "op://xg4r2kq7vmtc3ahzbn5duj6wpe/ycm3ahdqkzf7nb2xstw5p4gjre/password",
        ] {
            assert_eq!(validate(OsStr::new(value)), Ok(value), "{value}");
        }
    }

    #[test]
    fn shortest_reference_is_10_bytes() {
        assert_eq!("op://a/b/c".len(), 10);
        assert!(check("op://a/b/c"));
    }

    // SC-177: 512 bytes in all is valid, 513 is not.
    #[test]
    fn length_limit_is_512_bytes_scheme_included() {
        let with_len = |len: usize| format!("op://a/b/{}", "c".repeat(len - "op://a/b/".len()));

        assert!(check(&with_len(512)));
        assert!(!check(&with_len(513)));
    }

    // SC-177
    #[test]
    fn rejects_every_invalid_example() {
        for value in [
            "op://Infra/router",
            "op://Infra/router/admin/x/password",
            "op://Infra//password",
            "op://Infra/router/password/",
            "op://Infra/ router/password",
            "op://Infra/router /password",
            "op://Infra/core  switch/password",
            "op://Infra/router/password?attribute=otp",
            "op://$VAULT/router/password",
            "op://Infra/r%C3%B6uter/password",
            "op://Infra/admin@r/password",
            "op://Infra/rötuer/password",
            "op://Infra/router/pass\tword",
            "op://Infra/router/pass\nword",
            "op://Infra/router/pass:word",
            "op://",
            "op:///b/c",
            "",
        ] {
            assert_eq!(
                validate(OsStr::new(value)),
                Err(InvalidReference),
                "{value:?}"
            );
        }
    }

    #[test]
    fn other_schemes_and_case_do_not_start_with_the_prefix() {
        assert!(!is_reference(OsStr::new("OP://Infra/router/password")));
        assert!(!is_reference(OsStr::new("op:/Infra/router/password")));
        assert!(!is_reference(OsStr::new("op")));
        assert!(is_reference(OsStr::new("op://Infra/router")));
    }

    #[test]
    fn rejects_non_utf8_after_the_prefix() {
        let raw = OsStr::from_bytes(b"op://Infra/rou\xffter/password");

        assert!(is_reference(raw));
        assert_eq!(validate(raw), Err(InvalidReference));
    }

    #[test]
    fn error_text_names_the_forms_and_not_the_value() {
        let text = InvalidReference.to_string();

        assert!(text.starts_with(
            "invalid 1Password reference: use op://<vault>/<item>/<field> or \
             op://<vault>/<item>/<section>/<field>"
        ));
        assert!(text.ends_with("at most 512 bytes"));
    }
}
