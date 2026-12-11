//! Prompt classification (BR-03) and host-key prompt detection (BR-06). Pure: bytes in, class
//! out, no I/O. Prompts are matched as bytes, so a prompt that is not valid UTF-8 cannot make
//! the classifier fail; it simply does not match a password form.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

/// Value of `SSH_ASKPASS_PROMPT`, parsed once at the boundary (BR-03 a).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hint {
    /// Unset or empty: an ordinary query.
    Absent,
    /// `confirm`: a yes/no confirmation.
    Confirm,
    /// `none`: a notification that needs no answer (FR-29).
    Notify,
    /// Any other non-empty value; OpenSSH does not define one, so it is treated like a hint.
    Unrecognised,
}

impl Hint {
    pub fn from_env(value: Option<&OsStr>) -> Self {
        match value.map(OsStr::as_bytes) {
            None | Some(b"") => Self::Absent,
            Some(b"confirm") => Self::Confirm,
            Some(b"none") => Self::Notify,
            Some(_) => Self::Unrecognised,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptClass {
    /// Eligible for a release (BR-03).
    Password,
    /// Everything else: delegated to the operator.
    Other,
}

/// Characters that count as whitespace in BR-03 and BR-06 (ASCII only, includes VT and FF).
fn is_space(byte: u8) -> bool {
    byte.is_ascii_whitespace() || byte == 0x0B
}

/// The prompt without trailing space, tab, CR and LF (BR-03 b).
fn trim_end_blank(prompt: &[u8]) -> &[u8] {
    let end = prompt
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .map_or(0, |i| i + 1);
    &prompt[..end]
}

/// Removes one leading `(<X>) ` where X contains `@` and no `)` (BR-03 b).
fn strip_user_host_prefix(p: &[u8]) -> &[u8] {
    let Some(inner) = p.strip_prefix(b"(") else {
        return p;
    };
    let Some(close) = inner.iter().position(|&b| b == b')') else {
        return p;
    };
    let (x, rest) = inner.split_at(close);
    match rest.strip_prefix(b") ") {
        Some(after) if x.contains(&b'@') => after,
        _ => p,
    }
}

/// `<X>` of `<X>'s password:` or `password for <X>:`: non-empty, contains `@`, no whitespace
/// and none of `forbidden`.
fn is_account(x: &[u8], forbidden: &[u8]) -> bool {
    !x.is_empty() && x.contains(&b'@') && !x.iter().any(|&b| is_space(b) || forbidden.contains(&b))
}

/// BR-03 c on P, already lower-cased.
fn is_password_form(p: &[u8]) -> bool {
    if p == b"password:" {
        return true;
    }
    if let Some(x) = p.strip_suffix(b"'s password:") {
        return is_account(x, b"");
    }
    p.strip_prefix(b"password for ")
        .and_then(|rest| rest.strip_suffix(b":"))
        .is_some_and(|x| is_account(x, b"'\""))
}

/// Classifies a prompt (BR-03): a password prompt only without a hint and in one of the three
/// forms; every other prompt, with or without hint, is `Other`.
pub fn classify(prompt: &OsStr, hint: Hint) -> PromptClass {
    if hint != Hint::Absent {
        return PromptClass::Other;
    }
    let trimmed = trim_end_blank(prompt.as_bytes());
    let lowered = strip_user_host_prefix(trimmed).to_ascii_lowercase();
    if is_password_form(&lowered) {
        PromptClass::Password
    } else {
        PromptClass::Other
    }
}

/// Host-key confirmation prompt (BR-06); read with echo on (FR-68).
pub fn is_host_key_confirmation(prompt: &OsStr) -> bool {
    let bytes = prompt.as_bytes();
    let end = bytes
        .iter()
        .rposition(|&b| !is_space(b))
        .map_or(0, |i| i + 1);
    let trimmed = &bytes[..end];
    trimmed.ends_with(b"(yes/no)?")
        || trimmed.ends_with(b"(yes/no/[fingerprint])?")
        || bytes.starts_with(b"Please type 'yes', 'no' or the fingerprint")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(prompt: &str) -> PromptClass {
        classify(OsStr::new(prompt), Hint::Absent)
    }

    // SC-27
    #[test]
    fn password_forms_of_the_specification_are_password_prompts() {
        for prompt in [
            "admin@10.0.0.1's password: ",
            "(admin@10.0.0.1) Password: ",
            "Password:",
            "Password for admin@fw.lan:",
            "PASSWORD:  \r\n",
            "password:\t",
            "ADMIN@H'S PASSWORD: ",
            "(a@b) admin@h's password: ",
            "password for a@b:",
        ] {
            assert_eq!(class(prompt), PromptClass::Password, "{prompt:?}");
        }
    }

    // SC-27
    #[test]
    fn other_prompts_of_the_specification_are_other_prompts() {
        for prompt in [
            "Enter passphrase for key '/home/a/.ssh/id_ed25519': ",
            "(admin@h) Verification code: ",
            "Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
            "New password: ",
            "Retype new password: ",
            "Current password: ",
            "(current) UNIX password: ",
            "Enter admin@h's new password: ",
            "Password for 'https://alice@github.com': ",
            "Enter PIN for ED25519-SK key /k: ",
        ] {
            assert_eq!(class(prompt), PromptClass::Other, "{prompt:?}");
        }
    }

    #[test]
    fn any_hint_makes_the_prompt_other() {
        for hint in [Hint::Confirm, Hint::Notify, Hint::Unrecognised] {
            assert_eq!(
                classify(OsStr::new("Password:"), hint),
                PromptClass::Other,
                "{hint:?}"
            );
        }
    }

    #[test]
    fn only_one_user_host_prefix_is_removed() {
        assert_eq!(class("(a@b) (c@d) Password: "), PromptClass::Other);
    }

    #[test]
    fn prefix_needs_an_at_sign_no_closing_parenthesis_and_one_space() {
        for prompt in [
            "(admin) Password: ",
            "(a)b@c) Password: ",
            "(a@b)Password: ",
            "(a@b)  Password: ",
            "(a@b Password: ",
        ] {
            assert_eq!(class(prompt), PromptClass::Other, "{prompt:?}");
        }
    }

    #[test]
    fn account_must_be_non_empty_contain_at_and_no_whitespace() {
        for prompt in [
            "'s password: ",
            "admin's password: ",
            "ad min@h's password: ",
            "admin@h 's password: ",
            "password for : ",
            "password for admin: ",
            "password for a b@c: ",
        ] {
            assert_eq!(class(prompt), PromptClass::Other, "{prompt:?}");
        }
    }

    #[test]
    fn password_for_form_rejects_quotes_but_possessive_form_allows_them() {
        assert_eq!(class("Password for \"a@b\": "), PromptClass::Other);
        assert_eq!(class("Password for a@'b: "), PromptClass::Other);
        assert_eq!(class("o'brien@h's password: "), PromptClass::Password);
    }

    #[test]
    fn empty_and_blank_prompts_are_other() {
        assert_eq!(class(""), PromptClass::Other);
        assert_eq!(class(" \r\n"), PromptClass::Other);
    }

    #[test]
    fn non_utf8_prompt_is_classified_without_failing() {
        use std::os::unix::ffi::OsStrExt;
        let password = OsStr::from_bytes(b"\xff@h's password: ");
        let other = OsStr::from_bytes(b"\xff passphrase: ");
        assert_eq!(classify(password, Hint::Absent), PromptClass::Password);
        assert_eq!(classify(other, Hint::Absent), PromptClass::Other);
    }

    #[test]
    fn hint_is_parsed_from_the_environment_value() {
        let hint = |v: Option<&str>| Hint::from_env(v.map(OsStr::new));
        assert_eq!(hint(None), Hint::Absent);
        assert_eq!(hint(Some("")), Hint::Absent);
        assert_eq!(hint(Some("confirm")), Hint::Confirm);
        assert_eq!(hint(Some("none")), Hint::Notify);
        assert_eq!(hint(Some("CONFIRM")), Hint::Unrecognised);
        assert_eq!(hint(Some("x")), Hint::Unrecognised);
    }

    #[test]
    fn host_key_prompts_are_recognised() {
        for prompt in [
            "Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
            "Are you sure you want to continue connecting (yes/no)? ",
            "Are you sure you want to continue connecting (yes/no)?\n",
            "Please type 'yes', 'no' or the fingerprint: ",
        ] {
            assert!(is_host_key_confirmation(OsStr::new(prompt)), "{prompt:?}");
        }
    }

    #[test]
    fn other_prompts_are_not_host_key_prompts() {
        for prompt in [
            "Enter passphrase for key '/k': ",
            "(yes/no)? really",
            "Password:",
            "",
        ] {
            assert!(!is_host_key_confirmation(OsStr::new(prompt)), "{prompt:?}");
        }
    }
}
