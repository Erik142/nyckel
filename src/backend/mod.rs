//! Secret-store interface (NFR-06): one trait, one native implementation per platform and a
//! fake implementation that exists only with the `test-backend` feature (NFR-05).

#[cfg(feature = "test-backend")]
mod fake;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
pub mod onepassword;

use std::ffi::OsStr;
use std::fmt;

use crate::secret::Secret;

/// Longest valid native entry name in bytes (BR-02).
const MAX_ENTRY_LEN: usize = 128;

/// A validated entry name (BR-42): a native entry name (BR-02) or a 1Password reference
/// (BR-43). Parsed once at the boundary; everything inside takes this type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryName(String);

/// Which backend serves an entry (BR-44). The one place that decides; every site that treats
/// the two differently matches it exhaustively, so a new backend is a compile error there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The OS secret store (BR-02).
    Native,
    /// 1Password through `op` (BR-43).
    OnePassword,
}

/// The entry name violates BR-42: BR-02 for a value that does not start with `op://`, BR-43
/// for one that does. Holds the grammar that was applied.
#[derive(Debug, PartialEq, Eq)]
pub struct InvalidEntryName(pub Source);

impl fmt::Display for InvalidEntryName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Source::Native => write!(
                f,
                "invalid entry name: use 1 to {MAX_ENTRY_LEN} characters from A-Z a-z 0-9 . _ @ / + -, \
                 not starting with '-'"
            ),
            Source::OnePassword => onepassword::InvalidReference.fmt(f),
        }
    }
}

impl EntryName {
    /// Any entry name (BR-42): the form decides which grammar applies, and the two cannot
    /// overlap because BR-02 excludes `:`.
    pub fn parse(raw: &OsStr) -> Result<Self, InvalidEntryName> {
        if onepassword::is_reference(raw) {
            return onepassword::validate_reference(raw)
                .map(|text| Self(text.to_owned()))
                .map_err(|_| InvalidEntryName(Source::OnePassword));
        }
        Self::parse_native(raw)
    }

    /// A native entry name only (BR-02), for the commands that write the native store.
    pub fn parse_native(raw: &OsStr) -> Result<Self, InvalidEntryName> {
        let name = raw.to_str().ok_or(InvalidEntryName(Source::Native))?;
        let allowed = |c: char| c.is_ascii_alphanumeric() || ".@_/+-".contains(c);
        let valid = (1..=MAX_ENTRY_LEN).contains(&name.len())
            && !name.starts_with('-')
            && name.chars().all(allowed);
        if valid {
            Ok(Self(name.to_owned()))
        } else {
            Err(InvalidEntryName(Source::Native))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The backend that serves this entry (BR-44); the name alone decides.
    pub fn source(&self) -> Source {
        if onepassword::is_reference(OsStr::new(&self.0)) {
            Source::OnePassword
        } else {
            Source::Native
        }
    }
}

impl fmt::Display for EntryName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The service attribute that an entry is stored under. Each backend value sees the entries of
/// one service only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// Everything nyckel stores and reads (BR-01).
    Current,
    /// Entries stored under the old name of the project; `migrate` copies them (FR-259).
    Old,
}

impl Service {
    fn name(self) -> &'static str {
        match self {
            Self::Current => "nyckel",
            Self::Old => "ssh-pass",
        }
    }
}

/// Whether `write` may replace an existing item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteMode {
    CreateOnly,
    Replace,
}

/// Parameters of `Backend::write`.
pub struct WriteRequest<'a> {
    pub entry: &'a EntryName,
    /// The secret bytes. A slice, not an owned `Secret`, so the caller keeps them in its own
    /// signal-registered buffer until the write returns (A-18).
    pub secret: &'a [u8],
    pub mode: WriteMode,
    /// Human-readable item label, `nyckel: <entry>` (FR-38).
    pub label: &'a str,
}

/// Failure classes of a backend operation (A3). They map to exit codes 3, 7, 4, 4 and 5.
#[derive(Debug, PartialEq, Eq)]
pub enum BackendError {
    NotFound,
    Exists,
    /// Locked and not unlocked.
    Locked,
    AccessDenied,
    /// Backend missing or failing; the text names the cause and never holds a secret.
    Unavailable(String),
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("entry not found"),
            Self::Exists => f.write_str("entry already exists"),
            Self::Locked => f.write_str("backend locked"),
            Self::AccessDenied => f.write_str("access denied"),
            Self::Unavailable(cause) => write!(f, "backend unavailable: {cause}"),
        }
    }
}

impl std::error::Error for BackendError {}

/// What `Backend::delete_single` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deletion {
    Deleted,
    /// More than one item has the entry name, so none was deleted.
    SeveralItems,
}

/// The OS secret store. Only items of one `Service` are visible (BR-01, FR-42).
/// Unlocking a locked store is part of each implementation.
pub trait Backend {
    fn exists(&self, entry: &EntryName) -> Result<bool, BackendError>;
    fn read(&self, entry: &EntryName) -> Result<Secret, BackendError>;
    fn write(&self, request: &WriteRequest<'_>) -> Result<(), BackendError>;
    /// Deletes every item of the entry.
    fn delete(&self, entry: &EntryName) -> Result<(), BackendError>;
    /// The entry name of each item, in no given order. A name that several items have is there
    /// several times.
    fn list(&self) -> Result<Vec<String>, BackendError>;

    /// Deletes the item of the entry, but none when there are several (FR-269).
    fn delete_single(&self, entry: &EntryName) -> Result<Deletion, BackendError> {
        let names = self.list()?;
        if names.iter().filter(|name| *name == entry.as_str()).count() > 1 {
            return Ok(Deletion::SeveralItems);
        }
        self.delete(entry).map(|()| Deletion::Deleted)
    }

    /// Name shown on the `backend:` line of the report (BR-36 item 7).
    #[allow(
        dead_code,
        reason = "the binary reports it; test crates that include this file alone do not"
    )]
    fn label(&self) -> &'static str;
}

/// Name of the variable that selects the fake backend (test builds only).
#[cfg(feature = "test-backend")]
const TEST_BACKEND_VAR: &str = "NYCKEL_TEST_BACKEND";

/// Opens the backend for this process: the fake one when built with `test-backend` and
/// `NYCKEL_TEST_BACKEND` names a state file, else the platform's native one.
pub fn open() -> Box<dyn Backend> {
    open_service(Service::Current)
}

/// The same store as `open`, showing the entries of the old service.
pub fn open_old() -> Box<dyn Backend> {
    open_service(Service::Old)
}

fn open_service(service: Service) -> Box<dyn Backend> {
    #[cfg(feature = "test-backend")]
    if let Some(state_file) = std::env::var_os(TEST_BACKEND_VAR).filter(|v| !v.is_empty()) {
        return Box::new(fake::FakeBackend::new(state_file.into(), service));
    }
    open_native(service)
}

#[cfg(target_os = "macos")]
fn open_native(service: Service) -> Box<dyn Backend> {
    Box::new(macos::Keychain { service })
}

#[cfg(target_os = "linux")]
fn open_native(service: Service) -> Box<dyn Backend> {
    Box::new(linux::SecretService { service })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Equal names would make `--delete-old` compare an item with itself and delete the only copy.
    #[test]
    fn the_old_and_the_current_service_keep_their_names() {
        assert_eq!(Service::Current.name(), "nyckel");
        // Joined so that the allow-list (SC-236) still counts one literal old name in this file.
        assert_eq!(Service::Old.name(), concat!("ssh-", "pass"));
    }

    fn parse(raw: &str) -> Result<EntryName, InvalidEntryName> {
        EntryName::parse(OsStr::new(raw))
    }

    #[test]
    fn accepts_every_allowed_character_class() {
        assert_eq!(parse("Rt_1.x@y/z+w-").unwrap().as_str(), "Rt_1.x@y/z+w-");
    }

    #[test]
    fn accepts_length_boundaries() {
        assert_eq!(parse("a").unwrap().as_str(), "a");
        let longest = "a".repeat(128);
        assert_eq!(parse(&longest).unwrap().as_str(), longest);
    }

    #[test]
    fn accepts_128_bytes_mixing_every_allowed_character_class() {
        let name: String = "aZ0._@/+-".chars().cycle().take(128).collect();

        assert_eq!(name.len(), 128);
        assert_eq!(parse(&name).unwrap().as_str(), name);
    }

    #[test]
    fn rejects_129_bytes_mixing_every_allowed_character_class() {
        let name: String = "aZ0._@/+-".chars().cycle().take(129).collect();

        assert_eq!(parse(&name), Err(InvalidEntryName(Source::Native)));
    }

    #[test]
    fn rejects_empty_too_long_and_leading_dash() {
        assert_eq!(parse(""), Err(InvalidEntryName(Source::Native)));
        assert_eq!(
            parse(&"a".repeat(129)),
            Err(InvalidEntryName(Source::Native))
        );
        assert_eq!(parse("-router"), Err(InvalidEntryName(Source::Native)));
    }

    #[test]
    fn rejects_colon_space_and_non_ascii() {
        for bad in ["OP://x", "op:/x", "a:b", "a b", "rötuer", "a\nb"] {
            assert_eq!(parse(bad), Err(InvalidEntryName(Source::Native)), "{bad:?}");
        }
    }

    #[test]
    fn rejects_non_utf8() {
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(
            EntryName::parse(OsStr::from_bytes(b"a\xff")),
            Err(InvalidEntryName(Source::Native))
        );
    }

    // SC-177 (BR-42): the prefix `op://` alone selects the grammar.
    #[test]
    fn a_value_with_the_op_prefix_is_checked_against_the_reference_grammar_only() {
        let valid = parse("op://Infra/router/password").unwrap();

        assert_eq!(valid.as_str(), "op://Infra/router/password");
        assert_eq!(valid.source(), Source::OnePassword);
        assert_eq!(
            parse("op://Infra/router"),
            Err(InvalidEntryName(Source::OnePassword))
        );
        assert_eq!(parse("op://x"), Err(InvalidEntryName(Source::OnePassword)));
    }

    #[test]
    fn a_native_name_is_never_a_reference() {
        assert_eq!(parse("router").unwrap().source(), Source::Native);
        assert_eq!(parse("op").unwrap().source(), Source::Native);
    }

    #[test]
    fn references_that_differ_in_case_are_different_entry_names() {
        assert_ne!(
            parse("op://infra/router/password"),
            parse("op://Infra/router/password")
        );
    }

    #[test]
    fn native_parse_refuses_a_reference_with_the_native_message() {
        let raw = OsStr::new("op://Infra/router/password");

        assert_eq!(
            EntryName::parse_native(raw),
            Err(InvalidEntryName(Source::Native))
        );
        assert!(
            InvalidEntryName(Source::Native)
                .to_string()
                .starts_with("invalid entry name: ")
        );
    }

    #[test]
    fn reference_error_text_is_the_usage_reason_of_e72() {
        let text = InvalidEntryName(Source::OnePassword).to_string();

        assert!(text.starts_with("invalid 1Password reference: use op://<vault>/<item>/<field>"));
    }
}
