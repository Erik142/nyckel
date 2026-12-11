//! Linux Secret Service backend: items live in the default collection with attributes
//! `service=ssh-pass` and `account=<entry>` (BR-01, FR-40). Foreign items never match the
//! searches below, so they are invisible (FR-42). A locked collection is unlocked through the
//! provider's `Unlock` prompt before any operation (FR-65). Client choice and rationale:
//! docs/decisions/linux-backend.md.

use std::collections::{BTreeSet, HashMap};

use secret_service::blocking::{Collection, Item, SecretService as Client};
use secret_service::{EncryptionType, Error};
use zbus::DBusError as _;

use super::{Backend, BackendError, EntryName, WriteMode, WriteRequest};
use crate::secret::Secret;

const NAMESPACE: &str = "ssh-pass";
const SERVICE_ATTR: &str = "service";
const ACCOUNT_ATTR: &str = "account";
const CONTENT_TYPE: &str = "text/plain";
const DBUS_ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

pub struct SecretService;

/// Failure classes of E-10 (exit 4) and E-11 (exit 5). A dismissed prompt and a collection that
/// stays locked are `Locked`; everything else, including `NoReply`, `Timeout`, a missing bus or
/// a missing provider, is `Unavailable` and names the cause. Cause texts hold no secret.
impl From<Error> for BackendError {
    fn from(err: Error) -> Self {
        let denied = match &err {
            Error::Zbus(zbus::Error::MethodError(name, ..)) => name.as_str() == DBUS_ACCESS_DENIED,
            Error::ZbusFdo(fdo) => fdo.name().as_str() == DBUS_ACCESS_DENIED,
            _ => false,
        };
        match err {
            Error::Locked | Error::Prompt => Self::Locked,
            _ if denied => Self::AccessDenied,
            Error::NoResult => Self::Unavailable("Secret Service has no default collection".into()),
            other => Self::Unavailable(format!("Secret Service: {other}")),
        }
    }
}

/// Connects, opens the default collection and unlocks it when needed, then runs `op`.
/// The session uses Diffie-Hellman transfer encryption so secrets do not cross the bus in clear.
fn with_collection<T>(
    op: impl for<'a> FnOnce(&'a Collection<'a>) -> Result<T, BackendError>,
) -> Result<T, BackendError> {
    let client = Client::connect(EncryptionType::Dh)?;
    let collection = client.get_default_collection()?;
    if collection.is_locked()? {
        collection.unlock()?;
        if collection.is_locked()? {
            return Err(BackendError::Locked);
        }
    }
    op(&collection)
}

/// Items of the `ssh-pass` namespace, narrowed to one entry when `entry` is given.
fn find<'a>(
    collection: &'a Collection<'a>,
    entry: Option<&EntryName>,
) -> Result<Vec<Item<'a>>, BackendError> {
    let mut attributes = HashMap::from([(SERVICE_ATTR, NAMESPACE)]);
    if let Some(entry) = entry {
        attributes.insert(ACCOUNT_ATTR, entry.as_str());
    }
    Ok(collection.search_items(attributes)?)
}

impl Backend for SecretService {
    fn exists(&self, entry: &EntryName) -> Result<bool, BackendError> {
        with_collection(|c| Ok(!find(c, Some(entry))?.is_empty()))
    }

    fn read(&self, entry: &EntryName) -> Result<Secret, BackendError> {
        with_collection(|c| read_secret(c, entry))
    }

    fn write(&self, request: &WriteRequest<'_>) -> Result<(), BackendError> {
        with_collection(|c| write_item(c, request))
    }

    fn delete(&self, entry: &EntryName) -> Result<(), BackendError> {
        with_collection(|c| delete_items(c, entry))
    }

    fn list(&self) -> Result<Vec<String>, BackendError> {
        with_collection(list_names)
    }
}

fn read_secret<'a>(c: &'a Collection<'a>, entry: &EntryName) -> Result<Secret, BackendError> {
    let items = find(c, Some(entry))?;
    let item = items.first().ok_or(BackendError::NotFound)?;
    Ok(Secret::new(item.get_secret()?))
}

fn write_item<'a>(c: &'a Collection<'a>, request: &WriteRequest<'_>) -> Result<(), BackendError> {
    let replace = request.mode == WriteMode::Replace;
    // The Secret Service `replace` flag only replaces an item with identical attributes;
    // without it a second item would be created, so create-only checks first.
    if !replace && !find(c, Some(request.entry))?.is_empty() {
        return Err(BackendError::Exists);
    }
    let attributes = HashMap::from([
        (SERVICE_ATTR, NAMESPACE),
        (ACCOUNT_ATTR, request.entry.as_str()),
    ]);
    let secret = request.secret.as_bytes();
    c.create_item(request.label, attributes, secret, replace, CONTENT_TYPE)?;
    Ok(())
}

fn delete_items<'a>(c: &'a Collection<'a>, entry: &EntryName) -> Result<(), BackendError> {
    let items = find(c, Some(entry))?;
    if items.is_empty() {
        return Err(BackendError::NotFound);
    }
    items.iter().try_for_each(|item| Ok(item.delete()?))
}

/// Entry names, sorted in byte order and without duplicates.
fn list_names<'a>(c: &'a Collection<'a>) -> Result<Vec<String>, BackendError> {
    let mut names = BTreeSet::new();
    for item in find(c, None)? {
        names.extend(item.get_attributes()?.remove(ACCOUNT_ATTR));
    }
    Ok(names.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use zbus::fdo;

    use super::*;

    fn unavailable_text(err: Error) -> String {
        match BackendError::from(err) {
            BackendError::Unavailable(text) => text,
            other => panic!("expected Unavailable, got {other:?}"),
        }
    }

    #[test]
    fn dismissed_prompt_and_locked_collection_are_locked() {
        assert_eq!(BackendError::from(Error::Prompt), BackendError::Locked);
        assert_eq!(BackendError::from(Error::Locked), BackendError::Locked);
    }

    #[test]
    fn dbus_access_denied_is_access_denied() {
        let err = Error::ZbusFdo(fdo::Error::AccessDenied("no".into()));
        assert_eq!(BackendError::from(err), BackendError::AccessDenied);
    }

    #[test]
    fn no_reply_and_timeout_are_unavailable() {
        for err in [
            Error::ZbusFdo(fdo::Error::NoReply("gone".into())),
            Error::ZbusFdo(fdo::Error::Timeout("slow".into())),
        ] {
            assert!(unavailable_text(err).starts_with("Secret Service: "));
        }
    }

    #[test]
    fn missing_provider_and_missing_default_collection_are_unavailable() {
        assert!(unavailable_text(Error::Unavailable).contains("no secret service provider"));
        assert_eq!(
            unavailable_text(Error::NoResult),
            "Secret Service has no default collection"
        );
    }

    #[test]
    fn missing_bus_socket_is_unavailable() {
        let io = std::io::Error::from(std::io::ErrorKind::NotFound);
        let err = Error::Zbus(zbus::Error::InputOutput(io.into()));
        assert!(matches!(
            BackendError::from(err),
            BackendError::Unavailable(_)
        ));
    }
}
