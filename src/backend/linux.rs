//! Linux Secret Service backend: items live in the default collection with attributes
//! `service=nyckel` and `account=<entry>` (BR-01, FR-40). Items outside the `Service` of the
//! backend never match the searches below, so they are invisible (FR-42). A locked collection is
//! unlocked through the provider's `Unlock` prompt before any operation (FR-65). Client choice
//! and rationale: docs/decisions/linux-backend.md.

use std::collections::HashMap;

use secret_service::blocking::{Collection, Item, SecretService as Client};
use secret_service::{EncryptionType, Error};
use zbus::DBusError as _;

use super::{Backend, BackendError, Deletion, EntryName, Service, WriteMode, WriteRequest};
use crate::secret::Secret;

const SERVICE_ATTR: &str = "service";
const ACCOUNT_ATTR: &str = "account";
const CONTENT_TYPE: &str = "text/plain";
const DBUS_ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

pub struct SecretService {
    pub service: Service,
}

/// Failure classes of E-10 (exit 4) and E-11 (exit 5). A dismissed prompt and a collection that
/// stays locked are `Locked`; everything else, including `NoReply`, `Timeout`, a missing bus or
/// a missing provider, is `Unavailable` and names the cause. Cause texts hold no secret.
impl From<Error> for BackendError {
    fn from(err: Error) -> Self {
        let denied = match &err {
            Error::Zbus(zbus::Error::MethodError(name, ..)) => name.as_str() == DBUS_ACCESS_DENIED,
            Error::Zbus(zbus::Error::FDO(fdo)) => fdo.name().as_str() == DBUS_ACCESS_DENIED,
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

/// True when every `;`-separated entry of a D-Bus address list is a `unix:` address (NFR-10:
/// `tcp:`, `nonce-tcp:`, `unixexec:` and any other transport are refused).
fn is_unix_only(address: &str) -> bool {
    let mut entries = address.split(';').filter(|e| !e.is_empty()).peekable();
    entries.peek().is_some() && entries.all(|e| e.starts_with("unix:"))
}

/// Refuses a session bus address that is not Unix-domain. An unset or empty variable falls back
/// to the client's default, `$XDG_RUNTIME_DIR/bus`, which is a Unix socket.
fn check_bus_address(address: Option<&str>) -> Result<(), BackendError> {
    match address {
        Some(a) if !a.is_empty() && !is_unix_only(a) => Err(BackendError::Unavailable(
            "Secret Service: unsupported bus address scheme".into(),
        )),
        _ => Ok(()),
    }
}

/// Checks the bus address, then runs `op` on the unlocked default collection. A panic inside the
/// client (it unwraps the prompt signal stream when the bus drops) becomes `Unavailable` instead
/// of exit 101; unwinding drops, and so zeroizes, every `Secret` alive in the call. The release
/// profile keeps the default `panic = "unwind"`; with `abort` this guard would do nothing.
fn with_collection<T>(
    op: impl for<'a> FnOnce(&'a Collection<'a>) -> Result<T, BackendError>,
) -> Result<T, BackendError> {
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").ok();
    check_bus_address(address.as_deref())?;
    guard_panics(|| connect_and_run(op))
}

fn guard_panics<T>(f: impl FnOnce() -> Result<T, BackendError>) -> Result<T, BackendError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|_| {
        Err(BackendError::Unavailable(
            "Secret Service: client failed unexpectedly".into(),
        ))
    })
}

/// Connects, opens the default collection and unlocks it when needed, then runs `op`.
/// The session uses Diffie-Hellman transfer encryption so secrets do not cross the bus in clear.
fn connect_and_run<T>(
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

/// Items of `service`, narrowed to one entry when `entry` is given.
fn find<'a>(
    collection: &'a Collection<'a>,
    service: Service,
    entry: Option<&EntryName>,
) -> Result<Vec<Item<'a>>, BackendError> {
    let mut attributes = HashMap::from([(SERVICE_ATTR, service.name())]);
    if let Some(entry) = entry {
        attributes.insert(ACCOUNT_ATTR, entry.as_str());
    }
    Ok(collection.search_items(attributes)?)
}

impl Backend for SecretService {
    fn exists(&self, entry: &EntryName) -> Result<bool, BackendError> {
        with_collection(|c| Ok(!find(c, self.service, Some(entry))?.is_empty()))
    }

    fn read(&self, entry: &EntryName) -> Result<Secret, BackendError> {
        with_collection(|c| read_secret(c, self.service, entry))
    }

    fn write(&self, request: &WriteRequest<'_>) -> Result<(), BackendError> {
        with_collection(|c| write_item(c, self.service, request))
    }

    fn delete(&self, entry: &EntryName) -> Result<(), BackendError> {
        with_collection(|c| delete_items(c, self.service, entry))
    }

    fn list(&self) -> Result<Vec<String>, BackendError> {
        with_collection(|c| list_names(c, self.service))
    }

    fn delete_single(&self, entry: &EntryName) -> Result<Deletion, BackendError> {
        with_collection(|c| delete_single_item(c, self.service, entry))
    }

    fn label(&self) -> &'static str {
        "Secret Service"
    }
}

fn read_secret<'a>(
    c: &'a Collection<'a>,
    service: Service,
    entry: &EntryName,
) -> Result<Secret, BackendError> {
    let items = find(c, service, Some(entry))?;
    let item = items.first().ok_or(BackendError::NotFound)?;
    Ok(Secret::new(item.get_secret()?))
}

fn write_item<'a>(
    c: &'a Collection<'a>,
    service: Service,
    request: &WriteRequest<'_>,
) -> Result<(), BackendError> {
    let replace = request.mode == WriteMode::Replace;
    // The Secret Service `replace` flag only replaces an item with identical attributes;
    // without it a second item would be created, so create-only checks first.
    if !replace && !find(c, service, Some(request.entry))?.is_empty() {
        return Err(BackendError::Exists);
    }
    let attributes = HashMap::from([
        (SERVICE_ATTR, service.name()),
        (ACCOUNT_ATTR, request.entry.as_str()),
    ]);
    let created = c.create_item(
        request.label,
        attributes,
        request.secret,
        replace,
        CONTENT_TYPE,
    )?;
    if replace {
        return Ok(());
    }
    // Another create-only call may have passed the check above at the same time. The service
    // does not refuse a second item, so look again: when any other item of this entry exists,
    // withdraw the one just created. Of two racing calls both may withdraw, which fails closed
    // (both report `Exists`, nothing is stored, a retry works); one never overwrites the other.
    let found = find(c, service, Some(request.entry))?;
    if has_other(&created.item_path, found.iter().map(|item| &item.item_path)) {
        created.delete()?;
        return Err(BackendError::Exists);
    }
    Ok(())
}

/// True when `found` holds an item path other than `mine`.
fn has_other<'p, P: PartialEq + 'p>(mine: &P, mut found: impl Iterator<Item = &'p P>) -> bool {
    found.any(|path| path != mine)
}

fn delete_items<'a>(
    c: &'a Collection<'a>,
    service: Service,
    entry: &EntryName,
) -> Result<(), BackendError> {
    let items = find(c, service, Some(entry))?;
    if items.is_empty() {
        return Err(BackendError::NotFound);
    }
    items.iter().try_for_each(|item| Ok(item.delete()?))
}

/// One search decides and names the item to delete, so an item that another program adds at the
/// same time is never deleted with it.
fn delete_single_item<'a>(
    c: &'a Collection<'a>,
    service: Service,
    entry: &EntryName,
) -> Result<Deletion, BackendError> {
    match find(c, service, Some(entry))?.as_slice() {
        [] => Err(BackendError::NotFound),
        [item] => {
            item.delete()?;
            Ok(Deletion::Deleted)
        }
        _ => Ok(Deletion::SeveralItems),
    }
}

/// The entry name of each item, in byte order.
fn list_names<'a>(c: &'a Collection<'a>, service: Service) -> Result<Vec<String>, BackendError> {
    let mut names = Vec::new();
    for item in find(c, service, None)? {
        names.extend(item.get_attributes()?.remove(ACCOUNT_ATTR));
    }
    names.sort_unstable();
    Ok(names)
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
    fn access_denied_wrapped_in_zbus_error_is_access_denied() {
        let err = Error::Zbus(zbus::Error::FDO(Box::new(fdo::Error::AccessDenied(
            "no".into(),
        ))));
        assert_eq!(BackendError::from(err), BackendError::AccessDenied);
    }

    #[test]
    fn no_reply_and_timeout_are_unavailable_with_their_cause() {
        for (err, cause) in [
            (fdo::Error::NoReply("gone".into()), "gone"),
            (fdo::Error::Timeout("slow".into()), "slow"),
        ] {
            let text = unavailable_text(Error::ZbusFdo(err));
            assert!(text.starts_with("Secret Service: "), "{text}");
            assert!(text.contains(cause), "{text}");
        }
    }

    // SC-92
    #[test]
    fn only_unix_bus_addresses_are_accepted() {
        let refused = Err(BackendError::Unavailable(
            "Secret Service: unsupported bus address scheme".into(),
        ));
        assert_eq!(check_bus_address(Some("unix:path=/run/user/1/bus")), Ok(()));
        assert_eq!(
            check_bus_address(Some("unix:path=/a;unix:abstract=b")),
            Ok(())
        );
        assert_eq!(check_bus_address(None), Ok(()));
        assert_eq!(check_bus_address(Some("")), Ok(()));
        for bad in [
            "tcp:host=127.0.0.1,port=1",
            "nonce-tcp:host=h,port=1",
            "unixexec:path=/bin/sh",
            "launchd:env=X",
            "unix:path=/a;tcp:host=h,port=1",
            "tcp:host=h,port=1;unix:path=/a",
            ";",
        ] {
            assert_eq!(check_bus_address(Some(bad)), refused, "{bad}");
        }
    }

    #[test]
    fn a_created_item_is_withdrawn_only_when_another_item_of_the_entry_exists() {
        let (mine, other) = ("/item/1", "/item/2");

        assert!(!has_other(&mine, [&mine].into_iter()));
        assert!(!has_other(&mine, std::iter::empty()));
        assert!(has_other(&mine, [&mine, &other].into_iter()));
        assert!(has_other(&mine, [&other].into_iter()));
    }

    #[test]
    fn client_panic_becomes_unavailable() {
        let result: Result<(), _> = guard_panics(|| panic!("bus dropped"));
        assert!(matches!(result, Err(BackendError::Unavailable(t)) if t.contains("failed")));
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
