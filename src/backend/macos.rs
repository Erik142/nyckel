//! macOS Keychain backend: generic password items in the operator's default keychain.
//!
//! Items carry service `nyckel`, account = entry name and label `nyckel: <entry>`
//! (BR-01, FR-38). Every search is scoped to the default keychain and to one `Service`,
//! so foreign items are never listed, read, changed or deleted (FR-42). A locked keychain is
//! unlocked through the system dialog (FR-41); without a GUI session the system refuses and
//! the failure is reported as `Locked`.

use core_foundation::base::TCFType;
use core_foundation::data::CFData;
use security_framework::base::Error;
use security_framework::item::{
    ItemAddOptions, ItemAddValue, ItemClass, ItemSearchOptions, ItemUpdateOptions, ItemUpdateValue,
    Limit, Location, SearchResult,
};
use security_framework::os::macos::keychain::SecKeychain;

use super::{Backend, BackendError, EntryName, Service, WriteMode, WriteRequest};
use crate::secret::Secret;

/// Key of the account attribute (`kSecAttrAccount`) in a search result dictionary.
const ACCOUNT_KEY: &str = "acct";
/// Key of the service attribute (`kSecAttrService`) in a search result dictionary.
const SERVICE_KEY: &str = "svce";

// OSStatus values from Security/SecBase.h that select a backend error class.
const ERR_USER_CANCELED: i32 = -128;
const ERR_AUTH_FAILED: i32 = -25293;
const ERR_DUPLICATE_ITEM: i32 = -25299;
const ERR_ITEM_NOT_FOUND: i32 = -25300;
const ERR_INTERACTION_NOT_ALLOWED: i32 = -25308;
/// Bit of `SecKeychainGetStatus` that is set while the keychain is unlocked.
const UNLOCK_STATE_STATUS: u32 = 1;

// Declared here because `security-framework` does not wrap the keychain status query.
// Linked through the Security framework that `security-framework-sys` already links.
unsafe extern "C" {
    fn SecKeychainGetStatus(keychain: *mut std::ffi::c_void, status: *mut u32) -> i32;
}

/// The default-keychain backend. The default keychain is resolved per operation.
pub struct Keychain {
    pub service: Service,
}

/// Maps an `OSStatus` to the backend error classes (A3, FR-41, E-10, E-11).
fn classify(code: i32, message: Option<String>) -> BackendError {
    match code {
        ERR_ITEM_NOT_FOUND => BackendError::NotFound,
        ERR_DUPLICATE_ITEM => BackendError::Exists,
        ERR_INTERACTION_NOT_ALLOWED => BackendError::Locked,
        ERR_AUTH_FAILED | ERR_USER_CANCELED => BackendError::AccessDenied,
        _ => BackendError::Unavailable(format!(
            "keychain error {code}: {}",
            message.as_deref().unwrap_or("unknown")
        )),
    }
}

fn map_err(error: Error) -> BackendError {
    classify(error.code(), error.message())
}

/// The error of a failed unlock. macOS reports a wrong password, a cancelled dialog and a session
/// that cannot show the dialog as failed authentication; the keychain is still locked in each case.
fn unlock_error(error: BackendError) -> BackendError {
    match error {
        BackendError::AccessDenied => BackendError::Locked,
        other => other,
    }
}

/// Resolves the default keychain and makes sure it is unlocked, asking the system to show its
/// unlock dialog when it is not. Listing needs this check too: item attributes of a locked
/// keychain can be readable, but a locked store must still report `Locked` (E-10).
fn unlocked_default() -> Result<SecKeychain, BackendError> {
    let mut keychain = SecKeychain::default().map_err(map_err)?;
    let mut status = 0u32;
    // SAFETY: `keychain` owns a valid SecKeychainRef for the whole call and `status` is a
    // live, writable u32 that the callee fills.
    let code =
        unsafe { SecKeychainGetStatus(keychain.as_concrete_TypeRef().cast(), &raw mut status) };
    if code != 0 {
        return Err(map_err(Error::from_code(code)));
    }
    if status & UNLOCK_STATE_STATUS == 0 {
        keychain
            .unlock(None)
            .map_err(|error| unlock_error(map_err(error)))?;
    }
    Ok(keychain)
}

fn item_query(keychain: &SecKeychain, service: Service, entry: &EntryName) -> ItemSearchOptions {
    let mut query = base_query(keychain, service);
    query.account(entry.as_str());
    query
}

/// Generic passwords of `service` in `keychain`, compared case-sensitively.
fn base_query(keychain: &SecKeychain, service: Service) -> ItemSearchOptions {
    let mut query = ItemSearchOptions::new();
    query
        .class(ItemClass::generic_password())
        .service(service.name())
        .case_insensitive(Some(false))
        .keychains(std::slice::from_ref(keychain));
    query
}

fn add_item(
    keychain: &SecKeychain,
    service: Service,
    request: &WriteRequest<'_>,
) -> Result<(), BackendError> {
    let value = ItemAddValue::Data {
        class: ItemClass::generic_password(),
        data: CFData::from_buffer(request.secret),
    };
    ItemAddOptions::new(value)
        .set_service(service.name())
        .set_account_name(request.entry.as_str())
        .set_label(request.label)
        .set_location(Location::FileKeychain(keychain.clone()))
        .add()
        .map_err(map_err)
}

fn update_item(
    keychain: &SecKeychain,
    service: Service,
    request: &WriteRequest<'_>,
) -> Result<(), BackendError> {
    let query = item_query(keychain, service, request.entry);
    let mut update = ItemUpdateOptions::new();
    update
        .set_value(ItemUpdateValue::Data(CFData::from_buffer(request.secret)))
        .set_label(request.label);
    security_framework::item::update_item(&query, &update).map_err(map_err)
}

impl Backend for Keychain {
    fn exists(&self, entry: &EntryName) -> Result<bool, BackendError> {
        let keychain = unlocked_default()?;
        let mut query = item_query(&keychain, self.service, entry);
        match query.limit(1).load_attributes(true).search() {
            Ok(found) => Ok(!found.is_empty()),
            Err(error) => match map_err(error) {
                BackendError::NotFound => Ok(false),
                other => Err(other),
            },
        }
    }

    fn read(&self, entry: &EntryName) -> Result<Secret, BackendError> {
        let keychain = unlocked_default()?;
        let mut query = item_query(&keychain, self.service, entry);
        let found = query.limit(1).load_data(true).search().map_err(map_err)?;
        match found.into_iter().next() {
            // `Secret::new` zeroes the buffer it takes over.
            Some(SearchResult::Data(bytes)) => Ok(Secret::new(bytes)),
            _ => Err(BackendError::NotFound),
        }
    }

    fn write(&self, request: &WriteRequest<'_>) -> Result<(), BackendError> {
        let keychain = unlocked_default()?;
        match request.mode {
            WriteMode::CreateOnly => add_item(&keychain, self.service, request),
            WriteMode::Replace => match update_item(&keychain, self.service, request) {
                Err(BackendError::NotFound) => add_item(&keychain, self.service, request),
                other => other,
            },
        }
    }

    fn delete(&self, entry: &EntryName) -> Result<(), BackendError> {
        let keychain = unlocked_default()?;
        item_query(&keychain, self.service, entry)
            .delete()
            .map_err(map_err)
    }

    fn list(&self) -> Result<Vec<String>, BackendError> {
        let keychain = unlocked_default()?;
        let mut query = base_query(&keychain, self.service);
        let found = match query.limit(Limit::All).load_attributes(true).search() {
            Ok(found) => found,
            Err(error) => return empty_if_not_found(map_err(error)),
        };
        let mut names: Vec<String> = found
            .iter()
            .filter_map(|r| account_of(r, self.service))
            .collect();
        names.sort();
        Ok(names)
    }

    fn label(&self) -> &'static str {
        "macOS Keychain"
    }
}

fn empty_if_not_found(error: BackendError) -> Result<Vec<String>, BackendError> {
    match error {
        BackendError::NotFound => Ok(Vec::new()),
        other => Err(other),
    }
}

/// The account of a result that belongs to `service`; the attribute is re-checked here so that a
/// match the system returned loosely can never leak a foreign item into the list (FR-42).
fn account_of(result: &SearchResult, service: Service) -> Option<String> {
    let attributes = result.simplify_dict()?;
    (attributes.get(SERVICE_KEY).map(String::as_str) == Some(service.name()))
        .then(|| attributes.get(ACCOUNT_KEY).cloned())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_item_not_found() {
        assert_eq!(classify(-25300, None), BackendError::NotFound);
    }

    #[test]
    fn classifies_duplicate_item_as_exists() {
        assert_eq!(classify(-25299, None), BackendError::Exists);
    }

    #[test]
    fn classifies_interaction_not_allowed_as_locked() {
        assert_eq!(classify(-25308, None), BackendError::Locked);
    }

    #[test]
    fn classifies_auth_failed_and_user_canceled_as_access_denied() {
        assert_eq!(classify(-25293, None), BackendError::AccessDenied);
        assert_eq!(classify(-128, None), BackendError::AccessDenied);
    }

    #[test]
    fn a_failed_unlock_leaves_the_keychain_locked() {
        assert_eq!(unlock_error(classify(-25293, None)), BackendError::Locked);
        assert_eq!(unlock_error(classify(-128, None)), BackendError::Locked);
        assert_eq!(
            unlock_error(BackendError::Unavailable("x".into())),
            BackendError::Unavailable("x".into())
        );
    }

    #[test]
    fn classifies_any_other_status_as_unavailable_with_code_and_text() {
        let error = classify(-25294, Some("no such keychain".into()));
        assert_eq!(
            error,
            BackendError::Unavailable("keychain error -25294: no such keychain".into())
        );
    }

    #[test]
    fn unavailable_without_message_says_unknown() {
        assert_eq!(
            classify(-1, None),
            BackendError::Unavailable("keychain error -1: unknown".into())
        );
    }
}
