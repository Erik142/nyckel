//! macOS Keychain backend. Placeholder until the native-backend task; always `Unavailable`.

use super::{Backend, BackendError, EntryName, WriteRequest};
use crate::secret::Secret;

pub struct Keychain;

fn unavailable<T>() -> Result<T, BackendError> {
    Err(BackendError::Unavailable(
        "macOS Keychain backend not implemented yet".into(),
    ))
}

impl Backend for Keychain {
    fn exists(&self, _entry: &EntryName) -> Result<bool, BackendError> {
        unavailable()
    }
    fn read(&self, _entry: &EntryName) -> Result<Secret, BackendError> {
        unavailable()
    }
    fn write(&self, _request: &WriteRequest<'_>) -> Result<(), BackendError> {
        unavailable()
    }
    fn delete(&self, _entry: &EntryName) -> Result<(), BackendError> {
        unavailable()
    }
    fn list(&self) -> Result<Vec<String>, BackendError> {
        unavailable()
    }
}
