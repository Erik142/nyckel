//! Linux Secret Service backend. Placeholder until the native-backend task; always `Unavailable`.

use super::{Backend, BackendError, EntryName, WriteRequest};
use crate::secret::Secret;

pub struct SecretService;

fn unavailable<T>() -> Result<T, BackendError> {
    Err(BackendError::Unavailable(
        "Linux Secret Service backend not implemented yet".into(),
    ))
}

impl Backend for SecretService {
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
