//! What the picker offers: the entries of the native store and every 1Password reference that the
//! configuration names (BR-59).

use std::ffi::OsStr;

use crate::backend::{BackendError, EntryName};
use crate::config::Config;
use crate::error::{Failure, code};

/// The offered entries, at least one.
#[derive(Debug, PartialEq, Eq)]
pub struct Offer {
    pub entries: Vec<EntryName>,
    /// Why there are no native entries, when the store could not be listed (FR-291).
    pub list_failure: Option<BackendError>,
}

impl Offer {
    /// The header line that tells why there are no native entries.
    pub fn unlisted_line(&self) -> Option<String> {
        let error = self.list_failure.as_ref()?;
        Some(format!("the native entries cannot be listed: {error}"))
    }
}

/// Puts `listed`, the answer of the native store, before the references of `config`. Fails when
/// there is nothing to offer (E-99, E-100).
pub fn offer(listed: Result<Vec<String>, BackendError>, config: &Config) -> Result<Offer, Failure> {
    let (names, list_failure) = match listed {
        Ok(names) => (names, None),
        Err(error) => (Vec::new(), Some(error)),
    };
    let mut entries = native_entries(names);
    entries.extend(config.references().into_iter().cloned());
    match list_failure {
        Some(error) if entries.is_empty() => Err(Failure::from(&error)),
        None if entries.is_empty() => {
            let message = "no entries to choose from";
            Err(Failure::new(code::ENTRY_NOT_FOUND, message))
        }
        list_failure => Ok(Offer {
            entries,
            list_failure,
        }),
    }
}

/// The valid names of the store in ascending byte order, each once.
fn native_entries(mut names: Vec<String>) -> Vec<EntryName> {
    names.sort_unstable();
    names.dedup();
    let valid = names
        .iter()
        .filter_map(|name| EntryName::parse_native(OsStr::new(name)).ok());
    valid.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_valid_names_are_offered_once_in_byte_order() {
        let names = ["b", "a", "not valid", "B", "op://V/i/f", "a"].map(String::from);

        let offer = offer(Ok(names.to_vec()), &crate::config::load(None).unwrap()).unwrap();

        let shown: Vec<&str> = offer.entries.iter().map(EntryName::as_str).collect();
        assert_eq!(shown, ["B", "a", "b"]);
        assert_eq!(offer.list_failure, None);
    }
}
