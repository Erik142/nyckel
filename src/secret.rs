//! Zeroizing secret buffer (FR-47). Every secret held by ssh-pass's own code lives in this type.

use zeroize::Zeroize;

/// Secret bytes, overwritten with zeros on `zeroize` and on drop. No `Debug`, `Clone` or
/// `Display`, so a secret cannot reach a log line by accident.
pub struct Secret {
    bytes: Box<[u8]>,
}

impl Secret {
    /// Takes ownership of `bytes`: the secret is copied into an exact-size allocation and the
    /// source buffer, including its spare capacity, is zeroed.
    pub fn new(mut bytes: Vec<u8>) -> Self {
        let exact: Box<[u8]> = bytes.as_slice().into();
        bytes.zeroize();
        Self { bytes: exact }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Overwrites every byte with 0x00. Also called by `Drop` and by the signal path (FR-70).
    pub fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CANARY: &[u8] = b"canary-7f3a9c";

    #[test]
    fn zeroize_overwrites_every_byte_and_keeps_length() {
        let mut secret = Secret::new(CANARY.to_vec());
        assert_eq!(secret.as_bytes(), CANARY);

        secret.zeroize();

        assert_eq!(secret.as_bytes(), &[0u8; 13]);
    }

    #[test]
    fn empty_secret_is_allowed_at_this_layer() {
        let secret = Secret::new(Vec::new());
        assert!(secret.as_bytes().is_empty());
    }
}
