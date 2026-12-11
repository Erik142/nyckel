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
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

    use super::*;

    const CANARY: &[u8] = b"canary-7f3a9c";

    // SC-67
    #[test]
    fn zeroize_overwrites_every_byte_and_keeps_length() {
        let mut secret = Secret::new(CANARY.to_vec());
        assert_eq!(secret.as_bytes(), CANARY);

        secret.zeroize();

        assert_eq!(secret.as_bytes(), &[0u8; 13]);
    }

    /// Global allocator that captures the content of one watched block when it is freed, i.e.
    /// after `Drop` ran and before the memory is returned. It is the only way to observe the
    /// result of `Drop` without reading freed memory.
    struct SpyAllocator;

    static WATCHED: AtomicUsize = AtomicUsize::new(0);
    static SNAPSHOT: [AtomicU8; 13] = [const { AtomicU8::new(0xAA) }; 13];

    // SAFETY: every call is forwarded unchanged to `System`; the spy only reads the block
    // that is about to be freed, which is valid for `layout.size()` bytes.
    unsafe impl GlobalAlloc for SpyAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: `ptr` is a live block of `layout.size()` bytes until the free below.
            unsafe { capture_if_watched(ptr, layout.size()) };
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    /// Copies the block into `SNAPSHOT` and stops watching, if it is the watched one.
    ///
    /// # Safety
    /// `ptr` must be valid for reads of `size` bytes.
    unsafe fn capture_if_watched(ptr: *mut u8, size: usize) {
        if ptr as usize != WATCHED.load(Ordering::SeqCst) || size != SNAPSHOT.len() {
            return;
        }
        for (i, slot) in SNAPSHOT.iter().enumerate() {
            // SAFETY: guaranteed by the caller, `i < SNAPSHOT.len()`.
            slot.store(unsafe { *ptr.add(i) }, Ordering::SeqCst);
        }
        WATCHED.store(0, Ordering::SeqCst);
    }

    #[global_allocator]
    static SPY: SpyAllocator = SpyAllocator;

    // SC-67
    #[test]
    fn drop_zeroes_the_storage_before_it_is_freed() {
        let secret = Secret::new(CANARY.to_vec());
        assert_eq!(secret.as_bytes(), CANARY);
        WATCHED.store(secret.as_bytes().as_ptr() as usize, Ordering::SeqCst);

        drop(secret);

        let snapshot: Vec<u8> = SNAPSHOT.iter().map(|b| b.load(Ordering::SeqCst)).collect();
        assert_eq!(snapshot, [0u8; 13], "storage was not zeroed by Drop");
    }

    #[test]
    fn empty_secret_is_allowed_at_this_layer() {
        let secret = Secret::new(Vec::new());
        assert!(secret.as_bytes().is_empty());
    }
}
