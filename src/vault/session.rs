use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::crypto::aead::DEK_LEN;

/// In-memory unlock session.
///
/// `dek` is the vault data key that actually encrypts files. `secret` is the
/// master password, kept only so version-1 blobs (per-file Argon2 keys) can
/// still be opened and migrated. Both are zeroized on drop.
pub struct Session {
    pub dek: Zeroizing<[u8; DEK_LEN]>,
    pub secret: Zeroizing<Vec<u8>>,
    /// Projects whose plaintext is currently on disk.
    pub open: Vec<PathBuf>,
}

impl Session {
    pub fn new(dek: Zeroizing<[u8; DEK_LEN]>, secret: Zeroizing<Vec<u8>>) -> Self {
        Session {
            dek,
            secret,
            open: Vec::new(),
        }
    }

    pub fn is_open(&self, root: &Path) -> bool {
        self.open.iter().any(|path| path == root)
    }

    pub fn mark_open(&mut self, root: PathBuf) {
        if !self.is_open(&root) {
            self.open.push(root);
        }
    }

    pub fn mark_closed(&mut self, root: &Path) {
        self.open.retain(|path| path != root);
    }
}
