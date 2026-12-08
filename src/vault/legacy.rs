//! Migration of version-1 blobs.
//!
//! Older projseal releases derived a key per file straight from the master
//! password with Argon2id. Those blobs still open (we keep the password in the
//! session), but they would stop opening after a password change, so they are
//! re-sealed under the vault data key first.

use std::path::Path;

use crate::crypto::aead::{hash_hex, migrate_blob, read_meta, DEK_LEN};
use crate::crypto::algo::Algorithm;
use crate::vault::index::{now_unix, VaultIndex};

#[derive(Debug, Clone, Default)]
pub struct MigrateReport {
    pub migrated: usize,
    pub failed: usize,
    pub errors: Vec<String>,
}

impl MigrateReport {
    pub fn is_clean(&self) -> bool {
        self.failed == 0
    }
}

/// Number of blobs still using the legacy per-file password key.
pub fn legacy_blobs(root: &Path) -> usize {
    let Ok(index) = VaultIndex::load(root) else {
        return 0;
    };
    let blob_dir = index.blob_dir();
    index
        .files
        .keys()
        .filter(|key| {
            let blob = blob_dir.join(format!("{key}.blob"));
            read_meta(&blob).map(|meta| meta.is_legacy()).unwrap_or(false)
        })
        .count()
}

/// Re-seal every legacy blob in a project under the vault data key.
pub fn migrate_project(
    root: &Path,
    dek: &[u8; DEK_LEN],
    secret: &[u8],
    cipher: Algorithm,
) -> MigrateReport {
    let mut report = MigrateReport::default();
    let mut index = match VaultIndex::load(root) {
        Ok(index) => index,
        Err(error) => {
            report.errors.push(format!("{}: {error}", root.display()));
            return report;
        }
    };

    let blob_dir = index.blob_dir();
    let entries: Vec<(String, std::path::PathBuf)> = index
        .files
        .iter()
        .map(|(key, entry)| (key.clone(), entry.rel_path.clone()))
        .collect();

    let mut changed = false;
    for (key, rel) in entries {
        let blob = blob_dir.join(format!("{key}.blob"));
        if !blob.is_file() {
            continue;
        }
        let legacy = read_meta(&blob).map(|meta| meta.is_legacy()).unwrap_or(false);
        if !legacy {
            continue;
        }
        match migrate_blob(&blob, secret, dek, cipher) {
            Ok(hash) => {
                if let Some(entry) = index.files.get_mut(&key) {
                    entry.content_hash = hash_hex(&hash);
                    entry.cipher = cipher;
                    entry.sealed_at = now_unix();
                }
                report.migrated += 1;
                changed = true;
                let _ = rel;
            }
            Err(error) => {
                report.failed += 1;
                report.errors.push(format!("{key}: {error}"));
            }
        }
    }

    if changed {
        if let Err(error) = index.save() {
            report.failed += 1;
            report.errors.push(format!("save index: {error}"));
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aead::seal_path;
    use crate::crypto::blob::{MAGIC, LEGACY_HEADER_LEN, LEGACY_VERSION, SALT_LEN};
    use crate::crypto::kdf::{derive_master_key, KdfParams};
    use crate::vault::index::{VaultIndex, PROJSEAL_DIR};
    use std::fs;

    const DEK: [u8; DEK_LEN] = [5u8; DEK_LEN];

    /// Write a blob in the old v1 format: key = Argon2id(password, salt).
    fn write_legacy_blob(root: &Path, rel: &str, secret: &[u8], contents: &[u8]) {
        let params = KdfParams {
            m_cost_kib: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
        };
        let salt = [1u8; 16];
        let nonce = [2u8; 24];
        let key = derive_master_key(secret, &salt, &params).unwrap();

        // Version 1 layout, written byte by byte: magic, version, kdf marker,
        // m/t/p costs, salt, nonce, length, then ciphertext with no AAD.
        let mut out = Vec::with_capacity(LEGACY_HEADER_LEN + contents.len());
        out.extend_from_slice(MAGIC);
        out.push(LEGACY_VERSION);
        out.push(1);
        out.extend_from_slice(&params.m_cost_kib.to_le_bytes());
        out.push(params.t_cost as u8);
        out.push(params.p_cost as u8);
        out.extend_from_slice(&salt[..SALT_LEN]);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&(contents.len() as u32).to_le_bytes());
        assert_eq!(out.len(), LEGACY_HEADER_LEN);

        let body = Algorithm::XChaCha20Poly1305
            .encrypt(&key, &nonce, &[], contents)
            .unwrap();
        let dir = root.join(PROJSEAL_DIR).join("blobs");
        fs::create_dir_all(&dir).unwrap();
        out.extend_from_slice(&body);
        fs::write(
            dir.join(format!("{}.blob", crate::crypto::aead::blob_key(Path::new(rel)))),
            out,
        )
        .unwrap();
    }

    #[test]
    fn legacy_blobs_are_migrated_and_still_readable() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let secret = b"old-password";
        write_legacy_blob(&root, ".env", secret, b"SECRET=legacy");

        let mut index = VaultIndex::default();
        index.root = root.clone();
        index.files.insert(
            crate::crypto::aead::blob_key(Path::new(".env")),
            crate::vault::index::FileEntry {
                rel_path: ".env".into(),
                size: 13,
                mtime: 0,
                content_hash: String::new(),
                cipher: Algorithm::XChaCha20Poly1305,
                sealed_at: 0,
            },
        );
        index.save().unwrap();

        assert_eq!(legacy_blobs(&root), 1);
        let report = migrate_project(&root, &DEK, secret, Algorithm::Aes256Gcm);
        assert_eq!(report.migrated, 1, "{:?}", report.errors);
        assert!(report.is_clean());
        assert_eq!(legacy_blobs(&root), 0);

        let reloaded = VaultIndex::load(&root).unwrap();
        let entry = reloaded.entry_for(Path::new(".env")).unwrap();
        assert!(!entry.is_legacy());
        assert_eq!(entry.cipher, Algorithm::Aes256Gcm);

        let blob = reloaded.blob_dir().join(format!(
            "{}.blob",
            crate::crypto::aead::blob_key(Path::new(".env"))
        ));
        let restored =
            crate::crypto::aead::unseal_blob(&root, Path::new(".env"), &blob, &DEK, b"ignored")
                .unwrap();
        assert_eq!(fs::read(restored).unwrap(), b"SECRET=legacy");
    }

    #[test]
    fn modern_blobs_are_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let path = root.join(".env");
        fs::write(&path, b"X").unwrap();
        let blob_dir = root.join(PROJSEAL_DIR).join("blobs");
        let sealed = seal_path(&root, &path, &DEK, &blob_dir, Algorithm::default()).unwrap();

        let mut index = VaultIndex::default();
        index.root = root.clone();
        index.record_sealed(&sealed.rel, 1, sealed.content_hash, Algorithm::default());
        index.save().unwrap();

        let report = migrate_project(&root, &DEK, b"whatever", Algorithm::Aes256Gcm);
        assert_eq!(report.migrated, 0);
        assert!(report.is_clean());
    }
}
