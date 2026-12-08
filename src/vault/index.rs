use crate::crypto::aead::{blob_key, parse_hash, HASH_LEN};
use crate::crypto::algo::Algorithm;
use crate::crypto::kdf::KdfParams;
use crate::scanner::allowlist::ScanPatterns;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const VAULT_VERSION: u32 = 2;
pub const INDEX_FILE: &str = "project.json";
pub const PROJSEAL_DIR: &str = ".projseal";

/// Per-project metadata persisted at `<root>/.projseal/project.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultIndex {
    pub version: u32,
    pub root: PathBuf,
    #[serde(default)]
    pub kdf: KdfParams,
    #[serde(default)]
    pub build: BuildConfig,
    #[serde(default)]
    pub patterns: ScanPatterns,
    #[serde(default)]
    pub files: HashMap<String, FileEntry>, // key = blob_key(rel)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub rel_path: PathBuf,
    pub size: u64,
    #[serde(default)]
    pub mtime: u64,
    /// BLAKE3 of the sealed plaintext, hex. Empty for entries written by
    /// versions that predate content hashing.
    #[serde(default)]
    pub content_hash: String,
    #[serde(default)]
    pub cipher: Algorithm,
    #[serde(default)]
    pub sealed_at: u64,
}

impl FileEntry {
    pub fn hash(&self) -> Option<[u8; HASH_LEN]> {
        parse_hash(&self.content_hash)
    }

    pub fn is_legacy(&self) -> bool {
        self.content_hash.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildConfig {
    pub mode: BuildMode,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub last_command_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BuildMode {
    Auto,
    Manual,
}

impl Default for BuildConfig {
    fn default() -> Self {
        BuildConfig {
            mode: BuildMode::Auto,
            command: "cargo build".into(),
            last_command_at: 0,
        }
    }
}

impl Default for VaultIndex {
    fn default() -> Self {
        VaultIndex {
            version: VAULT_VERSION,
            root: PathBuf::new(),
            kdf: KdfParams::default(),
            build: BuildConfig::default(),
            patterns: ScanPatterns::default(),
            files: HashMap::new(),
        }
    }
}

impl VaultIndex {
    pub fn blob_dir(&self) -> PathBuf {
        self.root.join(PROJSEAL_DIR).join("blobs")
    }

    pub fn index_path(&self) -> PathBuf {
        self.root.join(PROJSEAL_DIR).join(INDEX_FILE)
    }

    pub fn load(root: &Path) -> Result<VaultIndex> {
        let path = root.join(PROJSEAL_DIR).join(INDEX_FILE);
        let data = std::fs::read(&path)?;
        let index: VaultIndex = serde_json::from_slice(&data)?;
        Ok(index)
    }

    pub fn save(&self) -> Result<()> {
        let path = self.index_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let data = serde_json::to_vec_pretty(self)?;
        crate::crypto::aead::write_atomic(&path, &data)?;
        Ok(())
    }

    pub fn entry_for(&self, rel: &Path) -> Option<&FileEntry> {
        self.files.get(&blob_key(rel))
    }

    /// Hash recorded for `rel`, but only if the blob still exists on disk.
    pub fn sealed_hash(&self, rel: &Path) -> Option<[u8; HASH_LEN]> {
        let key = blob_key(rel);
        let entry = self.files.get(&key)?;
        let hash = entry.hash()?;
        let blob = self.blob_dir().join(format!("{key}.blob"));
        blob.is_file().then_some(hash)
    }

    pub fn record_sealed(
        &mut self,
        rel: &Path,
        size: u64,
        hash: [u8; HASH_LEN],
        cipher: Algorithm,
    ) {
        self.files.insert(
            blob_key(rel),
            FileEntry {
                rel_path: rel.to_path_buf(),
                size,
                mtime: 0,
                content_hash: crate::crypto::aead::hash_hex(&hash),
                cipher,
                sealed_at: now_unix(),
            },
        );
    }

    pub fn forget(&mut self, rel: &Path) -> Option<FileEntry> {
        self.files.remove(&blob_key(rel))
    }

    pub fn sealed_count(&self) -> usize {
        self.files.len()
    }

    pub fn sealed_bytes(&self) -> u64 {
        self.files.values().map(|entry| entry.size).sum()
    }

    pub fn sealed_paths(&self) -> Vec<(PathBuf, PathBuf)> {
        let dir = self.blob_dir();
        self.files
            .iter()
            .map(|(key, entry)| (entry.rel_path.clone(), dir.join(format!("{key}.blob"))))
            .collect()
    }
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_including_hashes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let mut index = VaultIndex::default();
        index.root = root.clone();
        index.record_sealed(
            Path::new(".env"),
            10,
            [3u8; HASH_LEN],
            Algorithm::Aes256Gcm,
        );
        index.save().unwrap();

        let loaded = VaultIndex::load(&root).unwrap();
        assert_eq!(loaded.root, root);
        assert_eq!(loaded.sealed_count(), 1);
        let entry = loaded.entry_for(Path::new(".env")).unwrap();
        assert_eq!(entry.hash(), Some([3u8; HASH_LEN]));
        assert_eq!(entry.cipher, Algorithm::Aes256Gcm);
    }

    #[test]
    fn old_entries_without_hashes_still_load() {
        let json = serde_json::json!({
            "version": 1,
            "root": "C:/proj",
            "files": {
                "abc": { "rel_path": ".env", "size": 7, "mtime": 0 }
            }
        });
        let index: VaultIndex = serde_json::from_value(json).unwrap();
        let entry = index.files.get("abc").unwrap();
        assert!(entry.is_legacy());
        assert_eq!(entry.hash(), None);
    }

    #[test]
    fn sealed_hash_requires_a_blob_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let mut index = VaultIndex::default();
        index.root = root.clone();
        index.record_sealed(Path::new(".env"), 1, [1u8; HASH_LEN], Algorithm::default());
        assert_eq!(index.sealed_hash(Path::new(".env")), None);

        std::fs::create_dir_all(index.blob_dir()).unwrap();
        std::fs::write(
            index.blob_dir().join(format!("{}.blob", blob_key(Path::new(".env")))),
            b"x",
        )
        .unwrap();
        assert_eq!(
            index.sealed_hash(Path::new(".env")),
            Some([1u8; HASH_LEN])
        );
    }
}
