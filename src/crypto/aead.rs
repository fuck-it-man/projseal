//! Sealing and opening blob files.
//!
//! A sealed file is encrypted with a per-file key derived (BLAKE3 keyed hash)
//! from the vault data key, so sealing a hundred files costs one Argon2id run
//! per *unlock*, not per file. Every blob carries a BLAKE3 hash of its
//! plaintext, authenticated by the AEAD: that hash is what makes re-sealing an
//! unchanged file free.

use super::algo::{Algorithm, KEY_LEN};
use super::blob::{BlobHeader, KeyMode, LEGACY_HEADER_LEN, NONCE_LEN, SALT_LEN};
pub use super::blob::HASH_LEN;
use super::kdf::{derive_master_key, KdfParams};
use crate::pathguard::{ensure_within, ensure_within_path};
use crate::storage::secure::secure_delete;
use anyhow::{bail, Context, Result};
use rand::RngExt;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const DEK_LEN: usize = KEY_LEN;

/// Stable, filesystem-safe name for a project-relative path.
///
/// This was `sha256(rel)` in earlier versions; it stays that way so existing
/// blobs keep their filenames.
pub fn blob_key(rel: &Path) -> String {
    let normalized = rel.to_string_lossy().replace('\\', "/");
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub fn blob_path(blob_dir: &Path, rel: &Path) -> PathBuf {
    blob_dir.join(format!("{}.blob", blob_key(rel)))
}

/// Per-file key: BLAKE3 keyed hash of the vault data key over the file salt.
pub fn file_key(dek: &[u8; DEK_LEN], salt: &[u8; SALT_LEN]) -> Zeroizing<[u8; KEY_LEN]> {
    let out = blake3::keyed_hash(dek, salt);
    Zeroizing::new(*out.as_bytes())
}

pub fn content_hash(bytes: &[u8]) -> [u8; HASH_LEN] {
    *blake3::hash(bytes).as_bytes()
}

pub fn hash_file(path: &Path) -> Result<[u8; HASH_LEN]> {
    let mut hasher = blake3::Hasher::new();
    let mut file = fs::File::open(path).with_context(|| format!("read {path:?}"))?;
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(*hasher.finalize().as_bytes())
}

pub fn hash_hex(hash: &[u8; HASH_LEN]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_hash(hex: &str) -> Option<[u8; HASH_LEN]> {
    if hex.len() != HASH_LEN * 2 {
        return None;
    }
    let mut out = [0u8; HASH_LEN];
    for (index, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let text = std::str::from_utf8(chunk).ok()?;
        out[index] = u8::from_str_radix(text, 16).ok()?;
    }
    Some(out)
}

/// Header-only description of a blob — no decryption, no key material.
#[derive(Debug, Clone)]
pub struct BlobMeta {
    pub version: u8,
    pub cipher: Algorithm,
    pub key_mode: KeyMode,
    pub params: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub content_hash: [u8; HASH_LEN],
    pub plaintext_len: u64,
    pub encrypted_len: u64,
}

impl BlobMeta {
    pub fn is_legacy(&self) -> bool {
        self.key_mode == KeyMode::PasswordArgon2
    }
}

pub fn read_meta(blob: &Path) -> Result<BlobMeta> {
    let mut file = fs::File::open(blob).with_context(|| format!("read blob {blob:?}"))?;
    let mut head = [0u8; 128];
    let mut filled = 0usize;
    while filled < head.len() {
        let read = file.read(&mut head[filled..])?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    let total = file.metadata()?.len();
    let (header, _) = BlobHeader::decode(&head[..filled])?;
    let header_len = if header.version == super::blob::LEGACY_VERSION {
        LEGACY_HEADER_LEN
    } else {
        super::blob::HEADER_LEN
    } as u64;
    Ok(BlobMeta {
        version: header.version,
        cipher: header.cipher,
        key_mode: header.key_mode,
        params: header.params,
        salt: header.salt,
        content_hash: header.content_hash,
        plaintext_len: header.plaintext_len as u64,
        encrypted_len: total.saturating_sub(header_len),
    })
}

#[derive(Debug, Clone)]
pub struct SealResult {
    pub blob: PathBuf,
    pub rel: PathBuf,
    pub content_hash: [u8; HASH_LEN],
    pub plaintext_len: u64,
    /// True when an existing blob already held identical content: no key
    /// derivation and no AEAD work happened, the plaintext was only shredded.
    pub reused: bool,
}

/// Seal one plaintext file: encrypt into its blob, then securely delete the
/// plaintext. If the same content is already sealed, skip the crypto entirely.
pub fn seal_path(
    root: &Path,
    path: &Path,
    dek: &[u8; DEK_LEN],
    blob_dir: &Path,
    cipher: Algorithm,
) -> Result<SealResult> {
    let canonical = ensure_within(root, path)?;
    let rel = canonical
        .strip_prefix(dunce::canonicalize(root)?)
        .context("path not under project root")?
        .to_path_buf();
    if rel.starts_with(".projseal") {
        bail!("refusing to seal a projseal-internal path");
    }

    let plaintext = Zeroizing::new(fs::read(&canonical).with_context(|| format!("read {canonical:?}"))?);
    let hash = content_hash(&plaintext);
    let dest = blob_path(blob_dir, &rel);

    // Fast path: identical content is already sealed under the vault key.
    if dest.is_file() {
        if let Ok(meta) = read_meta(&dest) {
            if !meta.is_legacy() && meta.content_hash == hash {
                secure_delete(&canonical)?;
                remove_empty_parent(&canonical, root);
                return Ok(SealResult {
                    blob: dest,
                    rel,
                    content_hash: hash,
                    plaintext_len: plaintext.len() as u64,
                    reused: true,
                });
            }
        }
    }

    let salt: [u8; SALT_LEN] = rand::rng().random();
    let nonce: [u8; NONCE_LEN] = rand::rng().random();
    let key = file_key(dek, &salt);
    let header = BlobHeader::new(cipher, salt, nonce, plaintext.len(), hash);
    let encoded = header.encode();
    let body = cipher
        .encrypt(&key, &nonce, &encoded, &plaintext)
        .context("encrypting blob")?;

    let mut out = Vec::with_capacity(encoded.len() + body.len());
    out.extend_from_slice(&encoded);
    out.extend_from_slice(&body);
    write_atomic(&dest, &out).with_context(|| format!("write blob {dest:?}"))?;

    // Only after the blob is durable do we destroy the plaintext. If that fails,
    // roll the blob back so disk state never claims content it cannot restore.
    if let Err(error) = secure_delete(&canonical) {
        let _ = fs::remove_file(&dest);
        return Err(error).context("could not shred the plaintext; blob rolled back");
    }
    remove_empty_parent(&canonical, root);

    Ok(SealResult {
        blob: dest,
        rel,
        content_hash: hash,
        plaintext_len: plaintext.len() as u64,
        reused: false,
    })
}

/// Decrypt the blob for `rel` back into place inside `root`.
pub fn unseal_blob(
    root: &Path,
    rel: &Path,
    blob: &Path,
    dek: &[u8; DEK_LEN],
    secret: &[u8],
) -> Result<PathBuf> {
    let plaintext = open_blob(blob, dek, secret)?;
    let target = ensure_within_path(root, &root.join(rel))?;
    write_atomic(&target, &plaintext).with_context(|| format!("write {target:?}"))?;
    Ok(target)
}

/// Decrypt a blob into memory. Handles both key modes.
pub fn open_blob(blob: &Path, dek: &[u8; DEK_LEN], secret: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let data = fs::read(blob).with_context(|| format!("read blob {blob:?}"))?;
    let (header, body) = BlobHeader::decode(&data)?;
    let header_len = if header.version == super::blob::LEGACY_VERSION {
        LEGACY_HEADER_LEN
    } else {
        super::blob::HEADER_LEN
    };

    let key = match header.key_mode {
        KeyMode::VaultKey => file_key(dek, &header.salt),
        KeyMode::PasswordArgon2 => derive_master_key(secret, &header.salt, &header.params)?,
    };

    // Legacy blobs were encrypted without associated data.
    let aad: &[u8] = if header.version == super::blob::LEGACY_VERSION {
        &[]
    } else {
        &data[..header_len]
    };

    let plaintext = header
        .cipher
        .decrypt(&key, &header.nonce, aad, body)
        .map_err(|_| {
            anyhow::anyhow!(
                "could not decrypt {:?}: wrong password or tampered file",
                blob.file_name().unwrap_or_default()
            )
        })?;

    if plaintext.len() as u64 != header.plaintext_len as u64 {
        bail!("blob length mismatch for {blob:?}");
    }
    if header.key_mode == KeyMode::VaultKey && content_hash(&plaintext) != header.content_hash {
        bail!("blob content hash mismatch for {blob:?}");
    }

    Ok(Zeroizing::new(plaintext))
}

/// Rewrite a legacy (password-derived-key) blob under the vault data key.
/// Returns the plaintext content hash. A no-op for already-migrated blobs.
pub fn migrate_blob(
    blob: &Path,
    secret: &[u8],
    dek: &[u8; DEK_LEN],
    cipher: Algorithm,
) -> Result<[u8; HASH_LEN]> {
    let meta = read_meta(blob)?;
    if !meta.is_legacy() {
        return Ok(meta.content_hash);
    }
    let plaintext = open_blob(blob, dek, secret)?;
    let hash = content_hash(&plaintext);
    let salt: [u8; SALT_LEN] = rand::rng().random();
    let nonce: [u8; NONCE_LEN] = rand::rng().random();
    let key = file_key(dek, &salt);
    let header = BlobHeader::new(cipher, salt, nonce, plaintext.len(), hash);
    let encoded = header.encode();
    let body = cipher.encrypt(&key, &nonce, &encoded, &plaintext)?;
    let mut out = Vec::with_capacity(encoded.len() + body.len());
    out.extend_from_slice(&encoded);
    out.extend_from_slice(&body);
    write_atomic(blob, &out)?;
    Ok(hash)
}

/// Remove the immediate parent of a sealed file when it became empty, but never
/// the project root itself.
fn remove_empty_parent(file: &Path, root: &Path) {
    let Some(parent) = file.parent() else {
        return;
    };
    if parent == root {
        return;
    }
    if parent.is_dir()
        && fs::read_dir(parent)
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(false)
    {
        let _ = fs::remove_dir(parent);
    }
}

pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("{}.tmp", random_suffix()));
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
    }
    // The handle must be closed before rename on Windows.
    fs::rename(&tmp, path)?;
    Ok(())
}

fn random_suffix() -> String {
    let bytes: [u8; 6] = rand::rng().random();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn random_nonce() -> [u8; NONCE_LEN] {
    rand::rng().random()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEK: [u8; DEK_LEN] = [42u8; DEK_LEN];

    struct Fixture {
        _dir: tempfile::TempDir,
        root: PathBuf,
        blob_dir: PathBuf,
    }

    fn fixture(secret_name: &str, contents: &[u8]) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let blob_dir = root.join(".projseal").join("blobs");
        fs::create_dir_all(&blob_dir).unwrap();
        fs::write(root.join(secret_name), contents).unwrap();
        Fixture {
            _dir: dir,
            root,
            blob_dir,
        }
    }

    #[test]
    fn seal_then_open_roundtrips() {
        let fixture = fixture(".env", b"SECRET=value\nTOKEN=abc");
        let path = fixture.root.join(".env");
        let sealed = seal_path(
            &fixture.root,
            &path,
            &DEK,
            &fixture.blob_dir,
            Algorithm::XChaCha20Poly1305,
        )
        .unwrap();

        assert!(!sealed.reused);
        assert!(!path.exists(), "plaintext must be shredded");
        assert_eq!(sealed.content_hash, content_hash(b"SECRET=value\nTOKEN=abc"));

        let restored = unseal_blob(&fixture.root, &sealed.rel, &sealed.blob, &DEK, b"pw").unwrap();
        assert_eq!(fs::read(restored).unwrap(), b"SECRET=value\nTOKEN=abc");
    }

    #[test]
    fn unchanged_content_is_reused_without_reencrypting() {
        let fixture = fixture(".env", b"SECRET=1");
        let path = fixture.root.join(".env");
        let first = seal_path(
            &fixture.root,
            &path,
            &DEK,
            &fixture.blob_dir,
            Algorithm::XChaCha20Poly1305,
        )
        .unwrap();
        let blob_bytes = fs::read(&first.blob).unwrap();

        // Put the identical plaintext back (as if the project had been unlocked).
        fs::write(&path, b"SECRET=1").unwrap();
        let second = seal_path(
            &fixture.root,
            &path,
            &DEK,
            &fixture.blob_dir,
            Algorithm::XChaCha20Poly1305,
        )
        .unwrap();

        assert!(second.reused, "identical content must not be re-encrypted");
        assert!(!path.exists());
        assert_eq!(
            blob_bytes,
            fs::read(&second.blob).unwrap(),
            "the blob must be byte-identical when nothing changed"
        );
    }

    #[test]
    fn changed_content_is_resealed() {
        let fixture = fixture(".env", b"SECRET=1");
        let path = fixture.root.join(".env");
        let first = seal_path(
            &fixture.root,
            &path,
            &DEK,
            &fixture.blob_dir,
            Algorithm::ChaCha20Poly1305,
        )
        .unwrap();

        fs::write(&path, b"SECRET=2").unwrap();
        let second = seal_path(
            &fixture.root,
            &path,
            &DEK,
            &fixture.blob_dir,
            Algorithm::ChaCha20Poly1305,
        )
        .unwrap();
        assert!(!second.reused);
        assert_ne!(first.content_hash, second.content_hash);

        let restored = unseal_blob(&fixture.root, &second.rel, &second.blob, &DEK, b"pw").unwrap();
        assert_eq!(fs::read(restored).unwrap(), b"SECRET=2");
    }

    #[test]
    fn every_cipher_seals_and_reopens() {
        for cipher in Algorithm::ALL {
            let fixture = fixture("id_rsa", b"-----BEGIN PRIVATE KEY-----");
            let path = fixture.root.join("id_rsa");
            let sealed = seal_path(&fixture.root, &path, &DEK, &fixture.blob_dir, cipher).unwrap();
            let meta = read_meta(&sealed.blob).unwrap();
            assert_eq!(meta.cipher, cipher);
            let restored =
                unseal_blob(&fixture.root, &sealed.rel, &sealed.blob, &DEK, b"pw").unwrap();
            assert_eq!(
                fs::read(restored).unwrap(),
                b"-----BEGIN PRIVATE KEY-----",
                "{} must round-trip",
                cipher.label()
            );
        }
    }

    #[test]
    fn wrong_key_fails() {
        let fixture = fixture(".env", b"SECRET=1");
        let path = fixture.root.join(".env");
        let sealed = seal_path(
            &fixture.root,
            &path,
            &DEK,
            &fixture.blob_dir,
            Algorithm::XChaCha20Poly1305,
        )
        .unwrap();
        assert!(unseal_blob(&fixture.root, &sealed.rel, &sealed.blob, &[9u8; 32], b"pw").is_err());
    }

    #[test]
    fn tampered_blob_is_rejected() {
        let fixture = fixture(".env", b"SECRET=1");
        let path = fixture.root.join(".env");
        let sealed = seal_path(
            &fixture.root,
            &path,
            &DEK,
            &fixture.blob_dir,
            Algorithm::XChaCha20Poly1305,
        )
        .unwrap();
        let mut bytes = fs::read(&sealed.blob).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        fs::write(&sealed.blob, bytes).unwrap();
        assert!(unseal_blob(&fixture.root, &sealed.rel, &sealed.blob, &DEK, b"pw").is_err());
    }

    #[test]
    fn refuses_paths_outside_the_project() {
        let fixture = fixture(".env", b"SECRET=1");
        let outside = fixture.root.parent().unwrap().join("outside.txt");
        fs::write(&outside, b"x").unwrap();
        assert!(seal_path(
            &fixture.root,
            &outside,
            &DEK,
            &fixture.blob_dir,
            Algorithm::XChaCha20Poly1305
        )
        .is_err());
    }

    #[test]
    fn header_metadata_matches_the_blob() {
        let fixture = fixture(".env", b"1234567890");
        let path = fixture.root.join(".env");
        let sealed = seal_path(
            &fixture.root,
            &path,
            &DEK,
            &fixture.blob_dir,
            Algorithm::Aes256GcmSiv,
        )
        .unwrap();
        let meta = read_meta(&sealed.blob).unwrap();
        assert_eq!(meta.plaintext_len, 10);
        assert_eq!(meta.content_hash, content_hash(b"1234567890"));
        assert!(!meta.is_legacy());
    }
}
