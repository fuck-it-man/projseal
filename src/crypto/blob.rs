//! On-disk blob format: a small header followed by AEAD ciphertext.
//!
//! Version 2 header (93 bytes):
//!
//! ```text
//! offset  field
//! 0       magic[8]              "PROJSEAL"
//! 8       version (u8)          2
//! 9       cipher (u8)           see crypto::algo::Algorithm
//! 10      key_mode (u8)         1 = Argon2id(master password) legacy, 2 = BLAKE3(DEK, salt)
//! 11      m_cost_kib (u32 LE)   Argon2 memory cost (legacy blobs)
//! 15      t_cost (u8)
//! 16      p_cost (u8)
//! 17      salt[16]              per-file key salt
//! 33      nonce[24]             per-file AEAD nonce
//! 57      plaintext_len (u32 LE)
//! 61      content_hash[32]      BLAKE3 of the plaintext, authenticated
//! 93      ciphertext + 16-byte tag
//! ```
//!
//! The encoded header is passed as associated data to the AEAD, so the cipher,
//! key mode, length and content hash cannot be altered without breaking the tag.

use super::algo::{Algorithm, MAX_NONCE_LEN};
use super::kdf::KdfParams;
use anyhow::{bail, Result};

pub const MAGIC: &[u8; 8] = b"PROJSEAL";
pub const VERSION: u8 = 2;
pub const LEGACY_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 93;
pub const LEGACY_HEADER_LEN: usize = 60;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = MAX_NONCE_LEN;
pub const HASH_LEN: usize = 32;

/// How the per-file key was produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMode {
    /// Version 1 blobs: key = Argon2id(master password, per-file salt).
    PasswordArgon2,
    /// Version 2 blobs: key = BLAKE3 keyed hash of the vault data key.
    VaultKey,
}

impl KeyMode {
    fn id(self) -> u8 {
        match self {
            KeyMode::PasswordArgon2 => 1,
            KeyMode::VaultKey => 2,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BlobHeader {
    pub version: u8,
    pub cipher: Algorithm,
    pub key_mode: KeyMode,
    pub params: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
    pub plaintext_len: u32,
    pub content_hash: [u8; HASH_LEN],
}

impl BlobHeader {
    pub fn new(
        cipher: Algorithm,
        salt: [u8; SALT_LEN],
        nonce: [u8; NONCE_LEN],
        plaintext_len: usize,
        content_hash: [u8; HASH_LEN],
    ) -> Self {
        BlobHeader {
            version: VERSION,
            cipher,
            key_mode: KeyMode::VaultKey,
            params: KdfParams::default(),
            salt,
            nonce,
            plaintext_len: plaintext_len as u32,
            content_hash,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut header = Vec::with_capacity(HEADER_LEN);
        header.extend_from_slice(MAGIC);
        header.push(VERSION);
        header.push(self.cipher.id());
        header.push(self.key_mode.id());
        header.extend_from_slice(&self.params.m_cost_kib.to_le_bytes());
        header.push(self.params.t_cost as u8);
        header.push(self.params.p_cost as u8);
        header.extend_from_slice(&self.salt);
        header.extend_from_slice(&self.nonce);
        header.extend_from_slice(&self.plaintext_len.to_le_bytes());
        header.extend_from_slice(&self.content_hash);
        header
    }

    /// Decode a header of any supported version, returning it with the body.
    pub fn decode(data: &[u8]) -> Result<(BlobHeader, &[u8])> {
        if data.len() < LEGACY_HEADER_LEN {
            bail!("blob is truncated");
        }
        if &data[0..8] != MAGIC {
            bail!("not a projseal blob");
        }
        match data[8] {
            LEGACY_VERSION => decode_v1(data),
            VERSION => decode_v2(data),
            other => bail!("unsupported blob version {other}"),
        }
    }
}

fn decode_v1(data: &[u8]) -> Result<(BlobHeader, &[u8])> {
    if data.len() < LEGACY_HEADER_LEN {
        bail!("blob is truncated");
    }
    if data[9] != 1 {
        bail!("unsupported legacy key derivation {}", data[9]);
    }
    let m_cost_kib = u32::from_le_bytes([data[10], data[11], data[12], data[13]]);
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&data[16..32]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..24].copy_from_slice(&data[32..56]);
    let plaintext_len = u32::from_le_bytes([data[56], data[57], data[58], data[59]]);

    let header = BlobHeader {
        version: LEGACY_VERSION,
        cipher: Algorithm::XChaCha20Poly1305,
        key_mode: KeyMode::PasswordArgon2,
        params: KdfParams {
            m_cost_kib,
            t_cost: data[14] as u32,
            p_cost: data[15] as u32,
        },
        salt,
        nonce,
        plaintext_len,
        // Legacy blobs did not authenticate a content hash; callers fall back
        // to hashing the decrypted plaintext.
        content_hash: [0u8; HASH_LEN],
    };
    Ok((header, &data[LEGACY_HEADER_LEN..]))
}

fn decode_v2(data: &[u8]) -> Result<(BlobHeader, &[u8])> {
    if data.len() < HEADER_LEN {
        bail!("blob is truncated");
    }
    let cipher = Algorithm::from_id(data[9])?;
    let key_mode = match data[10] {
        2 => KeyMode::VaultKey,
        1 => KeyMode::PasswordArgon2,
        other => bail!("unsupported key mode {other}"),
    };
    let m_cost_kib = u32::from_le_bytes([data[11], data[12], data[13], data[14]]);
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&data[17..33]);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&data[33..57]);
    let plaintext_len = u32::from_le_bytes([data[57], data[58], data[59], data[60]]);
    let mut content_hash = [0u8; HASH_LEN];
    content_hash.copy_from_slice(&data[61..93]);

    let header = BlobHeader {
        version: VERSION,
        cipher,
        key_mode,
        params: KdfParams {
            m_cost_kib,
            t_cost: data[15] as u32,
            p_cost: data[16] as u32,
        },
        salt,
        nonce,
        plaintext_len,
        content_hash,
    };
    Ok((header, &data[HEADER_LEN..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> BlobHeader {
        BlobHeader {
            version: VERSION,
            cipher: Algorithm::Aes256GcmSiv,
            key_mode: KeyMode::VaultKey,
            params: KdfParams::default(),
            salt: [3u8; SALT_LEN],
            nonce: [4u8; NONCE_LEN],
            plaintext_len: 4096,
            content_hash: [5u8; HASH_LEN],
        }
    }

    #[test]
    fn v2_roundtrip() {
        let header = sample();
        let mut data = header.encode();
        assert_eq!(data.len(), HEADER_LEN);
        data.extend_from_slice(b"ciphertext");

        let (decoded, body) = BlobHeader::decode(&data).unwrap();
        assert_eq!(decoded.version, VERSION);
        assert_eq!(decoded.cipher, Algorithm::Aes256GcmSiv);
        assert_eq!(decoded.key_mode, KeyMode::VaultKey);
        assert_eq!(decoded.salt, [3u8; SALT_LEN]);
        assert_eq!(decoded.content_hash, [5u8; HASH_LEN]);
        assert_eq!(decoded.plaintext_len, 4096);
        assert_eq!(body, b"ciphertext");
    }

    #[test]
    fn v1_layout_is_still_readable() {
        let mut data = Vec::new();
        data.extend_from_slice(MAGIC);
        data.push(LEGACY_VERSION);
        data.push(1);
        data.extend_from_slice(&(16u32 * 1024).to_le_bytes());
        data.push(2);
        data.push(1);
        data.extend_from_slice(&[9u8; SALT_LEN]);
        data.extend_from_slice(&[8u8; 24]);
        data.extend_from_slice(&12u32.to_le_bytes());
        data.extend_from_slice(b"old-ciphertext");

        let (header, body) = BlobHeader::decode(&data).unwrap();
        assert_eq!(header.version, LEGACY_VERSION);
        assert_eq!(header.key_mode, KeyMode::PasswordArgon2);
        assert_eq!(header.cipher, Algorithm::XChaCha20Poly1305);
        assert_eq!(header.params.m_cost_kib, 16 * 1024);
        assert_eq!(header.plaintext_len, 12);
        assert_eq!(body, b"old-ciphertext");
    }

    #[test]
    fn rejects_garbage() {
        assert!(BlobHeader::decode(b"short").is_err());
        let mut data = sample().encode();
        data[0] = b'X';
        assert!(BlobHeader::decode(&data).is_err());
        let mut data = sample().encode();
        data[8] = 99;
        assert!(BlobHeader::decode(&data).is_err());
        let mut data = sample().encode();
        data[9] = 200;
        assert!(BlobHeader::decode(&data).is_err());
    }
}
