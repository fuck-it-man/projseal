//! Selectable AEAD ciphers.
//!
//! Every algorithm here is a 256-bit-key, authenticated cipher from RustCrypto.
//! The choice is stored in each blob header, so changing the default never
//! invalidates existing blobs — old files keep decrypting with the algorithm
//! they were sealed with.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key as AesKey, Nonce as AesNonce};
use aes_gcm_siv::{Aes256GcmSiv, Key as SivKey, Nonce as SivNonce};
use anyhow::{anyhow, Result};
use chacha20poly1305::{
    ChaCha20Poly1305, Key as ChKey, Nonce as ChNonce, XChaCha20Poly1305, XNonce,
};
use serde::{Deserialize, Serialize};

pub const KEY_LEN: usize = 32;
/// Widest nonce any supported cipher uses. Blob headers always reserve this.
pub const MAX_NONCE_LEN: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Algorithm {
    /// 24-byte nonce: random nonces cannot collide in practice. Default.
    #[default]
    XChaCha20Poly1305,
    /// IETF ChaCha20-Poly1305, 12-byte nonce.
    ChaCha20Poly1305,
    /// AES-256-GCM, 12-byte nonce, hardware accelerated where AES-NI exists.
    Aes256Gcm,
    /// AES-256-GCM-SIV: nonce-misuse resistant, hardware accelerated.
    Aes256GcmSiv,
}

impl Algorithm {
    pub const ALL: [Algorithm; 4] = [
        Algorithm::XChaCha20Poly1305,
        Algorithm::ChaCha20Poly1305,
        Algorithm::Aes256Gcm,
        Algorithm::Aes256GcmSiv,
    ];

    /// On-disk identifier. Never renumber these: they live in blob headers.
    pub fn id(self) -> u8 {
        match self {
            Algorithm::XChaCha20Poly1305 => 1,
            Algorithm::ChaCha20Poly1305 => 2,
            Algorithm::Aes256Gcm => 3,
            Algorithm::Aes256GcmSiv => 4,
        }
    }

    pub fn from_id(id: u8) -> Result<Self> {
        Ok(match id {
            1 => Algorithm::XChaCha20Poly1305,
            2 => Algorithm::ChaCha20Poly1305,
            3 => Algorithm::Aes256Gcm,
            4 => Algorithm::Aes256GcmSiv,
            other => return Err(anyhow!("unknown cipher id {other}")),
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            Algorithm::XChaCha20Poly1305 => "XChaCha20-Poly1305",
            Algorithm::ChaCha20Poly1305 => "ChaCha20-Poly1305",
            Algorithm::Aes256Gcm => "AES-256-GCM",
            Algorithm::Aes256GcmSiv => "AES-256-GCM-SIV",
        }
    }

    pub fn blurb(self) -> &'static str {
        match self {
            Algorithm::XChaCha20Poly1305 => {
                "24-byte nonces make random nonces collision-safe. Recommended default."
            }
            Algorithm::ChaCha20Poly1305 => {
                "The IETF standard, 12-byte nonces. Fast in software on every CPU."
            }
            Algorithm::Aes256Gcm => {
                "The classic AES mode. Uses AES-NI where available, fastest on modern x86."
            }
            Algorithm::Aes256GcmSiv => {
                "Nonce-misuse resistant AES variant. A safety net if randomness ever fails."
            }
        }
    }

    pub fn nonce_len(self) -> usize {
        match self {
            Algorithm::XChaCha20Poly1305 => 24,
            _ => 12,
        }
    }

    pub fn encrypt(
        self,
        key: &[u8; KEY_LEN],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        let nonce = self.check_nonce(nonce)?;
        match self {
            Algorithm::XChaCha20Poly1305 => {
                let cipher = XChaCha20Poly1305::new(&chacha_key(key)?);
                cipher
                    .encrypt(&XNonce::try_from(nonce).expect("24-byte nonce"), payload)
                    .map_err(|_| anyhow!("encryption failed"))
            }
            Algorithm::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new(&chacha_key(key)?);
                cipher
                    .encrypt(&ChNonce::try_from(nonce).expect("12-byte nonce"), payload)
                    .map_err(|_| anyhow!("encryption failed"))
            }
            Algorithm::Aes256Gcm => {
                let cipher = Aes256Gcm::new(&aes_key(key)?);
                cipher
                    .encrypt(&AesNonce::try_from(nonce).expect("12-byte nonce"), payload)
                    .map_err(|_| anyhow!("encryption failed"))
            }
            Algorithm::Aes256GcmSiv => {
                let cipher = Aes256GcmSiv::new(&siv_key(key)?);
                cipher
                    .encrypt(&SivNonce::try_from(nonce).expect("12-byte nonce"), payload)
                    .map_err(|_| anyhow!("encryption failed"))
            }
        }
    }

    pub fn decrypt(
        self,
        key: &[u8; KEY_LEN],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        let nonce = self.check_nonce(nonce)?;
        let opened = match self {
            Algorithm::XChaCha20Poly1305 => {
                let cipher = XChaCha20Poly1305::new(&chacha_key(key)?);
                cipher.decrypt(&XNonce::try_from(nonce).expect("24-byte nonce"), payload)
            }
            Algorithm::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new(&chacha_key(key)?);
                cipher.decrypt(&ChNonce::try_from(nonce).expect("12-byte nonce"), payload)
            }
            Algorithm::Aes256Gcm => {
                let cipher = Aes256Gcm::new(&aes_key(key)?);
                cipher.decrypt(&AesNonce::try_from(nonce).expect("12-byte nonce"), payload)
            }
            Algorithm::Aes256GcmSiv => {
                let cipher = Aes256GcmSiv::new(&siv_key(key)?);
                cipher.decrypt(&SivNonce::try_from(nonce).expect("12-byte nonce"), payload)
            }
        };
        opened.map_err(|_| anyhow!("wrong key or tampered data"))
    }

    fn check_nonce<'a>(self, nonce: &'a [u8]) -> Result<&'a [u8]> {
        if nonce.len() < self.nonce_len() {
            return Err(anyhow!(
                "nonce too short for {}: {} bytes",
                self.label(),
                nonce.len()
            ));
        }
        Ok(&nonce[..self.nonce_len()])
    }
}

fn chacha_key(key: &[u8; KEY_LEN]) -> Result<ChKey> {
    ChKey::try_from(key.as_slice()).map_err(|_| anyhow!("invalid key length"))
}

fn aes_key(key: &[u8; KEY_LEN]) -> Result<AesKey<Aes256Gcm>> {
    AesKey::<Aes256Gcm>::try_from(key.as_slice()).map_err(|_| anyhow!("invalid key length"))
}

fn siv_key(key: &[u8; KEY_LEN]) -> Result<SivKey<Aes256GcmSiv>> {
    SivKey::<Aes256GcmSiv>::try_from(key.as_slice()).map_err(|_| anyhow!("invalid key length"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> [u8; KEY_LEN] {
        [7u8; KEY_LEN]
    }

    #[test]
    fn every_algorithm_roundtrips_and_authenticates() {
        for algo in Algorithm::ALL {
            let nonce = vec![9u8; MAX_NONCE_LEN];
            let ct = algo
                .encrypt(&key(), &nonce, b"header", b"SECRET=1")
                .unwrap_or_else(|e| panic!("{} encrypt: {e}", algo.label()));
            assert_ne!(&ct, b"SECRET=1");
            let pt = algo
                .decrypt(&key(), &nonce, b"header", &ct)
                .unwrap_or_else(|e| panic!("{} decrypt: {e}", algo.label()));
            assert_eq!(pt, b"SECRET=1");

            // Different associated data must fail authentication.
            assert!(algo.decrypt(&key(), &nonce, b"other", &ct).is_err());

            // Tampering must fail authentication.
            let mut bad = ct.clone();
            bad[0] ^= 0x01;
            assert!(algo.decrypt(&key(), &nonce, b"header", &bad).is_err());

            // Wrong key must fail.
            assert!(algo.decrypt(&[8u8; KEY_LEN], &nonce, b"header", &ct).is_err());
        }
    }

    #[test]
    fn ids_are_stable_and_unique() {
        let mut ids: Vec<u8> = Algorithm::ALL.iter().map(|a| a.id()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), Algorithm::ALL.len());
        for algo in Algorithm::ALL {
            assert_eq!(Algorithm::from_id(algo.id()).unwrap(), algo);
        }
        assert!(Algorithm::from_id(200).is_err());
    }

    #[test]
    fn short_nonce_is_rejected() {
        assert!(Algorithm::XChaCha20Poly1305
            .encrypt(&key(), &[0u8; 8], b"", b"x")
            .is_err());
    }
}
