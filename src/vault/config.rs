//! Vault configuration: where the app lives, and how the master password
//! protects the vault data key (DEK).
//!
//! Design: a random 32-byte DEK encrypts every file. The master password is run
//! through Argon2id once to produce a key-encryption key (KEK) that wraps the
//! DEK. Consequences:
//!
//! * sealing a hundred files needs zero additional Argon2id work;
//! * changing the master password re-wraps 32 bytes instead of re-encrypting
//!   the whole vault, so it is atomic and instant.
//!
//! Version 1 vaults (`verifier.json`, per-file password-derived keys) are
//! migrated on unlock: the same password keeps working, and a freshly generated
//! DEK is wrapped for future use.

use base64::prelude::BASE64_STANDARD;
use base64::Engine as _;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use anyhow::{bail, Context, Result};

use crate::crypto::aead::{write_atomic, DEK_LEN};
use crate::crypto::algo::{Algorithm, KEY_LEN};
use crate::crypto::kdf::{derive_master_key, KdfParams};

pub const VAULT_FILE: &str = "vault.json";
pub const LEGACY_VERIFIER_FILE: &str = "verifier.json";
pub const REGISTRY_FILE: &str = "projects.json";
pub const VAULT_VERSION: u32 = 2;
const WRAP_AAD: &[u8] = b"projseal:vault-dek:v2";
const WRAP_NONCE_LEN: usize = 24;

/// Directory holding the vault config and project registry.
pub fn config_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("PROJSEAL_CONFIG_DIR") {
        return PathBuf::from(dir);
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("projseal");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".config").join("projseal");
    }
    PathBuf::from(".projseal-app")
}

pub fn vault_path(dir: &Path) -> PathBuf {
    dir.join(VAULT_FILE)
}

pub fn registry_path(dir: &Path) -> PathBuf {
    dir.join(REGISTRY_FILE)
}

pub fn legacy_verifier_path(dir: &Path) -> PathBuf {
    dir.join(LEGACY_VERIFIER_FILE)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    pub version: u32,
    pub kdf: KdfParams,
    pub kdf_salt_b64: String,
    pub wrapped_dek_b64: String,
    pub wrap_nonce_b64: String,
    #[serde(default)]
    pub cipher: Algorithm,
    #[serde(default)]
    pub created_at: u64,
}

/// Result of opening a vault: the config plus the unwrapped data key.
pub struct Unlocked {
    pub config: VaultConfig,
    pub dek: Zeroizing<[u8; DEK_LEN]>,
    /// True when this unlock migrated a version-1 vault.
    pub migrated_from_v1: bool,
}

impl VaultConfig {
    pub fn load(dir: &Path) -> Result<Option<VaultConfig>> {
        match std::fs::read(vault_path(dir)) {
            Ok(bytes) => {
                let config: VaultConfig =
                    serde_json::from_slice(&bytes).context("vault.json is corrupt")?;
                if config.version > VAULT_VERSION {
                    bail!(
                        "this vault was written by a newer projseal (format {})",
                        config.version
                    );
                }
                Ok(Some(config))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).context("could not read vault.json"),
        }
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir)?;
        let data = serde_json::to_vec_pretty(self)?;
        write_atomic(&vault_path(dir), &data)
    }

    pub fn cipher(&self) -> Algorithm {
        self.cipher
    }

    /// Build a brand-new vault: random DEK wrapped by an Argon2id KEK.
    pub fn create(
        password: &[u8],
        kdf: KdfParams,
        cipher: Algorithm,
    ) -> Result<(VaultConfig, Zeroizing<[u8; KEY_LEN]>)> {
        if password.is_empty() {
            bail!("the master password cannot be empty");
        }
        let salt: [u8; 16] = rand::rng().random();
        let kek = derive_master_key(password, &salt, &kdf)?;
        let dek: Zeroizing<[u8; KEY_LEN]> = Zeroizing::new(rand::rng().random());
        let (wrapped, nonce) = wrap(&kek, &dek, &salt)?;
        Ok((
            VaultConfig {
                version: VAULT_VERSION,
                kdf,
                kdf_salt_b64: BASE64_STANDARD.encode(salt),
                wrapped_dek_b64: wrapped,
                wrap_nonce_b64: nonce,
                cipher,
                created_at: now_unix(),
            },
            dek,
        ))
    }

    /// Verify a password and unwrap the data key.
    pub fn unlock(&self, password: &[u8]) -> Result<Zeroizing<[u8; DEK_LEN]>> {
        let salt = decode_array::<16>(&self.kdf_salt_b64).context("vault salt is corrupt")?;
        let kek = derive_master_key(password, &salt, &self.kdf)?;
        let nonce = decode_vec(&self.wrap_nonce_b64).context("vault nonce is corrupt")?;
        let wrapped = decode_vec(&self.wrapped_dek_b64).context("vault key is corrupt")?;
        let mut aad = WRAP_AAD.to_vec();
        aad.extend_from_slice(&salt);
        let plain = Algorithm::XChaCha20Poly1305
            .decrypt(&kek, &nonce, &aad, &wrapped)
            .map_err(|_| anyhow::anyhow!("Wrong master password."))?;
        let dek: [u8; DEK_LEN] = plain
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("vault data key is corrupt"))?;
        Ok(Zeroizing::new(dek))
    }

    /// Re-wrap the existing data key under a new password and/or KDF profile.
    /// Cheap by design: no blob is touched, so an interruption cannot lose
    /// sealed data.
    pub fn rewrap(
        &self,
        current_password: &[u8],
        new_password: &[u8],
        kdf: KdfParams,
    ) -> Result<VaultConfig> {
        let dek = self.unlock(current_password)?;
        if new_password.is_empty() {
            bail!("the master password cannot be empty");
        }
        kdf.validate()?;
        let salt: [u8; 16] = rand::rng().random();
        let kek = derive_master_key(new_password, &salt, &kdf)?;
        let (wrapped, nonce) = wrap(&kek, &dek, &salt)?;
        Ok(VaultConfig {
            version: VAULT_VERSION,
            kdf,
            kdf_salt_b64: BASE64_STANDARD.encode(salt),
            wrapped_dek_b64: wrapped,
            wrap_nonce_b64: nonce,
            cipher: self.cipher,
            created_at: self.created_at,
        })
    }

    /// Change the master password, keeping the KDF profile.
    pub fn rotate(&self, old_password: &[u8], new_password: &[u8]) -> Result<VaultConfig> {
        self.rewrap(old_password, new_password, self.kdf)
    }
}

/// Open the vault in `dir`, migrating a version-1 verifier if needed.
pub fn unlock_vault(dir: &Path, password: &[u8]) -> Result<Unlocked> {
    if let Some(config) = VaultConfig::load(dir)? {
        let dek = config.unlock(password)?;
        return Ok(Unlocked {
            config,
            dek,
            migrated_from_v1: false,
        });
    }

    // --- version 1: verifier.json with a hash of the derived key ------------
    let legacy_raw = match std::fs::read(legacy_verifier_path(dir)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            bail!("No vault found on this machine.")
        }
        Err(error) => return Err(error).context("could not read the vault verifier"),
    };
    let verifier: LegacyVerifier =
        serde_json::from_slice(&legacy_raw).context("the vault verifier is corrupt")?;
    let salt = decode_array::<16>(&verifier.salt_b64).context("verifier salt is corrupt")?;
    let key = derive_master_key(password, &salt, &verifier.kdf)?;
    if sha256_hex(key.as_slice()) != verifier.key_hash_b64 {
        bail!("Wrong master password.");
    }

    // Wrap a fresh DEK under this same password and persist the v2 config.
    let dek: Zeroizing<[u8; KEY_LEN]> = Zeroizing::new(rand::rng().random());
    let (wrapped, nonce) = wrap(&key, &dek, &salt)?;
    let config = VaultConfig {
        version: VAULT_VERSION,
        kdf: verifier.kdf,
        kdf_salt_b64: verifier.salt_b64,
        wrapped_dek_b64: wrapped,
        wrap_nonce_b64: nonce,
        cipher: Algorithm::XChaCha20Poly1305,
        created_at: now_unix(),
    };
    config.save(dir)?;
    Ok(Unlocked {
        config,
        dek,
        migrated_from_v1: true,
    })
}

pub fn create_vault(
    dir: &Path,
    password: &[u8],
    kdf: KdfParams,
    cipher: Algorithm,
) -> Result<(VaultConfig, Zeroizing<[u8; KEY_LEN]>)> {
    if VaultConfig::load(dir)?.is_some() || legacy_verifier_path(dir).exists() {
        bail!("A vault already exists on this machine.");
    }
    let (config, dek) = VaultConfig::create(password, kdf, cipher)?;
    config.save(dir)?;
    Ok((config, dek))
}

/// Remove every file that makes this machine's vault openable.
/// Sealed blobs inside projects are *not* touched here — the caller decides.
pub fn delete_vault_files(dir: &Path) -> Result<()> {
    for path in [
        vault_path(dir),
        legacy_verifier_path(dir),
        registry_path(dir),
    ] {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).with_context(|| format!("delete {path:?}")),
        }
    }
    Ok(())
}

pub fn load_registry(dir: &Path) -> Vec<PathBuf> {
    std::fs::read(registry_path(dir))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

pub fn save_registry(dir: &Path, roots: &[PathBuf]) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let data = serde_json::to_vec_pretty(roots)?;
    write_atomic(&registry_path(dir), &data)
}

#[derive(Deserialize)]
struct LegacyVerifier {
    salt_b64: String,
    key_hash_b64: String,
    #[serde(default)]
    kdf: KdfParams,
}

fn wrap(
    kek: &[u8; KEY_LEN],
    dek: &[u8; DEK_LEN],
    kdf_salt: &[u8; 16],
) -> Result<(String, String)> {
    let nonce: [u8; WRAP_NONCE_LEN] = rand::rng().random();
    // Bind the KDF salt into the wrap so a swapped salt is detected.
    let mut aad = WRAP_AAD.to_vec();
    aad.extend_from_slice(kdf_salt);
    let wrapped = Algorithm::XChaCha20Poly1305.encrypt(kek, &nonce, &aad, dek)?;
    Ok((BASE64_STANDARD.encode(wrapped), BASE64_STANDARD.encode(nonce)))
}

fn decode_array<const N: usize>(encoded: &str) -> Result<[u8; N]> {
    let bytes = decode_vec(encoded)?;
    let len = bytes.len();
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected {N} bytes, found {len}"))
}

fn decode_vec(encoded: &str) -> Result<Vec<u8>> {
    BASE64_STANDARD
        .decode(encoded)
        .context("invalid base64 in vault file")
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_kdf() -> KdfParams {
        KdfParams {
            m_cost_kib: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    #[test]
    fn create_unlock_and_rotate() {
        let dir = tempfile::tempdir().unwrap();
        let (config, dek) =
            create_vault(dir.path(), b"correct horse", fast_kdf(), Algorithm::Aes256Gcm).unwrap();
        assert!(vault_path(dir.path()).exists());

        let unlocked = unlock_vault(dir.path(), b"correct horse").unwrap();
        assert_eq!(*unlocked.dek, *dek);
        assert_eq!(unlocked.config.cipher(), Algorithm::Aes256Gcm);
        assert!(!unlocked.migrated_from_v1);

        assert!(unlock_vault(dir.path(), b"wrong").is_err());

        // Rotating keeps the data key but swaps the wrapping.
        let rotated = config.rotate(b"correct horse", b"new passphrase").unwrap();
        rotated.save(dir.path()).unwrap();
        let reopened = unlock_vault(dir.path(), b"new passphrase").unwrap();
        assert_eq!(*reopened.dek, *dek, "the data key must survive a rotation");
        assert!(unlock_vault(dir.path(), b"correct horse").is_err());
    }

    #[test]
    fn duplicate_creation_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        create_vault(dir.path(), b"pw-one", fast_kdf(), Algorithm::default()).unwrap();
        assert!(create_vault(dir.path(), b"pw-two", fast_kdf(), Algorithm::default()).is_err());
    }

    #[test]
    fn v1_verifier_is_migrated_on_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let salt = [5u8; 16];
        let kdf = fast_kdf();
        let key = derive_master_key(b"legacy-pass", &salt, &kdf).unwrap();
        let verifier = serde_json::json!({
            "salt_b64": BASE64_STANDARD.encode(salt),
            "key_hash_b64": sha256_hex(key.as_slice()),
            "kdf": kdf,
        });
        std::fs::write(
            legacy_verifier_path(dir.path()),
            serde_json::to_vec(&verifier).unwrap(),
        )
        .unwrap();

        let unlocked = unlock_vault(dir.path(), b"legacy-pass").unwrap();
        assert!(unlocked.migrated_from_v1);
        assert!(vault_path(dir.path()).exists(), "v2 config must be written");

        // And the password still works afterwards.
        let again = unlock_vault(dir.path(), b"legacy-pass").unwrap();
        assert_eq!(*again.dek, *unlocked.dek);
        assert!(!again.migrated_from_v1);
        assert!(unlock_vault(dir.path(), b"nope").is_err());
    }

    #[test]
    fn delete_removes_config_but_not_projects() {
        let dir = tempfile::tempdir().unwrap();
        create_vault(dir.path(), b"pw", fast_kdf(), Algorithm::default()).unwrap();
        save_registry(dir.path(), &[PathBuf::from("C:/proj")]).unwrap();
        delete_vault_files(dir.path()).unwrap();
        assert!(!vault_path(dir.path()).exists());
        assert!(!registry_path(dir.path()).exists());
        assert!(unlock_vault(dir.path(), b"pw").is_err());
    }

    #[test]
    fn registry_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let roots = vec![PathBuf::from("C:/a"), PathBuf::from("C:/b")];
        save_registry(dir.path(), &roots).unwrap();
        assert_eq!(load_registry(dir.path()), roots);
    }
}
