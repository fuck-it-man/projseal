use anyhow::{bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Argon2id parameters. `m_cost` is memory in KiB.
///
/// These are persisted in every blob header, so a blob always carries the
/// parameters needed to reopen it, even after the app's default preset changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        // 64 MiB, 3 passes, 2 lanes: a deliberately hostile brute-force target
        // that still unlocks in well under a second on a laptop.
        KdfParams {
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 2,
        }
    }
}

impl KdfParams {
    pub const MIN_M_COST_KIB: u32 = 8 * 1024;
    pub const MAX_M_COST_KIB: u32 = 4 * 1024 * 1024;

    /// Reject absurd or hostile values before handing them to Argon2. Blob
    /// headers are attacker-controllable input, so this bounds allocation.
    pub fn validate(&self) -> Result<()> {
        if self.m_cost_kib < Self::MIN_M_COST_KIB || self.m_cost_kib > Self::MAX_M_COST_KIB {
            bail!(
                "unsupported Argon2 memory cost {} KiB (allowed {} KiB..={} KiB)",
                self.m_cost_kib,
                Self::MIN_M_COST_KIB,
                Self::MAX_M_COST_KIB
            );
        }
        if self.t_cost == 0 || self.t_cost > 64 {
            bail!("unsupported Argon2 iterations {}", self.t_cost);
        }
        if self.p_cost == 0 || self.p_cost > 32 {
            bail!("unsupported Argon2 lanes {}", self.p_cost);
        }
        Ok(())
    }

    pub fn memory_mib(&self) -> u32 {
        self.m_cost_kib / 1024
    }

    pub fn matches(&self, other: &KdfParams) -> bool {
        self.m_cost_kib == other.m_cost_kib
            && self.t_cost == other.t_cost
            && self.p_cost == other.p_cost
    }
}

/// A named strength tier offered in the UI and used by the benchmark.
#[derive(Debug, Clone, Copy)]
pub struct Preset {
    pub id: &'static str,
    pub label: &'static str,
    pub blurb: &'static str,
    pub params: KdfParams,
}

pub const PRESETS: [Preset; 3] = [
    Preset {
        id: "interactive",
        label: "Interactive",
        blurb: "32 MiB · 3 passes — unlocks instantly, still costly to guess.",
        params: KdfParams {
            m_cost_kib: 32 * 1024,
            t_cost: 3,
            p_cost: 2,
        },
    },
    Preset {
        id: "balanced",
        label: "Balanced",
        blurb: "64 MiB · 3 passes — the default sweet spot.",
        params: KdfParams {
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 2,
        },
    },
    Preset {
        id: "maximum",
        label: "Maximum",
        blurb: "256 MiB · 4 passes — slowest to guess, ~1s to unlock.",
        params: KdfParams {
            m_cost_kib: 256 * 1024,
            t_cost: 4,
            p_cost: 2,
        },
    },
];

/// The preset closest to `params`, for showing a stored configuration in the UI.
pub fn preset_for(params: &KdfParams) -> Preset {
    PRESETS
        .iter()
        .copied()
        .min_by_key(|preset| {
            let mem = preset.params.m_cost_kib.abs_diff(params.m_cost_kib) as u64;
            let passes = preset.params.t_cost.abs_diff(params.t_cost) as u64 * 1024;
            mem + passes
        })
        .unwrap_or(PRESETS[1])
}

/// Derive the key-encryption key (KEK) from the master password.
///
/// One Argon2id call per unlock: everything else is derived from the vault data
/// key, which is why sealing a hundred files costs no KDF time at all.
pub fn derive_master_key(
    password: &[u8],
    salt: &[u8; 16],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>> {
    params.validate()?;
    let argon = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
            .context("invalid Argon2 parameters")?,
    );
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, &mut *key)
        .context("Argon2id key derivation failed")?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> KdfParams {
        KdfParams {
            m_cost_kib: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    #[test]
    fn deterministic_and_password_sensitive() {
        let salt = [7u8; 16];
        let a = derive_master_key(b"hunter2", &salt, &fast()).unwrap();
        let b = derive_master_key(b"hunter2", &salt, &fast()).unwrap();
        assert_eq!(*a, *b);
        let c = derive_master_key(b"hunter3", &salt, &fast()).unwrap();
        assert_ne!(*a, *c);
    }

    #[test]
    fn salt_changes_the_key() {
        let a = derive_master_key(b"pw", &[1u8; 16], &fast()).unwrap();
        let b = derive_master_key(b"pw", &[2u8; 16], &fast()).unwrap();
        assert_ne!(*a, *b);
    }

    #[test]
    fn hostile_parameters_are_refused() {
        let huge = KdfParams {
            m_cost_kib: u32::MAX,
            t_cost: 1,
            p_cost: 1,
        };
        assert!(huge.validate().is_err());
        assert!(derive_master_key(b"pw", &[0u8; 16], &huge).is_err());

        let zero = KdfParams {
            m_cost_kib: 64 * 1024,
            t_cost: 0,
            p_cost: 1,
        };
        assert!(zero.validate().is_err());
    }

    #[test]
    fn presets_are_ordered_by_cost() {
        assert!(PRESETS[0].params.m_cost_kib < PRESETS[1].params.m_cost_kib);
        assert!(PRESETS[1].params.m_cost_kib < PRESETS[2].params.m_cost_kib);
        for preset in PRESETS {
            preset.params.validate().unwrap();
        }
    }
}
