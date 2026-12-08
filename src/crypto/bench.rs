//! On-demand benchmark of key derivation and cipher throughput.
//!
//! Everything runs off the UI thread and measures real work on this machine, so
//! the presets the user picks are grounded in their own hardware instead of a
//! table copied from the internet.

use std::time::{Duration, Instant};

use rand::RngExt;

use super::aead::file_key;
use super::algo::{Algorithm, KEY_LEN, MAX_NONCE_LEN};
use super::kdf::{derive_master_key, KdfParams, PRESETS};

#[derive(Debug, Clone)]
pub struct KdfBench {
    pub label: String,
    pub params: KdfParams,
    pub millis: f64,
}

#[derive(Debug, Clone)]
pub struct CipherBench {
    pub cipher: Algorithm,
    pub mib_per_sec: f64,
    pub millis: f64,
    pub sample_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct BenchReport {
    pub kdf: Vec<KdfBench>,
    pub ciphers: Vec<CipherBench>,
    /// Index into `kdf` of the strongest preset that still unlocks quickly.
    pub recommended_kdf: usize,
    /// Index into `ciphers` of the fastest cipher here.
    pub fastest_cipher: usize,
}

impl BenchReport {
    pub fn recommended_params(&self) -> KdfParams {
        self.kdf
            .get(self.recommended_kdf)
            .map(|bench| bench.params)
            .unwrap_or_default()
    }

    pub fn fastest(&self) -> Option<Algorithm> {
        self.ciphers.get(self.fastest_cipher).map(|bench| bench.cipher)
    }
}

const CIPHER_SAMPLE: usize = 4 * 1024 * 1024;
const CIPHER_BUDGET: Duration = Duration::from_millis(120);

pub fn run(password: &[u8]) -> BenchReport {
    BenchReport {
        kdf: bench_kdf(password),
        ciphers: bench_ciphers(),
        recommended_kdf: 0,
        fastest_cipher: 0,
    }
    .with_recommendations()
}

impl BenchReport {
    fn with_recommendations(mut self) -> Self {
        // Strongest preset that still unlocks in <= 1.2s, falling back to the
        // fastest one when even that is slow on this machine.
        let recommended = self
            .kdf
            .iter()
            .enumerate()
            .filter(|(_, bench)| bench.millis <= 1200.0)
            .max_by_key(|(_, bench)| bench.params.m_cost_kib * bench.params.t_cost.max(1))
            .map(|(index, _)| index)
            .unwrap_or(0);
        self.recommended_kdf = recommended;

        self.fastest_cipher = self
            .ciphers
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.mib_per_sec.total_cmp(&b.1.mib_per_sec))
            .map(|(index, _)| index)
            .unwrap_or(0);
        self
    }
}

fn bench_kdf(password: &[u8]) -> Vec<KdfBench> {
    let salt: [u8; 16] = rand::rng().random();
    PRESETS
        .iter()
        .map(|preset| {
            let started = Instant::now();
            let _ = derive_master_key(password, &salt, &preset.params);
            KdfBench {
                label: preset.label.to_string(),
                params: preset.params,
                millis: started.elapsed().as_secs_f64() * 1000.0,
            }
        })
        .collect()
}

fn bench_ciphers() -> Vec<CipherBench> {
    let mut payload = vec![0u8; CIPHER_SAMPLE];
    rand::rng().fill(payload.as_mut_slice());
    let dek: [u8; KEY_LEN] = rand::rng().random();
    let salt: [u8; 16] = rand::rng().random();
    let key = file_key(&dek, &salt);
    let nonce: [u8; MAX_NONCE_LEN] = rand::rng().random();

    Algorithm::ALL
        .iter()
        .map(|&cipher| {
            // Warm up so the first (cold) pass does not skew the result.
            let _ = cipher.encrypt(&key, &nonce, b"header", &payload[..64 * 1024]);
            let started = Instant::now();
            let mut bytes = 0usize;
            while started.elapsed() < CIPHER_BUDGET {
                if cipher.encrypt(&key, &nonce, b"header", &payload).is_err() {
                    break;
                }
                bytes += payload.len();
            }
            let elapsed = started.elapsed().as_secs_f64().max(1e-6);
            CipherBench {
                cipher,
                mib_per_sec: (bytes as f64 / (1024.0 * 1024.0)) / elapsed,
                millis: elapsed * 1000.0,
                sample_bytes: bytes,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recommendations_point_at_real_entries() {
        let report = BenchReport {
            kdf: PRESETS
                .iter()
                .map(|preset| KdfBench {
                    label: preset.label.to_string(),
                    params: preset.params,
                    millis: 5.0,
                })
                .collect(),
            ciphers: Algorithm::ALL
                .iter()
                .map(|&cipher| CipherBench {
                    cipher,
                    mib_per_sec: match cipher {
                        Algorithm::Aes256Gcm => 900.0,
                        _ => 400.0,
                    },
                    millis: 1.0,
                    sample_bytes: CIPHER_SAMPLE,
                })
                .collect(),
            recommended_kdf: 0,
            fastest_cipher: 0,
        };
        let report = report.with_recommendations();
        assert!(report.recommended_kdf < report.kdf.len());
        assert!(report.fastest_cipher < report.ciphers.len());
        assert_eq!(report.recommended_params(), PRESETS[2].params);
        assert_eq!(report.fastest(), Some(Algorithm::Aes256Gcm));
    }

    #[test]
    fn cipher_benchmark_reports_throughput() {
        let ciphers = bench_ciphers();
        assert_eq!(ciphers.len(), Algorithm::ALL.len());
        for bench in ciphers {
            assert!(
                bench.mib_per_sec > 1.0,
                "{} measured {} MiB/s",
                bench.cipher.label(),
                bench.mib_per_sec
            );
        }
    }
}
