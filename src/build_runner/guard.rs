use crate::crypto::aead::{hash_file, read_meta, seal_path, unseal_blob, DEK_LEN, HASH_LEN};
use crate::crypto::algo::Algorithm;
use crate::pathguard::ensure_within_path;
use crate::storage::secure::secure_delete;
use crate::vault::index::PROJSEAL_DIR;
use anyhow::{Context, Result};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// One plaintext file that must be back in its blob when the guard drops.
#[derive(Debug, Clone)]
pub struct OpenFile {
    pub rel: PathBuf,
    pub blob: PathBuf,
    /// BLAKE3 of the content at seal time. If the plaintext still hashes to
    /// this, the blob is already correct and re-sealing is pure waste.
    pub content_hash: [u8; HASH_LEN],
    pub cipher: Algorithm,
}

/// What a lock actually did, for honest reporting in the UI.
#[derive(Debug, Clone, Default)]
pub struct ShredStats {
    pub shredded: usize,
    pub reencrypted: usize,
    pub failures: Vec<String>,
    /// Files whose content changed while unlocked: new hashes to persist.
    pub updated: Vec<(PathBuf, [u8; HASH_LEN])>,
    /// Wall-clock cost of the whole lock. Unchanged files skip all AEAD work,
    /// so this is the number that proves re-locking is cheap.
    pub elapsed: Duration,
}

enum ShredOutcome {
    Unchanged,
    Resealed([u8; HASH_LEN]),
    Skipped,
}

impl ShredStats {
    fn took(&self) -> String {
        let millis = self.elapsed.as_millis();
        if millis == 0 {
            "under 1 ms".to_string()
        } else if millis < 1000 {
            format!("{millis} ms")
        } else {
            format!("{:.2} s", self.elapsed.as_secs_f64())
        }
    }

    pub fn describe(&self) -> String {
        if !self.failures.is_empty() {
            return format!(
                "Locked with {} problem(s): {} re-sealed, {} shredded, took {}.",
                self.failures.len(),
                self.reencrypted,
                self.shredded,
                self.took()
            );
        }
        match (self.reencrypted, self.shredded) {
            (0, 0) => "Nothing needed locking.".to_string(),
            (0, 1) => format!(
                "Locked: 1 file was unchanged, so it was shredded in {} with no re-encryption.",
                self.took()
            ),
            (0, n) => format!(
                "Locked: {n} files were unchanged, so they were shredded in {} with no re-encryption.",
                self.took()
            ),
            (1, 0) => format!("Locked: 1 changed file re-sealed and shredded in {}.", self.took()),
            (changed, 0) => format!(
                "Locked: {changed} changed files re-sealed and shredded in {}.",
                self.took()
            ),
            (changed, unchanged) => format!(
                "Locked in {}: {changed} changed file(s) re-sealed, {unchanged} unchanged shredded without re-encrypting.",
                self.took()
            ),
        }
    }
}

/// RAII guard that re-seals every open plaintext and shreds it. `Drop` runs on
/// every exit path: normal return, `?`, panic, and window close. `catch_unwind`
/// keeps a panic inside the shred from aborting the process via double unwind.
pub struct ShredGuardSet {
    pub root: PathBuf,
    dek: Zeroizing<[u8; DEK_LEN]>,
    pub open: Vec<OpenFile>,
    pub shred_on_drop: bool,
    pub stats: ShredStats,
}

impl ShredGuardSet {
    pub fn new(root: PathBuf, dek: Zeroizing<[u8; DEK_LEN]>, open: Vec<OpenFile>) -> Self {
        ShredGuardSet {
            root,
            dek,
            open,
            shred_on_drop: true,
            stats: ShredStats::default(),
        }
    }

    /// Forget files that were sealed behind the guard's back (sealing deletes
    /// the plaintext), so a later lock does not report them missing.
    pub fn forget(&mut self, rels: &[PathBuf]) {
        self.open
            .retain(|file| !rels.iter().any(|rel| rel == &file.rel));
    }

    pub fn open_plaintext(&self) -> Result<Vec<PathBuf>> {
        self.open
            .iter()
            .map(|file| ensure_within_path(&self.root, &self.root.join(&file.rel)))
            .collect()
    }

    /// Lock now, returning what happened. Disarms `Drop` so nothing runs twice.
    pub fn shred_now(mut self) -> ShredStats {
        self.shred_on_drop = false;
        let started = Instant::now();
        let mut stats = self.shred_all();
        stats.elapsed = started.elapsed();
        self.stats = stats.clone();
        stats
    }

    /// Lock without returning stats (used by `Drop`).
    fn shred_all(&self) -> ShredStats {
        let blob_dir = self.root.join(PROJSEAL_DIR).join("blobs");
        let mut stats = ShredStats::default();

        for file in &self.open {
            let outcome = catch_unwind(AssertUnwindSafe(|| self.shred_one(file, &blob_dir)));
            match outcome {
                Ok(Ok(ShredOutcome::Unchanged)) => stats.shredded += 1,
                Ok(Ok(ShredOutcome::Resealed(hash))) => {
                    stats.reencrypted += 1;
                    stats.updated.push((file.rel.clone(), hash));
                }
                Ok(Ok(ShredOutcome::Skipped)) => {}
                Ok(Err(error)) => stats.failures.push(format!(
                    "{}: {error}",
                    file.rel.to_string_lossy()
                )),
                Err(_) => stats.failures.push(format!(
                    "{}: internal error while shredding",
                    file.rel.to_string_lossy()
                )),
            }
        }

        stats
    }

    fn shred_one(&self, file: &OpenFile, blob_dir: &Path) -> Result<ShredOutcome> {
        let path = ensure_within_path(&self.root, &self.root.join(&file.rel))?;
        if !path.is_file() {
            return Ok(ShredOutcome::Skipped);
        }
        let unchanged = hash_file(&path)
            .map(|hash| hash == file.content_hash && file.blob.is_file())
            .unwrap_or(false);

        if unchanged {
            secure_delete(&path).with_context(|| format!("shred {path:?}"))?;
            return Ok(ShredOutcome::Unchanged);
        }

        // Content changed (or the blob vanished): re-seal, which also shreds.
        match seal_path(&self.root, &path, &self.dek, blob_dir, file.cipher) {
            Ok(sealed) => Ok(ShredOutcome::Resealed(sealed.content_hash)),
            Err(error) => {
                // Never leave a changed secret in the clear because sealing failed.
                let _ = secure_delete(&path);
                Err(error)
            }
        }
    }
}

impl Drop for ShredGuardSet {
    fn drop(&mut self) {
        if self.shred_on_drop {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                self.shred_all();
            }));
        }
    }
}

/// Decrypt a project's blobs into place and return the guard that will re-seal
/// and shred them. If any file fails to open, whatever was already written is
/// shredded again before the error is returned.
pub fn unlock_project(
    root: &Path,
    dek: &[u8; DEK_LEN],
    secret: &[u8],
    files: &[(PathBuf, PathBuf)], // (rel, blob path)
) -> Result<ShredGuardSet> {
    let mut open = Vec::with_capacity(files.len());
    for (rel, blob) in files {
        let meta = match read_meta(blob) {
            Ok(meta) => meta,
            Err(error) => {
                shred_partial(root, dek, &open);
                return Err(error).with_context(|| format!("inspect blob {blob:?}"));
            }
        };
        if let Err(error) = unseal_blob(root, rel, blob, dek, secret) {
            // Never leave a half-unlocked project behind.
            shred_partial(root, dek, &open);
            return Err(error);
        }
        open.push(OpenFile {
            rel: rel.clone(),
            blob: blob.clone(),
            content_hash: meta.content_hash,
            cipher: meta.cipher,
        });
    }
    Ok(ShredGuardSet::new(
        root.to_path_buf(),
        Zeroizing::new(*dek),
        open,
    ))
}

/// Re-seal and shred whatever was decrypted before a failure.
fn shred_partial(root: &Path, dek: &[u8; DEK_LEN], open: &[OpenFile]) {
    if open.is_empty() {
        return;
    }
    let guard = ShredGuardSet::new(root.to_path_buf(), Zeroizing::new(*dek), open.to_vec());
    drop(guard);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aead::seal_path;
    use crate::crypto::algo::Algorithm;
    use std::fs;

    const DEK: [u8; DEK_LEN] = [11u8; DEK_LEN];

    fn sealed_project(contents: &[u8]) -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let blob_dir = root.join(PROJSEAL_DIR).join("blobs");
        fs::create_dir_all(&blob_dir).unwrap();
        let path = root.join(".env");
        fs::write(&path, contents).unwrap();
        let sealed = seal_path(&root, &path, &DEK, &blob_dir, Algorithm::XChaCha20Poly1305).unwrap();
        (dir, root, sealed.blob, sealed.rel)
    }

    #[test]
    fn unchanged_files_are_not_reencrypted() {
        let (_dir, root, blob, rel) = sealed_project(b"SECRET=1");
        let before = fs::read(&blob).unwrap();

        let guard = unlock_project(&root, &DEK, b"pw", &[(rel.clone(), blob.clone())]).unwrap();
        assert_eq!(fs::read(root.join(".env")).unwrap(), b"SECRET=1");

        let stats = guard.shred_now();
        assert_eq!(stats.reencrypted, 0, "unchanged content must not be re-sealed");
        assert_eq!(stats.shredded, 1);
        assert!(!root.join(".env").exists());
        assert_eq!(fs::read(&blob).unwrap(), before, "blob must be untouched");
    }

    #[test]
    fn changed_files_are_resealed_with_new_content() {
        let (_dir, root, blob, rel) = sealed_project(b"SECRET=1");
        let guard = unlock_project(&root, &DEK, b"pw", &[(rel.clone(), blob.clone())]).unwrap();
        fs::write(root.join(".env"), b"SECRET=2").unwrap();

        let stats = guard.shred_now();
        assert_eq!(stats.reencrypted, 1);
        assert_eq!(stats.shredded, 0);
        assert!(!root.join(".env").exists());

        let restored = unseal_blob(&root, &rel, &blob, &DEK, b"pw").unwrap();
        assert_eq!(fs::read(restored).unwrap(), b"SECRET=2");
    }

    #[test]
    fn dropping_shreds_even_on_panic() {
        let (_dir, root, blob, rel) = sealed_project(b"KEY");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = unlock_project(&root, &DEK, b"pw", &[(rel.clone(), blob.clone())]).unwrap();
            panic!("build panicked");
        }));
        assert!(result.is_err());
        assert!(!root.join(".env").exists());
    }

    #[test]
    fn missing_plaintext_is_not_an_error() {
        let (_dir, root, blob, rel) = sealed_project(b"KEY");
        let guard = unlock_project(&root, &DEK, b"pw", &[(rel.clone(), blob.clone())]).unwrap();
        fs::remove_file(root.join(".env")).unwrap();
        let stats = guard.shred_now();
        assert!(stats.failures.is_empty());
        assert_eq!(stats.shredded, 0);
    }
}
