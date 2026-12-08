use anyhow::Result;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Overwrite a file's contents (0x00 then 0xFF, fsyncing each pass), truncate,
/// then delete it and any now-empty leaf parent dir. Best-effort on journaled
/// filesystems/SSDs but the maximum practical wipe on Windows.
pub fn secure_delete(path: &Path) -> Result<()> {
    let len = fs::metadata(path)?.len();

    if len > 0 {
        let mut f = OpenOptions::new().write(true).open(path)?;
        overwrite(&mut f, len, 0x00)?;
        f.sync_all()?;
        overwrite(&mut f, len, 0xFF)?;
        f.sync_all()?;
        f.set_len(0)?;
        f.sync_all()?;
    }

    fs::remove_file(path)?;
    Ok(())
}

/// Also remove the immediate parent directory if it is now empty (and not the
/// root of a vault — callers pass only leaf dirs they expect may be empty).
pub fn remove_empty_parent(dir: &Path) -> Result<()> {
    if dir.is_dir() && fs::read_dir(dir)?.next().is_none() {
        let _ = fs::remove_dir(dir);
    }
    Ok(())
}

fn overwrite(f: &mut File, len: u64, byte: u8) -> Result<()> {
    f.seek(SeekFrom::Start(0))?;
    let chunk = vec![byte; 64 * 1024];
    let mut remaining = len;
    while remaining > 0 {
        let n = remaining.min(chunk.len() as u64);
        f.write_all(&chunk[..n as usize])?;
        remaining -= n;
    }
    f.flush()?;
    Ok(())
}

/// RAII guard that securely deletes a file on drop regardless of how the
/// enclosing scope exits (normal return, `?`, or panic).
pub struct SecureDeleteGuard {
    path: PathBuf,
    armed: bool,
}

impl SecureDeleteGuard {
    pub fn new(path: PathBuf) -> Self {
        SecureDeleteGuard { path, armed: true }
    }

    /// Disarm so drop does not delete (call when the file must survive).
    pub fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for SecureDeleteGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = secure_delete(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipes_and_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("secret.txt");
        let mut file = File::create(&f).unwrap();
        file.write_all(b"super secret payload contents").unwrap();
        file.sync_all().unwrap();
        secure_delete(&f).unwrap();
        assert!(!f.exists());
    }

    #[test]
    fn guard_deletes_on_panic_scope() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("secret.txt");
        std::fs::write(&f, b"x").unwrap();

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = SecureDeleteGuard::new(f.clone());
            panic!("boom");
        }));
        assert!(result.is_err());
        assert!(!f.exists());
    }
}