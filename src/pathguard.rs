use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};

/// Canonicalize a path (stripping Windows `\\?\` UNC noise) and assert it lives
/// strictly inside `root`. The component-aware `starts_with` check means
/// `C:\proj` never matches `C:\proj-evil`.
pub fn ensure_within(root: &Path, p: &Path) -> Result<PathBuf> {
    let root = dunce::canonicalize(root).context("cannot canonicalize project root")?;
    let p = dunce::canonicalize(p).context("cannot canonicalize target path")?;
    if p.starts_with(&root) && p != root {
        Ok(p)
    } else {
        bail!(
            "path {:?} escapes project root {:?}",
            p,
            root
        )
    }
}

/// Like `ensure_within` but for a target that may not exist yet (e.g. the
/// plaintext a decrypt is about to write). `root` is canonicalized; `p` is
/// lexically cleaned (resolving `..`/`.` via `path_clean`) then checked with a
/// component-aware `starts_with`. Works whether or not the target exists.
pub fn ensure_within_path(root: &Path, p: &Path) -> Result<PathBuf> {
    let root = dunce::canonicalize(root).context("cannot canonicalize project root")?;
    let cleaned = PathBuf::from(path_clean::clean(&*p.to_string_lossy()));
    if cleaned.starts_with(&root) && cleaned != root {
        Ok(cleaned)
    } else {
        bail!("path {:?} escapes project root {:?}", p, root)
    }
}

/// Canonicalize a path and return whether it exists and, if so, whether it is
/// strictly inside `root` (for candidate listing where the file may not exist yet).
pub fn check_within(root: &Path, p: &Path) -> Result<bool> {
    let root = dunce::canonicalize(root).context("cannot canonicalize project root")?;
    match dunce::canonicalize(p) {
        Ok(p) => Ok(p.starts_with(&root) && p != root),
        Err(_) => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_subdirectory() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let sub = root.join("src").join(".env");
        std::fs::create_dir_all(sub.parent().unwrap()).unwrap();
        std::fs::write(&sub, "x").unwrap();
        assert!(ensure_within(&root, &sub).is_ok());
    }

    #[test]
    fn rejects_sibling_with_shared_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("proj");
        let evil = dir.path().join("proj-evil");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&evil).unwrap();
        let f = evil.join("secret.txt");
        std::fs::write(&f, "x").unwrap();
        assert!(ensure_within(&root, &f).is_err());
    }

    #[test]
    fn rejects_dotdot_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("proj");
        let outside = dir.path().join("outside.txt");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&outside, "x").unwrap();
        // simulate a path that walks out via ..
        let traversal = root.join("..").join("outside.txt");
        assert!(ensure_within(&root, &traversal).is_err());
    }

    #[test]
    fn rejects_root_itself() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        // ensure_within requires strictly inside; the root itself is rejected
        let r = root.clone();
        assert!(ensure_within(&root, &r).is_err());
    }
}