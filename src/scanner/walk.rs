use super::allowlist::Matcher;
use crate::crypto::aead::{hash_file, HASH_LEN};
use crate::pathguard::ensure_within;
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

/// Directories that never contain project secrets worth sealing, and that can
/// be enormous. Skipping them keeps a scan instant on real repositories.
const SKIP_DIRS: &[&str] = &[
    ".projseal",
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    "dist",
    "build",
    "vendor",
    ".gradle",
    ".cargo",
    "coverage",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "Pods",
];

const MAX_DEPTH: usize = 32;

/// What sealing this candidate would actually cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateState {
    /// Nothing sealed under this path yet.
    New,
    /// A blob exists but the plaintext differs from what was sealed.
    Changed,
    /// Identical bytes are already sealed: locking only has to shred.
    Sealed,
}

impl CandidateState {
    pub fn label(self) -> &'static str {
        match self {
            CandidateState::New => "New",
            CandidateState::Changed => "Changed",
            CandidateState::Sealed => "Already sealed",
        }
    }

    pub fn needs_encryption(self) -> bool {
        !matches!(self, CandidateState::Sealed)
    }
}

/// A sensitive file found by a scan, offered to the user for confirmation.
#[derive(Debug, Clone)]
pub struct Candidate {
    pub path: PathBuf,
    pub rel: PathBuf,
    pub size: u64,
    pub state: CandidateState,
    pub hash: [u8; HASH_LEN],
}

/// Recursively walk `root`, returning every file matching `matcher`.
/// Pure discovery — nothing is encrypted or deleted here.
///
/// `known` maps a project-relative path to the content hash already sealed for
/// it, letting the UI separate "needs sealing" from "already sealed".
pub fn scan(
    root: &Path,
    matcher: &Matcher,
    known: &dyn Fn(&Path) -> Option<[u8; HASH_LEN]>,
) -> Result<Vec<Candidate>> {
    let root = dunce::canonicalize(root).context("canonicalize project root")?;
    let mut out = Vec::new();
    walk_dir(&root, &root, matcher, known, 0, &mut out)?;
    out.sort_by(|a, b| {
        a.state
            .needs_encryption()
            .cmp(&b.state.needs_encryption())
            .reverse()
            .then_with(|| a.rel.cmp(&b.rel))
    });
    Ok(out)
}

fn walk_dir(
    root: &Path,
    dir: &Path,
    matcher: &Matcher,
    known: &dyn Fn(&Path) -> Option<[u8; HASH_LEN]>,
    depth: usize,
    out: &mut Vec<Candidate>,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Ok(());
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        // Permission-denied subtrees should not abort the whole scan.
        Err(_) => return Ok(()),
    };

    for entry in entries.flatten() {
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(_) => continue,
        };
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();

        if file_type.is_symlink() {
            // Never follow links out of the project.
            continue;
        }
        if file_type.is_dir() {
            if SKIP_DIRS.iter().any(|skip| name.eq_ignore_ascii_case(skip)) {
                continue;
            }
            walk_dir(root, &path, matcher, known, depth + 1, out)?;
            continue;
        }

        let canonical = match ensure_within(root, &path) {
            Ok(canonical) => canonical,
            Err(_) => continue,
        };
        let rel = match canonical.strip_prefix(root) {
            Ok(rel) => PathBuf::from(rel.to_string_lossy().replace('\\', "/")),
            Err(_) => continue,
        };
        if !matcher.is_match(&rel) {
            continue;
        }

        let size = fs::metadata(&canonical).map(|meta| meta.len()).unwrap_or(0);
        // Hash now so the UI can tell "already sealed" from "changed" without
        // doing a second pass over every file.
        let hash = hash_file(&canonical).unwrap_or([0u8; HASH_LEN]);
        let state = match known(&rel) {
            Some(sealed) if sealed == hash => CandidateState::Sealed,
            Some(_) => CandidateState::Changed,
            None => CandidateState::New,
        };

        out.push(Candidate {
            path: canonical,
            rel,
            size,
            state,
            hash,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::allowlist::ScanPatterns;
    use std::collections::HashMap;

    fn matcher() -> Matcher {
        Matcher::compile(&ScanPatterns::default()).unwrap()
    }

    fn no_secrets(_: &Path) -> Option<[u8; HASH_LEN]> {
        None
    }

    #[test]
    fn finds_sensitive_files_and_skips_noise() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        fs::write(root.join(".env"), b"X").unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(root.join("src").join("id_rsa"), b"Y").unwrap();
        fs::create_dir_all(root.join(".projseal")).unwrap();
        fs::write(root.join(".projseal").join("x.blob"), b"Z").unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".git").join("config"), b"W").unwrap();
        fs::create_dir_all(root.join("node_modules").join("pkg")).unwrap();
        fs::write(root.join("node_modules").join("pkg").join(".env"), b"N").unwrap();
        fs::write(root.join("main.rs"), b"N").unwrap();

        let hits = scan(&root, &matcher(), &no_secrets).unwrap();
        let rels: Vec<String> = hits
            .iter()
            .map(|c| c.rel.to_string_lossy().into_owned())
            .collect();
        assert!(rels.contains(&".env".to_string()));
        assert!(rels.contains(&"src/id_rsa".to_string()));
        assert!(!rels.iter().any(|rel| rel.contains(".projseal")));
        assert!(!rels.iter().any(|rel| rel.contains(".git")));
        assert!(!rels.iter().any(|rel| rel.contains("node_modules")));
        assert!(!rels.contains(&"main.rs".to_string()));
    }

    #[test]
    fn classifies_new_changed_and_already_sealed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        fs::write(root.join(".env"), b"SAME").unwrap();
        fs::write(root.join(".env.local"), b"DIFFERENT").unwrap();

        let mut known: HashMap<PathBuf, [u8; HASH_LEN]> = HashMap::new();
        known.insert(PathBuf::from(".env"), crate::crypto::aead::content_hash(b"SAME"));
        known.insert(
            PathBuf::from(".env.local"),
            crate::crypto::aead::content_hash(b"OLD"),
        );
        let lookup = |rel: &Path| known.get(rel).copied();

        let hits = scan(&root, &matcher(), &lookup).unwrap();
        let state = |name: &str| {
            hits.iter()
                .find(|c| c.rel == PathBuf::from(name))
                .unwrap()
                .state
        };
        assert_eq!(state(".env"), CandidateState::Sealed);
        assert_eq!(state(".env.local"), CandidateState::Changed);
        // Needs-sealing candidates are listed first.
        assert!(hits[0].state.needs_encryption());
    }
}
