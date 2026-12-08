//! Headless end-to-end test of the full projseal lifecycle:
//! register -> scan -> seal -> unlock(decrypt) -> build -> lock(shred).
//! Runs entirely inside a tempfile dir; never touches anything outside it.

use projseal::build_runner::guard::unlock_project;
use projseal::crypto::aead::{content_hash, open_blob, seal_path, unseal_blob, DEK_LEN};
use projseal::crypto::algo::Algorithm;
use projseal::scanner::allowlist::{Matcher, ScanPatterns};
use projseal::scanner::walk::{scan, CandidateState};
use projseal::vault::index::{VaultIndex, PROJSEAL_DIR};
use std::fs;
use std::path::{Path, PathBuf};

const DEK: [u8; DEK_LEN] = [7u8; DEK_LEN];
const CIPHER: Algorithm = Algorithm::XChaCha20Poly1305;

fn no_secrets(_: &Path) -> Option<[u8; 32]> {
    None
}

#[test]
fn full_lifecycle_in_isolated_dir() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();

    // 1. Populate a fake project with a nested sensitive file and a safe file.
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join(".env"), b"SECRET=value\nTOKEN=abc123").unwrap();
    fs::write(root.join("src").join("id_rsa"), b"-----BEGIN PRIVATE KEY-----").unwrap();
    fs::write(root.join("main.rs"), b"fn main() {}").unwrap();

    // 2. Register: create .projseal/project.json.
    let mut index = VaultIndex::default();
    index.root = root.clone();
    index.save().unwrap();
    assert!(index.index_path().exists());

    // 3. Scan: only the sensitive files are candidates, nothing is deleted.
    let matcher = Matcher::compile(&ScanPatterns::default()).unwrap();
    let candidates = scan(&root, &matcher, &no_secrets).unwrap();
    let rels: Vec<PathBuf> = candidates.iter().map(|c| c.rel.clone()).collect();
    assert!(rels.contains(&PathBuf::from(".env")));
    assert!(rels.contains(&PathBuf::from("src/id_rsa")));
    assert!(!rels.contains(&PathBuf::from("main.rs")));
    assert!(root.join(".env").exists(), "scanning must never delete");

    // 4. Seal every candidate: encrypt, then shred the plaintext.
    let blob_dir = index.blob_dir();
    let mut pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
    for candidate in &candidates {
        let sealed = seal_path(&root, &candidate.path, &DEK, &blob_dir, CIPHER).unwrap();
        assert!(!sealed.reused);
        assert!(sealed.blob.exists());
        assert!(!candidate.path.exists(), "plaintext must be gone after sealing");
        index.record_sealed(&sealed.rel, sealed.plaintext_len, sealed.content_hash, CIPHER);
        pairs.push((sealed.rel.clone(), sealed.blob.clone()));
    }
    index.save().unwrap();
    assert_eq!(index.sealed_count(), 2);

    // 5. A fresh scan now finds no plaintext, and knows what is already sealed.
    let after = scan(&root, &matcher, &|rel: &Path| {
        index.sealed_hash(rel)
    })
    .unwrap();
    assert!(after.is_empty(), "sealed plaintext must not be listed again");
    assert_eq!(
        index.sealed_hash(Path::new(".env")),
        Some(content_hash(b"SECRET=value\nTOKEN=abc123"))
    );

    // 6. Reload the index from disk (fresh session) and unlock into place.
    let reloaded = VaultIndex::load(&root).unwrap();
    assert_eq!(reloaded.sealed_count(), 2);
    for (rel, blob) in &pairs {
        let plaintext = open_blob(blob, &DEK, b"pw").unwrap();
        assert!(!plaintext.is_empty());
        unseal_blob(&root, rel, blob, &DEK, b"pw").unwrap();
    }
    assert_eq!(
        fs::read(root.join(".env")).unwrap(),
        b"SECRET=value\nTOKEN=abc123"
    );
    assert_eq!(
        fs::read(root.join("src").join("id_rsa")).unwrap(),
        b"-----BEGIN PRIVATE KEY-----"
    );

    // 7. Simulate a build while unlocked (exit code 7 == "failed" build).
    let output = if cfg!(windows) {
        std::process::Command::new("cmd")
            .args(["/C", "echo build-ran && exit 7"])
            .current_dir(&root)
            .output()
            .unwrap()
    } else {
        std::process::Command::new("sh")
            .args(["-c", "echo build-ran; exit 7"])
            .current_dir(&root)
            .output()
            .unwrap()
    };
    assert!(String::from_utf8_lossy(&output.stdout).contains("build-ran"));
    assert_eq!(output.status.code(), Some(7));

    // 8. Lock -> the guard re-seals/shreds. Nothing changed, so no crypto runs.
    let blob_before = fs::read(&pairs[0].1).unwrap();
    let stats = {
        let guard = unlock_project(&root, &DEK, b"pw", &pairs).unwrap();
        guard.shred_now()
    };
    assert_eq!(stats.reencrypted, 0, "unchanged content must not be re-encrypted");
    assert_eq!(stats.shredded, 2);
    assert!(stats.failures.is_empty(), "{:?}", stats.failures);
    assert!(!root.join(".env").exists());
    assert!(!root.join("src").join("id_rsa").exists());
    assert_eq!(
        fs::read(&pairs[0].1).unwrap(),
        blob_before,
        "an unchanged lock must leave the blob byte-identical"
    );

    // 9. Sealing the same bytes again is free: the blob is reused, never rewritten.
    fs::write(root.join(".env"), b"SECRET=value\nTOKEN=abc123").unwrap();
    let again = seal_path(&root, &root.join(".env"), &DEK, &blob_dir, CIPHER).unwrap();
    assert!(again.reused, "identical content must reuse the existing blob");
    assert_eq!(fs::read(&again.blob).unwrap(), blob_before);
    assert!(!root.join(".env").exists());

    // 10. Changed content is re-sealed, and the new bytes win.
    fs::write(root.join(".env"), b"SECRET=rotated").unwrap();
    let changed = seal_path(&root, &root.join(".env"), &DEK, &blob_dir, CIPHER).unwrap();
    assert!(!changed.reused);
    unseal_blob(&root, &changed.rel, &changed.blob, &DEK, b"pw").unwrap();
    assert_eq!(fs::read(root.join(".env")).unwrap(), b"SECRET=rotated");
    projseal::storage::secure::secure_delete(&root.join(".env")).unwrap();

    // 11. Every cipher opens what it sealed, including through the guard.
    for cipher in Algorithm::ALL {
        fs::write(root.join("api.key"), b"KEY-MATERIAL").unwrap();
        let sealed = seal_path(&root, &root.join("api.key"), &DEK, &blob_dir, cipher).unwrap();
        let opened = open_blob(&sealed.blob, &DEK, b"pw").unwrap();
        assert_eq!(opened.as_slice(), b"KEY-MATERIAL", "{}", cipher.label());
        assert_eq!(sealed.content_hash, content_hash(b"KEY-MATERIAL"));
    }

    // 12. Only expected entries remain: the safe file, no plaintext secrets,
    // and .projseal holding the blobs.
    assert_eq!(fs::read(root.join("main.rs")).unwrap(), b"fn main() {}");
    let mut root_entries: Vec<String> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    root_entries.sort();
    assert_eq!(
        root_entries,
        vec![".projseal".to_string(), "main.rs".to_string(), "src".to_string()]
    );
    let projseal_entries: Vec<String> = fs::read_dir(&root.join(PROJSEAL_DIR))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(projseal_entries.iter().any(|name| name == "project.json"));
    assert!(projseal_entries.iter().any(|name| name == "blobs"));
}

/// A file whose bytes match a blob is classified as "already sealed" so the UI
/// can offer a shred instead of a pointless re-encryption.
#[test]
fn rescanning_classifies_identical_bytes_as_sealed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    fs::write(root.join(".env"), b"SAME=1").unwrap();

    let mut index = VaultIndex::default();
    index.root = root.clone();
    index.save().unwrap();

    let matcher = Matcher::compile(&ScanPatterns::default()).unwrap();
    let sealed = seal_path(&root, &root.join(".env"), &DEK, &index.blob_dir(), CIPHER).unwrap();
    index.record_sealed(&sealed.rel, sealed.plaintext_len, sealed.content_hash, CIPHER);
    index.save().unwrap();

    // The project is unlocked, so the identical plaintext is on disk again.
    unseal_blob(&root, &sealed.rel, &sealed.blob, &DEK, b"pw").unwrap();
    let lookup = |rel: &Path| index.sealed_hash(rel);
    let found = scan(&root, &matcher, &lookup).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].state, CandidateState::Sealed);
    assert!(!found[0].state.needs_encryption());
}
