use anyhow::{Context, Result};
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// User-configured extra patterns per project, stored in project.json.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanPatterns {
    #[serde(default)]
    pub extra_globs: Vec<String>,
    #[serde(default)]
    pub extra_regexes: Vec<String>,
}

/// A compiled, ready-to-run matcher for a project's sensitive-file scan.
pub struct Matcher {
    globs: GlobSet,
    regexes: Vec<Regex>,
    /// true on Windows to match basenames case-insensitively.
    ci: bool,
}

const DEFAULT_GLOBS: &[&str] = &[
    // basenames
    ".env",
    ".env.*",
    ".npmrc",
    ".pypirc",
    ".htpasswd",
    ".netrc",
    "credentials.json",
    "credentials",
    "creds.json",
    "creds",
    "id_rsa",
    "id_rsa.pub",
    "id_ed25519",
    "id_ed25519.pub",
    "id_*",
    ".dockercfg",
    "kubeconfig",
    "known_hosts",
    // name-substring markers
    "*secret*",
    "*token*",
    "*password*",
    "*credential*",
    "*api_key*",
    "*apikey*",
    // extensions
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.gpg",
    "*.asc",
    "*.sec",
    "*.ppk",
    "*.ovpn",
    "*.p8",
    "*.p1",
];

impl Matcher {
    pub fn compile(patterns: &ScanPatterns) -> Result<Matcher> {
        let ci = cfg!(windows);
        let mut gb = GlobSetBuilder::new();
        for g in DEFAULT_GLOBS {
            gb.add(glob(g)?);
        }
        for g in &patterns.extra_globs {
            gb.add(glob(g)?);
        }
        let globs = gb.build().context("build glob set")?;

        let mut regexes = Vec::new();
        for r in &patterns.extra_regexes {
            validate_regex(r)?;
            regexes.push(Regex::new(r).with_context(|| format!("compile regex {:?}", r))?);
        }

        Ok(Matcher { globs, regexes, ci })
    }

    /// Does `rel` match? Checks the full relative path (so globs like
    /// `secrets/*` work) AND the basename (so basename globs like `id_rsa`
    /// match `src/id_rsa`). All matched against `/`-normalized strings.
    pub fn is_match(&self, rel: &Path) -> bool {
        let norm = |s: &str| {
            let mut s = s.replace('\\', "/");
            if self.ci {
                s = s.to_lowercase();
            }
            s
        };
        let full = norm(&rel.to_string_lossy());
        let base = rel.file_name().map(|b| norm(&b.to_string_lossy())).unwrap_or_default();

        if self.globs.is_match(&full) || self.globs.is_match(&base) {
            return true;
        }
        // Regexes run against the relative path only (never absolute), which is
        // enforced at config-save time; belt-and-braces here.
        self.regexes.iter().any(|r| r.is_match(&full))
    }
}

fn glob(g: &str) -> Result<Glob> {
    Ok(GlobBuilder::new(g)
        .literal_separator(false)
        .backslash_escape(true)
        .case_insensitive(cfg!(windows))
        .build()
        .with_context(|| format!("invalid glob {:?}", g))?)
}

/// Reject regexes that could traverse or reach outside the project root. Since
/// regexes only ever match the relative path, a `..` or an absolute-ish path is
/// a sign of user error and refused at the trust boundary.
pub fn validate_regex(r: &str) -> Result<()> {
    let lowered = r.to_lowercase();
    if lowered.contains("..")
        || lowered.starts_with('/')
        || lowered.starts_with("c:\\")
        || lowered.starts_with("c:/")
    {
        anyhow::bail!("regex must not traverse outside the project root: {:?}", r);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn m() -> Matcher {
        Matcher::compile(&ScanPatterns::default()).unwrap()
    }

    #[test]
    fn allowlist_matches() {
        let m = m();
        for p in [".env", ".env.production", "id_rsa", "a.pem", "creds.json", "b/keystore.jks"] {
            assert!(m.is_match(&PathBuf::from(p)), "should match {p}");
        }
    }

    #[test]
    fn allowlist_rejects() {
        let m = m();
        for p in ["main.rs", "Cargo.toml", ".git/config", "Dockerfile", "cert.crt"] {
            assert!(!m.is_match(&PathBuf::from(p)), "should NOT match {p}");
        }
    }

    #[test]
    fn custom_globs_and_regex() {
        let pat = ScanPatterns {
            extra_globs: vec!["secrets/*".into()],
            extra_regexes: vec![r".*_prod\.ya?ml$".into()],
        };
        let m = Matcher::compile(&pat).unwrap();
        assert!(m.is_match(&PathBuf::from("secrets/api.txt")));
        assert!(m.is_match(&PathBuf::from("config_prod.yaml")));
        assert!(!m.is_match(&PathBuf::from("config_dev.yaml")));
    }

    #[test]
    fn traversal_regex_rejected() {
        assert!(validate_regex(r"..\.\./etc/passwd").is_err());
        assert!(validate_regex(r"C:\\Windows\\system32").is_err());
        assert!(validate_regex(r"src/.*\.env").is_ok());
    }
}