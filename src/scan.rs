//! Filename-based discovery of likely secret files (design §9). No content
//! inspection: a suggestion engine, not proof that all secrets are covered.

use std::{fs, path::Path};

use anyhow::Result;

/// Dependency and build directories never scanned.
const SKIP_DIRS: [&str; 7] = [
    ".git",
    "node_modules",
    "target",
    "vendor",
    "dist",
    "build",
    ".venv",
];
pub const ENV_TEMPLATES: [&str; 3] = [".env.example", ".env.sample", ".env.template"];
const EXACT: [&str; 4] = [".env", ".npmrc", ".pypirc", ".netrc"];
const SUFFIXES: [&str; 5] = [".pem", ".key", ".p12", ".pfx", ".tfvars"];
const PREFIXES: [&str; 3] = ["id_rsa", "id_ed25519", "secrets."];

/// Whether a file name matches the sensitive pattern list.
pub fn is_sensitive(name: &str) -> bool {
    if ENV_TEMPLATES.contains(&name) {
        return false;
    }
    EXACT.contains(&name)
        || name.starts_with(".env.")
        || SUFFIXES.iter().any(|s| name.ends_with(s))
        || PREFIXES.iter().any(|p| name.starts_with(p))
        || (name.ends_with(".json")
            && (name.starts_with("credentials") || name.starts_with("service-account")))
}

/// Project-relative paths (with `/`) of sensitive regular files, sorted.
/// Git-ignored files are included on purpose: `.env` usually is ignored.
// ponytail: walks everything except SKIP_DIRS; honour .gitignore for traversal
// if scanning large ignored trees gets slow.
pub fn scan(root: &Path) -> Result<Vec<String>> {
    let mut found = Vec::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let child = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let ty = entry.file_type()?;
            if ty.is_dir() {
                if !SKIP_DIRS.contains(&name.as_str()) {
                    stack.push((entry.path(), child));
                }
            } else if ty.is_file() && is_sensitive(&name) {
                found.push(child);
            }
        }
    }
    found.sort();
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        for yes in [
            ".env",
            ".env.local",
            ".env.production",
            "server.pem",
            "tls.key",
            "a.p12",
            "b.pfx",
            "id_rsa",
            "id_ed25519.bak",
            "credentials.json",
            "credentials-prod.json",
            "service-account-ci.json",
            "secrets.yaml",
            "prod.tfvars",
            ".npmrc",
            ".pypirc",
            ".netrc",
        ] {
            assert!(is_sensitive(yes), "{yes}");
        }
        for no in [
            ".env.example",
            ".env.sample",
            ".env.template",
            "env",
            "config.json",
            "keys.txt",
            "credentials.yaml",
        ] {
            assert!(!is_sensitive(no), "{no}");
        }
    }

    #[test]
    fn scan_skips_dependency_dirs() {
        let dir = tempfile::tempdir().unwrap();
        for f in [
            ".env",
            ".env.example",
            "api/.env.local",
            "node_modules/x/.env",
            "certs/a.pem",
            "src/main.rs",
        ] {
            let p = dir.path().join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "x").unwrap();
        }
        assert_eq!(
            scan(dir.path()).unwrap(),
            [".env", "api/.env.local", "certs/a.pem"]
        );
    }
}
