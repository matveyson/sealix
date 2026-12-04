//! `.sealixrc.yaml`: discovery, schema and validation (design §4).

use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

use crate::{crypto::keyfile::KeyEnvelope, storage};

pub const CONFIG_NAME: &str = ".sealixrc.yaml";
const ALIASES: [&str; 2] = [".sealixrc.yml", ".sealixrc"];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub project: String,
    pub id: String,
    pub key: String,
    #[serde(default)]
    pub files: Vec<FileRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRule {
    pub path: String,
    pub mode: Mode,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default)]
    pub skip: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Values,
    Full,
}

/// A discovered project: its root directory and parsed configuration.
#[derive(Debug, Clone)]
pub struct Project {
    pub root: PathBuf,
    pub config: Config,
    pub key: KeyEnvelope,
}

impl Project {
    /// Walk upward from `start` to the nearest `.sealixrc.yaml`.
    pub fn discover(start: &Path) -> Result<Self> {
        let start = std::path::absolute(start)?;
        for dir in start.ancestors() {
            check_aliases(dir)?;
            if dir.join(CONFIG_NAME).exists() {
                return Self::load(dir);
            }
        }
        bail!("no {CONFIG_NAME} found here or in any parent directory; run `sealix init`")
    }

    pub fn load(root: &Path) -> Result<Self> {
        let path = root.join(CONFIG_NAME);
        let bytes = storage::read(&path)?;
        let config = parse(&bytes).with_context(|| format!("invalid {}", path.display()))?;
        let key = KeyEnvelope::parse(&config.key)
            .with_context(|| format!("invalid key in {}", path.display()))?;
        Ok(Self {
            root: root.to_path_buf(),
            config,
            key,
        })
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join(CONFIG_NAME)
    }
}

/// Errors with a rename hint if an unsupported config name exists in `dir`.
pub fn check_aliases(dir: &Path) -> Result<()> {
    for alias in ALIASES {
        if dir.join(alias).is_file() {
            bail!(
                "found {} — Sealix only reads {CONFIG_NAME}; rename it",
                dir.join(alias).display()
            );
        }
    }
    Ok(())
}

pub fn parse(bytes: &[u8]) -> Result<Config> {
    let text = std::str::from_utf8(bytes).context("not UTF-8")?;
    let config: Config = serde_saphyr::from_str(text)?;
    ensure!(
        config.version == 1,
        "unsupported config version {}",
        config.version
    );
    ensure!(!config.project.trim().is_empty(), "`project` is empty");
    ensure!(
        is_uuid(&config.id),
        "`id` must be a UUID, found {:?}",
        config.id
    );
    for rule in &config.files {
        for pattern in std::iter::once(&rule.path).chain(&rule.exclude) {
            check_pattern(pattern).with_context(|| format!("bad pattern {pattern:?}"))?;
        }
        ensure!(
            rule.mode == Mode::Values || rule.skip.is_empty(),
            "`skip` applies to values mode only ({})",
            rule.path
        );
    }
    Ok(config)
}

pub fn check_pattern(pattern: &str) -> Result<()> {
    ensure!(!pattern.is_empty(), "empty");
    ensure!(!pattern.contains('\\'), "use `/` as the separator");
    let path = Path::new(pattern);
    ensure!(
        path.components().all(|c| matches!(c, Component::Normal(_))),
        "must be relative to the project root, without `.` or `..`"
    );
    Ok(())
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// A fresh random (v4) project UUID.
pub fn new_project_id() -> String {
    let mut b: [u8; 16] = crate::crypto::aead::random();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const KEY: &str = "SLXKEY[v1:AQAATAAAAAACARAREhMUFRYXGBkaGxwdHh-goaKjpKWmp6ipqqusra6vsLGys7S1trdOYHXJLWhwLq0vjOxxy-ltGF_CoBmj90xBi3SY9_GedZf--konfxxaFEH1pBnjrPM]";

    pub(crate) fn sample(files: &str) -> String {
        format!(
            "version: 1\nproject: demo\nid: \"0b6f3a8e-3c1d-4a5e-9f00-123456789abc\"\nkey: \"{KEY}\"\nfiles:\n{files}"
        )
    }

    #[test]
    fn parses_design_example() {
        let c = parse(
            sample(
                r#"  - path: ".env*"
    mode: values
    exclude: [".env.example"]
  - path: "config/**/*.json"
    mode: values
    skip: ["host", "description"]
  - path: "secrets/*.pem"
    mode: full
"#,
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(c.files.len(), 3);
        assert_eq!(c.files[0].exclude, [".env.example"]);
        assert_eq!(c.files[1].skip, ["host", "description"]);
        assert_eq!(c.files[2].mode, Mode::Full);
    }

    #[test]
    fn rejects_invalid() {
        for files in [
            "  - path: /etc/passwd\n    mode: full\n",
            "  - path: ../x\n    mode: full\n",
            "  - path: a\\\\b\n    mode: full\n",
            "  - path: x\n    mode: partial\n",
            "  - path: x\n    mode: full\n    skip: [a]\n",
            "  - path: x\n    mode: full\n    extra: 1\n",
        ] {
            assert!(parse(sample(files).as_bytes()).is_err(), "{files}");
        }
        let bad_id = sample("").replace("0b6f3a8e", "zzzzzzzz");
        assert!(parse(bad_id.as_bytes()).is_err());
        let v2 = sample("").replace("version: 1", "version: 2");
        assert!(parse(v2.as_bytes()).is_err());
    }

    #[test]
    fn discovery_walks_up_and_flags_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        assert!(Project::discover(&root.join("a/b")).is_err());
        std::fs::write(
            root.join(CONFIG_NAME),
            sample("  - path: .env\n    mode: values\n"),
        )
        .unwrap();
        let p = Project::discover(&root.join("a/b")).unwrap();
        assert_eq!(p.root, std::path::absolute(root).unwrap());
        std::fs::write(root.join("a/.sealixrc.yml"), "").unwrap();
        let err = Project::discover(&root.join("a/b")).unwrap_err();
        assert!(err.to_string().contains("rename"), "{err}");
    }

    #[test]
    fn project_ids() {
        let id = new_project_id();
        assert!(is_uuid(&id), "{id}");
        assert_ne!(id, new_project_id());
    }
}
