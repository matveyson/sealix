//! Source-preserving format adapters (design §6).

pub mod dotenv;
pub mod full;
pub mod json;
pub mod policy;
pub mod yaml;

use std::{ops::Range, path::Path};

use crate::{
    config::Mode,
    crypto::{self, envelope},
    select::Managed,
};

/// Values-mode syntax, chosen by file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Dotenv,
    Json,
    Yaml,
}

impl Format {
    pub fn for_path(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_str()?;
        if name.starts_with(".env") || name.ends_with(".env") {
            return Some(Format::Dotenv);
        }
        if name.ends_with(".json") {
            return Some(Format::Json);
        }
        if name.ends_with(".yaml") || name.ends_with(".yml") {
            return Some(Format::Yaml);
        }
        None
    }

    pub fn parse(self, src: &[u8]) -> Result<Doc, ParseError> {
        match self {
            Format::Dotenv => dotenv::parse(src),
            Format::Json => json::parse(src),
            Format::Yaml => yaml::parse(src),
        }
    }

    /// Whether restored bytes form exactly one string scalar in this format.
    pub fn is_scalar(self, raw: &[u8]) -> bool {
        match self {
            Format::Dotenv => dotenv::is_value(raw),
            Format::Json => json::is_string(raw),
            Format::Yaml => yaml::is_string_scalar(raw),
        }
    }
}

/// How one scalar (or a whole `full`-mode file) stands with respect to policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// Starts with `SLX[` / `SLXFILE[`; the structural check result.
    Envelope {
        check: Result<(), crypto::Error>,
        /// Policy would not encrypt this value any more; its ciphertext is kept.
        policy_mismatch: bool,
    },
    /// Plaintext that policy selects for encryption.
    Plain,
    /// Plaintext that stays readable (non-string, or skipped).
    Kept,
}

/// A managed file's content, classified for seal/reveal/status/check.
#[derive(Debug, Clone)]
pub struct Analysis {
    /// Parsed values-mode document; `None` in full mode.
    pub doc: Option<Doc>,
    /// One per scalar in values mode, exactly one in full mode.
    pub items: Vec<Item>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileState {
    /// Nothing selected by policy is plaintext.
    Sealed,
    /// Plaintext selected by policy and no envelopes.
    Revealed,
    /// Both envelopes and plaintext selected by policy.
    Mixed,
}

impl Analysis {
    pub fn state(&self) -> FileState {
        let plain = self.items.contains(&Item::Plain);
        let sealed = self
            .items
            .iter()
            .any(|i| matches!(i, Item::Envelope { .. }));
        match (plain, sealed) {
            (false, _) => FileState::Sealed,
            (true, false) => FileState::Revealed,
            (true, true) => FileState::Mixed,
        }
    }

    /// Envelopes failing the structural check.
    pub fn broken(&self) -> usize {
        self.items
            .iter()
            .filter(|i| matches!(i, Item::Envelope { check: Err(_), .. }))
            .count()
    }
}

/// Parse and classify a managed file's bytes.
pub fn analyze(file: &Managed, src: &[u8]) -> anyhow::Result<Analysis> {
    match file.mode {
        Mode::Full => Ok(Analysis {
            doc: None,
            items: vec![match full::envelope_state(src) {
                Some(check) => Item::Envelope {
                    check,
                    policy_mismatch: false,
                },
                None => Item::Plain,
            }],
            warnings: vec![],
        }),
        Mode::Values => {
            let format = Format::for_path(&file.path).ok_or_else(|| {
                anyhow::anyhow!(
                    "{}: values mode does not support this file type; use `mode: full`",
                    file.rel
                )
            })?;
            let doc = format
                .parse(src)
                .map_err(|e| anyhow::anyhow!("{}: {e}", file.rel))?;
            let (selected, warnings) = policy::select(&doc, &file.skip);
            let items = doc
                .scalars
                .iter()
                .zip(selected)
                .map(|(s, selected)| {
                    let content = &src[s.content.clone()];
                    if s.string && envelope::is_envelope(content) {
                        Item::Envelope {
                            check: envelope::check_value(content).map(drop),
                            policy_mismatch: !selected,
                        }
                    } else if selected {
                        Item::Plain
                    } else {
                        Item::Kept
                    }
                })
                .collect();
            let warnings = warnings
                .into_iter()
                .map(|w| format!("{}: {w}", file.rel))
                .collect();
            Ok(Analysis {
                doc: Some(doc),
                items,
                warnings,
            })
        }
    }
}

/// A scalar found in a values-mode file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scalar {
    /// Identity within the file, used by the reveal cache: `KEY#n` for `.env`
    /// (n-th occurrence), a key path for JSON/YAML.
    pub id: String,
    /// Nearest mapping key, matched by skip lists and directives.
    pub key: String,
    /// 1-based line of the value.
    pub line: usize,
    /// Exact source bytes of the scalar, quotes included.
    pub span: Range<usize>,
    /// The string content inside quotes (equal to `span` when unquoted).
    pub content: Range<usize>,
    /// Only strings are encrypted; numbers, booleans and nulls stay readable.
    pub string: bool,
}

/// A comment, for directives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    pub line: usize,
    /// Text after `#`, trimmed.
    pub text: String,
    /// Part of the comment block at the top of the file.
    pub top: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Doc {
    pub scalars: Vec<Scalar>,
    pub comments: Vec<Comment>,
}

/// Parse error with a 1-based line number. Never contains file content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub message: &'static str,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for ParseError {}

/// Apply `(span, replacement)` edits from the end of the file toward the
/// start, so earlier offsets stay valid.
pub fn splice(src: &[u8], mut edits: Vec<(Range<usize>, Vec<u8>)>) -> Vec<u8> {
    edits.sort_by_key(|(r, _)| std::cmp::Reverse(r.start));
    let mut out = src.to_vec();
    for (range, bytes) in edits {
        out.splice(range, bytes);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn managed(rel: &str, mode: Mode) -> Managed {
        Managed {
            rel: rel.into(),
            path: rel.into(),
            mode,
            skip: vec![],
        }
    }

    #[test]
    fn states() {
        let env = managed(".env", Mode::Values);
        let key = crypto::aead::MasterKey::generate().value_key();
        let sealed = envelope::seal_value(&key, b"x").unwrap();
        let state = |src: &str| analyze(&env, src.as_bytes()).unwrap().state();
        assert_eq!(state("A=1\nB=2\n"), FileState::Revealed);
        assert_eq!(state(&format!("A={sealed}\nB=2\n")), FileState::Mixed);
        assert_eq!(
            state(&format!("A={sealed}\n# sealix-skip\nB=2\n")),
            FileState::Sealed
        );
        assert_eq!(state(""), FileState::Sealed);

        let a = analyze(&env, b"A=SLX[v1:str:broken]\n").unwrap();
        assert_eq!(a.broken(), 1);
        assert_eq!(a.state(), FileState::Sealed);

        let full = managed("id.pem", Mode::Full);
        assert_eq!(analyze(&full, b"key").unwrap().state(), FileState::Revealed);
    }

    #[test]
    fn values_mode_needs_a_known_format() {
        assert!(analyze(&managed("cert.pem", Mode::Values), b"x").is_err());
        assert_eq!(
            Format::for_path(Path::new("dir/.env.local")),
            Some(Format::Dotenv)
        );
        assert_eq!(
            Format::for_path(Path::new("prod.env")),
            Some(Format::Dotenv)
        );
    }

    #[test]
    fn splice_from_the_end() {
        let out = splice(
            b"a=1\nb=22\n",
            vec![(2..3, b"one".to_vec()), (6..8, b"x".to_vec())],
        );
        assert_eq!(out, b"a=one\nb=x\n");
    }
}
