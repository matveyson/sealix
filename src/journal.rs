//! Rotation recovery journal (design §8). Reconciliation is content-addressed:
//! each file's current bytes decide what to do, never completion flags.
//!
//! Layout: `magic || lp(new SLXKEY) || lp(old key wrapped by the new
//! passphrase) || u32 count || entries || sha256(all before)`, entry =
//! `lp(path) || sha256(original) || sha256(staged) || lp(staged bytes)`.

use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};

use crate::{state::ProjectState, storage};

const MAGIC: &[u8; 8] = b"SLXJRNL1";
const FILE: &str = "rotation.journal";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Project-relative path with `/` separators.
    pub path: String,
    pub original: [u8; 32],
    pub staged_hash: [u8; 32],
    /// Ciphertext only; never plaintext.
    pub staged: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Journal {
    pub new_key: String,
    /// The old master key wrapped by the new passphrase, for manual conflict resolution.
    pub old_key: String,
    /// Managed files first, `.sealixrc.yaml` last.
    pub entries: Vec<Entry>,
}

pub fn path(state: &ProjectState) -> PathBuf {
    state.dir.join(FILE)
}

pub fn exists(state: &ProjectState) -> bool {
    path(state).exists()
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

impl Entry {
    pub fn new(path: &str, original: &[u8], staged: Vec<u8>) -> Self {
        Self {
            path: path.into(),
            original: sha256(original),
            staged_hash: sha256(&staged),
            staged,
        }
    }
}

impl Journal {
    /// Written and fsynced (file and directory) before any file is replaced.
    pub fn save(&self, state: &ProjectState) -> Result<()> {
        state.ensure()?;
        storage::write_atomic(&path(state), &self.encode(), 0o600)
    }

    pub fn load(state: &ProjectState) -> Result<Self> {
        let bytes = storage::read(&path(state))?;
        Self::decode(&bytes).context("the rotation journal is corrupt; resolve manually")
    }

    pub fn remove(state: &ProjectState) -> Result<()> {
        storage::fail_point("journal.remove")?;
        std::fs::remove_file(path(state)).context("cannot remove the rotation journal")?;
        storage::sync_dir(&state.dir)
    }

    /// Install staged bytes where a file still has its original content.
    /// Needs no key: everything was encrypted and validated while staging.
    pub fn apply(&self, root: &Path) -> Result<()> {
        for e in &self.entries {
            ensure!(
                sha256(&e.staged) == e.staged_hash,
                "{}: staged bytes do not match their hash",
                e.path
            );
            check_path(&e.path)?;
        }
        for e in &self.entries {
            let file = root.join(&e.path);
            if !file.exists() {
                bail!("{}: file is missing; rotation stopped (conflict)", e.path);
            }
            let snap = storage::load(&file)?;
            let current = sha256(&snap.bytes);
            if current == e.staged_hash {
                continue;
            }
            if current != e.original {
                bail!(
                    "{}: changed since rotation started; rotation stopped (conflict)",
                    e.path
                );
            }
            storage::replace(&snap, &e.staged)?;
        }
        Ok(())
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        lp(&mut out, self.new_key.as_bytes());
        lp(&mut out, self.old_key.as_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_be_bytes());
        for e in &self.entries {
            lp(&mut out, e.path.as_bytes());
            out.extend_from_slice(&e.original);
            out.extend_from_slice(&e.staged_hash);
            lp(&mut out, &e.staged);
        }
        let digest = sha256(&out);
        out.extend_from_slice(&digest);
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let body = bytes.get(..bytes.len().checked_sub(32)?)?;
        if sha256(body)[..] != bytes[body.len()..] {
            return None;
        }
        decode_body(body.strip_prefix(MAGIC)?)
    }
}

fn decode_body(body: &[u8]) -> Option<Journal> {
    let mut pos = 0;
    let take = |pos: &mut usize, n: usize| -> Option<Vec<u8>> {
        let end = pos.checked_add(n)?;
        let out = body.get(*pos..end)?.to_vec();
        *pos = end;
        Some(out)
    };
    let lp = |pos: &mut usize| -> Option<Vec<u8>> {
        let n = u32::from_be_bytes(take(pos, 4)?.try_into().ok()?) as usize;
        take(pos, n)
    };
    let new_key = String::from_utf8(lp(&mut pos)?).ok()?;
    let old_key = String::from_utf8(lp(&mut pos)?).ok()?;
    let count = u32::from_be_bytes(take(&mut pos, 4)?.try_into().ok()?);
    let mut entries = Vec::new();
    for _ in 0..count {
        entries.push(Entry {
            path: String::from_utf8(lp(&mut pos)?).ok()?,
            original: take(&mut pos, 32)?.try_into().ok()?,
            staged_hash: take(&mut pos, 32)?.try_into().ok()?,
            staged: lp(&mut pos)?,
        });
    }
    (pos == body.len()).then_some(Journal {
        new_key,
        old_key,
        entries,
    })
}

fn lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Journal paths follow the same safety rules as configured paths.
fn check_path(path: &str) -> Result<()> {
    ensure!(
        !path.is_empty()
            && !path.contains('\\')
            && Path::new(path)
                .components()
                .all(|c| matches!(c, Component::Normal(_))),
        "unsafe path in rotation journal: {path:?}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn journal() -> Journal {
        Journal {
            new_key: "SLXKEY[new]".into(),
            old_key: "SLXKEY[old]".into(),
            entries: vec![
                Entry::new(".env", b"A=old", b"A=new".to_vec()),
                Entry::new(".sealixrc.yaml", b"key: old", b"key: new".to_vec()),
            ],
        }
    }

    #[test]
    fn round_trip_and_corruption() {
        let j = journal();
        let bytes = j.encode();
        assert_eq!(Journal::decode(&bytes), Some(j));
        let mut bad = bytes.clone();
        bad[20] ^= 1;
        assert_eq!(Journal::decode(&bad), None);
        assert_eq!(Journal::decode(&bytes[..10]), None);
    }

    #[test]
    fn reconciliation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let j = journal();
        std::fs::write(root.join(".env"), "A=new").unwrap(); // already done
        std::fs::write(root.join(".sealixrc.yaml"), "key: old").unwrap(); // pending
        j.apply(root).unwrap();
        assert_eq!(
            std::fs::read(root.join(".sealixrc.yaml")).unwrap(),
            b"key: new"
        );

        std::fs::write(root.join(".env"), "A=edited").unwrap();
        assert!(j.apply(root).unwrap_err().to_string().contains("conflict"));
        std::fs::remove_file(root.join(".env")).unwrap();
        assert!(j.apply(root).unwrap_err().to_string().contains("missing"));
    }

    #[test]
    fn rejects_unsafe_paths_and_bad_staged_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let mut j = journal();
        j.entries[0].path = "../outside".into();
        assert!(j.apply(dir.path()).is_err());
        let mut j = journal();
        j.entries[0].staged = b"tampered".to_vec();
        assert!(j.apply(dir.path()).is_err());
    }
}
