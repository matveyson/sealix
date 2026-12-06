//! Reveal cache (design §7): original ciphertext plus an HMAC fingerprint of
//! the plaintext it decrypted to, so `seal` can restore unchanged values
//! byte for byte without the master key.
//!
//! File layout (`<state>/projects/<id>/<path-hash>/reveal-cache/cache.bin`):
//! `magic || version || cache_key (32) || lp(project path) || u32 count ||
//! entries || mac (32)`, entry = `lp(file) || lp(id) || lp(ciphertext) ||
//! fingerprint (32)`, `lp` = u32 big-endian length prefix.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    crypto::aead::random,
    state::{self, ProjectState},
    storage,
};

const MAGIC: &[u8; 8] = b"SLXCACHE";
const VERSION: u8 = 1;
const FILE: &str = "cache.bin";
const MAC_INFO: &[u8] = b"sealix/v1/cache-mac";

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Project-relative file path.
    pub file: String,
    /// Entry identity within the file (`KEY#n`, key path, or empty for full mode).
    pub id: String,
    pub ciphertext: Vec<u8>,
    fingerprint: [u8; 32],
}

pub struct Cache {
    dir: PathBuf,
    key: Zeroizing<[u8; 32]>,
    project_path: String,
    entries: Vec<Entry>,
}

/// Outcome of reading the cache from disk.
pub enum Loaded {
    Missing,
    /// Integrity check failed: the whole cache is ignored.
    Corrupt,
    Valid(Cache),
}

impl Cache {
    pub fn dir(state: &ProjectState) -> PathBuf {
        state.dir.join("reveal-cache")
    }

    pub fn load(state: &ProjectState) -> Result<Loaded> {
        let path = Self::dir(state).join(FILE);
        if !path.exists() {
            return Ok(Loaded::Missing);
        }
        let bytes = storage::read(&path)?;
        Ok(match decode(&bytes) {
            Some(mut cache) => {
                cache.dir = Self::dir(state);
                Loaded::Valid(cache)
            }
            None => Loaded::Corrupt,
        })
    }

    /// The active cache, or a new one with a fresh `cache_key`. A corrupt
    /// cache is replaced (its fingerprints can't be trusted anyway).
    pub fn open(state: &ProjectState, project_root: &Path) -> Result<Self> {
        match Self::load(state)? {
            Loaded::Valid(c) => Ok(c),
            Loaded::Missing | Loaded::Corrupt => Ok(Self {
                dir: Self::dir(state),
                key: Zeroizing::new(random()),
                project_path: project_root.to_string_lossy().into_owned(),
                entries: vec![],
            }),
        }
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Remember `ciphertext` for (file, id), keyed by its exact plaintext.
    pub fn record(&mut self, file: &str, id: &str, ciphertext: &[u8], plaintext: &[u8]) {
        let fingerprint = self.fingerprint(file, id, ciphertext, plaintext);
        self.entries.retain(|e| !(e.file == file && e.id == id));
        self.entries.push(Entry {
            file: file.into(),
            id: id.into(),
            ciphertext: ciphertext.to_vec(),
            fingerprint,
        });
    }

    /// The original ciphertext, if `plaintext` is unchanged since reveal.
    pub fn restore(&self, file: &str, id: &str, plaintext: &[u8]) -> Option<&[u8]> {
        let e = self.entries.iter().find(|e| e.file == file && e.id == id)?;
        let mut mac = self.mac(&self.key[..]);
        feed(&mut mac, file, id, &e.ciphertext, plaintext);
        mac.verify_slice(&e.fingerprint).ok()?;
        Some(&e.ciphertext)
    }

    /// Drop entries; `None` as id drops every entry of the file.
    pub fn remove(&mut self, file: &str, id: Option<&str>) {
        self.entries
            .retain(|e| !(e.file == file && id.is_none_or(|id| e.id == id)));
    }

    /// Write atomically and durably (file and directory). An empty cache is
    /// deleted, together with its `cache_key`.
    pub fn save(&self) -> Result<()> {
        let path = self.dir.join(FILE);
        if self.entries.is_empty() {
            storage::fail_point("cache.remove")?;
            match fs::remove_file(&path) {
                Ok(()) => storage::sync_dir(&self.dir)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).context("cannot remove the reveal cache"),
            }
            return Ok(());
        }
        state::create_private_dir(&self.dir)?;
        storage::write_atomic(&path, &self.encode(), 0o600)
    }

    fn mac(&self, key: &[u8]) -> HmacSha256 {
        HmacSha256::new_from_slice(key).expect("HMAC accepts any key length")
    }

    fn fingerprint(&self, file: &str, id: &str, ciphertext: &[u8], plaintext: &[u8]) -> [u8; 32] {
        let mut mac = self.mac(&self.key[..]);
        feed(&mut mac, file, id, ciphertext, plaintext);
        mac.finalize().into_bytes().into()
    }

    fn file_mac_key(key: &[u8; 32]) -> [u8; 32] {
        let mut mac = HmacSha256::new_from_slice(key).unwrap();
        mac.update(MAC_INFO);
        mac.finalize().into_bytes().into()
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(VERSION);
        out.extend_from_slice(&self.key[..]);
        lp(&mut out, self.project_path.as_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_be_bytes());
        for e in &self.entries {
            lp(&mut out, e.file.as_bytes());
            lp(&mut out, e.id.as_bytes());
            lp(&mut out, &e.ciphertext);
            out.extend_from_slice(&e.fingerprint);
        }
        let mut mac = self.mac(&Self::file_mac_key(&self.key));
        mac.update(&out);
        out.extend_from_slice(&mac.finalize().into_bytes());
        out
    }
}

fn lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn feed(mac: &mut HmacSha256, file: &str, id: &str, ciphertext: &[u8], plaintext: &[u8]) {
    for part in [file.as_bytes(), id.as_bytes(), ciphertext, plaintext] {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        (self.0.len() >= n).then(|| {
            let (head, tail) = self.0.split_at(n);
            self.0 = tail;
            head
        })
    }
    fn u32(&mut self) -> Option<usize> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?) as usize)
    }
    fn lp(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()?;
        self.take(n)
    }
}

fn decode(bytes: &[u8]) -> Option<Cache> {
    let body = bytes.get(..bytes.len().checked_sub(32)?)?;
    let tag = &bytes[body.len()..];
    let mut r = Reader(body);
    if r.take(8)? != MAGIC || r.take(1)? != [VERSION] {
        return None;
    }
    let key: [u8; 32] = r.take(32)?.try_into().ok()?;
    let mut mac = HmacSha256::new_from_slice(&Cache::file_mac_key(&key)).ok()?;
    mac.update(body);
    mac.verify_slice(tag).ok()?;
    let project_path = String::from_utf8(r.lp()?.to_vec()).ok()?;
    let count = r.u32()?;
    let mut entries = Vec::new();
    for _ in 0..count {
        entries.push(Entry {
            file: String::from_utf8(r.lp()?.to_vec()).ok()?,
            id: String::from_utf8(r.lp()?.to_vec()).ok()?,
            ciphertext: r.lp()?.to_vec(),
            fingerprint: r.take(32)?.try_into().ok()?,
        });
    }
    if !r.0.is_empty() {
        return None;
    }
    Some(Cache {
        dir: PathBuf::new(),
        key: Zeroizing::new(key),
        project_path,
        entries,
    })
}

/// Caches whose project folder no longer exists: `(cache dir, project path)`.
pub fn orphaned(state_root: &Path) -> Result<Vec<(PathBuf, String)>> {
    let mut out = Vec::new();
    let projects = state_root.join("projects");
    let Ok(ids) = fs::read_dir(&projects) else {
        return Ok(out);
    };
    for id in ids.flatten() {
        let Ok(clones) = fs::read_dir(id.path()) else {
            continue;
        };
        for clone in clones.flatten() {
            let dir = clone.path().join("reveal-cache");
            let Ok(bytes) = storage::read(&dir.join(FILE)) else {
                continue;
            };
            // The path is read without the MAC: it only decides what to warn about.
            let mut r = Reader(&bytes);
            let path = r
                .take(41)
                .and_then(|_| r.lp())
                .map(|p| String::from_utf8_lossy(p).into_owned());
            if let Some(path) = path
                && !Path::new(&path).exists()
            {
                out.push((dir, path));
            }
        }
    }
    Ok(out)
}

/// Delete an orphaned cache directory.
pub fn delete(dir: &Path) -> Result<()> {
    if !dir.ends_with("reveal-cache") {
        bail!("refusing to delete {}", dir.display());
    }
    fs::remove_dir_all(dir).with_context(|| format!("cannot delete {}", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (tempfile::TempDir, tempfile::TempDir, ProjectState) {
        let state = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let ps = ProjectState::at(state.path(), "id", root.path()).unwrap();
        (state, root, ps)
    }

    #[test]
    fn record_restore_and_persist() {
        let (_s, root, ps) = setup();
        let mut c = Cache::open(&ps, root.path()).unwrap();
        c.record(".env", "A#0", b"SLX[ct-a]", b"secret");
        c.record(".env", "A#1", b"SLX[ct-a2]", b"secret");
        c.save().unwrap();

        let Loaded::Valid(c) = Cache::load(&ps).unwrap() else {
            panic!("cache not valid")
        };
        assert_eq!(c.restore(".env", "A#0", b"secret"), Some(&b"SLX[ct-a]"[..]));
        assert_eq!(
            c.restore(".env", "A#1", b"secret"),
            Some(&b"SLX[ct-a2]"[..])
        );
        assert_eq!(c.restore(".env", "A#0", b"changed"), None);
        assert_eq!(c.restore(".env", "B#0", b"secret"), None);
        assert_eq!(c.restore("other", "A#0", b"secret"), None);
    }

    #[test]
    fn key_is_per_cache_not_per_reveal() {
        let (_s, root, ps) = setup();
        let mut c = Cache::open(&ps, root.path()).unwrap();
        c.record("a", "", b"SLXFILE[x]", b"one");
        c.save().unwrap();
        let mut c = Cache::open(&ps, root.path()).unwrap();
        c.record("b", "", b"SLXFILE[y]", b"two");
        c.save().unwrap();
        let Loaded::Valid(c) = Cache::load(&ps).unwrap() else {
            panic!()
        };
        assert!(c.restore("a", "", b"one").is_some());
        assert!(c.restore("b", "", b"two").is_some());
    }

    #[test]
    fn corruption_invalidates_everything() {
        let (_s, root, ps) = setup();
        let mut c = Cache::open(&ps, root.path()).unwrap();
        c.record(".env", "A#0", b"SLX[ct]", b"secret");
        c.save().unwrap();
        let path = Cache::dir(&ps).join(FILE);
        let mut bytes = fs::read(&path).unwrap();
        let n = bytes.len();
        bytes[n - 40] ^= 1;
        fs::write(&path, &bytes).unwrap();
        assert!(matches!(Cache::load(&ps).unwrap(), Loaded::Corrupt));
        fs::write(&path, b"junk").unwrap();
        assert!(matches!(Cache::load(&ps).unwrap(), Loaded::Corrupt));
    }

    #[test]
    fn empty_cache_is_deleted() {
        let (_s, root, ps) = setup();
        let mut c = Cache::open(&ps, root.path()).unwrap();
        c.record(".env", "A#0", b"SLX[ct]", b"secret");
        c.save().unwrap();
        c.remove(".env", None);
        c.save().unwrap();
        assert!(matches!(Cache::load(&ps).unwrap(), Loaded::Missing));
    }

    #[test]
    fn finds_orphaned_caches() {
        let (s, root, ps) = setup();
        let mut c = Cache::open(&ps, root.path()).unwrap();
        c.record("f", "", b"SLXFILE[x]", b"p");
        c.save().unwrap();
        assert!(orphaned(s.path()).unwrap().is_empty());
        drop(root);
        let found = orphaned(s.path()).unwrap();
        assert_eq!(found.len(), 1);
        delete(&found[0].0).unwrap();
        assert!(orphaned(s.path()).unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn cache_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let (_s, root, ps) = setup();
        let mut c = Cache::open(&ps, root.path()).unwrap();
        c.record("f", "", b"SLXFILE[x]", b"p");
        c.save().unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&Cache::dir(&ps)), 0o700);
        assert_eq!(mode(&Cache::dir(&ps).join(FILE)), 0o600);
    }
}
