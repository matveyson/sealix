//! Durable, size-bounded file reads and atomic replacement (design §5, §11).

use std::{
    fs::{self, File, Permissions},
    io::{Read, Write},
    path::Path,
};

use anyhow::{Context, Result, bail};

/// Every file Sealix reads or writes, by every command.
pub const MAX_FILE: u64 = 64 * 1024 * 1024;

/// Prefix of temporary replacement files; never matched by configured globs.
pub const TEMP_PREFIX: &str = ".sealix-tmp-";

/// Read a whole file, refusing anything over [`MAX_FILE`].
pub fn read(path: &Path) -> Result<Vec<u8>> {
    let file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot read {}", path.display()))?;
    if bytes.len() as u64 > MAX_FILE {
        bail!("{} exceeds the 64 MiB file limit", path.display());
    }
    Ok(bytes)
}

/// Atomically replace (or create) `path` with `bytes`: temporary file in the
/// same directory, fsync, rename, then fsync the directory on Unix.
/// Existing permissions are kept; new files get `new_mode` (Unix).
pub fn write_atomic(path: &Path, bytes: &[u8], new_mode: u32) -> Result<()> {
    if bytes.len() as u64 > MAX_FILE {
        bail!(
            "refusing to write {}: output exceeds the 64 MiB file limit",
            path.display()
        );
    }
    let dir = parent(path);
    let perms = match fs::metadata(path) {
        Ok(meta) => Some(meta.permissions()),
        Err(_) => new_permissions(new_mode),
    };
    let mut tmp = tempfile::Builder::new()
        .prefix(TEMP_PREFIX)
        .tempfile_in(dir)
        .with_context(|| format!("cannot create a temporary file in {}", dir.display()))?;
    tmp.write_all(bytes)?;
    if let Some(perms) = perms {
        tmp.as_file().set_permissions(perms)?;
    }
    tmp.as_file().sync_all()?;
    fail_point("write.before_rename")?;
    tmp.persist(path)
        .with_context(|| format!("cannot replace {}", path.display()))?;
    fail_point("write.after_rename")?;
    sync_dir(dir)
}

/// Flush directory entries (renames, creations) to disk. No-op on Windows.
pub fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(dir)
        .and_then(|d| d.sync_all())
        .with_context(|| format!("cannot sync {}", dir.display()))?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

#[cfg(unix)]
fn new_permissions(mode: u32) -> Option<Permissions> {
    use std::os::unix::fs::PermissionsExt;
    Some(Permissions::from_mode(mode))
}

// ponytail: Windows keeps the temporary file's default ACL (inherited from the
// directory); explicit ACLs if that ever matters.
#[cfg(not(unix))]
fn new_permissions(_mode: u32) -> Option<Permissions> {
    None
}

#[cfg(test)]
thread_local! {
    static FAIL_AT: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Test-only crash injection: makes the named step fail as if the process died there.
#[cfg(test)]
pub(crate) fn set_fail_point(name: Option<&str>) {
    FAIL_AT.with(|f| *f.borrow_mut() = name.map(str::to_string));
}

pub(crate) fn fail_point(_name: &str) -> Result<()> {
    #[cfg(test)]
    if FAIL_AT.with(|f| f.borrow().as_deref() == Some(_name)) {
        bail!("injected failure at {_name}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_then_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.env");
        write_atomic(&path, b"A=1\n", 0o600).unwrap();
        assert_eq!(read(&path).unwrap(), b"A=1\n");
        write_atomic(&path, b"A=2\n", 0o644).unwrap();
        assert_eq!(read(&path).unwrap(), b"A=2\n");
        assert_eq!(
            fs::read_dir(dir.path()).unwrap().count(),
            1,
            "no temp files left"
        );
    }

    #[cfg(unix)]
    #[test]
    fn permissions_kept_or_set() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new");
        write_atomic(&path, b"x", 0o600).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&path, Permissions::from_mode(0o640)).unwrap();
        write_atomic(&path, b"y", 0o600).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o640
        );
    }

    #[test]
    fn size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big");
        let f = File::create(&path).unwrap();
        f.set_len(MAX_FILE + 1).unwrap();
        assert!(read(&path).is_err());
        f.set_len(MAX_FILE).unwrap();
        assert_eq!(read(&path).unwrap().len() as u64, MAX_FILE);
        assert!(write_atomic(&path, &vec![0; MAX_FILE as usize + 1], 0o600).is_err());
    }

    #[test]
    fn crash_before_rename_keeps_original() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        write_atomic(&path, b"old", 0o600).unwrap();
        set_fail_point(Some("write.before_rename"));
        assert!(write_atomic(&path, b"new", 0o600).is_err());
        set_fail_point(Some("write.after_rename"));
        assert!(write_atomic(&path, b"newer", 0o600).is_err());
        set_fail_point(None);
        assert_eq!(read(&path).unwrap(), b"newer");
    }
}
