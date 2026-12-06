//! Durable, size-bounded file reads and atomic replacement (design §5, §11).

use std::{
    fs::{self, File, Permissions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::SystemTime,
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

/// A managed file as read at the start of an operation. [`replace`] refuses
/// to overwrite it if it changed in the meantime.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    id: FileId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileId {
    dev: u64,
    ino: u64,
    len: u64,
    modified: Option<SystemTime>,
}

/// Read a managed file. Symlinks, non-regular files and files with more than
/// one hard link are rejected: atomic replacement would leave another link
/// pointing at the old content.
pub fn load(path: &Path) -> Result<Snapshot> {
    let (id, bytes) = open_checked(path)?;
    Ok(Snapshot {
        path: path.to_path_buf(),
        bytes,
        id,
    })
}

/// Atomically replace a loaded file, unless it was changed, replaced or
/// re-linked since it was loaded.
// ponytail: a write landing between this check and the rename is not detected;
// closing that needs OS-level mandatory locking, which Sealix doesn't attempt.
pub fn replace(snap: &Snapshot, bytes: &[u8]) -> Result<()> {
    let (id, current) = open_checked(&snap.path)?;
    if id != snap.id || current != snap.bytes {
        bail!(
            "{} changed while Sealix was working on it; not replaced",
            snap.path.display()
        );
    }
    write_atomic(&snap.path, bytes, 0o600)
}

fn open_checked(path: &Path) -> Result<(FileId, Vec<u8>)> {
    let meta =
        fs::symlink_metadata(path).with_context(|| format!("cannot access {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "{} is a symbolic link; symlinks are not supported",
            path.display()
        );
    }
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let mut file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
    let (dev, ino, links) = identity(&file)?;
    if links > 1 {
        bail!(
            "{} has {links} hard links; files with more than one link are not supported",
            path.display()
        );
    }
    let meta = file.metadata()?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot read {}", path.display()))?;
    if bytes.len() as u64 > MAX_FILE {
        bail!("{} exceeds the 64 MiB file limit", path.display());
    }
    let id = FileId {
        dev,
        ino,
        len: meta.len(),
        modified: meta.modified().ok(),
    };
    Ok((id, bytes))
}

/// (device, inode, link count) of an open file.
#[cfg(unix)]
fn identity(file: &File) -> Result<(u64, u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino(), meta.nlink()))
}

#[cfg(windows)]
fn identity(file: &File) -> Result<(u64, u64, u64)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    // SAFETY: plain-data struct filled by the call; the handle is open for its duration.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((
        info.dwVolumeSerialNumber.into(),
        index,
        info.nNumberOfLinks.into(),
    ))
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
    fail_point("write.begin")?;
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
    static CRASH: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static CRASHED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test-only crash injection: makes the named step fail as if the process died there.
#[cfg(test)]
pub(crate) fn set_fail_point(name: Option<&str>) {
    FAIL_AT.with(|f| *f.borrow_mut() = name.map(str::to_string));
}

/// Test-only: let `n` durability steps pass, then "die": that step and every
/// later one fails, so nothing more reaches the disk. `None` disarms.
#[cfg(test)]
pub(crate) fn crash_after(n: Option<usize>) {
    CRASH.set(n);
    if n.is_some() {
        CRASHED.set(false);
    }
}

/// Whether the last armed crash happened.
#[cfg(test)]
pub(crate) fn crashed() -> bool {
    CRASHED.get()
}

/// Marks a durability step. Every durable write passes through one.
pub(crate) fn fail_point(_name: &str) -> Result<()> {
    #[cfg(test)]
    {
        if FAIL_AT.with(|f| f.borrow().as_deref() == Some(_name)) {
            bail!("injected failure at {_name}");
        }
        match CRASH.get() {
            Some(0) => {
                CRASHED.set(true);
                bail!("injected crash at {_name}");
            }
            Some(n) => CRASH.set(Some(n - 1)),
            None => {}
        }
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
    fn replace_checks_for_concurrent_edits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".env");
        fs::write(&path, "A=1\n").unwrap();
        let snap = load(&path).unwrap();
        replace(&snap, b"A=sealed\n").unwrap();
        assert_eq!(read(&path).unwrap(), b"A=sealed\n");
        // The snapshot is stale now: the file was replaced since it was loaded.
        assert!(replace(&snap, b"A=again\n").is_err());

        let snap = load(&path).unwrap();
        fs::write(&path, "A=edited\n").unwrap();
        let err = replace(&snap, b"A=x\n").unwrap_err();
        assert!(err.to_string().contains("changed"), "{err}");
        assert_eq!(read(&path).unwrap(), b"A=edited\n");
    }

    #[test]
    fn rejects_hard_links() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        fs::write(&path, "x").unwrap();
        fs::hard_link(&path, dir.path().join("b")).unwrap();
        assert!(load(&path).unwrap_err().to_string().contains("hard links"));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        fs::write(&path, "x").unwrap();
        std::os::unix::fs::symlink(&path, dir.path().join("link")).unwrap();
        assert!(load(&dir.path().join("link")).is_err());
        assert!(load(dir.path()).is_err());
        assert!(load(&path).is_ok());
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
