//! User-private state: per-clone directories and the project lock (design §4, §7).

use std::{
    fs::{self, File, TryLockError},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

use crate::config::Project;

/// `SEALIX_STATE_DIR` / `SEALIX_CONFIG_DIR` override the platform locations.
pub fn state_root() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("SEALIX_STATE_DIR") {
        return Ok(dir.into());
    }
    let dirs = dirs()?;
    Ok(dirs
        .state_dir()
        .unwrap_or_else(|| dirs.data_local_dir())
        .to_path_buf())
}

pub fn config_root() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("SEALIX_CONFIG_DIR") {
        return Ok(dir.into());
    }
    Ok(dirs()?.config_dir().to_path_buf())
}

fn dirs() -> Result<directories::ProjectDirs> {
    directories::ProjectDirs::from("", "", "sealix").context("cannot determine the home directory")
}

/// State belonging to one clone of one project:
/// `<state>/projects/<project-id>/<canonical-path-hash>/`.
#[derive(Debug, Clone)]
pub struct ProjectState {
    pub dir: PathBuf,
}

impl ProjectState {
    pub fn for_project(project: &Project) -> Result<Self> {
        Self::at(&state_root()?, &project.config.id, &project.root)
    }

    pub fn at(state_root: &Path, project_id: &str, root: &Path) -> Result<Self> {
        let canonical =
            fs::canonicalize(root).with_context(|| format!("cannot resolve {}", root.display()))?;
        let dir = state_root
            .join("projects")
            .join(project_id)
            .join(path_hash(&canonical));
        Ok(Self { dir })
    }

    /// Create the directory (and parents) private to the user.
    pub fn ensure(&self) -> Result<()> {
        create_private_dir(&self.dir)
    }

    pub fn lock_exclusive(&self) -> Result<ProjectLock> {
        self.lock(true)
    }

    pub fn lock_shared(&self) -> Result<ProjectLock> {
        self.lock(false)
    }

    fn lock(&self, exclusive: bool) -> Result<ProjectLock> {
        self.ensure()?;
        let path = self.dir.join("project.lock");
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        let attempt = if exclusive {
            file.try_lock()
        } else {
            file.try_lock_shared()
        };
        match attempt {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                eprintln!("sealix: waiting for another sealix command in this project…");
                if exclusive {
                    file.lock()
                } else {
                    file.lock_shared()
                }
                .context("cannot lock the project")?;
            }
            Err(TryLockError::Error(e)) => return Err(e).context("cannot lock the project"),
        }
        Ok(ProjectLock { _file: file })
    }
}

/// Held for the duration of a command; the OS releases it on exit or crash.
#[derive(Debug)]
pub struct ProjectLock {
    _file: File,
}

/// Hex SHA-256 prefix of a canonical path; separates clones sharing a project id.
pub fn path_hash(canonical: &Path) -> String {
    let digest = Sha256::digest(canonical.as_os_str().as_encoded_bytes());
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

pub fn create_private_dir(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(dir)
        .with_context(|| format!("cannot create {}", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clones_get_separate_state() {
        let state = tempfile::tempdir().unwrap();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let id = "0b6f3a8e-3c1d-4a5e-9f00-123456789abc";
        let sa = ProjectState::at(state.path(), id, a.path()).unwrap();
        let sb = ProjectState::at(state.path(), id, b.path()).unwrap();
        assert_ne!(sa.dir, sb.dir);
        assert_eq!(sa.dir.parent(), sb.dir.parent());
        assert_eq!(
            sa.dir,
            ProjectState::at(state.path(), id, a.path()).unwrap().dir
        );
    }

    #[test]
    fn locks_exclude_each_other() {
        let state = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let s = ProjectState::at(state.path(), "id", root.path()).unwrap();
        let shared1 = s.lock_shared().unwrap();
        let shared2 = s.lock_shared().unwrap();
        let probe = File::options()
            .write(true)
            .open(s.dir.join("project.lock"))
            .unwrap();
        assert!(matches!(probe.try_lock(), Err(TryLockError::WouldBlock)));
        drop((shared1, shared2));
        let _excl = s.lock_exclusive().unwrap();
        assert!(matches!(
            probe.try_lock_shared(),
            Err(TryLockError::WouldBlock)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn state_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("a/b");
        create_private_dir(&dir).unwrap();
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}
