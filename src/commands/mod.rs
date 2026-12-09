//! Command implementations. Each takes a [`Context`] so tests can supply
//! scripted input, temporary state directories and cheap KDF parameters.

pub mod check;
pub mod env;
pub mod init;
pub mod passwd;
pub mod reveal;
pub mod seal;
pub mod status;

#[cfg(test)]
mod crash_tests;

use std::path::PathBuf;

use anyhow::Result;

use crate::{
    config::Project,
    crypto::{self, aead::MasterKey, keyfile::KdfParams},
    prompt::Interaction,
    state::{self, ProjectState},
};

pub struct Context<'a> {
    pub cwd: PathBuf,
    pub state_root: PathBuf,
    pub config_root: PathBuf,
    /// Argon2id cost for newly wrapped keys.
    pub kdf: KdfParams,
    pub io: &'a mut dyn Interaction,
}

impl<'a> Context<'a> {
    /// The real environment: current directory, platform state and config dirs.
    pub fn from_env(io: &'a mut dyn Interaction) -> Result<Self> {
        Ok(Self {
            cwd: std::env::current_dir()?,
            state_root: state::state_root()?,
            config_root: state::config_root()?,
            kdf: KdfParams::default(),
            io,
        })
    }

    pub fn project(&self) -> Result<Project> {
        Project::discover(&self.cwd)
    }

    /// The clone's state directory. Refuses while a key rotation is unfinished.
    pub fn project_state(&self, project: &Project) -> Result<ProjectState> {
        let state = ProjectState::at(&self.state_root, &project.config.id, &project.root)?;
        if crate::journal::exists(&state) {
            anyhow::bail!(
                "an interrupted key rotation must be finished first: run `sealix passwd`"
            );
        }
        Ok(state)
    }
}

/// Ask for the passphrase (up to three attempts) and unwrap the master key.
pub fn unlock(ctx: &mut Context, project: &Project) -> Result<MasterKey> {
    for _ in 0..3 {
        let pass = ctx.io.passphrase("Passphrase: ")?;
        match project.key.unwrap_key(pass.as_bytes()) {
            Ok(key) => return Ok(key),
            Err(crypto::Error::Auth) => eprintln!("Wrong passphrase."),
            Err(e) => return Err(e.into()),
        }
    }
    anyhow::bail!("wrong passphrase")
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use crate::prompt::Scripted;

    pub const PASS: &str = "correct horse battery";

    /// Assert a command completed with exit code 0.
    #[track_caller]
    pub fn ok(result: Result<std::process::ExitCode>) {
        assert_eq!(result.unwrap(), std::process::ExitCode::SUCCESS);
    }

    /// A temporary project directory and state directory.
    pub struct Sandbox {
        pub root: tempfile::TempDir,
        pub state: tempfile::TempDir,
    }

    impl Sandbox {
        pub fn new() -> Self {
            Self {
                root: tempfile::tempdir().unwrap(),
                state: tempfile::tempdir().unwrap(),
            }
        }

        pub fn ctx<'a>(&self, io: &'a mut Scripted) -> Context<'a> {
            Context {
                cwd: self.root.path().to_path_buf(),
                state_root: self.state.path().join("state"),
                config_root: self.state.path().join("config"),
                kdf: KdfParams::MIN,
                io,
            }
        }

        pub fn write(&self, rel: &str, content: &str) {
            let p = self.root.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, content).unwrap();
        }

        pub fn read(&self, rel: &str) -> String {
            std::fs::read_to_string(self.root.path().join(rel)).unwrap()
        }
    }
}
