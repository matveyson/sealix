//! `sealix passwd` (design §8).

use std::process::ExitCode;

use anyhow::{Result, bail};

use super::Context;
use crate::{config::Project, crypto::keyfile, storage};

pub fn run(ctx: &mut Context, no_rotate: bool) -> Result<ExitCode> {
    let project = ctx.project()?;
    let state = ctx.project_state(&project)?;
    let _lock = state.lock_exclusive()?;
    if !no_rotate {
        bail!("key rotation is not available yet; use --no-rotate");
    }
    let master = super::unlock(ctx, &project)?;
    let pass = ctx.io.new_passphrase()?;
    let key = keyfile::wrap(&master, pass.as_bytes(), ctx.kdf)?;
    replace_key(&project, &key)?;
    eprintln!("Passphrase changed; the master key was not rotated.");
    eprintln!(
        "warning: older versions of {} in Git history still unlock the same master key with the old passphrase.",
        crate::config::CONFIG_NAME
    );
    Ok(ExitCode::SUCCESS)
}

/// `.sealixrc.yaml` with its `key` value replaced, everything else byte for byte.
pub fn with_key(project: &Project, config: &[u8], key: &str) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(config)?;
    let old = &project.config.key;
    if text.matches(old.as_str()).count() != 1 {
        bail!(
            "cannot locate the key in {} unambiguously",
            crate::config::CONFIG_NAME
        );
    }
    let out = text.replacen(old.as_str(), key, 1);
    let parsed = crate::config::parse(out.as_bytes())?;
    if parsed.key != key {
        bail!("rewritten configuration does not carry the new key");
    }
    Ok(out.into_bytes())
}

fn replace_key(project: &Project, key: &str) -> Result<()> {
    let snap = storage::load(&project.config_path())?;
    storage::replace(&snap, &with_key(project, &snap.bytes, key)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        commands::{
            init, seal,
            testing::{PASS, Sandbox, ok},
        },
        prompt::Scripted,
    };

    const NEW: &str = "a different passphrase";

    #[test]
    fn rewrap_keeps_master_key_and_ciphertext() {
        let sb = Sandbox::new();
        sb.write(".env", "A=1\n");
        ok(init::run(
            &mut sb.ctx(&mut Scripted::new(&["", PASS, PASS, "y"])),
        ));
        let sealed = sb.read(".env");
        let before = Project::load(sb.root.path()).unwrap();
        let old_master = before.key.unwrap_key(PASS.as_bytes()).unwrap();

        ok(run(
            &mut sb.ctx(&mut Scripted::new(&[PASS, NEW, NEW])),
            true,
        ));
        let after = Project::load(sb.root.path()).unwrap();
        assert!(after.key.unwrap_key(PASS.as_bytes()).is_err());
        let new_master = after.key.unwrap_key(NEW.as_bytes()).unwrap();
        assert_eq!(old_master.as_bytes(), new_master.as_bytes());
        assert_eq!(sb.read(".env"), sealed);
        assert_eq!(after.config.id, before.config.id);
        ok(seal::run(&mut sb.ctx(&mut Scripted::detached()), &[]));
    }

    #[test]
    fn wrong_current_passphrase_changes_nothing() {
        let sb = Sandbox::new();
        ok(init::run(
            &mut sb.ctx(&mut Scripted::new(&["", PASS, PASS])),
        ));
        let config = sb.read(crate::config::CONFIG_NAME);
        assert!(run(&mut sb.ctx(&mut Scripted::new(&["x", "y", "z"])), true).is_err());
        assert_eq!(sb.read(crate::config::CONFIG_NAME), config);
    }
}
