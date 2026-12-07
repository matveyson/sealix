//! `sealix passwd` (design §8): rotate the master key (default) or only
//! rewrap it under a new passphrase.

use std::process::ExitCode;

use anyhow::{Result, bail};

use super::Context;
use crate::{
    cache::Cache,
    config::{CONFIG_NAME, Mode, Project},
    crypto::{aead::MasterKey, envelope, keyfile},
    formats::{FileState, Item, analyze, splice},
    journal::{self, Entry, Journal},
    select,
    state::{ProjectLock, ProjectState},
    storage,
    transform::wrap,
};

pub fn run(ctx: &mut Context, no_rotate: bool) -> Result<ExitCode> {
    let project = ctx.project()?;
    // Not `ctx.project_state`: that refuses to run while a journal exists.
    let state = ProjectState::at(&ctx.state_root, &project.config.id, &project.root)?;
    let lock = state.lock_exclusive()?;
    if journal::exists(&state) {
        return recover(&project, &state, lock);
    }
    if no_rotate {
        return rewrap(ctx, &project);
    }
    rotate(ctx, &project, &state, lock)
}

fn rewrap(ctx: &mut Context, project: &Project) -> Result<ExitCode> {
    let master = super::unlock(ctx, project)?;
    let pass = ctx.io.new_passphrase()?;
    let key = keyfile::wrap(&master, pass.as_bytes(), ctx.kdf)?;
    replace_key(project, &key)?;
    eprintln!("Passphrase changed; the master key was not rotated.");
    eprintln!(
        "warning: older versions of {CONFIG_NAME} in Git history still unlock the same master key with the old passphrase."
    );
    Ok(ExitCode::SUCCESS)
}

/// Re-encrypt every managed ciphertext under a new master key.
fn rotate(
    ctx: &mut Context,
    project: &Project,
    state: &ProjectState,
    lock: ProjectLock,
) -> Result<ExitCode> {
    // Preflight: everything sealed and well-formed before asking anything.
    let files = select::resolve(&project.root, &project.config)?.files;
    let mut loaded = Vec::new();
    for file in files {
        let snap = storage::load(&file.path)?;
        let analysis = analyze(&file, &snap.bytes)?;
        if analysis.state() != FileState::Sealed {
            bail!(
                "{} is revealed or partly revealed; run `sealix seal` before rotating",
                file.rel
            );
        }
        if analysis.broken() > 0 {
            bail!(
                "{} contains malformed or unsupported ciphertext; rotation refused",
                file.rel
            );
        }
        loaded.push((file, snap, analysis));
    }

    let old = super::unlock(ctx, project)?;
    // Decrypt everything with the old key and stage the new ciphertext.
    let new = MasterKey::generate();
    let mut staged = Vec::new();
    for (file, snap, analysis) in &loaded {
        let src = &snap.bytes;
        let mut edits = Vec::new();
        for (i, item) in analysis.items.iter().enumerate() {
            if !matches!(item, Item::Envelope { .. }) {
                continue;
            }
            let fail = |e| anyhow::anyhow!("{}: cannot decrypt ({e}); rotation refused", file.rel);
            match (file.mode, &analysis.doc) {
                (Mode::Values, Some(doc)) => {
                    let s = &doc.scalars[i];
                    let raw = envelope::open_value(&old.value_key(), &src[s.content.clone()])
                        .map_err(fail)?;
                    let ct = envelope::seal_value(&new.value_key(), &raw)?;
                    edits.push((s.span.clone(), wrap(file, &ct)));
                }
                _ => {
                    let raw = envelope::open_file(&old.file_key(), src).map_err(fail)?;
                    edits.push((
                        0..src.len(),
                        envelope::seal_file(&new.file_key(), &raw)?.into_bytes(),
                    ));
                }
            }
        }
        if !edits.is_empty() {
            staged.push(Entry::new(&file.rel, src, splice(src, edits)));
        }
    }

    let pass = ctx.io.new_passphrase()?;
    let new_key = keyfile::wrap(&new, pass.as_bytes(), ctx.kdf)?;
    let config = storage::load(&project.config_path())?;
    staged.push(Entry::new(
        CONFIG_NAME,
        &config.bytes,
        with_key(project, &config.bytes, &new_key)?,
    ));
    let journal = Journal {
        new_key,
        old_key: keyfile::wrap(&old, pass.as_bytes(), ctx.kdf)?,
        entries: staged,
    };
    journal.save(state)?;
    let files = journal.entries.len() - 1;
    recover_with(project, state, &journal, lock)?;
    eprintln!("Master key rotated; {files} file(s) re-encrypted. Commit all of them together.");
    eprintln!(
        "warning: old ciphertext in Git history can still be decrypted with the old key, which older {CONFIG_NAME} versions unwrap with the old passphrase. Rotate exposed credentials at their providers."
    );
    eprintln!("note: branches created before this rotation will conflict on every value.");
    Ok(ExitCode::SUCCESS)
}

/// Resume an interrupted rotation. No passphrase needed.
fn recover(project: &Project, state: &ProjectState, lock: ProjectLock) -> Result<ExitCode> {
    eprintln!("Resuming an interrupted key rotation…");
    let journal = Journal::load(state)?;
    recover_with(project, state, &journal, lock)?;
    eprintln!(
        "Rotation completed. Run `sealix passwd` again to change the passphrase once more if needed."
    );
    Ok(ExitCode::SUCCESS)
}

fn recover_with(
    project: &Project,
    state: &ProjectState,
    journal: &Journal,
    _lock: ProjectLock,
) -> Result<()> {
    journal.apply(&project.root)?;
    let cache = Cache::dir(state);
    if cache.exists() {
        storage::fail_point("rotation.remove_cache")?;
        std::fs::remove_dir_all(&cache)?;
    }
    Journal::remove(state)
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
    fn rotation_reencrypts_everything() {
        let sb = Sandbox::new();
        sb.write(".env", "A=1\nB=two\n");
        sb.write("id.pem", "key");
        ok(init::run(
            &mut sb.ctx(&mut Scripted::new(&["", PASS, PASS, "y"])),
        ));
        let env = sb.read(".env");
        let pem = sb.read("id.pem");

        ok(run(
            &mut sb.ctx(&mut Scripted::new(&[PASS, NEW, NEW])),
            false,
        ));
        assert_ne!(sb.read(".env"), env);
        assert_ne!(sb.read("id.pem"), pem);
        let p = Project::load(sb.root.path()).unwrap();
        assert!(p.key.unwrap_key(PASS.as_bytes()).is_err());
        let key = p.key.unwrap_key(NEW.as_bytes()).unwrap();
        assert_eq!(
            &envelope::open_file(&key.file_key(), sb.read("id.pem").as_bytes()).unwrap()[..],
            b"key"
        );
        let mut io = Scripted::detached();
        let ctx = sb.ctx(&mut io);
        assert!(!journal::exists(&ctx.project_state(&p).unwrap()));

        ok(crate::commands::reveal::run(
            &mut sb.ctx(&mut Scripted::new(&[NEW])),
            &[],
        ));
        assert_eq!(sb.read(".env"), "A=1\nB=two\n");
    }

    #[test]
    fn rotation_refuses_revealed_files() {
        let sb = Sandbox::new();
        sb.write(".env", "A=1\n");
        ok(init::run(
            &mut sb.ctx(&mut Scripted::new(&["", PASS, PASS, "n"])),
        ));
        let mut io = Scripted::new(&[]);
        let err = run(&mut sb.ctx(&mut io), false).unwrap_err();
        assert!(err.to_string().contains("revealed"), "{err}");
        assert!(io.asked.is_empty());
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
