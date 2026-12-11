//! `sealix env -- command...` (design §8): decrypted `.env` values go into the
//! child's environment only; no plaintext file is written.

use std::{
    ffi::{OsStr, OsString},
    path::PathBuf,
    process::{Command, ExitCode},
};

use anyhow::{Context as _, Result, bail};
use zeroize::Zeroizing;

use super::Context;
use crate::{
    config::Mode,
    crypto::envelope,
    formats::{Format, Item, analyze, dotenv},
    select, storage,
};

pub fn run(ctx: &mut Context, files: &[PathBuf], command: &[OsString]) -> Result<ExitCode> {
    let vars = load(ctx, files)?;
    let (program, args) = command.split_first().context("no command given")?;
    let mut child = Command::new(program);
    child.args(args);
    for (name, value) in &vars {
        child.env(name, os_value(value)?);
    }
    spawn(child, program)
}

/// Variables from the configured `.env` files, in config order; the last
/// definition of a key wins and overrides the inherited environment.
pub fn load(ctx: &mut Context, args: &[PathBuf]) -> Result<Vec<(String, Zeroizing<Vec<u8>>)>> {
    let project = ctx.project()?;
    let state = ctx.project_state(&project)?;
    let _lock = state.lock_shared()?;
    let selection = select::resolve(&project.root, &project.config)?;
    let files: Vec<_> = select::narrow(&project.root, selection, args)?
        .into_iter()
        .filter(|f| f.mode == Mode::Values && Format::for_path(&f.path) == Some(Format::Dotenv))
        .collect();
    if files.is_empty() {
        bail!("no configured .env files");
    }

    let mut parsed = Vec::new();
    for file in &files {
        let bytes = storage::read(&file.path)?;
        let analysis = analyze(file, &bytes)?;
        for w in &analysis.warnings {
            eprintln!("warning: {w}");
        }
        parsed.push((file, bytes, analysis));
    }
    let needs_key = parsed
        .iter()
        .any(|(_, _, a)| a.items.iter().any(|i| matches!(i, Item::Envelope { .. })));
    let key = if needs_key {
        Some(super::unlock(ctx, &project)?)
    } else {
        None
    };

    let mut vars: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::new();
    for (file, bytes, analysis) in &parsed {
        let doc = analysis.doc.as_ref().expect("values mode");
        for (scalar, item) in doc.scalars.iter().zip(&analysis.items) {
            let value = match item {
                Item::Envelope { .. } => {
                    let key = key.as_ref().expect("unlocked above");
                    let raw =
                        envelope::open_value(&key.value_key(), &bytes[scalar.content.clone()])
                            .with_context(|| {
                                format!("{} {}: cannot decrypt", file.rel, scalar.key)
                            })?;
                    Zeroizing::new(dotenv::unquote(&raw).to_vec())
                }
                _ => Zeroizing::new(bytes[scalar.content.clone()].to_vec()),
            };
            vars.retain(|(k, _)| *k != scalar.key);
            vars.push((scalar.key.clone(), value));
        }
    }
    Ok(vars)
}

#[cfg(unix)]
fn os_value(value: &[u8]) -> Result<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Ok(OsStr::from_bytes(value))
}

#[cfg(not(unix))]
fn os_value(value: &[u8]) -> Result<&OsStr> {
    Ok(OsStr::new(
        std::str::from_utf8(value).context("environment values must be UTF-8")?,
    ))
}

/// Unix: replace this process, so exit status and signals are the child's own.
#[cfg(unix)]
fn spawn(mut child: Command, program: &OsStr) -> Result<ExitCode> {
    use std::os::unix::process::CommandExt;
    let err = child.exec();
    Err(err).with_context(|| format!("cannot run {}", program.to_string_lossy()))
}

/// Windows: wait for the child and pass its exit code on. Ctrl+C reaches the
/// child directly through the shared console.
#[cfg(not(unix))]
fn spawn(mut child: Command, program: &OsStr) -> Result<ExitCode> {
    let status = child
        .status()
        .with_context(|| format!("cannot run {}", program.to_string_lossy()))?;
    Ok(ExitCode::from(status.code().unwrap_or(1) as u8))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        commands::{
            init,
            testing::{PASS, Sandbox, ok},
        },
        prompt::Scripted,
    };

    fn vars(sb: &Sandbox, io: &mut Scripted, files: &[PathBuf]) -> Vec<(String, String)> {
        load(&mut sb.ctx(io), files)
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k, String::from_utf8(v.to_vec()).unwrap()))
            .collect()
    }

    #[test]
    fn decrypts_in_config_order_last_wins() {
        let sb = Sandbox::new();
        sb.write(".env", "A=1\nB=\"quoted # x\"\nA=2\nexport C='c'\nD=\n");
        sb.write(".env.local", "B=local\n");
        ok(init::run(
            &mut sb.ctx(&mut Scripted::new(&["", PASS, PASS, "y"])),
        ));
        assert!(sb.read(".env").contains("SLX["));

        let mut io = Scripted::new(&[PASS]);
        let v = vars(&sb, &mut io, &[]);
        let expect = [("A", "2"), ("C", "c"), ("D", ""), ("B", "local")];
        let expect: Vec<_> = expect
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        assert_eq!(v, expect);
        assert_eq!(io.asked.len(), 1);

        let only = vars(
            &sb,
            &mut Scripted::new(&[PASS]),
            &[sb.root.path().join(".env")],
        );
        assert!(only.contains(&("B".into(), "quoted # x".into())));
    }

    #[test]
    fn plaintext_needs_no_passphrase() {
        let sb = Sandbox::new();
        sb.write(".env", "A=1\n");
        ok(init::run(
            &mut sb.ctx(&mut Scripted::new(&["", PASS, PASS, "n"])),
        ));
        let mut io = Scripted::detached();
        assert_eq!(
            vars(&sb, &mut io, &[]),
            [("A".to_string(), "1".to_string())]
        );
    }

    #[test]
    fn refuses_to_decrypt_without_terminal() {
        let sb = Sandbox::new();
        sb.write(".env", "A=1\n");
        ok(init::run(
            &mut sb.ctx(&mut Scripted::new(&["", PASS, PASS, "y"])),
        ));
        let err = load(&mut sb.ctx(&mut Scripted::detached()), &[]).unwrap_err();
        assert!(err.to_string().contains("terminal"), "{err}");
    }

    #[test]
    fn wrong_passphrase_fails() {
        let sb = Sandbox::new();
        sb.write(".env", "A=1\n");
        ok(init::run(
            &mut sb.ctx(&mut Scripted::new(&["", PASS, PASS, "y"])),
        ));
        assert!(load(&mut sb.ctx(&mut Scripted::new(&["x", "y", "z"])), &[]).is_err());
    }
}
