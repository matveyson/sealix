//! `sealix reveal` (design §7, §8): explicit disclosure, always with a fresh passphrase.

use std::{path::PathBuf, process::ExitCode};

use anyhow::Result;

use super::Context;
use crate::{
    cache::Cache,
    config::Mode,
    crypto::{aead::MasterKey, envelope},
    formats::{Analysis, Format, Item, analyze, splice},
    report::Report,
    select::{self, Managed},
    storage::{self, Snapshot},
    transform::entry_id,
};

pub fn run(ctx: &mut Context, args: &[PathBuf]) -> Result<ExitCode> {
    let project = ctx.project()?;
    let state = ctx.project_state(&project)?;
    let _lock = state.lock_exclusive()?;
    let files = select::narrow(
        &project.root,
        select::resolve(&project.root, &project.config)?,
        args,
    )?;
    if files.is_empty() {
        eprintln!("No configured files to reveal.");
        return Ok(ExitCode::SUCCESS);
    }
    eprintln!(
        "warning: revealed plaintext on disk may be committed, backed up or indexed. Run `sealix seal` when done."
    );
    // Always a fresh passphrase; nothing cached may satisfy this.
    let key = super::unlock(ctx, &project)?;
    let mut cache = Cache::open(&state, &project.root)?;
    let mut report = Report::default();
    let mut revealed = 0;

    for file in &files {
        let loaded = storage::load(&file.path).and_then(|snap| {
            let a = analyze(file, &snap.bytes)?;
            Ok((snap, a))
        });
        let (snap, analysis) = match loaded {
            Ok(x) => x,
            Err(e) => {
                report.problem(format!("{}: {e:#}", file.rel));
                continue;
            }
        };
        report.warnings.extend(analysis.warnings.iter().cloned());
        match reveal_file(file, &snap, &analysis, &key, &mut cache, &mut report) {
            Ok(true) => revealed += 1,
            Ok(false) => {}
            Err(e) => report.problem(format!("{}: {e:#}", file.rel)),
        }
    }

    report.print();
    if report.complete() {
        eprintln!("Revealed {revealed} file(s). Plaintext is on disk now.");
    } else {
        eprintln!("Reveal incomplete: the entries above were left as they were.");
    }
    Ok(report.exit_code())
}

/// Decrypt in memory, record the cache durably, then replace the file.
fn reveal_file(
    file: &Managed,
    snap: &Snapshot,
    a: &Analysis,
    key: &MasterKey,
    cache: &mut Cache,
    report: &mut Report,
) -> Result<bool> {
    let src = &snap.bytes;
    let format = Format::for_path(&file.path);
    let mut edits = Vec::new();
    let mut records = Vec::new();
    for (i, item) in a.items.iter().enumerate() {
        let Item::Envelope { check: Ok(()), .. } = item else {
            if let Item::Envelope { check: Err(e), .. } = item {
                report.problem(format!("{} {}: {e}; kept", file.rel, entry_id(a, i)));
            }
            continue;
        };
        let id = entry_id(a, i);
        let (span, envelope_text, plain) = match (file.mode, &a.doc) {
            (Mode::Values, Some(doc)) => {
                let s = &doc.scalars[i];
                let text = &src[s.content.clone()];
                (
                    s.span.clone(),
                    text,
                    envelope::open_value(&key.value_key(), text),
                )
            }
            _ => (
                0..src.len(),
                &src[..],
                envelope::open_file(&key.file_key(), src),
            ),
        };
        let plain = match plain {
            Ok(p) => p,
            Err(e) => {
                report.problem(format!("{} {id}: {e}; ciphertext kept", file.rel));
                continue;
            }
        };
        if file.mode == Mode::Values && !format.is_some_and(|f| f.is_scalar(&plain)) {
            report.problem(format!(
                "{} {id}: decrypted value is not a valid value in this file format (moved from another format?); ciphertext kept",
                file.rel
            ));
            continue;
        }
        records.push((id, envelope_text.to_vec(), plain.to_vec()));
        edits.push((span, plain.to_vec()));
    }
    if edits.is_empty() {
        return Ok(false);
    }
    let out = splice(src, edits);
    // The rebuilt file must parse with the same structure before it replaces the original.
    let check = analyze(file, &out)?;
    if check.items.len() != a.items.len() {
        anyhow::bail!("revealed content would change the file structure; not replaced");
    }
    for (id, ciphertext, plain) in &records {
        cache.record(&file.rel, id, ciphertext, plain);
    }
    cache.save()?;
    storage::fail_point("reveal.after_cache")?;
    storage::replace(snap, &out)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cache::Loaded,
        commands::{
            init,
            testing::{PASS, Sandbox},
        },
        prompt::Scripted,
    };

    const ENV: &str = "# app\nexport A=\"x y\" # note\nB=plain\nC=\n";

    pub(crate) fn sealed_project(sb: &Sandbox) {
        sb.write(".env", ENV);
        sb.write("certs/tls.pem", "-----BEGIN-----\r\nbytes\n");
        let mut io = Scripted::new(&["", PASS, PASS, "y"]);
        assert_eq!(init::run(&mut sb.ctx(&mut io)).unwrap(), ExitCode::SUCCESS);
        assert!(sb.read(".env").contains("SLX[v1:str:"));
    }

    #[test]
    fn restores_exact_bytes_and_records_cache() {
        let sb = Sandbox::new();
        sealed_project(&sb);
        let mut io = Scripted::new(&[PASS]);
        assert_eq!(run(&mut sb.ctx(&mut io), &[]).unwrap(), ExitCode::SUCCESS);
        assert_eq!(sb.read(".env"), ENV);
        assert_eq!(sb.read("certs/tls.pem"), "-----BEGIN-----\r\nbytes\n");

        let mut io = Scripted::new(&[]);
        let ctx = sb.ctx(&mut io);
        let project = ctx.project().unwrap();
        let Loaded::Valid(cache) = Cache::load(&ctx.project_state(&project).unwrap()).unwrap()
        else {
            panic!("no cache")
        };
        assert_eq!(cache.entries().len(), 4);
        assert!(cache.restore(".env", "A#0", b"\"x y\"").is_some());
        assert!(
            cache
                .restore("certs/tls.pem", "", b"-----BEGIN-----\r\nbytes\n")
                .is_some()
        );
    }

    #[test]
    fn always_prompts_and_rejects_wrong_passphrase() {
        let sb = Sandbox::new();
        sealed_project(&sb);
        let before = sb.read(".env");
        let mut io = Scripted::new(&["a", "b", "c"]);
        assert!(run(&mut sb.ctx(&mut io), &[]).is_err());
        assert_eq!(sb.read(".env"), before);
        assert!(run(&mut sb.ctx(&mut Scripted::detached()), &[]).is_err());
    }

    #[test]
    fn edits_around_ciphertext_survive() {
        let sb = Sandbox::new();
        sealed_project(&sb);
        let sealed = sb.read(".env").replace("# app\n", "# app\nNEW=1\n");
        sb.write(".env", &sealed);
        assert_eq!(
            run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]).unwrap(),
            ExitCode::SUCCESS
        );
        assert_eq!(sb.read(".env"), ENV.replace("# app\n", "# app\nNEW=1\n"));
    }

    #[test]
    fn foreign_and_broken_ciphertext_is_kept() {
        let sb = Sandbox::new();
        sealed_project(&sb);
        let foreign = envelope::seal_value(&MasterKey::generate().value_key(), b"x").unwrap();
        let text = format!("{}D={foreign}\nE=SLX[v1:str:zz]\n", sb.read(".env"));
        sb.write(".env", &text);
        let code = run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]).unwrap();
        assert_eq!(code, ExitCode::from(2));
        let out = sb.read(".env");
        assert!(out.starts_with(ENV));
        assert!(out.contains(&foreign) && out.contains("E=SLX[v1:str:zz]"));
    }

    #[test]
    fn crash_after_cache_leaves_file_sealed() {
        let sb = Sandbox::new();
        sealed_project(&sb);
        let before = sb.read(".env");
        storage::set_fail_point(Some("reveal.after_cache"));
        let code = run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]);
        storage::set_fail_point(None);
        assert_eq!(code.unwrap(), ExitCode::from(2));
        assert_eq!(sb.read(".env"), before);
    }
}
