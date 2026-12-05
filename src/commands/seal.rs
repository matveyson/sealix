//! `sealix seal` (design §7, §8): make the managed scope structurally sealed.

use std::{path::PathBuf, process::ExitCode};

use anyhow::Result;

use super::Context;
use crate::{
    cache::{self, Cache},
    config::Project,
    crypto::aead::MasterKey,
    formats::{Analysis, analyze},
    report::Report,
    select::{self, Managed},
    storage::{self, Snapshot},
    transform,
};

struct Loaded {
    file: Managed,
    snap: Snapshot,
    analysis: Analysis,
}

/// Cached ciphertext for an entry of `file` whose plaintext is unchanged.
fn restore<'a>(
    cache: &'a Option<Cache>,
    file: &'a Managed,
) -> impl Fn(&str, &[u8]) -> Option<String> + 'a {
    move |id, raw| {
        let ct = cache.as_ref()?.restore(&file.rel, id, raw)?;
        String::from_utf8(ct.to_vec()).ok()
    }
}

pub fn run(ctx: &mut Context, args: &[PathBuf]) -> Result<ExitCode> {
    let project = ctx.project()?;
    let _lock = ctx.project_state(&project)?.lock_exclusive()?;
    execute(ctx, &project, args, None)
}

/// Seal with the project lock held. `key` is used when already unwrapped (init).
pub fn execute(
    ctx: &mut Context,
    project: &Project,
    args: &[PathBuf],
    key: Option<MasterKey>,
) -> Result<ExitCode> {
    let selection = select::resolve(&project.root, &project.config)?;
    let all = selection.files.len();
    let files = select::narrow(&project.root, selection, args)?;
    let mut report = Report::default();

    let mut loaded = Vec::new();
    for file in files {
        let result = storage::load(&file.path).and_then(|snap| {
            let analysis = analyze(&file, &snap.bytes)?;
            Ok((snap, analysis))
        });
        match result {
            Ok((snap, analysis)) => {
                report.warnings.extend(analysis.warnings.iter().cloned());
                loaded.push(Loaded {
                    file,
                    snap,
                    analysis,
                });
            }
            Err(e) => report.problem(format!("{}: {e:#}", file.rel)),
        }
    }

    let state = ctx.project_state(project)?;
    let mut cache = match Cache::load(&state)? {
        cache::Loaded::Valid(c) => Some(c),
        cache::Loaded::Missing => None,
        cache::Loaded::Corrupt => {
            report.warn("the reveal cache failed its integrity check and was ignored; unchanged values need the key");
            None
        }
    };

    // First pass without a key; prompt only if plaintext remains.
    let needs_key = loaded.iter().any(|l| {
        !transform::seal(
            &l.file,
            &l.snap.bytes,
            &l.analysis,
            None,
            &restore(&cache, &l.file),
        )
        .unresolved
        .is_empty()
    });
    let key = match key {
        Some(key) => Some(key),
        None if needs_key && ctx.io.interactive() => {
            eprintln!("New or changed plaintext needs encryption.");
            super::unlock(ctx, project).ok()
        }
        None => None,
    };

    let mut sealed_files = 0;
    let mut restored = 0;
    for l in &loaded {
        let s = transform::seal(
            &l.file,
            &l.snap.bytes,
            &l.analysis,
            key.as_ref(),
            &restore(&cache, &l.file),
        );
        report.warnings.extend(s.warnings);
        report.problems.extend(s.problems);
        for u in &s.unresolved {
            report.problem(format!("{u}: plaintext left unencrypted"));
        }
        if s.bytes.len() as u64 > storage::MAX_FILE {
            report.problem(format!(
                "{}: sealed output would exceed 64 MiB; file left untouched",
                l.file.rel
            ));
            continue;
        }
        let unresolved = !s.unresolved.is_empty();
        restored += s.restored;
        if s.bytes != l.snap.bytes {
            if let Err(e) = storage::replace(&l.snap, &s.bytes) {
                report.problem(format!("{}: {e:#}", l.file.rel));
                continue;
            }
            sealed_files += 1;
        }
        // Only after the file is durably sealed; kept for retries otherwise.
        if !unresolved && let Some(cache) = &mut cache {
            cache.remove(&l.file.rel, None);
            if let Err(e) = storage::fail_point("seal.before_cache").and_then(|()| cache.save()) {
                report.warn(format!("could not update the reveal cache: {e:#}"));
            }
        }
    }

    report.print();
    if report.complete() {
        eprintln!(
            "Configured files sealed ({sealed_files} rewritten, {restored} unchanged value(s) restored from the reveal cache)."
        );
        if key.is_none() {
            eprintln!(
                "Existing ciphertext was not authenticated (no key was used); `sealix status` can verify it."
            );
        }
    } else {
        eprintln!("INCOMPLETE SEALING: the entries above are not protected.");
    }
    if !args.is_empty() && all > loaded.len() {
        eprintln!("Only the selected files were sealed; other configured files were not checked.");
    }
    Ok(report.exit_code())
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

    fn project(sb: &Sandbox) {
        sb.write(".env", "A=1\nB=\"two\"\n");
        sb.write("certs/tls.pem", "-----BEGIN-----\n");
        let mut io = Scripted::new(&["", PASS, PASS, "n"]);
        assert_eq!(init::run(&mut sb.ctx(&mut io)).unwrap(), ExitCode::SUCCESS);
    }

    #[test]
    fn seals_with_one_prompt() {
        let sb = Sandbox::new();
        project(&sb);
        let mut io = Scripted::new(&[PASS]);
        assert_eq!(run(&mut sb.ctx(&mut io), &[]).unwrap(), ExitCode::SUCCESS);
        assert_eq!(io.asked.len(), 1);
        assert!(sb.read(".env").starts_with("A=SLX[v1:str:"));
        assert!(sb.read("certs/tls.pem").starts_with("SLXFILE[v1:"));

        // Nothing left to encrypt: no prompt, files untouched.
        let before = sb.read(".env");
        let mut io = Scripted::new(&[]);
        assert_eq!(run(&mut sb.ctx(&mut io), &[]).unwrap(), ExitCode::SUCCESS);
        assert!(io.asked.is_empty());
        assert_eq!(sb.read(".env"), before);
    }

    #[test]
    fn without_terminal_exits_2_and_leaves_plaintext() {
        let sb = Sandbox::new();
        project(&sb);
        let code = run(&mut sb.ctx(&mut Scripted::detached()), &[]).unwrap();
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(sb.read(".env"), "A=1\nB=\"two\"\n");
    }

    #[test]
    fn wrong_passphrases_leave_plaintext() {
        let sb = Sandbox::new();
        project(&sb);
        let mut io = Scripted::new(&["nope", "nope", "nope"]);
        assert_eq!(run(&mut sb.ctx(&mut io), &[]).unwrap(), ExitCode::from(2));
        assert_eq!(sb.read(".env"), "A=1\nB=\"two\"\n");
    }

    #[test]
    fn reveal_seal_round_trip_has_no_diff_and_needs_no_key() {
        let sb = Sandbox::new();
        project(&sb);
        assert_eq!(
            run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]).unwrap(),
            ExitCode::SUCCESS
        );
        let sealed_env = sb.read(".env");
        let sealed_pem = sb.read("certs/tls.pem");
        let code = crate::commands::reveal::run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]);
        assert_eq!(code.unwrap(), ExitCode::SUCCESS);

        // Unchanged: restored byte for byte without any prompt.
        let mut io = Scripted::detached();
        assert_eq!(run(&mut sb.ctx(&mut io), &[]).unwrap(), ExitCode::SUCCESS);
        assert_eq!(sb.read(".env"), sealed_env);
        assert_eq!(sb.read("certs/tls.pem"), sealed_pem);
        assert!(io.asked.is_empty());
    }

    #[test]
    fn changed_value_needs_key_others_restored() {
        let sb = Sandbox::new();
        project(&sb);
        ok(run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]));
        let sealed = sb.read(".env");
        let a_line = sealed.lines().next().unwrap().to_string();
        ok(crate::commands::reveal::run(
            &mut sb.ctx(&mut Scripted::new(&[PASS])),
            &[],
        ));
        sb.write(".env", "A=1\nB=\"changed\"\n");

        // No terminal: A restored, B left as plaintext, exit 2, cache kept.
        let code = run(&mut sb.ctx(&mut Scripted::detached()), &[]).unwrap();
        assert_eq!(code, ExitCode::from(2));
        assert_eq!(sb.read(".env"), format!("{a_line}\nB=\"changed\"\n"));

        // With the passphrase, B is encrypted and A keeps its ciphertext.
        let code = run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]).unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        let out = sb.read(".env");
        assert!(
            out.starts_with(&format!("{a_line}\nB=SLX[v1:str:")),
            "{out}"
        );
    }

    #[test]
    fn selective_seal() {
        let sb = Sandbox::new();
        project(&sb);
        let args = [sb.root.path().join(".env")];
        let code = run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &args).unwrap();
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(sb.read(".env").starts_with("A=SLX["));
        assert_eq!(sb.read("certs/tls.pem"), "-----BEGIN-----\n");
    }
}
