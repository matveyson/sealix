//! `sealix status` (design §8): structural state of the managed files. No key
//! is used, so ciphertext is not authenticated.

use std::{path::PathBuf, process::ExitCode};

use anyhow::Result;

use super::Context;
use crate::{
    cache::{self, Cache},
    formats::{FileState, Item, analyze},
    report::Report,
    scan, select, storage,
};

pub fn run(ctx: &mut Context, args: &[PathBuf]) -> Result<ExitCode> {
    let project = ctx.project()?;
    let state = ctx.project_state(&project)?;
    let _lock = state.lock_shared()?;
    let selection = select::resolve(&project.root, &project.config)?;
    let unmatched = selection.unmatched.clone();
    let managed: Vec<String> = selection.files.iter().map(|f| f.rel.clone()).collect();
    let files = select::narrow(&project.root, selection, args)?;
    let mut report = Report::default();

    let cache = match Cache::load(&state)? {
        cache::Loaded::Valid(c) => Some(c),
        cache::Loaded::Missing => None,
        cache::Loaded::Corrupt => {
            report
                .warn("the reveal cache failed its integrity check; the next seal will ignore it");
            None
        }
    };

    for file in &files {
        let analysis = match storage::load(&file.path).and_then(|s| analyze(file, &s.bytes)) {
            Ok(a) => a,
            Err(e) => {
                println!("{:<9} {}", "error", file.rel);
                report.problem(format!("{}: {e:#}", file.rel));
                continue;
            }
        };
        report.warnings.extend(analysis.warnings.iter().cloned());
        let plain = analysis.items.iter().filter(|i| **i == Item::Plain).count();
        let label = match analysis.state() {
            FileState::Sealed => "sealed".to_string(),
            FileState::Revealed => "revealed".to_string(),
            FileState::Mixed => format!("mixed ({plain} plaintext)"),
        };
        println!("{label:<9} {}", file.rel);
        let broken = analysis.broken();
        if broken > 0 {
            report.problem(format!(
                "{}: {broken} malformed or unsupported envelope(s)",
                file.rel
            ));
        }
        let mismatched = analysis
            .items
            .iter()
            .filter(|i| {
                matches!(
                    i,
                    Item::Envelope {
                        policy_mismatch: true,
                        ..
                    }
                )
            })
            .count();
        if mismatched > 0 {
            report.warn(format!(
                "{}: {mismatched} encrypted value(s) no longer selected by policy (policy mismatch)",
                file.rel
            ));
        }
        let cached = cache.as_ref().map_or(0, |c| {
            c.entries().iter().filter(|e| e.file == file.rel).count()
        });
        if cached > 0 && analysis.state() == FileState::Sealed {
            report.warn(format!(
                "{}: {cached} stale reveal-cache entr(ies); harmless, cleared by the next seal",
                file.rel
            ));
        }
    }

    for pattern in unmatched {
        report.warn(format!("configured pattern {pattern:?} matches no file"));
    }
    let unconfigured: Vec<String> = scan::scan(&project.root)?
        .into_iter()
        .filter(|f| !managed.contains(f))
        .collect();
    if !unconfigured.is_empty() {
        eprintln!("Likely secret files NOT managed by Sealix:");
        for f in &unconfigured {
            eprintln!("  {f}");
        }
    }
    offer_orphan_cleanup(ctx)?;

    report.print();
    eprintln!("Ciphertext was checked for structure only, not authenticated (no key used).");
    Ok(report.exit_code())
}

/// Warn about reveal caches whose project folder is gone, and offer to delete
/// them so fingerprints don't outlive the repository.
pub fn offer_orphan_cleanup(ctx: &mut Context) -> Result<()> {
    for (dir, path) in cache::orphaned(&ctx.state_root)? {
        eprintln!("warning: reveal cache for {path} remains, but that folder no longer exists");
        if ctx.io.interactive() && ctx.io.confirm("Delete that cache?", true)? {
            cache::delete(&dir)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        commands::{
            init, reveal, seal,
            testing::{PASS, Sandbox, ok},
        },
        prompt::Scripted,
    };

    #[test]
    fn reports_states_without_a_key() {
        let sb = Sandbox::new();
        sb.write(".env", "A=1\n");
        sb.write("id.pem", "k");
        sb.write("deploy.key", "unmanaged");
        let mut io = Scripted::new(&["r 2", "", PASS, PASS, "n"]);
        ok(init::run(&mut sb.ctx(&mut io)));
        ok(run(&mut sb.ctx(&mut Scripted::detached()), &[]));

        ok(seal::run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]));
        ok(reveal::run(
            &mut sb.ctx(&mut Scripted::new(&[PASS])),
            &[sb.root.path().join("id.pem")],
        ));
        let mut io = Scripted::detached();
        ok(run(&mut sb.ctx(&mut io), &[]));
        assert!(io.asked.is_empty());

        sb.write(
            ".env",
            &format!("{}B=SLX[v1:str:broken]\n", sb.read(".env")),
        );
        let code = run(&mut sb.ctx(&mut Scripted::detached()), &[]).unwrap();
        assert_eq!(code, ExitCode::from(2));
    }
}
