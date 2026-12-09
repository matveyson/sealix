//! `sealix check` (design §11): keyless validation for CI and pre-commit hooks.
//! Blocks (exit 2) on plaintext or broken envelopes in managed files; warns
//! on unconfigured secret files and configuration changes.

use std::{
    path::Path,
    process::{Command, ExitCode},
};

use anyhow::Result;

use super::Context;
use crate::{
    config::CONFIG_NAME,
    formats::{Item, analyze},
    report::Report,
    scan,
    select::{self, Managed},
    storage,
};

pub fn run(ctx: &mut Context, staged: bool) -> Result<ExitCode> {
    let project = ctx.project()?;
    let mut report = Report::default();
    if staged {
        anyhow::bail!("--staged is not available yet");
    }
    let selection = select::resolve(&project.root, &project.config)?;
    for file in &selection.files {
        match storage::load(&file.path) {
            Ok(snap) => inspect(file, &snap.bytes, &mut report),
            Err(e) => report.problem(format!("{}: {e:#}", file.rel)),
        }
    }
    let managed: Vec<&str> = selection.files.iter().map(|f| f.rel.as_str()).collect();
    for f in scan::scan(&project.root)? {
        if !managed.contains(&f.as_str()) {
            report.warn(format!(
                "{f} looks like a secret file but is not managed by Sealix"
            ));
        }
    }
    if git(&project.root, &["status", "--porcelain", "--", CONFIG_NAME])
        .is_some_and(|out| !out.is_empty())
    {
        report.warn(format!(
            "{CONFIG_NAME} has uncommitted changes; make sure the encryption scope was not narrowed"
        ));
    }
    finish(report)
}

/// Blocking findings for one managed file's content.
fn inspect(file: &Managed, bytes: &[u8], report: &mut Report) {
    let analysis = match analyze(file, bytes) {
        Ok(a) => a,
        Err(e) => return report.problem(format!("{e:#}")),
    };
    report.warnings.extend(analysis.warnings.iter().cloned());
    for (i, item) in analysis.items.iter().enumerate() {
        let what = match &analysis.doc {
            Some(doc) => {
                let s = &doc.scalars[i];
                format!("{}:{} {}", file.rel, s.line, s.key)
            }
            None => file.rel.clone(),
        };
        match item {
            Item::Plain => report.problem(format!("{what}: plaintext in a managed file")),
            Item::Envelope { check: Err(e), .. } => report.problem(format!("{what}: {e}")),
            _ => {}
        }
    }
}

fn finish(report: Report) -> Result<ExitCode> {
    report.print();
    if report.complete() {
        eprintln!("sealix check: managed files are sealed.");
    } else {
        eprintln!(
            "sealix check: {} blocking finding(s).",
            report.problems.len()
        );
    }
    eprintln!("note: without a key only structure is checked; a fake SLX[...] value would pass.");
    Ok(report.exit_code())
}

/// Run git in `dir`; `None` if git is unavailable or fails.
fn git(dir: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .ok()?;
    out.status.success().then_some(out.stdout)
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

    #[test]
    fn blocks_plaintext_passes_sealed() {
        let sb = Sandbox::new();
        sb.write(".env", "A=1\n# sealix-skip\nHOST=h\n");
        sb.write("config.json", r#"{"port": 1}"#);
        ok(init::run(&mut sb.ctx(&mut Scripted::new(&[
            "a config.json",
            "",
            PASS,
            PASS,
            "n",
        ]))));
        let code = run(&mut sb.ctx(&mut Scripted::detached()), false).unwrap();
        assert_eq!(code, ExitCode::from(2));

        ok(seal::run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]));
        let mut io = Scripted::detached();
        ok(run(&mut sb.ctx(&mut io), false));
        assert!(io.asked.is_empty());

        sb.write(
            ".env",
            &sb.read(".env").replace("A=SLX[v1:str:", "A=SLX[v9:str:"),
        );
        assert_eq!(
            run(&mut sb.ctx(&mut Scripted::detached()), false).unwrap(),
            ExitCode::from(2)
        );
    }
}
