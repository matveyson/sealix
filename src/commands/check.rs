//! `sealix check` (design §11): keyless validation for CI and pre-commit hooks.
//! Blocks (exit 2) on plaintext or broken envelopes in managed files; warns
//! on unconfigured secret files and configuration changes.

use std::{
    path::Path,
    process::{Command, ExitCode},
};

use anyhow::{Context as _, Result};

use super::Context;
use crate::{
    config::{self, CONFIG_NAME},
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
        check_staged(&project.root, &mut report)?;
        return finish(report);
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

/// Validate what is staged in the Git index, using the staged configuration.
fn check_staged(root: &Path, report: &mut Report) -> Result<()> {
    let config_bytes = git(root, &["show", &format!(":./{CONFIG_NAME}")])
        .with_context(|| format!("{CONFIG_NAME} is not in the Git index; stage it first"))?;
    let config = config::parse(&config_bytes).context("invalid staged configuration")?;

    let indexed =
        split_z(&git(root, &["ls-files", "-z", "--cached"]).context("git ls-files failed")?);
    let selection = select::resolve_paths(root, &config, &indexed)?;
    for file in &selection.files {
        match git(root, &["show", &format!(":./{}", file.rel)]) {
            Some(bytes) if bytes.len() as u64 > storage::MAX_FILE => {
                report.problem(format!("{}: staged content exceeds 64 MiB", file.rel));
            }
            Some(bytes) => inspect(file, &bytes, report),
            None => report.problem(format!("{}: cannot read staged content", file.rel)),
        }
    }

    let status = split_z(
        &git(
            root,
            &[
                "diff",
                "--cached",
                "--name-status",
                "--no-renames",
                "--relative",
                "-z",
            ],
        )
        .context("git diff failed")?,
    );
    let managed: Vec<&str> = selection.files.iter().map(|f| f.rel.as_str()).collect();
    for pair in status.chunks(2) {
        let [code, path] = pair else { continue };
        if code == "D" {
            eprintln!("staged deletion: {path}");
            continue;
        }
        let name = path.rsplit('/').next().unwrap_or(path);
        if path == CONFIG_NAME {
            report.warn(format!(
                "{CONFIG_NAME} changes in this commit; configuration is unauthenticated, so check that the encryption scope was not narrowed"
            ));
        } else if scan::is_sensitive(name) && !managed.contains(&path.as_str()) {
            report.warn(format!(
                "{path} looks like a secret file but is not managed by Sealix"
            ));
        }
    }
    Ok(())
}

fn split_z(out: &[u8]) -> Vec<String> {
    out.split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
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

    fn git_ok(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args([
                "-c",
                "user.email=t@example.com",
                "-c",
                "user.name=t",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir)
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&status.stderr)
        );
    }

    #[test]
    fn staged_mode_checks_the_index_not_the_working_tree() {
        if git(Path::new("."), &["--version"]).is_none() {
            return; // git not installed
        }
        let sb = Sandbox::new();
        let root = sb.root.path();
        git_ok(root, &["init", "-q"]);
        sb.write(".env", "A=1\n");
        ok(init::run(
            &mut sb.ctx(&mut Scripted::new(&["", PASS, PASS, "n"])),
        ));

        // Plaintext staged, then sealed only in the working tree: still blocked.
        git_ok(root, &["add", ".env", CONFIG_NAME]);
        ok(seal::run(&mut sb.ctx(&mut Scripted::new(&[PASS])), &[]));
        ok(run(&mut sb.ctx(&mut Scripted::detached()), false));
        let code = run(&mut sb.ctx(&mut Scripted::detached()), true).unwrap();
        assert_eq!(code, ExitCode::from(2));

        // Staging the sealed file fixes it.
        git_ok(root, &["add", ".env"]);
        ok(run(&mut sb.ctx(&mut Scripted::detached()), true));

        // The staged config decides: narrowing it in the working tree alone changes nothing.
        git_ok(root, &["commit", "-q", "-m", "x"]);
        sb.write(".env.local", "B=2\n");
        git_ok(root, &["add", ".env.local"]);
        let narrowed = sb.read(CONFIG_NAME).replace("\".env*\"", "\".env\"");
        sb.write(CONFIG_NAME, &narrowed);
        assert_eq!(
            run(&mut sb.ctx(&mut Scripted::detached()), true).unwrap(),
            ExitCode::from(2)
        );

        // Deletions are reported, not treated as unreadable content.
        git_ok(root, &["reset", "-q", ".env.local"]);
        git_ok(root, &["rm", "-q", "--cached", ".env"]);
        ok(run(&mut sb.ctx(&mut Scripted::detached()), true));
    }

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
