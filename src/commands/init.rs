//! `sealix init` (design §9).

use std::{path::Path, process::ExitCode};

use anyhow::{Result, bail};

use super::{Context, seal};
use crate::{
    config::{self, CONFIG_NAME, FileRule, Mode, Project},
    crypto::{aead::MasterKey, keyfile},
    formats::Format,
    scan, select, state, storage,
};

const USER_CONFIG: &str =
    "# Sealix user configuration.\n# Session settings apply from 0.2:\n# session:\n#   ttl: 4h\n";

pub fn run(ctx: &mut Context) -> Result<ExitCode> {
    bootstrap_user_storage(ctx)?;
    let root = ctx.cwd.clone();
    if let Some(existing) = existing_project(&root)? {
        inspect(&existing);
        return Ok(ExitCode::SUCCESS);
    }
    let default_name = root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "project".into());
    let candidates = scan::scan(&root)?;
    let mut files = propose(&candidates);
    let mut project = default_name;
    if !review(ctx, &candidates, &mut files, &mut project)? {
        eprintln!("Nothing was changed.");
        return Ok(ExitCode::SUCCESS);
    }

    let passphrase = ctx.io.new_passphrase()?;
    let master = MasterKey::generate();
    let key = keyfile::wrap(&master, passphrase.as_bytes(), ctx.kdf)?;
    let text = render(&project, &config::new_project_id(), &key, &files);
    config::parse(text.as_bytes())?;
    // Written durably before anything is encrypted, and never removed afterwards.
    storage::write_atomic(&root.join(CONFIG_NAME), text.as_bytes(), 0o644)?;
    eprintln!("Created {CONFIG_NAME}. Commit it: it holds the passphrase-protected project key.");

    if files.is_empty() || !ctx.io.confirm("Seal the configured files now?", true)? {
        eprintln!("Files remain plaintext. Run `sealix seal` to encrypt them.");
        return Ok(ExitCode::SUCCESS);
    }
    let project = Project::load(&root)?;
    let _lock = ctx.project_state(&project)?.lock_exclusive()?;
    seal::execute(ctx, &project, &[], Some(master))
}

/// Proposed rules: root-level `.env` files become one `.env*` rule with the
/// template files excluded; everything else is listed by exact path.
pub fn propose(candidates: &[String]) -> Vec<FileRule> {
    let mut rules = Vec::new();
    if candidates
        .iter()
        .any(|c| c == ".env" || c.starts_with(".env."))
    {
        rules.push(FileRule {
            path: ".env*".into(),
            mode: Mode::Values,
            exclude: scan::ENV_TEMPLATES.iter().map(|s| s.to_string()).collect(),
            skip: vec![],
        });
    }
    for c in candidates {
        if c == ".env" || c.starts_with(".env.") {
            continue;
        }
        let mode = match Format::for_path(Path::new(c)) {
            Some(_) => Mode::Values,
            None => Mode::Full,
        };
        rules.push(FileRule {
            path: escape_glob(c),
            mode,
            exclude: vec![],
            skip: vec![],
        });
    }
    rules
}

fn escape_glob(path: &str) -> String {
    let mut out = String::new();
    for c in path.chars() {
        if matches!(c, '*' | '?' | '[' | ']' | '{' | '}' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Preview and edit the proposal. Nothing is written before this returns true.
fn review(
    ctx: &mut Context,
    candidates: &[String],
    files: &mut Vec<FileRule>,
    project: &mut String,
) -> Result<bool> {
    if candidates.is_empty() {
        eprintln!("No likely secret files found (scanned by file name only).");
    } else {
        eprintln!("Likely secret files (values are never shown):");
        for c in candidates {
            eprintln!("  {c}");
        }
    }
    loop {
        eprintln!("\nProposed {CONFIG_NAME} for project {project:?}:");
        for (i, f) in files.iter().enumerate() {
            let mode = if f.mode == Mode::Values {
                "values"
            } else {
                "full"
            };
            let exclude = if f.exclude.is_empty() {
                String::new()
            } else {
                format!("  (excluding {})", f.exclude.join(", "))
            };
            eprintln!("  {}. {:<24} {mode}{exclude}", i + 1, f.path);
        }
        if files.is_empty() {
            eprintln!("  (no files)");
        }
        eprintln!(
            "Commands: Enter to accept, `a PATTERN` add, `r N` remove, `m N` switch mode, `n NAME` project name, `p` print YAML, `q` quit"
        );
        let answer = ctx.io.line("> ", "")?;
        let (cmd, arg) = answer.trim().split_once(' ').unwrap_or((answer.trim(), ""));
        let index = |arg: &str| {
            arg.trim()
                .parse::<usize>()
                .ok()
                .filter(|n| (1..=files.len()).contains(n))
                .map(|n| n - 1)
        };
        match cmd {
            "" => return Ok(true),
            "q" => return Ok(false),
            "a" if !arg.trim().is_empty() => {
                let path = arg.trim().to_string();
                if let Err(e) =
                    config::check_pattern(&path).and_then(|()| select::check_glob(&path))
                {
                    eprintln!("Invalid pattern: {e:#}");
                    continue;
                }
                let mode = match Format::for_path(Path::new(&path)) {
                    Some(_) => Mode::Values,
                    None => Mode::Full,
                };
                files.push(FileRule {
                    path,
                    mode,
                    exclude: vec![],
                    skip: vec![],
                });
            }
            "r" => match index(arg) {
                Some(i) => drop(files.remove(i)),
                None => eprintln!("No such entry."),
            },
            "m" => match index(arg) {
                Some(i) => {
                    files[i].mode = if files[i].mode == Mode::Values {
                        Mode::Full
                    } else {
                        Mode::Values
                    }
                }
                None => eprintln!("No such entry."),
            },
            "n" if !arg.trim().is_empty() => *project = arg.trim().to_string(),
            "p" => eprint!(
                "{}",
                render(
                    project,
                    "<generated>",
                    "<created after confirmation>",
                    files
                )
            ),
            _ => eprintln!("Unknown command."),
        }
    }
}

fn bootstrap_user_storage(ctx: &Context) -> Result<()> {
    state::create_private_dir(&ctx.state_root)?;
    state::create_private_dir(&ctx.config_root)?;
    let user_config = ctx.config_root.join("config.yaml");
    if !user_config.exists() {
        storage::write_atomic(&user_config, USER_CONFIG.as_bytes(), 0o600)?;
    }
    Ok(())
}

/// A project already configured here or above. Init never overwrites keys.
fn existing_project(root: &Path) -> Result<Option<Project>> {
    for dir in root.ancestors() {
        config::check_aliases(dir)?;
        if dir.join(CONFIG_NAME).exists() {
            if dir != root {
                bail!(
                    "{} already belongs to the Sealix project in {}",
                    root.display(),
                    dir.display()
                );
            }
            return Project::load(dir).map(Some);
        }
    }
    Ok(None)
}

fn inspect(project: &Project) {
    let c = &project.config;
    eprintln!(
        "This directory is already a Sealix project ({}).",
        c.project
    );
    eprintln!("Its key is never overwritten by init. Configured files:");
    for rule in &c.files {
        eprintln!("  {} ({:?})", rule.path, rule.mode);
    }
    eprintln!(
        "Edit {CONFIG_NAME} to change the file list; use `sealix passwd` to change the passphrase."
    );
}

/// Render `.sealixrc.yaml`; every string is double-quoted.
pub fn render(project: &str, id: &str, key: &str, files: &[FileRule]) -> String {
    let mut out = format!(
        "version: 1\nproject: {}\nid: {}\nkey: {}\nfiles:",
        quote(project),
        quote(id),
        quote(key)
    );
    if files.is_empty() {
        out.push_str(" []\n");
        return out;
    }
    out.push('\n');
    for f in files {
        out.push_str(&format!("  - path: {}\n", quote(&f.path)));
        let mode = match f.mode {
            Mode::Values => "values",
            Mode::Full => "full",
        };
        out.push_str(&format!("    mode: {mode}\n"));
        if !f.exclude.is_empty() {
            let list: Vec<String> = f.exclude.iter().map(|e| quote(e)).collect();
            out.push_str(&format!("    exclude: [{}]\n", list.join(", ")));
        }
    }
    out
}

fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        commands::testing::{PASS, Sandbox},
        prompt::Scripted,
    };

    #[test]
    fn creates_config_with_working_key() {
        let sb = Sandbox::new();
        let mut io = Scripted::new(&["n my \"app\"", "", PASS, PASS]);
        assert_eq!(run(&mut sb.ctx(&mut io)).unwrap(), ExitCode::SUCCESS);
        let p = Project::load(sb.root.path()).unwrap();
        assert_eq!(p.config.project, "my \"app\"");
        assert!(p.key.unwrap_key(PASS.as_bytes()).is_ok());
        assert!(sb.state.path().join("config/config.yaml").exists());
    }

    #[test]
    fn never_overwrites_an_existing_key() {
        let sb = Sandbox::new();
        let mut io = Scripted::new(&["", PASS, PASS]);
        assert_eq!(run(&mut sb.ctx(&mut io)).unwrap(), ExitCode::SUCCESS);
        let before = sb.read(CONFIG_NAME);
        let mut io = Scripted::new(&[]);
        assert_eq!(run(&mut sb.ctx(&mut io)).unwrap(), ExitCode::SUCCESS);
        assert_eq!(sb.read(CONFIG_NAME), before);
        assert!(io.asked.is_empty());
    }

    #[test]
    fn refuses_nested_projects_and_aliases() {
        let sb = Sandbox::new();
        sb.write(".sealixrc", "");
        assert!(run(&mut sb.ctx(&mut Scripted::new(&[]))).is_err());
    }

    #[test]
    fn scan_preview_and_edit() {
        let sb = Sandbox::new();
        sb.write(".env", "A=1\n");
        sb.write(".env.example", "A=\n");
        sb.write("certs/tls.pem", "pem");
        sb.write("certs/ca.pem", "pem");
        // remove ca.pem, add a bad and a good pattern, toggle mode, rename, accept.
        let mut io = Scripted::new(&[
            "r 2",
            "a ../x",
            "a config/*.json",
            "m 3",
            "n demo",
            "",
            PASS,
            PASS,
            "n",
        ]);
        assert_eq!(run(&mut sb.ctx(&mut io)).unwrap(), ExitCode::SUCCESS);
        let p = Project::load(sb.root.path()).unwrap();
        assert_eq!(p.config.project, "demo");
        let rules: Vec<_> = p
            .config
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.mode))
            .collect();
        assert_eq!(
            rules,
            [
                (".env*", Mode::Values),
                ("certs/tls.pem", Mode::Full),
                ("config/*.json", Mode::Values)
            ]
        );
        assert_eq!(p.config.files[0].exclude.len(), 3);
    }

    #[test]
    fn optional_seal_uses_the_new_key() {
        let sb = Sandbox::new();
        sb.write(".env", "A=1\n");
        let mut io = Scripted::new(&["", PASS, PASS, "y"]);
        assert_eq!(run(&mut sb.ctx(&mut io)).unwrap(), ExitCode::SUCCESS);
        assert!(sb.read(".env").starts_with("A=SLX[v1:str:"));
        assert_eq!(io.asked.len(), 4, "no second passphrase prompt");
    }

    #[test]
    fn quitting_writes_nothing() {
        let sb = Sandbox::new();
        sb.write(".env", "A=1\n");
        let mut io = Scripted::new(&["q"]);
        assert_eq!(run(&mut sb.ctx(&mut io)).unwrap(), ExitCode::SUCCESS);
        assert!(!sb.root.path().join(CONFIG_NAME).exists());
    }

    #[test]
    fn render_round_trips() {
        let files = vec![FileRule {
            path: ".env*".into(),
            mode: Mode::Values,
            exclude: vec![".env.example".into()],
            skip: vec![],
        }];
        let text = render(
            "a\\b",
            &config::new_project_id(),
            crate::config::tests::KEY,
            &files,
        );
        let c = config::parse(text.as_bytes()).unwrap();
        assert_eq!(c.project, "a\\b");
        assert_eq!(c.files[0].exclude, [".env.example"]);
    }
}
