//! `sealix init` (design §9).

use std::path::Path;

use anyhow::{Result, bail};

use super::Context;
use crate::{
    config::{self, CONFIG_NAME, FileRule, Mode, Project},
    crypto::{aead::MasterKey, keyfile},
    state, storage,
};

const USER_CONFIG: &str =
    "# Sealix user configuration.\n# Session settings apply from 0.2:\n# session:\n#   ttl: 4h\n";

pub fn run(ctx: &mut Context) -> Result<()> {
    bootstrap_user_storage(ctx)?;
    let root = ctx.cwd.clone();
    if let Some(existing) = existing_project(&root)? {
        return inspect(&existing);
    }
    let default_name = root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "project".into());
    let project = ctx
        .io
        .line(&format!("Project name [{default_name}]: "), &default_name)?;
    let files: Vec<FileRule> = vec![];

    let passphrase = ctx.io.new_passphrase()?;
    let master = MasterKey::generate();
    let key = keyfile::wrap(&master, passphrase.as_bytes(), ctx.kdf)?;
    let text = render(&project, &config::new_project_id(), &key, &files);
    config::parse(text.as_bytes())?;
    storage::write_atomic(&root.join(CONFIG_NAME), text.as_bytes(), 0o644)?;
    eprintln!("Created {CONFIG_NAME}. Commit it: it holds the passphrase-protected project key.");
    Ok(())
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

fn inspect(project: &Project) -> Result<()> {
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
    Ok(())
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
        let mut io = Scripted::new(&["my \"app\"", PASS, PASS]);
        run(&mut sb.ctx(&mut io)).unwrap();
        let p = Project::load(sb.root.path()).unwrap();
        assert_eq!(p.config.project, "my \"app\"");
        assert!(p.key.unwrap_key(PASS.as_bytes()).is_ok());
        assert!(sb.state.path().join("config/config.yaml").exists());
    }

    #[test]
    fn never_overwrites_an_existing_key() {
        let sb = Sandbox::new();
        run(&mut sb.ctx(&mut Scripted::new(&["", PASS, PASS]))).unwrap();
        let before = sb.read(CONFIG_NAME);
        let mut io = Scripted::new(&[]);
        run(&mut sb.ctx(&mut io)).unwrap();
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
