//! Resolve configured globs to managed files (design §4, §8).

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use globset::{GlobBuilder, GlobMatcher};

use crate::{
    config::{CONFIG_NAME, Config, Mode},
    storage::TEMP_PREFIX,
};

/// A configured file, resolved once per operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Managed {
    /// Project-relative path with `/` separators; also the reveal-cache identity.
    pub rel: String,
    pub path: PathBuf,
    pub mode: Mode,
    /// Key names exempt from encryption (config `skip:`).
    pub skip: Vec<String>,
}

#[derive(Debug, Default)]
pub struct Selection {
    /// In config order (first matching rule), then by path.
    pub files: Vec<Managed>,
    /// Configured patterns that matched no file.
    pub unmatched: Vec<String>,
}

struct Rule {
    order: usize,
    pattern: String,
    include: GlobMatcher,
    exclude: Vec<GlobMatcher>,
    mode: Mode,
    skip: Vec<String>,
}

fn glob(pattern: &str) -> Result<GlobMatcher> {
    Ok(GlobBuilder::new(pattern)
        .literal_separator(true)
        .backslash_escape(true)
        .build()
        .with_context(|| format!("bad glob {pattern:?}"))?
        .compile_matcher())
}

pub fn check_glob(pattern: &str) -> Result<()> {
    glob(pattern).map(drop)
}

/// Every file under `root` matched by the configuration. Overlapping rules
/// with different modes are an error, raised before anything is changed.
pub fn resolve(root: &Path, config: &Config) -> Result<Selection> {
    let rules = rules(config)?;
    let mut candidates = BTreeMap::new();
    for rule in &rules {
        let (base, depth) = walk_bounds(&rule.pattern);
        walk(root, &base, depth, &mut candidates)?;
    }
    classify(&rules, candidates)
}

/// Like [`resolve`], for a given list of project-relative paths (e.g. the
/// Git index) instead of the working tree.
pub fn resolve_paths(root: &Path, config: &Config, rels: &[String]) -> Result<Selection> {
    let candidates = rels
        .iter()
        .filter(|r| {
            let name = r.rsplit('/').next().unwrap_or(r);
            name != CONFIG_NAME
                && !name.starts_with(TEMP_PREFIX)
                && !r.split('/').any(|c| c == ".git")
        })
        .map(|r| (r.clone(), root.join(r)))
        .collect();
    classify(&rules(config)?, candidates)
}

fn rules(config: &Config) -> Result<Vec<Rule>> {
    config
        .files
        .iter()
        .enumerate()
        .map(|(order, r)| {
            Ok(Rule {
                order,
                pattern: r.path.clone(),
                include: glob(&r.path)?,
                exclude: r.exclude.iter().map(|e| glob(e)).collect::<Result<_>>()?,
                mode: r.mode,
                skip: r.skip.clone(),
            })
        })
        .collect()
}

fn classify(rules: &[Rule], candidates: BTreeMap<String, PathBuf>) -> Result<Selection> {
    let mut files = Vec::new();
    let mut hits = vec![false; rules.len()];
    for (rel, path) in candidates {
        let mut matched = rules
            .iter()
            .filter(|r| r.include.is_match(&rel) && !r.exclude.iter().any(|e| e.is_match(&rel)));
        let Some(first) = matched.next() else {
            continue;
        };
        let mut managed = Managed {
            rel: rel.clone(),
            path,
            mode: first.mode,
            skip: first.skip.clone(),
        };
        hits[first.order] = true;
        for other in matched {
            hits[other.order] = true;
            if other.mode != first.mode {
                bail!(
                    "{rel} is matched by {:?} ({:?} mode) and {:?} ({:?} mode); make the patterns disjoint",
                    first.pattern,
                    first.mode,
                    other.pattern,
                    other.mode
                );
            }
            managed.skip.extend(other.skip.iter().cloned());
        }
        files.push((first.order, managed));
    }
    files.sort_by(|a, b| (a.0, &a.1.rel).cmp(&(b.0, &b.1.rel)));
    Ok(Selection {
        files: files.into_iter().map(|(_, m)| m).collect(),
        unmatched: rules
            .iter()
            .filter(|r| !hits[r.order])
            .map(|r| r.pattern.clone())
            .collect(),
    })
}

/// Narrow a configured selection to explicit command-line paths. Each must
/// name a configured file.
pub fn narrow(root: &Path, selection: Selection, args: &[PathBuf]) -> Result<Vec<Managed>> {
    if args.is_empty() {
        return Ok(selection.files);
    }
    let mut out: Vec<Managed> = Vec::new();
    for arg in args {
        let abs = std::path::absolute(arg)?;
        let rel = abs
            .strip_prefix(root)
            .ok()
            .map(rel_string)
            .with_context(|| format!("{} is outside the project", arg.display()))?;
        let Some(m) = selection.files.iter().find(|m| m.rel == rel) else {
            bail!("{} is not a configured file", arg.display());
        };
        if !out.contains(m) {
            out.push(m.clone());
        }
    }
    Ok(out)
}

fn rel_string(p: &Path) -> String {
    p.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// The literal directory a pattern starts in, and how deep below it a match
/// can be (`None` when the pattern contains `**`).
fn walk_bounds(pattern: &str) -> (String, Option<usize>) {
    let parts: Vec<&str> = pattern.split('/').collect();
    let literal = parts
        .iter()
        .take(parts.len() - 1)
        .take_while(|p| !p.contains(['*', '?', '[', '{', '\\']))
        .count();
    let base = parts[..literal].join("/");
    let depth = (!pattern.contains("**")).then(|| parts.len() - literal);
    (base, depth)
}

fn walk(
    root: &Path,
    base: &str,
    depth: Option<usize>,
    out: &mut BTreeMap<String, PathBuf>,
) -> Result<()> {
    let start = root.join(base);
    if !fs::symlink_metadata(&start).is_ok_and(|m| m.is_dir()) {
        return Ok(());
    }
    let mut stack = vec![(start, base.to_string(), 0)];
    while let Some((dir, rel, level)) = stack.pop() {
        let entries =
            fs::read_dir(&dir).with_context(|| format!("cannot list {}", dir.display()))?;
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let child = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let ty = entry.file_type()?;
            if ty.is_dir() {
                // Symlinked directories are never followed (file_type doesn't follow links).
                if name != ".git" && depth.is_none_or(|d| level + 1 < d) {
                    stack.push((entry.path(), child, level + 1));
                }
            } else if name != CONFIG_NAME && !name.starts_with(TEMP_PREFIX) {
                // Symlinked files are kept so that loading them reports the rejection.
                out.insert(child, entry.path());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FileRule, tests::sample};

    fn rule(path: &str, mode: Mode, exclude: &[&str]) -> FileRule {
        FileRule {
            path: path.into(),
            mode,
            exclude: exclude.iter().map(|s| s.to_string()).collect(),
            skip: vec![],
        }
    }

    fn config(rules: Vec<FileRule>) -> Config {
        let mut c = crate::config::parse(sample("  []").as_bytes()).unwrap();
        c.files = rules;
        c
    }

    fn tree(files: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for f in files {
            let p = dir.path().join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "x").unwrap();
        }
        dir
    }

    fn rels(s: &Selection) -> Vec<&str> {
        s.files.iter().map(|m| m.rel.as_str()).collect()
    }

    #[test]
    fn globs_and_excludes() {
        let dir = tree(&[
            ".env",
            ".env.production",
            ".env.example",
            "sub/.env",
            "config/app.json",
            "config/deep/db.json",
            "config/notes.txt",
            "secrets/a.pem",
            ".git/config.json",
        ]);
        let c = config(vec![
            rule(".env*", Mode::Values, &[".env.example"]),
            rule("config/**/*.json", Mode::Values, &[]),
            rule("secrets/*.pem", Mode::Full, &[]),
            rule("missing/*.key", Mode::Full, &[]),
        ]);
        let s = resolve(dir.path(), &c).unwrap();
        assert_eq!(
            rels(&s),
            [
                ".env",
                ".env.production",
                "config/app.json",
                "config/deep/db.json",
                "secrets/a.pem"
            ]
        );
        assert_eq!(s.unmatched, ["missing/*.key"]);
    }

    #[test]
    fn conflicting_modes_fail() {
        let dir = tree(&["secrets/a.json"]);
        let c = config(vec![
            rule("secrets/*", Mode::Full, &[]),
            rule("**/*.json", Mode::Values, &[]),
        ]);
        let err = resolve(dir.path(), &c).unwrap_err();
        assert!(err.to_string().contains("disjoint"), "{err}");
    }

    #[test]
    fn same_mode_overlap_is_fine() {
        let dir = tree(&["a.json"]);
        let c = config(vec![
            rule("*.json", Mode::Values, &[]),
            rule("a.*", Mode::Values, &[]),
        ]);
        assert_eq!(rels(&resolve(dir.path(), &c).unwrap()), ["a.json"]);
    }

    #[test]
    fn never_matches_metadata_or_temp_files() {
        let dir = tree(&[CONFIG_NAME, ".sealix-tmp-abc", "x"]);
        let c = config(vec![rule("*", Mode::Full, &[])]);
        assert_eq!(rels(&resolve(dir.path(), &c).unwrap()), ["x"]);
    }

    #[test]
    fn narrowing() {
        let dir = tree(&[".env", ".env.local"]);
        let c = config(vec![rule(".env*", Mode::Values, &[])]);
        let root = std::path::absolute(dir.path()).unwrap();
        let sel = || resolve(&root, &c).unwrap();
        let one = narrow(&root, sel(), &[root.join(".env.local")]).unwrap();
        assert_eq!(one.len(), 1);
        assert!(narrow(&root, sel(), &[root.join("other")]).is_err());
        assert_eq!(narrow(&root, sel(), &[]).unwrap().len(), 2);
    }

    #[test]
    fn bounds() {
        assert_eq!(walk_bounds(".env*"), ("".into(), Some(1)));
        assert_eq!(walk_bounds("config/**/*.json"), ("config".into(), None));
        assert_eq!(walk_bounds("secrets/*.pem"), ("secrets".into(), Some(1)));
        assert_eq!(walk_bounds("a/b/c.json"), ("a/b".into(), Some(1)));
        assert_eq!(walk_bounds("*/x/*.pem"), ("".into(), Some(3)));
    }
}
