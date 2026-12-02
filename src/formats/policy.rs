//! Which scalars get encrypted: strings only, minus `sealix-skip` directives
//! and config `skip:` lists (design §6).

use super::Doc;

/// For each scalar in `doc`, whether policy selects it for encryption, plus
/// warnings about directives. Names match exactly; no substrings or wildcards.
pub fn select(doc: &Doc, config_skip: &[String]) -> (Vec<bool>, Vec<String>) {
    let mut skip_names: Vec<&str> = config_skip.iter().map(String::as_str).collect();
    let mut skip_after_lines = Vec::new();
    let mut warnings = Vec::new();

    for c in &doc.comments {
        let Some(directive) = c.text.strip_prefix("sealix-") else {
            continue;
        };
        if directive == "skip" {
            skip_after_lines.push(c.line);
        } else if let Some(list) = directive.strip_prefix("skip:") {
            if c.top {
                skip_names.extend(list.split(',').map(str::trim).filter(|s| !s.is_empty()));
            } else {
                warnings.push(format!(
                    "line {}: `sealix-skip: ...` only works in the top-of-file comment block; ignored",
                    c.line
                ));
            }
        } else {
            warnings.push(format!(
                "line {}: unknown directive `sealix-{directive}`; ignored",
                c.line
            ));
        }
    }

    let mut selected: Vec<bool> = doc
        .scalars
        .iter()
        .map(|s| s.string && !skip_names.contains(&s.key.as_str()))
        .collect();
    for line in skip_after_lines {
        match doc.scalars.iter().position(|s| s.line > line && s.string) {
            Some(i) => selected[i] = false,
            None => warnings.push(format!("line {line}: `sealix-skip` has no value after it")),
        }
    }
    (selected, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::dotenv;

    fn run(src: &str, config: &[&str]) -> (Vec<bool>, Vec<String>) {
        let doc = dotenv::parse(src.as_bytes()).unwrap();
        let config: Vec<String> = config.iter().map(|s| s.to_string()).collect();
        select(&doc, &config)
    }

    #[test]
    fn next_line_skip() {
        let (sel, warn) = run("A=1\n# sealix-skip\n\nB=2\nC=3\n", &[]);
        assert_eq!(sel, [true, false, true]);
        assert!(warn.is_empty());
    }

    #[test]
    fn file_wide_skip_in_top_block_only() {
        let (sel, warn) = run(
            "# config\n# sealix-skip: HOST, PORT\nHOST=x\nA=1\nPORT=2\n",
            &[],
        );
        assert_eq!(sel, [false, true, false]);
        assert!(warn.is_empty());

        let (sel, warn) = run("A=1\n# sealix-skip: A\nA=2\n", &[]);
        assert_eq!(sel, [true, true]);
        assert_eq!(warn.len(), 1);
    }

    #[test]
    fn config_skip_matches_exactly() {
        let (sel, _) = run("HOST=x\nHOSTNAME=y\n", &["HOST"]);
        assert_eq!(sel, [false, true]);
    }

    #[test]
    fn unknown_and_dangling_directives_warn() {
        let (_, warn) = run("# sealix-skp\nA=1\n# sealix-skip\n", &[]);
        assert_eq!(warn.len(), 2, "{warn:?}");
        assert!(warn[0].contains("unknown"));
        assert!(warn[1].contains("no value"));
    }

    #[test]
    fn plain_comments_ignored() {
        let (sel, warn) = run("# sealix is great\n# skip this\nA=1\n", &[]);
        assert_eq!(sel, [true]);
        assert!(warn.is_empty());
    }
}
