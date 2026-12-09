//! Restricted YAML 1.2 (design §6): block mappings and sequences, single-line
//! plain or quoted scalars, comments. Anchors, aliases, tags, block scalars,
//! flow collections, merge keys, complex keys, duplicate keys and
//! multi-document streams are rejected, so nothing is rewritten that can't
//! be restored exactly.

use super::{Comment, Doc, ParseError, Scalar};

#[derive(PartialEq)]
enum Kind {
    Map,
    Seq,
}

struct Frame {
    indent: usize,
    kind: Kind,
    path: String,
    /// Mapping key that owns a sequence (for skip lists).
    key: String,
    keys: Vec<String>,
    next: usize,
}

struct Pending {
    indent: usize,
    path: String,
    key: String,
}

pub fn parse(src: &[u8]) -> Result<Doc, ParseError> {
    let text = std::str::from_utf8(src).map_err(|_| ParseError {
        line: 1,
        message: "not UTF-8",
    })?;
    let mut doc = Doc::default();
    let mut stack: Vec<Frame> = Vec::new();
    let mut pending: Option<Pending> = None;
    let mut seen_content = false;
    let mut seen_marker = false;
    let mut offset = 0;

    for (i, raw) in text.split('\n').enumerate() {
        let line_no = i + 1;
        let start = offset;
        offset += raw.len() + 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let err = |message| ParseError {
            line: line_no,
            message,
        };

        let indent = line.len() - line.trim_start_matches(' ').len();
        let body = &line[indent..];
        if body.starts_with('\t') {
            return Err(err("tabs are not allowed in indentation"));
        }
        let trimmed = body.trim_end();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(c) = trimmed.strip_prefix('#') {
            doc.comments.push(Comment {
                line: line_no,
                text: c.trim().to_string(),
                top: !seen_content,
            });
            continue;
        }
        if indent == 0 && (trimmed == "---" || trimmed.starts_with("--- #")) {
            if seen_content || seen_marker {
                return Err(err("multi-document streams are not supported"));
            }
            seen_marker = true;
            continue;
        }
        if indent == 0 && (trimmed == "..." || trimmed.starts_with('%')) {
            return Err(err("document markers and directives are not supported"));
        }
        seen_content = true;

        let is_seq = body == "-" || body.starts_with("- ") || trimmed == "-";
        let kind = if is_seq { Kind::Seq } else { Kind::Map };

        // A `key:` with nothing after it: the next line may open a nested block.
        if let Some(p) = pending.take() {
            let parent_is_map = stack.last().is_some_and(|f| f.kind == Kind::Map);
            if indent > p.indent || (indent == p.indent && is_seq && parent_is_map) {
                stack.push(Frame {
                    indent,
                    kind: if is_seq { Kind::Seq } else { Kind::Map },
                    path: p.path,
                    key: p.key,
                    keys: vec![],
                    next: 0,
                });
            }
        }
        if stack.is_empty() {
            stack.push(Frame {
                indent,
                kind: if is_seq { Kind::Seq } else { Kind::Map },
                path: String::new(),
                key: String::new(),
                keys: vec![],
                next: 0,
            });
        }
        while let Some(top) = stack.last() {
            if top.indent > indent || (top.indent == indent && top.kind != kind && stack.len() > 1)
            {
                stack.pop();
            } else {
                break;
            }
        }
        let Some(top) = stack.last() else {
            return Err(err("unexpected indentation"));
        };
        if top.indent != indent || top.kind != kind {
            return Err(err("unexpected indentation or a multi-line scalar"));
        }

        let mut col = indent;
        let mut entry_kind = kind;
        loop {
            let frame = stack.last_mut().unwrap();
            if entry_kind == Kind::Seq {
                let path = format!("{}/{}", frame.path, frame.next);
                frame.next += 1;
                let key = frame.key.clone();
                let after = col + 1;
                let rest = &line[after..];
                let gap = rest.len() - rest.trim_start_matches(' ').len();
                let value_col = after + gap;
                let value = line[value_col..].trim_end();
                if value.is_empty() || value.starts_with('#') {
                    pending = Some(Pending {
                        indent: col,
                        path,
                        key,
                    });
                    break;
                }
                if map_key_end(value).is_some() {
                    // `- key: value` opens a mapping at the key's column.
                    stack.push(Frame {
                        indent: value_col,
                        kind: Kind::Map,
                        path,
                        key: String::new(),
                        keys: vec![],
                        next: 0,
                    });
                    col = value_col;
                    entry_kind = Kind::Map;
                    continue;
                }
                if value.starts_with("- ") || value == "-" {
                    return Err(err("nested sequences on one line are not supported"));
                }
                scalar(&mut doc, line, start, value_col, path, key, line_no)?;
                break;
            }
            let rest = &line[col..];
            let Some((name, colon)) = map_key_end(rest) else {
                return Err(err("expected `key: value`"));
            };
            let name = name.map_err(err)?;
            if name == "<<" {
                return Err(err("merge keys are not supported"));
            }
            if frame.keys.contains(&name) {
                return Err(err("duplicate key"));
            }
            frame.keys.push(name.clone());
            let path = format!(
                "{}/{}",
                frame.path,
                name.replace('~', "~0").replace('/', "~1")
            );
            let after = col + colon + 1;
            let tail = &line[after..];
            let value_col = after + (tail.len() - tail.trim_start_matches(' ').len());
            let value = line[value_col..].trim_end();
            if value.is_empty() || value.starts_with('#') {
                pending = Some(Pending {
                    indent: col,
                    path,
                    key: name,
                });
            } else {
                scalar(&mut doc, line, start, value_col, path, name, line_no)?;
            }
            break;
        }
    }
    Ok(doc)
}

/// If `s` starts with a mapping key, its decoded name and the index of `:`.
fn map_key_end(s: &str) -> Option<(Result<String, &'static str>, usize)> {
    let b = s.as_bytes();
    match b.first()? {
        b'?' if b.get(1).is_none_or(|c| *c == b' ') => {
            Some((Err("complex keys are not supported"), 0))
        }
        q @ (b'\'' | b'"') => {
            let end = quoted_end(s, *q)?;
            let after = &s[end..];
            let colon = end + after.len() - after.trim_start_matches(' ').len();
            (s[colon..].starts_with(':') && s[colon + 1..].chars().next().is_none_or(|c| c == ' '))
                .then(|| (unquote_key(&s[..end]), colon))
        }
        _ => {
            let mut search = 0;
            loop {
                let pos = search + s[search..].find(':')?;
                if s[pos + 1..].chars().next().is_none_or(|c| c == ' ') {
                    let name = s[..pos].trim_end();
                    if name.contains(" #") || name.is_empty() {
                        return None;
                    }
                    if let Some(bad) = plain_start_error(name) {
                        return Some((Err(bad), pos));
                    }
                    return Some((Ok(name.to_string()), pos));
                }
                search = pos + 1;
            }
        }
    }
}

fn unquote_key(q: &str) -> Result<String, &'static str> {
    let inner = &q[1..q.len() - 1];
    if q.starts_with('\'') {
        return Ok(inner.replace("''", "'"));
    }
    if inner.contains('\\') {
        return Err("escapes in double-quoted keys are not supported");
    }
    Ok(inner.to_string())
}

/// Byte index just past the closing quote of a quoted scalar starting at 0.
fn quoted_end(s: &str, q: u8) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = 1;
    while i < b.len() {
        match b[i] {
            b'\\' if q == b'"' => i += 2,
            c if c == q => {
                if q == b'\'' && b.get(i + 1) == Some(&b'\'') {
                    i += 2;
                } else {
                    return Some(i + 1);
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn plain_start_error(s: &str) -> Option<&'static str> {
    let first = s.chars().next()?;
    let second = s.chars().nth(1);
    match first {
        '&' => Some("anchors are not supported"),
        '*' => Some("aliases are not supported"),
        '!' => Some("tags are not supported"),
        '|' | '>' => Some("block scalars are not supported"),
        '{' | '[' => Some("flow collections are not supported"),
        '@' | '`' | '%' => Some("reserved indicator at the start of a scalar"),
        '-' | '?' | ':' if second.is_none_or(|c| c == ' ') => Some("unexpected indicator"),
        _ => None,
    }
}

fn scalar(
    doc: &mut Doc,
    line: &str,
    start: usize,
    col: usize,
    id: String,
    key: String,
    line_no: usize,
) -> Result<(), ParseError> {
    let err = |message| ParseError {
        line: line_no,
        message,
    };
    let s = &line[col..];
    let (len, string) = match s.as_bytes()[0] {
        q @ (b'\'' | b'"') => {
            let end = quoted_end(s, q).ok_or(err(
                "unterminated quoted scalar (multi-line scalars are not supported)",
            ))?;
            if q == b'"' && !valid_escapes(&s[1..end - 1]) {
                return Err(err("invalid escape in double-quoted scalar"));
            }
            let rest = s[end..].trim_start();
            if !rest.is_empty() && !rest.starts_with('#') {
                return Err(err("unexpected text after closing quote"));
            }
            (end, true)
        }
        _ => {
            if let Some(bad) = plain_start_error(s) {
                return Err(err(bad));
            }
            let mut end = s.len();
            for (i, _) in s.match_indices('#') {
                if i > 0 && s.as_bytes()[i - 1] == b' ' {
                    end = i;
                    break;
                }
            }
            let value = s[..end].trim_end();
            if value.contains(": ") || value.ends_with(':') {
                return Err(err("unexpected `: ` in a plain scalar; quote it"));
            }
            (value.len(), is_string(value))
        }
    };
    let span = start + col..start + col + len;
    let content = if s.starts_with(['\'', '"']) {
        span.start + 1..span.end - 1
    } else {
        span.clone()
    };
    doc.scalars.push(Scalar {
        id,
        key,
        line: line_no,
        span,
        content,
        string,
    });
    Ok(())
}

fn valid_escapes(inner: &str) -> bool {
    let b = inner.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            let ok = match b.get(i + 1) {
                Some(
                    b'0' | b'a' | b'b' | b't' | b'\t' | b'n' | b'v' | b'f' | b'r' | b'e' | b' '
                    | b'"' | b'/' | b'\\' | b'N' | b'_' | b'L' | b'P',
                ) => 2,
                Some(b'x') => 4,
                Some(b'u') => 6,
                Some(b'U') => 10,
                _ => 0,
            };
            if ok == 0
                || (ok > 2
                    && !b
                        .get(i + 2..i + ok)
                        .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)))
            {
                return false;
            }
            i += ok;
        } else {
            i += 1;
        }
    }
    true
}

/// YAML 1.2 core schema: anything that isn't null, bool, int or float is a string.
fn is_string(plain: &str) -> bool {
    let non_string = matches!(
        plain,
        "~" | "null"
            | "Null"
            | "NULL"
            | "true"
            | "True"
            | "TRUE"
            | "false"
            | "False"
            | "FALSE"
            | ".inf"
            | ".Inf"
            | ".INF"
            | "+.inf"
            | "+.Inf"
            | "+.INF"
            | "-.inf"
            | "-.Inf"
            | "-.INF"
            | ".nan"
            | ".NaN"
            | ".NAN"
    ) || is_int(plain)
        || is_float(plain);
    !non_string
}

fn is_int(s: &str) -> bool {
    let digits = |s: &str, radix: u32| !s.is_empty() && s.chars().all(|c| c.is_digit(radix));
    if let Some(h) = s.strip_prefix("0x") {
        return digits(h, 16);
    }
    if let Some(o) = s.strip_prefix("0o") {
        return digits(o, 8);
    }
    digits(s.strip_prefix(['-', '+']).unwrap_or(s), 10)
}

fn is_float(s: &str) -> bool {
    let s = s.strip_prefix(['-', '+']).unwrap_or(s);
    let (mantissa, exp) = match s.find(['e', 'E']) {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    };
    let mantissa_ok = match mantissa.split_once('.') {
        Some((a, b)) => {
            (!a.is_empty() || !b.is_empty())
                && a.chars().chain(b.chars()).all(|c| c.is_ascii_digit())
                && !(a.is_empty() && b.is_empty())
        }
        None => !mantissa.is_empty() && mantissa.chars().all(|c| c.is_ascii_digit()),
    };
    let exp_ok = exp.is_none_or(|e| {
        let e = e.strip_prefix(['-', '+']).unwrap_or(e);
        !e.is_empty() && e.chars().all(|c| c.is_ascii_digit())
    });
    mantissa_ok && exp_ok && (mantissa.contains('.') || exp.is_some())
}

/// Whether `raw` is exactly one string scalar in this subset.
pub fn is_string_scalar(raw: &[u8]) -> bool {
    let line = [b"k: ", raw, b"\n"].concat();
    match parse(&line) {
        Ok(doc) => {
            doc.comments.is_empty()
                && doc.scalars.len() == 1
                && doc.scalars[0].string
                && doc.scalars[0].span == (3..line.len() - 1)
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(src: &str) -> Vec<(String, String, String, bool)> {
        parse(src.as_bytes())
            .unwrap_or_else(|e| panic!("{e}: {src:?}"))
            .scalars
            .into_iter()
            .map(|s| (s.id, s.key, src[s.span].to_string(), s.string))
            .collect()
    }

    #[test]
    fn structure_and_spans() {
        let src = "# top\n---\ndb:\n  host: localhost # c\n  password: 'it''s'\n  port: 5432\n  ssl: \"on\"\nlist:\n- a\n- b: x\n  c: \"y\"\n-\n  - nested\nempty:\nflag: yes\nratio: 1.5\n";
        let l = leaves(src);
        let got: Vec<_> = l
            .iter()
            .map(|(id, _, raw, s)| (id.as_str(), raw.as_str(), *s))
            .collect();
        assert_eq!(
            got,
            [
                ("/db/host", "localhost", true),
                ("/db/password", "'it''s'", true),
                ("/db/port", "5432", false),
                ("/db/ssl", "\"on\"", true),
                ("/list/0", "a", true),
                ("/list/1/b", "x", true),
                ("/list/1/c", "\"y\"", true),
                ("/list/2/0", "nested", true),
                ("/flag", "yes", true),
                ("/ratio", "1.5", false),
            ]
        );
        assert_eq!(l[4].1, "list");
        let doc = parse(src.as_bytes()).unwrap();
        assert!(doc.comments[0].top);
    }

    #[test]
    fn core_schema() {
        for s in [
            "yes",
            "on",
            "NO",
            "1.2.3",
            "0x",
            "abc",
            "1e",
            "localhost:8080",
            "a#b",
            "-a",
        ] {
            assert!(is_string(s), "{s}");
        }
        for s in [
            "~", "null", "true", "False", "12", "-3", "+4", "0x1F", "0o17", "1.5", ".5", "1e3",
            "-.inf", ".nan",
        ] {
            assert!(!is_string(s), "{s}");
        }
    }

    #[test]
    fn rejects_outside_the_subset() {
        for bad in [
            "a: &x 1\n",
            "a: *x\n",
            "a: !tag x\n",
            "a: |\n  text\n",
            "a: >\n  t\n",
            "a: {b: 1}\n",
            "a: [1]\n",
            "<<: x\n",
            "? k\n: v\n",
            "a: 1\na: 2\n",
            "a: 1\n---\nb: 2\n",
            "a: one\n  two\n",
            "a: 'open\n",
            "a:\tx\n",
            "\ta: 1\n",
            "a: b: c\n",
            "a: \"\\q\"\n",
            "- - a\n",
            "%YAML 1.2\n",
            "a: x\n...\n",
            "a: 'x' y\n",
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn single_scalars() {
        assert!(is_string_scalar(b"plain"));
        assert!(is_string_scalar(b"'single'"));
        assert!(is_string_scalar(b"\"dq\""));
        assert!(!is_string_scalar(b"1"));
        assert!(!is_string_scalar(b"a: b"));
        assert!(!is_string_scalar(b"\"a\nb\""));
    }

    #[test]
    fn envelope_is_a_plain_string() {
        assert!(is_string_scalar(b"SLX[v1:str:abc-_123]"));
    }
}
