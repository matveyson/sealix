//! `.env` dialect (design §6):
//! 1. split at the first `=`, trim around the key and before the value, strip `\r`;
//! 2. quoted values run to the matching quote on the same line, no escapes;
//! 3. in unquoted values `#` starts a comment only after whitespace;
//! 4. duplicate keys: the last one wins (occurrences are numbered);
//! 5. no `${VAR}` expansion; 6. `export KEY=value` is accepted.

use super::{Comment, Doc, ParseError, Scalar};

pub fn parse(src: &[u8]) -> Result<Doc, ParseError> {
    let mut doc = Doc::default();
    let mut counts = std::collections::HashMap::<String, usize>::new();
    let mut top = true;
    let mut offset = 0;
    for (i, raw_line) in src.split(|&b| b == b'\n').enumerate() {
        let line_no = i + 1;
        let start = offset;
        offset += raw_line.len() + 1;
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let err = |message| ParseError {
            line: line_no,
            message,
        };

        let lead = line.iter().take_while(|b| is_space(**b)).count();
        let body = &line[lead..];
        if body.is_empty() {
            continue;
        }
        if let Some(text) = body.strip_prefix(b"#") {
            doc.comments.push(Comment {
                line: line_no,
                text: String::from_utf8_lossy(text).trim().to_string(),
                top,
            });
            continue;
        }
        top = false;

        let mut key_start = lead;
        if let Some(rest) = body.strip_prefix(b"export")
            && rest.first().is_some_and(|b| is_space(*b))
        {
            key_start += 6 + rest.iter().take_while(|b| is_space(**b)).count();
        }
        let eq = line[key_start..]
            .iter()
            .position(|&b| b == b'=')
            .ok_or(err("expected KEY=value"))?
            + key_start;
        let key = std::str::from_utf8(&line[key_start..eq])
            .map_err(|_| err("key is not UTF-8"))?
            .trim();
        if key.is_empty() || key.contains(|c: char| c.is_whitespace()) {
            return Err(err("invalid key name"));
        }

        let mut v = eq + 1;
        while v < line.len() && is_space(line[v]) {
            v += 1;
        }
        let (span, content) = match line.get(v) {
            Some(&q @ (b'"' | b'\'')) => {
                let close = line[v + 1..].iter().position(|&b| b == q).ok_or(err(
                    "unterminated quoted value (multi-line values are not supported)",
                ))? + v
                    + 1;
                let after = &line[close + 1..];
                let rest = &after[after.iter().take_while(|b| is_space(**b)).count()..];
                if !rest.is_empty() && !rest.starts_with(b"#") {
                    return Err(err("unexpected text after closing quote"));
                }
                (v..close + 1, v + 1..close)
            }
            _ => {
                let mut end = line.len();
                for j in v..line.len() {
                    if line[j] == b'#' && j > v && is_space(line[j - 1]) {
                        end = j;
                        break;
                    }
                }
                while end > v && is_space(line[end - 1]) {
                    end -= 1;
                }
                (v..end, v..end)
            }
        };

        let n = counts.entry(key.to_string()).or_default();
        doc.scalars.push(Scalar {
            id: format!("{key}#{n}"),
            key: key.to_string(),
            line: line_no,
            span: start + span.start..start + span.end,
            content: start + content.start..start + content.end,
            string: true,
        });
        *n += 1;
    }
    Ok(doc)
}

/// A value's runtime content: wrapping quotes removed.
pub fn unquote(raw: &[u8]) -> &[u8] {
    match raw {
        [q @ (b'"' | b'\''), inner @ .., last] if q == last => inner,
        _ => raw,
    }
}

/// Whether `raw` is exactly one value in this dialect (used to validate
/// ciphertext restored from another file).
pub fn is_value(raw: &[u8]) -> bool {
    let line = [b"K=", raw].concat();
    match parse(&line) {
        Ok(doc) => {
            doc.comments.is_empty()
                && doc.scalars.len() == 1
                && doc.scalars[0].span == (2..line.len())
        }
        Err(_) => false,
    }
}

fn is_space(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spans(src: &str) -> Vec<(String, String, String)> {
        let doc = parse(src.as_bytes()).unwrap();
        doc.scalars
            .iter()
            .map(|s| {
                (
                    s.id.clone(),
                    src[s.span.clone()].to_string(),
                    src[s.content.clone()].to_string(),
                )
            })
            .collect()
    }

    fn one(src: &str) -> (String, String) {
        let v = spans(src);
        assert_eq!(v.len(), 1, "{src:?}");
        (v[0].1.clone(), v[0].2.clone())
    }

    #[test]
    fn dialect() {
        let s = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(one("A=abc"), s("abc", "abc"));
        assert_eq!(one("A = abc  "), s("abc", "abc"));
        assert_eq!(one("A=abc#def"), s("abc#def", "abc#def"));
        assert_eq!(one("A=abc #def"), s("abc", "abc"));
        assert_eq!(one("A=abc\t# c"), s("abc", "abc"));
        assert_eq!(one("A=a=b"), s("a=b", "a=b"));
        assert_eq!(one("A=\"x # y\" # c"), s("\"x # y\"", "x # y"));
        assert_eq!(one("A='say \"hi\"'"), s("'say \"hi\"'", "say \"hi\""));
        assert_eq!(one("A=\r"), s("", ""));
        assert_eq!(one("A=x\r"), s("x", "x"));
        assert_eq!(one("A=${HOME}/x"), s("${HOME}/x", "${HOME}/x"));
        assert_eq!(one("export A=1"), s("1", "1"));
        assert_eq!(spans("export=1")[0].0, "export#0");
        assert_eq!(one("A=#x"), s("#x", "#x"));
    }

    #[test]
    fn single_values() {
        for ok in ["abc", "\"a # b\"", "'x'", "", "a#b"] {
            assert!(is_value(ok.as_bytes()), "{ok}");
        }
        for bad in ["a\nb", "\"open", "a #c", "'x' y", " a"] {
            assert!(!is_value(bad.as_bytes()), "{bad}");
        }
    }

    #[test]
    fn errors() {
        for (src, line) in [
            ("A=1\nB", 2),
            ("A=\"open", 1),
            ("\n\nA=\"x\" y", 3),
            ("=1", 1),
            ("A B=1", 1),
            ("A='multi\nline'", 1),
        ] {
            assert_eq!(parse(src.as_bytes()).unwrap_err().line, line, "{src:?}");
        }
    }

    #[test]
    fn occurrences_and_comments() {
        let src = "# top\n# sealix-skip: A\n\nA=1\n# mid\nA=2\nB=3\n";
        let doc = parse(src.as_bytes()).unwrap();
        let ids: Vec<_> = doc.scalars.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["A#0", "A#1", "B#0"]);
        let tops: Vec<_> = doc
            .comments
            .iter()
            .map(|c| (c.text.as_str(), c.top))
            .collect();
        assert_eq!(
            tops,
            [("top", true), ("sealix-skip: A", true), ("mid", false)]
        );
        assert_eq!(doc.scalars[1].line, 6);
    }

    #[test]
    fn round_trip_spans() {
        let src = "export A=\"x\"  # keep\r\nB = y\n\n#c\nC=\n";
        let doc = parse(src.as_bytes()).unwrap();
        let edits = doc
            .scalars
            .iter()
            .map(|s| (s.span.clone(), b"SLX[..]".to_vec()))
            .collect();
        let sealed = super::super::splice(src.as_bytes(), edits);
        assert_eq!(
            String::from_utf8(sealed).unwrap(),
            "export A=SLX[..]  # keep\r\nB = SLX[..]\n\n#c\nC=SLX[..]\n"
        );
    }
}
