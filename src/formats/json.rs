//! Strict JSON (RFC 8259) with source spans. Only string leaves are
//! encrypted; envelopes are written as JSON strings. Exceptions come from
//! config `skip:` lists (JSON has no comments).

use super::{Doc, ParseError, Scalar};

const MAX_DEPTH: usize = 128;

pub fn parse(src: &[u8]) -> Result<Doc, ParseError> {
    if std::str::from_utf8(src).is_err() {
        return Err(ParseError {
            line: 1,
            message: "not UTF-8",
        });
    }
    let mut p = Parser {
        src,
        pos: 0,
        line: 1,
        doc: Doc::default(),
    };
    p.ws();
    p.value("", "", 0)?;
    p.ws();
    if p.pos != src.len() {
        return Err(p.err("unexpected text after the JSON value"));
    }
    Ok(p.doc)
}

/// Whether `raw` is exactly one JSON string token.
pub fn is_string(raw: &[u8]) -> bool {
    let mut p = Parser {
        src: raw,
        pos: 0,
        line: 1,
        doc: Doc::default(),
    };
    raw.first() == Some(&b'"') && p.string().is_ok() && p.pos == raw.len()
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    line: usize,
    doc: Doc,
}

impl Parser<'_> {
    fn err(&self, message: &'static str) -> ParseError {
        ParseError {
            line: self.line,
            message,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn ws(&mut self) {
        while let Some(b) = self.peek() {
            match b {
                b'\n' => self.line += 1,
                b' ' | b'\t' | b'\r' => {}
                _ => break,
            }
            self.pos += 1;
        }
    }

    fn expect(&mut self, b: u8, message: &'static str) -> Result<(), ParseError> {
        if self.peek() != Some(b) {
            return Err(self.err(message));
        }
        self.pos += 1;
        Ok(())
    }

    fn value(&mut self, path: &str, key: &str, depth: usize) -> Result<(), ParseError> {
        if depth > MAX_DEPTH {
            return Err(self.err("nesting too deep"));
        }
        let start = self.pos;
        let line = self.line;
        let string = match self.peek() {
            Some(b'{') => return self.object(path, depth),
            Some(b'[') => return self.array(path, key, depth),
            Some(b'"') => {
                self.string()?;
                true
            }
            Some(b't') => self.literal(b"true").map(|()| false)?,
            Some(b'f') => self.literal(b"false").map(|()| false)?,
            Some(b'n') => self.literal(b"null").map(|()| false)?,
            Some(b'-' | b'0'..=b'9') => self.number().map(|()| false)?,
            _ => return Err(self.err("expected a JSON value")),
        };
        let span = start..self.pos;
        let content = if string {
            start + 1..self.pos - 1
        } else {
            span.clone()
        };
        self.doc.scalars.push(Scalar {
            id: path.to_string(),
            key: key.to_string(),
            line,
            span,
            content,
            string,
        });
        Ok(())
    }

    fn object(&mut self, path: &str, depth: usize) -> Result<(), ParseError> {
        self.pos += 1;
        self.ws();
        let mut seen: Vec<String> = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected a string key"));
            }
            let start = self.pos;
            self.string()?;
            let name = decode_key(&self.src[start + 1..self.pos - 1])
                .ok_or_else(|| self.err("invalid escape in key"))?;
            if seen.contains(&name) {
                return Err(self.err("duplicate key"));
            }
            self.ws();
            self.expect(b':', "expected `:`")?;
            self.ws();
            let child = format!("{path}/{}", name.replace('~', "~0").replace('/', "~1"));
            self.value(&child, &name, depth + 1)?;
            seen.push(name);
            self.ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(self.err("expected `,` or `}`")),
            }
        }
    }

    fn array(&mut self, path: &str, key: &str, depth: usize) -> Result<(), ParseError> {
        self.pos += 1;
        self.ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        for i in 0.. {
            self.ws();
            self.value(&format!("{path}/{i}"), key, depth + 1)?;
            self.ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected `,` or `]`")),
            }
        }
        Ok(())
    }

    fn string(&mut self) -> Result<(), ParseError> {
        self.pos += 1;
        loop {
            match self.peek() {
                None => return Err(self.err("unterminated string")),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(());
                }
                Some(b'\\') => {
                    self.pos += 1;
                    match self.peek() {
                        Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => {
                            self.pos += 1
                        }
                        Some(b'u') => {
                            let hex = self.src.get(self.pos + 1..self.pos + 5);
                            if !hex.is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit)) {
                                return Err(self.err("invalid \\u escape"));
                            }
                            self.pos += 5;
                        }
                        _ => return Err(self.err("invalid escape")),
                    }
                }
                Some(b) if b < 0x20 => return Err(self.err("control character in string")),
                Some(_) => self.pos += 1,
            }
        }
    }

    fn literal(&mut self, word: &[u8]) -> Result<(), ParseError> {
        if !self.src[self.pos..].starts_with(word) {
            return Err(self.err("invalid literal"));
        }
        self.pos += word.len();
        Ok(())
    }

    fn number(&mut self) -> Result<(), ParseError> {
        let digits = |p: &mut Self| {
            let start = p.pos;
            while p.peek().is_some_and(|b| b.is_ascii_digit()) {
                p.pos += 1;
            }
            p.pos - start
        };
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                digits(self);
            }
            _ => return Err(self.err("invalid number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if digits(self) == 0 {
                return Err(self.err("invalid number"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if digits(self) == 0 {
                return Err(self.err("invalid number"));
            }
        }
        Ok(())
    }
}

/// Decode a key's escapes, for skip-list matching and paths.
fn decode_key(raw: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw).ok()?;
    let mut out = String::new();
    let mut chars = text.chars();
    let mut pending_high: Option<u32> = None;
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let e = chars.next()?;
        let decoded = match e {
            '"' => '"',
            '\\' => '\\',
            '/' => '/',
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'u' => {
                let hex: String = chars.by_ref().take(4).collect();
                let unit = u32::from_str_radix(&hex, 16).ok()?;
                if (0xD800..0xDC00).contains(&unit) {
                    pending_high = Some(unit);
                    continue;
                }
                let code = match pending_high.take() {
                    Some(high) if (0xDC00..0xE000).contains(&unit) => {
                        0x10000 + ((high - 0xD800) << 10) + (unit - 0xDC00)
                    }
                    _ => unit,
                };
                char::from_u32(code)?
            }
            _ => return None,
        };
        out.push(decoded);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(src: &str) -> Vec<(String, String, String, bool)> {
        parse(src.as_bytes())
            .unwrap()
            .scalars
            .into_iter()
            .map(|s| (s.id, s.key, src[s.span].to_string(), s.string))
            .collect()
    }

    #[test]
    fn spans_and_paths() {
        let src = r#"{
  "db": {"host": "h", "password": "p\"w", "port": 5432},
  "keys": ["a", true, null, -1.5e3],
  "a/b~": "x",
  "empty": {}, "list": []
}"#;
        let l = leaves(src);
        let ids: Vec<_> = l.iter().map(|x| x.0.as_str()).collect();
        assert_eq!(
            ids,
            [
                "/db/host",
                "/db/password",
                "/db/port",
                "/keys/0",
                "/keys/1",
                "/keys/2",
                "/keys/3",
                "/a~1b~0"
            ]
        );
        assert_eq!(l[1].2, r#""p\"w""#);
        assert!(l[1].3 && !l[2].3 && !l[4].3 && !l[5].3 && !l[6].3);
        assert_eq!(l[3].1, "keys");
        assert_eq!(parse(src.as_bytes()).unwrap().scalars[3].line, 3);
    }

    #[test]
    fn top_level_scalars() {
        assert_eq!(leaves(r#" "s" "#)[0].0, "");
        assert_eq!(leaves("42").len(), 1);
    }

    #[test]
    fn rejects_invalid_json() {
        for bad in [
            "",
            "{",
            "{\"a\":1,}",
            "[1,]",
            "{'a':1}",
            "{\"a\" 1}",
            "01",
            "1.",
            "-",
            "1e",
            "\"\\x\"",
            "\"a\nb\"",
            "tru",
            "{\"a\":1}{}",
            "{\"a\":1,\"a\":2}",
            "// c\n{}",
            "\"\\u12\"",
        ] {
            assert!(parse(bad.as_bytes()).is_err(), "{bad:?}");
        }
        let deep = "[".repeat(200) + &"]".repeat(200);
        assert!(parse(deep.as_bytes()).is_err());
    }

    #[test]
    fn string_tokens() {
        assert!(is_string(br#""a\nb""#));
        assert!(is_string(br#""""#));
        assert!(!is_string(b"'a'"));
        assert!(!is_string(br#""a" "#));
        assert!(!is_string(b"1"));
    }

    #[test]
    fn escaped_keys_match_skip_names() {
        let doc = parse(br#"{"ho\u0073t": "x", "\ud83d\ude00": "y"}"#).unwrap();
        assert_eq!(doc.scalars[0].key, "host");
        assert_eq!(doc.scalars[1].key, "😀");
    }
}
