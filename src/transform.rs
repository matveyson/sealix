//! Per-file seal computation, shared by `seal`, `init` and `passwd` (design §6, §8).

use crate::{
    config::Mode,
    crypto::{aead::MasterKey, envelope},
    formats::{Analysis, Format, Item, splice},
    select::Managed,
};

/// Result of sealing one file in memory. Nothing is written here.
#[derive(Debug, Default)]
pub struct Sealed {
    pub bytes: Vec<u8>,
    /// Entries still plaintext because no key was available.
    pub unresolved: Vec<String>,
    /// Problems making the result incomplete (exit 2).
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
    /// Values encrypted afresh.
    pub encrypted: usize,
    /// Values restored from the reveal cache.
    pub restored: usize,
}

/// No cache: every plaintext needs the key.
pub fn no_cache(_: &str, _: &[u8]) -> Option<String> {
    None
}

/// A cached ciphertext must be a well-formed envelope of the kind the mode
/// requires; with a key it must also decrypt to the current plaintext.
fn restorable(file: &Managed, ct: &str, raw: &[u8], key: Option<&MasterKey>) -> bool {
    let ct = ct.as_bytes();
    match (file.mode, key) {
        (Mode::Full, None) => envelope::check_file(ct).is_ok(),
        (Mode::Values, None) => envelope::check_value(ct).is_ok(),
        (Mode::Full, Some(k)) => envelope::open_file(&k.file_key(), ct).is_ok_and(|p| *p == raw),
        (Mode::Values, Some(k)) => {
            envelope::open_value(&k.value_key(), ct).is_ok_and(|p| *p == raw)
        }
    }
}

/// Cache identity of a scalar (values mode); empty for a whole file (full mode).
pub fn entry_id(a: &Analysis, index: usize) -> String {
    a.doc
        .as_ref()
        .map(|d| d.scalars[index].id.clone())
        .unwrap_or_default()
}

/// Compute the sealed form of `src`. Unchanged plaintext gets its original
/// ciphertext back from `restore` (the reveal cache, keyed by entry id and
/// current raw bytes); other plaintext selected by policy is encrypted with
/// `key`, or, without a key, left as is and listed as unresolved. Existing envelopes are kept byte for byte, and authenticated
/// when a key is given.
pub fn seal(
    file: &Managed,
    src: &[u8],
    a: &Analysis,
    key: Option<&MasterKey>,
    restore: &dyn Fn(&str, &[u8]) -> Option<String>,
) -> Sealed {
    let mut out = Sealed::default();
    let mut edits = Vec::new();
    let label = |id: &str| {
        if id.is_empty() {
            file.rel.clone()
        } else {
            format!("{} {}", file.rel, id.split('#').next().unwrap_or(id))
        }
    };
    for (i, item) in a.items.iter().enumerate() {
        let id = entry_id(a, i);
        let (span, raw) = match &a.doc {
            Some(doc) => {
                let s = &doc.scalars[i];
                (s.span.clone(), &src[s.span.clone()])
            }
            None => (0..src.len(), src),
        };
        match item {
            Item::Kept => {}
            Item::Envelope {
                check,
                policy_mismatch,
            } => {
                if let Err(e) = check {
                    out.problems
                        .push(format!("{}: {e}; kept unchanged", label(&id)));
                    continue;
                }
                if *policy_mismatch {
                    out.warnings.push(format!(
                        "{}: encrypted, but policy no longer selects it; ciphertext kept (policy mismatch)",
                        label(&id)
                    ));
                }
                if let Some(key) = key {
                    let opened = match file.mode {
                        Mode::Full => envelope::open_file(&key.file_key(), raw).map(drop),
                        Mode::Values => {
                            let content = &src[a.doc.as_ref().unwrap().scalars[i].content.clone()];
                            envelope::open_value(&key.value_key(), content).map(drop)
                        }
                    };
                    if let Err(e) = opened {
                        out.problems
                            .push(format!("{}: {e}; kept unchanged", label(&id)));
                    }
                }
            }
            Item::Plain => {
                if let Some(ct) = restore(&id, raw).filter(|ct| restorable(file, ct, raw, key)) {
                    out.restored += 1;
                    edits.push((span, wrap(file, &ct)));
                    continue;
                }
                let Some(key) = key else {
                    out.unresolved.push(label(&id));
                    continue;
                };
                let sealed = match file.mode {
                    Mode::Full => envelope::seal_file(&key.file_key(), raw).map(String::into_bytes),
                    Mode::Values => {
                        envelope::seal_value(&key.value_key(), raw).map(|e| wrap(file, &e))
                    }
                };
                match sealed {
                    Ok(bytes) => {
                        out.encrypted += 1;
                        edits.push((span, bytes));
                    }
                    Err(e) => out
                        .problems
                        .push(format!("{}: {e}; left as plaintext", label(&id))),
                }
            }
        }
    }
    out.bytes = splice(src, edits);
    out
}

/// How a value envelope is written in the file's syntax.
pub fn wrap(file: &Managed, envelope: &str) -> Vec<u8> {
    match Format::for_path(&file.path) {
        Some(Format::Json) => format!("\"{envelope}\"").into_bytes(),
        Some(Format::Dotenv | Format::Yaml) | None => envelope.as_bytes().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::{FileState, analyze};

    fn env_file() -> Managed {
        Managed {
            rel: ".env".into(),
            path: ".env".into(),
            mode: Mode::Values,
            skip: vec![],
        }
    }

    #[test]
    fn seals_strings_and_keeps_layout() {
        let key = MasterKey::generate();
        let src = b"# c\nexport A=\"x y\" # note\nB=1\n# sealix-skip\nHOST=h\n";
        let f = env_file();
        let a = analyze(&f, src).unwrap();
        let s = seal(&f, src, &a, Some(&key), &no_cache);
        assert!(s.problems.is_empty() && s.unresolved.is_empty());
        assert_eq!(s.encrypted, 2);
        let text = String::from_utf8(s.bytes.clone()).unwrap();
        assert!(text.starts_with("# c\nexport A=SLX[v1:str:"));
        assert!(text.contains("] # note\nB=SLX[v1:str:"));
        assert!(text.ends_with("# sealix-skip\nHOST=h\n"));
        assert_eq!(analyze(&f, &s.bytes).unwrap().state(), FileState::Sealed);

        // Idempotent: a second seal changes nothing.
        let again = seal(
            &f,
            &s.bytes,
            &analyze(&f, &s.bytes).unwrap(),
            Some(&key),
            &no_cache,
        );
        assert_eq!(again.bytes, s.bytes);
        assert_eq!(again.encrypted, 0);
    }

    #[test]
    fn without_key_plaintext_is_unresolved() {
        let src = b"A=1\nB=2\n";
        let f = env_file();
        let s = seal(&f, src, &analyze(&f, src).unwrap(), None, &no_cache);
        assert_eq!(s.unresolved, [".env A", ".env B"]);
        assert_eq!(s.bytes, src);
    }

    #[test]
    fn broken_and_foreign_envelopes_are_kept() {
        let key = MasterKey::generate();
        let foreign = envelope::seal_value(&MasterKey::generate().value_key(), b"x").unwrap();
        let src = format!("A=SLX[v1:str:bad]\nB={foreign}\nC=plain\n");
        let f = env_file();
        let s = seal(
            &f,
            src.as_bytes(),
            &analyze(&f, src.as_bytes()).unwrap(),
            Some(&key),
            &no_cache,
        );
        assert_eq!(s.problems.len(), 2, "{:?}", s.problems);
        let text = String::from_utf8(s.bytes).unwrap();
        assert!(text.starts_with(&format!("A=SLX[v1:str:bad]\nB={foreign}\nC=SLX[")));
    }

    #[test]
    fn restores_from_cache_without_key() {
        let key = MasterKey::generate();
        let ct = envelope::seal_value(&key.value_key(), b"1").unwrap();
        let f = env_file();
        let src = b"A=1\nB=2\n";
        let restore = |id: &str, raw: &[u8]| (id == "A#0" && raw == b"1").then(|| ct.clone());
        let s = seal(&f, src, &analyze(&f, src).unwrap(), None, &restore);
        assert_eq!(s.restored, 1);
        assert_eq!(s.unresolved, [".env B"]);
        assert_eq!(s.bytes, format!("A={ct}\nB=2\n").into_bytes());

        // A malformed cached ciphertext is never restored.
        let bad = |_: &str, _: &[u8]| Some("SLX[v1:str:nope]".to_string());
        let s = seal(&f, src, &analyze(&f, src).unwrap(), None, &bad);
        assert_eq!(s.restored, 0);
        // With a key, a cached ciphertext must decrypt to the current value.
        let s = seal(
            &f,
            b"A=2\n",
            &analyze(&f, b"A=2\n").unwrap(),
            Some(&key),
            &|_, _| Some(ct.clone()),
        );
        assert_eq!((s.restored, s.encrypted), (0, 1));
    }

    #[test]
    fn full_mode() {
        let key = MasterKey::generate();
        let f = Managed {
            mode: Mode::Full,
            ..env_file()
        };
        let src = b"-----BEGIN KEY-----\n";
        let s = seal(&f, src, &analyze(&f, src).unwrap(), Some(&key), &no_cache);
        assert!(envelope::is_file_envelope(&s.bytes));
        assert_eq!(
            &envelope::open_file(&key.file_key(), &s.bytes).unwrap()[..],
            src
        );
    }
}

#[cfg(test)]
mod json_tests {
    use super::*;
    use crate::formats::{FileState, analyze};

    #[test]
    fn json_strings_become_json_string_envelopes() {
        let key = MasterKey::generate();
        let f = Managed {
            rel: "config/app.json".into(),
            path: "config/app.json".into(),
            mode: Mode::Values,
            skip: vec!["host".into()],
        };
        let src = br#"{"host": "db", "password": "p\"w", "port": 5432, "tags": ["a"]}"#;
        let s = seal(&f, src, &analyze(&f, src).unwrap(), Some(&key), &no_cache);
        assert_eq!(s.encrypted, 2);
        let text = String::from_utf8(s.bytes.clone()).unwrap();
        assert!(
            text.starts_with(r#"{"host": "db", "password": "SLX[v1:str:"#),
            "{text}"
        );
        assert!(
            text.contains(r#"", "port": 5432, "tags": ["SLX[v1:str:"#),
            "{text}"
        );
        let a = analyze(&f, &s.bytes).unwrap();
        assert_eq!(a.state(), FileState::Sealed);
        // The raw scalar, quotes and escapes included, is inside the ciphertext.
        let pw = &a.doc.as_ref().unwrap().scalars[1];
        let raw = envelope::open_value(&key.value_key(), &s.bytes[pw.content.clone()]).unwrap();
        assert_eq!(&raw[..], br#""p\"w""#);
    }
}

#[cfg(test)]
mod yaml_tests {
    use super::*;
    use crate::formats::{FileState, analyze, splice};

    #[test]
    fn yaml_round_trip_restores_exact_scalars() {
        let key = MasterKey::generate();
        let f = Managed {
            rel: "config/app.yaml".into(),
            path: "config/app.yaml".into(),
            mode: Mode::Values,
            skip: vec![],
        };
        let src = "# sealix-skip: host\ndb:\n  host: db.local\n  password: 'it''s' # quoted\n  port: 5432\nflags:\n- yes\n- \"x\\ty\"\n";
        let s = seal(
            &f,
            src.as_bytes(),
            &analyze(&f, src.as_bytes()).unwrap(),
            Some(&key),
            &no_cache,
        );
        assert_eq!(s.encrypted, 3);
        let sealed = analyze(&f, &s.bytes).unwrap();
        assert_eq!(sealed.state(), FileState::Sealed);
        let doc = sealed.doc.as_ref().unwrap();
        let edits = doc
            .scalars
            .iter()
            .filter(|sc| envelope::is_envelope(&s.bytes[sc.content.clone()]))
            .map(|sc| {
                let raw =
                    envelope::open_value(&key.value_key(), &s.bytes[sc.content.clone()]).unwrap();
                (sc.span.clone(), raw.to_vec())
            })
            .collect();
        assert_eq!(String::from_utf8(splice(&s.bytes, edits)).unwrap(), src);
    }
}
