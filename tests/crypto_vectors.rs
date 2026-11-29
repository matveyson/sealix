//! Frozen v1 wire format: fixed vectors and the malformed-input corpus.

use std::collections::HashMap;

use sealix::crypto::{
    Error,
    aead::MasterKey,
    codec,
    envelope::{check_file, check_value, open_file, open_value},
    keyfile::{KdfParams, KeyEnvelope, wrap_with},
};

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
    // Git may check fixtures out with CRLF on Windows.
    .replace("\r\n", "\n")
}

fn vectors() -> HashMap<String, String> {
    fixture("crypto/v1.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (k, v) = l.split_once(" = ").unwrap();
            (k.to_string(), v.to_string())
        })
        .collect()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn master(v: &HashMap<String, String>) -> MasterKey {
    MasterKey::from_bytes(hex(&v["master_key"]).try_into().unwrap())
}

fn nonce(v: &HashMap<String, String>) -> [u8; 24] {
    hex(&v["nonce"]).try_into().unwrap()
}

#[test]
fn value_vector() {
    let v = vectors();
    let key = master(&v).value_key();
    let plain = v["value_plaintext_text"].as_bytes();
    assert_eq!(&open_value(&key, v["value"].as_bytes()).unwrap()[..], plain);
    let payload = key.seal_with_nonce(&nonce(&v), &codec::encode(codec::TYPE_STR, plain));
    assert_eq!(
        format!("SLX[v1:str:{}]", codec::b64_encode(&payload)),
        v["value"]
    );
}

#[test]
fn file_vector() {
    let v = vectors();
    let key = master(&v).file_key();
    let plain = hex(&v["file_plaintext"]);
    assert_eq!(&open_file(&key, v["file"].as_bytes()).unwrap()[..], plain);
    let payload = key.seal_with_nonce(&nonce(&v), &codec::encode(codec::TYPE_FILE, &plain));
    assert_eq!(
        format!("SLXFILE[v1:{}]", codec::b64_encode(&payload)),
        v["file"]
    );
}

#[test]
fn key_vector() {
    let v = vectors();
    let params = KdfParams {
        mem_kib: v["kdf_mem_kib"].parse().unwrap(),
        passes: v["kdf_passes"].parse().unwrap(),
        lanes: v["kdf_lanes"].parse().unwrap(),
    };
    let pass = v["passphrase_text"].as_bytes();
    let env = KeyEnvelope::parse(&v["key"]).unwrap();
    assert_eq!(env.params, params);
    assert_eq!(
        env.unwrap_key(pass).unwrap().as_bytes(),
        master(&v).as_bytes()
    );
    let salt = hex(&v["salt"]).try_into().unwrap();
    assert_eq!(
        wrap_with(&master(&v), pass, params, &salt, &nonce(&v)).unwrap(),
        v["key"]
    );
}

fn corpus(name: &str) -> Vec<(String, String)> {
    fixture(name)
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let (class, text) = l.split_once(' ').unwrap();
            (class.to_string(), text.to_string())
        })
        .collect()
}

fn class(e: &Error) -> &'static str {
    match e {
        Error::Malformed(_) => "malformed",
        Error::Unsupported(_) => "unsupported",
        Error::TooLarge => "too_large",
        Error::TypeMismatch => "type_mismatch",
        Error::Auth => "auth",
    }
}

#[test]
fn malformed_values() {
    let key = master(&vectors()).value_key();
    for (expected, text) in corpus("malformed/values.txt") {
        let keyed = open_value(&key, text.as_bytes()).expect_err(&text);
        let structural = check_value(text.as_bytes());
        match expected.strip_prefix("inner-") {
            // Authentic ciphertext with an invalid inner layout: needs the key.
            Some(inner) => {
                assert!(structural.is_ok(), "{text}");
                assert_eq!(class(&keyed), inner, "{text}");
            }
            None => {
                assert_eq!(class(&keyed), expected, "{text}");
                assert_eq!(structural.is_err(), keyed.is_structural(), "{text}");
            }
        }
        // A value envelope is never a file envelope.
        assert!(check_file(text.as_bytes()).is_err());
    }
}

#[test]
fn malformed_keys() {
    for (expected, text) in corpus("malformed/keys.txt") {
        let err = KeyEnvelope::parse(&text).expect_err(&text);
        assert_eq!(class(&err), expected, "{text}");
    }
}
