//! `SLX[v1:str:...]` value envelopes and `SLXFILE[v1:...]` full-file envelopes.

use zeroize::Zeroizing;

use super::{
    Error,
    aead::{NONCE_LEN, SubKey, TAG_LEN},
    codec,
};

/// Largest plaintext value (exact source bytes) that may be encrypted.
pub const VALUE_MAX: usize = 64 * 1024;
/// Largest encoded value envelope; anything longer is rejected before decoding.
pub const VALUE_ENVELOPE_MAX: usize = envelope_len(VALUE_PREFIX.len(), VALUE_MAX);

/// Largest `full`-mode plaintext, so the encoded file stays within the 64 MiB file limit.
pub const FILE_MAX: usize = 16 * 1024 * 1024;
pub const FILE_ENVELOPE_MAX: usize = envelope_len(FILE_PREFIX.len(), FILE_MAX);

pub const VALUE_PREFIX: &str = "SLX[v1:str:";
pub const FILE_PREFIX: &str = "SLXFILE[v1:";
const FILE_MARK: &str = "SLXFILE[";
/// Any value starting with this is treated as an envelope, never as plaintext.
pub const ENVELOPE_MARK: &str = "SLX[";

const OVERHEAD: usize = NONCE_LEN + TAG_LEN;

/// Encoded length of an envelope with `prefix` around `len` plaintext bytes.
pub const fn envelope_len(prefix: usize, len: usize) -> usize {
    let payload = OVERHEAD + codec::padded_len(len);
    prefix + (payload * 4).div_ceil(3) + 1
}

pub fn is_envelope(text: &[u8]) -> bool {
    text.starts_with(ENVELOPE_MARK.as_bytes())
}

/// Encrypt the exact source bytes of a string value.
pub fn seal_value(key: &SubKey, raw: &[u8]) -> Result<String, Error> {
    if raw.len() > VALUE_MAX {
        return Err(Error::TooLarge);
    }
    let payload = key.seal(&codec::encode(codec::TYPE_STR, raw));
    Ok(format!("{VALUE_PREFIX}{}]", codec::b64_encode(&payload)))
}

/// Structural validation only: everything that can be checked without a key.
pub fn check_value(text: &[u8]) -> Result<Vec<u8>, Error> {
    if text.len() > VALUE_ENVELOPE_MAX {
        return Err(Error::TooLarge);
    }
    let text = std::str::from_utf8(text).map_err(|_| Error::Malformed("not UTF-8"))?;
    let rest = text
        .strip_prefix(ENVELOPE_MARK)
        .ok_or(Error::Malformed("missing SLX[ prefix"))?;
    let rest = rest
        .strip_suffix(']')
        .ok_or(Error::Malformed("missing closing bracket"))?;
    let (version, rest) = rest
        .split_once(':')
        .ok_or(Error::Malformed("missing version"))?;
    if version != "v1" {
        return Err(Error::Unsupported("envelope version"));
    }
    let (ty, b64) = rest
        .split_once(':')
        .ok_or(Error::Malformed("missing type"))?;
    match ty {
        "str" => {}
        "int" | "float" | "bool" => return Err(Error::Unsupported("value type")),
        _ => return Err(Error::Malformed("unknown type marker")),
    }
    payload(b64, VALUE_MAX)
}

/// Decrypt and return the exact original source bytes.
pub fn open_value(key: &SubKey, text: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let payload = check_value(text)?;
    open_inner(key, &payload, codec::TYPE_STR)
}

pub(super) fn payload(b64: &str, max_plain: usize) -> Result<Vec<u8>, Error> {
    let payload = codec::b64_decode(b64)?;
    let inner = payload
        .len()
        .checked_sub(OVERHEAD)
        .ok_or(Error::Malformed("payload too short"))?;
    if inner < 32 || !inner.is_multiple_of(32) {
        return Err(Error::Malformed("payload length"));
    }
    if inner > codec::padded_len(max_plain) {
        return Err(Error::TooLarge);
    }
    Ok(payload)
}

pub(super) fn open_inner(
    key: &SubKey,
    payload: &[u8],
    ty: u8,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let inner = key.open(payload)?;
    let (actual, data) = codec::decode(&inner)?;
    if actual != ty {
        return Err(Error::TypeMismatch);
    }
    Ok(Zeroizing::new(data.to_vec()))
}

pub fn is_file_envelope(content: &[u8]) -> bool {
    content.starts_with(FILE_MARK.as_bytes())
}

/// Encrypt a whole file's bytes.
pub fn seal_file(key: &SubKey, content: &[u8]) -> Result<String, Error> {
    if content.len() > FILE_MAX {
        return Err(Error::TooLarge);
    }
    let payload = key.seal(&codec::encode(codec::TYPE_FILE, content));
    Ok(format!("{FILE_PREFIX}{}]", codec::b64_encode(&payload)))
}

/// Structural validation of a sealed file. No trailing newline is accepted.
pub fn check_file(content: &[u8]) -> Result<Vec<u8>, Error> {
    if content.len() > FILE_ENVELOPE_MAX {
        return Err(Error::TooLarge);
    }
    let text = std::str::from_utf8(content).map_err(|_| Error::Malformed("not UTF-8"))?;
    let rest = text
        .strip_prefix(FILE_MARK)
        .ok_or(Error::Malformed("missing SLXFILE[ prefix"))?;
    let rest = rest
        .strip_suffix(']')
        .ok_or(Error::Malformed("missing closing bracket"))?;
    let (version, b64) = rest
        .split_once(':')
        .ok_or(Error::Malformed("missing version"))?;
    if version != "v1" {
        return Err(Error::Unsupported("envelope version"));
    }
    payload(b64, FILE_MAX)
}

pub fn open_file(key: &SubKey, content: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let payload = check_file(content)?;
    open_inner(key, &payload, codec::TYPE_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aead::MasterKey;

    fn key() -> SubKey {
        MasterKey::from_bytes([9; 32]).value_key()
    }

    #[test]
    fn max_envelope_length() {
        assert_eq!(VALUE_ENVELOPE_MAX, 87_490);
        let env = seal_value(&key(), &vec![b'a'; VALUE_MAX]).unwrap();
        assert_eq!(env.len(), VALUE_ENVELOPE_MAX);
        assert_eq!(
            seal_value(&key(), &vec![b'a'; VALUE_MAX + 1]),
            Err(Error::TooLarge)
        );
    }

    #[test]
    fn round_trip_exact_source() {
        for raw in [&b""[..], b"\"quoted value\"", b"'x'", "ünïcødé".as_bytes()] {
            let env = seal_value(&key(), raw).unwrap();
            assert!(env.starts_with(VALUE_PREFIX) && env.ends_with(']'));
            assert_eq!(&open_value(&key(), env.as_bytes()).unwrap()[..], raw);
        }
    }

    #[test]
    fn short_values_share_a_length() {
        let pin = seal_value(&key(), b"1234").unwrap();
        let pass = seal_value(&key(), b"correct-horse-battery").unwrap();
        assert_eq!(pin.len(), pass.len());
    }

    #[test]
    fn structural_errors() {
        let env = seal_value(&key(), b"x").unwrap();
        let b64 = &env[VALUE_PREFIX.len()..env.len() - 1];
        let cases = [
            (
                format!("SLX[v2:str:{b64}]"),
                Error::Unsupported("envelope version"),
            ),
            (
                format!("SLX[v1:int:{b64}]"),
                Error::Unsupported("value type"),
            ),
            (
                format!("SLX[v1:xyz:{b64}]"),
                Error::Malformed("unknown type marker"),
            ),
            (
                format!("SLX[v1:str:{b64}"),
                Error::Malformed("missing closing bracket"),
            ),
            (
                "SLX[v1:str:AAAA]".into(),
                Error::Malformed("payload too short"),
            ),
        ];
        for (text, err) in cases {
            assert_eq!(check_value(text.as_bytes()).unwrap_err(), err, "{text}");
        }
        let huge = format!("SLX[v1:str:{}]", "A".repeat(VALUE_ENVELOPE_MAX));
        assert_eq!(check_value(huge.as_bytes()).unwrap_err(), Error::TooLarge);
    }

    #[test]
    fn wrong_key_is_auth_failure() {
        let env = seal_value(&key(), b"x").unwrap();
        let other = MasterKey::from_bytes([1; 32]).value_key();
        assert_eq!(open_value(&other, env.as_bytes()).unwrap_err(), Error::Auth);
    }

    #[test]
    fn inner_type_must_match_marker() {
        let k = key();
        let payload = k.seal(&codec::encode(codec::TYPE_FILE, b"x"));
        let env = format!("{VALUE_PREFIX}{}]", codec::b64_encode(&payload));
        assert_eq!(
            open_value(&k, env.as_bytes()).unwrap_err(),
            Error::TypeMismatch
        );
    }

    fn file_key() -> SubKey {
        MasterKey::from_bytes([9; 32]).file_key()
    }

    #[test]
    fn file_round_trip() {
        let content = b"-----BEGIN KEY-----\r\n\x00\xff\n";
        let env = seal_file(&file_key(), content).unwrap();
        assert!(env.starts_with(FILE_PREFIX) && is_file_envelope(env.as_bytes()));
        assert_eq!(
            &open_file(&file_key(), env.as_bytes()).unwrap()[..],
            content
        );
        // Value and file keys are separate.
        assert_eq!(open_file(&key(), env.as_bytes()).unwrap_err(), Error::Auth);
    }

    #[test]
    fn file_limits() {
        const { assert!(FILE_ENVELOPE_MAX < 22 * 1024 * 1024) };
        assert_eq!(
            seal_file(&file_key(), &vec![0; FILE_MAX + 1]),
            Err(Error::TooLarge)
        );
        let mut env = seal_file(&file_key(), b"x").unwrap();
        env.push('\n');
        assert!(check_file(env.as_bytes()).is_err());
        assert_eq!(
            check_file(b"SLXFILE[v9:AAAA]").unwrap_err(),
            Error::Unsupported("envelope version")
        );
    }

    #[test]
    fn value_payload_in_file_envelope_is_type_mismatch() {
        let k = file_key();
        let payload = k.seal(&codec::encode(codec::TYPE_STR, b"x"));
        let env = format!("{FILE_PREFIX}{}]", codec::b64_encode(&payload));
        assert_eq!(
            open_file(&k, env.as_bytes()).unwrap_err(),
            Error::TypeMismatch
        );
    }
}
