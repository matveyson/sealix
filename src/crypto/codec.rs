//! Base64url and the inner plaintext codec shared by values and files.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use super::Error;

/// String value.
pub const TYPE_STR: u8 = 0x01;
/// Whole file.
pub const TYPE_FILE: u8 = 0x10;

const HEADER: usize = 5;
const BLOCK: usize = 32;

/// Unpadded Base64url.
pub fn b64_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Unpadded Base64url; rejects padding and non-zero trailing bits, so every
/// byte string has exactly one accepted encoding.
pub fn b64_decode(text: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| Error::Malformed("invalid or non-canonical base64url"))
}

/// Size of the encoded inner plaintext for `len` original bytes.
pub const fn padded_len(len: usize) -> usize {
    // The 5-byte header alone already rounds up to one 32-byte block.
    (HEADER + len).div_ceil(BLOCK) * BLOCK
}

/// `type || u32 length || bytes || zero padding` to a multiple of 32, at least 32.
pub fn encode(ty: u8, bytes: &[u8]) -> Vec<u8> {
    let len = u32::try_from(bytes.len()).expect("inner plaintext fits in u32");
    let mut out = Vec::with_capacity(padded_len(bytes.len()));
    out.push(ty);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    out.resize(padded_len(bytes.len()), 0);
    out
}

/// Inverse of [`encode`]. Only the canonical (minimal) padding is accepted.
pub fn decode(buf: &[u8]) -> Result<(u8, &[u8]), Error> {
    if buf.len() < BLOCK || !buf.len().is_multiple_of(BLOCK) {
        return Err(Error::Malformed("inner plaintext size"));
    }
    let len = u32::from_be_bytes(buf[1..HEADER].try_into().unwrap()) as usize;
    if len > buf.len() - HEADER || padded_len(len) != buf.len() {
        return Err(Error::Malformed("inner length"));
    }
    let (data, padding) = buf[HEADER..].split_at(len);
    if padding.iter().any(|&b| b != 0) {
        return Err(Error::Malformed("non-zero padding"));
    }
    Ok((buf[0], data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_sizes() {
        assert_eq!(padded_len(0), 32);
        assert_eq!(padded_len(27), 32);
        assert_eq!(padded_len(28), 64);
        assert_eq!(padded_len(59), 64);
        assert_eq!(padded_len(60), 96);
    }

    #[test]
    fn round_trip() {
        for len in [0, 1, 27, 28, 100, 1000] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let enc = encode(TYPE_STR, &data);
            assert_eq!(enc.len(), padded_len(len));
            assert_eq!(decode(&enc).unwrap(), (TYPE_STR, &data[..]));
        }
    }

    #[test]
    fn rejects_bad_inner() {
        let mut enc = encode(TYPE_STR, b"secret");
        enc[31] = 1;
        assert_eq!(decode(&enc), Err(Error::Malformed("non-zero padding")));

        let mut enc = encode(TYPE_STR, b"secret");
        enc[4] = 40;
        assert!(decode(&enc).is_err());

        // Valid layout but more padding than needed.
        let mut enc = encode(TYPE_STR, b"secret");
        enc.resize(64, 0);
        assert!(decode(&enc).is_err());

        assert!(decode(&[0; 31]).is_err());
        assert!(decode(&[]).is_err());
    }

    #[test]
    fn base64_is_canonical() {
        assert_eq!(b64_encode(b"\xfb\xff"), "-_8");
        assert_eq!(b64_decode("-_8").unwrap(), b"\xfb\xff");
        assert!(b64_decode("-_8=").is_err(), "padding");
        assert!(b64_decode("-_9").is_err(), "trailing bits");
        assert!(b64_decode("+/8").is_err(), "standard alphabet");
        assert!(b64_decode("a").is_err(), "impossible length");
    }
}
