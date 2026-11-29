//! Sealix v1 wire format (design §5).

pub mod aead;
pub mod codec;
pub mod envelope;
pub mod keyfile;

use std::fmt;

/// Errors from parsing, validating or opening envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Structurally invalid input: bad Base64url, wrong lengths, non-zero padding.
    Malformed(&'static str),
    /// Authentication failed: wrong key, wrong passphrase, or modified ciphertext.
    Auth,
    /// The visible type marker disagrees with the authenticated inner type.
    TypeMismatch,
    /// Well-formed but not supported by this version (envelope version, type, KDF).
    Unsupported(&'static str),
    /// Exceeds a size limit; rejected before decoding.
    TooLarge,
}

impl Error {
    /// Problems that can be detected without a key.
    pub fn is_structural(&self) -> bool {
        matches!(
            self,
            Error::Malformed(_) | Error::Unsupported(_) | Error::TooLarge
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(why) => write!(f, "malformed envelope: {why}"),
            Error::Auth => f.write_str("authentication failed (wrong key or modified ciphertext)"),
            Error::TypeMismatch => {
                f.write_str("integrity error: type marker does not match content")
            }
            Error::Unsupported(what) => write!(f, "unsupported {what}"),
            Error::TooLarge => f.write_str("envelope exceeds the size limit"),
        }
    }
}

impl std::error::Error for Error {}
