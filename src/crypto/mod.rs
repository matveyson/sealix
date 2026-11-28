//! Sealix v1 wire format (design §5).

pub mod aead;
pub mod codec;

use std::fmt;

/// Errors from parsing, validating or opening envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Structurally invalid input: bad Base64url, wrong lengths, non-zero padding.
    Malformed(&'static str),
    /// Authentication failed: wrong key, wrong passphrase, or modified ciphertext.
    Auth,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(why) => write!(f, "malformed envelope: {why}"),
            Error::Auth => f.write_str("authentication failed (wrong key or modified ciphertext)"),
        }
    }
}

impl std::error::Error for Error {}
