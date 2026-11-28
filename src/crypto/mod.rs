//! Sealix v1 wire format (design §5).

pub mod codec;

use std::fmt;

/// Errors from parsing, validating or opening envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Structurally invalid input: bad Base64url, wrong lengths, non-zero padding.
    Malformed(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(why) => write!(f, "malformed envelope: {why}"),
        }
    }
}

impl std::error::Error for Error {}
