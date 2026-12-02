//! Source-preserving format adapters (design §6).

pub mod dotenv;
pub mod policy;

use std::ops::Range;

/// A scalar found in a values-mode file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scalar {
    /// Identity within the file, used by the reveal cache: `KEY#n` for `.env`
    /// (n-th occurrence), a key path for JSON/YAML.
    pub id: String,
    /// Nearest mapping key, matched by skip lists and directives.
    pub key: String,
    /// 1-based line of the value.
    pub line: usize,
    /// Exact source bytes of the scalar, quotes included.
    pub span: Range<usize>,
    /// The string content inside quotes (equal to `span` when unquoted).
    pub content: Range<usize>,
    /// Only strings are encrypted; numbers, booleans and nulls stay readable.
    pub string: bool,
}

/// A comment, for directives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comment {
    pub line: usize,
    /// Text after `#`, trimmed.
    pub text: String,
    /// Part of the comment block at the top of the file.
    pub top: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Doc {
    pub scalars: Vec<Scalar>,
    pub comments: Vec<Comment>,
}

/// Parse error with a 1-based line number. Never contains file content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub message: &'static str,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for ParseError {}

/// Apply `(span, replacement)` edits from the end of the file toward the
/// start, so earlier offsets stay valid.
pub fn splice(src: &[u8], mut edits: Vec<(Range<usize>, Vec<u8>)>) -> Vec<u8> {
    edits.sort_by_key(|(r, _)| std::cmp::Reverse(r.start));
    let mut out = src.to_vec();
    for (range, bytes) in edits {
        out.splice(range, bytes);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splice_from_the_end() {
        let out = splice(
            b"a=1\nb=22\n",
            vec![(2..3, b"one".to_vec()), (6..8, b"x".to_vec())],
        );
        assert_eq!(out, b"a=one\nb=x\n");
    }
}
