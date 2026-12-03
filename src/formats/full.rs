//! `full` mode: the whole file is one `SLXFILE[v1:...]` envelope.

use crate::crypto::{Error, envelope};

/// `None` for a plaintext file; otherwise the structural check of its envelope.
/// A file starting with `SLXFILE[` is always treated as an envelope.
pub fn envelope_state(bytes: &[u8]) -> Option<Result<(), Error>> {
    envelope::is_file_envelope(bytes).then(|| envelope::check_file(bytes).map(drop))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aead::MasterKey;

    #[test]
    fn states() {
        let key = MasterKey::generate().file_key();
        let sealed = envelope::seal_file(&key, b"-----BEGIN-----\n").unwrap();
        assert_eq!(envelope_state(sealed.as_bytes()), Some(Ok(())));
        assert_eq!(envelope_state(b"-----BEGIN-----\n"), None);
        assert_eq!(envelope_state(b""), None);
        assert!(matches!(envelope_state(b"SLXFILE[v1:AA]"), Some(Err(_))));
    }
}
