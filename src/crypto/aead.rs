//! Key derivation and XChaCha20-Poly1305 payloads.

use chacha20poly1305::{
    Key, KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::Error;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

const VALUE_INFO: &[u8] = b"sealix/v1/value";
const FILE_INFO: &[u8] = b"sealix/v1/file";

/// The project's 256-bit master key. Zeroized on drop (best effort).
#[derive(Clone)]
pub struct MasterKey(Zeroizing<[u8; KEY_LEN]>);

/// A purpose-separated key derived from the master key.
pub struct SubKey(Zeroizing<[u8; KEY_LEN]>);

impl MasterKey {
    pub fn generate() -> Self {
        Self(Zeroizing::new(random()))
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn value_key(&self) -> SubKey {
        self.derive(VALUE_INFO)
    }

    pub fn file_key(&self) -> SubKey {
        self.derive(FILE_INFO)
    }

    fn derive(&self, info: &[u8]) -> SubKey {
        let mut okm = Zeroizing::new([0; KEY_LEN]);
        Hkdf::<Sha256>::new(None, &self.0[..])
            .expand(info, &mut okm[..])
            .expect("32 bytes is a valid HKDF-SHA-256 output length");
        SubKey(okm)
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(..)")
    }
}

impl SubKey {
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// `nonce || ciphertext || tag` with a fresh random nonce.
    pub fn seal(&self, plaintext: &[u8]) -> Vec<u8> {
        self.seal_with_nonce(&random(), plaintext)
    }

    /// Deterministic variant for test vectors. Never reuse a nonce under one key.
    #[doc(hidden)]
    pub fn seal_with_nonce(&self, nonce: &[u8; NONCE_LEN], plaintext: &[u8]) -> Vec<u8> {
        let ct = self
            .cipher()
            .encrypt(&XNonce::from(*nonce), plaintext)
            .expect("plaintext is bounded far below the AEAD limit");
        [&nonce[..], &ct].concat()
    }

    /// Inverse of [`SubKey::seal`].
    pub fn open(&self, payload: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        if payload.len() < NONCE_LEN + TAG_LEN {
            return Err(Error::Malformed("payload too short"));
        }
        let (nonce, ct) = payload.split_at(NONCE_LEN);
        let nonce = XNonce::from(<[u8; NONCE_LEN]>::try_from(nonce).unwrap());
        self.cipher()
            .decrypt(&nonce, Payload { msg: ct, aad: b"" })
            .map(Zeroizing::new)
            .map_err(|_| Error::Auth)
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&Key::from(*self.0))
    }
}

/// Bytes from the OS CSPRNG.
pub fn random<const N: usize>() -> [u8; N] {
    let mut buf = [0; N];
    getrandom::fill(&mut buf).expect("OS random number generator");
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> MasterKey {
        MasterKey::from_bytes([7; KEY_LEN])
    }

    #[test]
    fn subkeys_are_separated() {
        let k = key();
        assert_ne!(*k.value_key().0, *k.file_key().0);
        assert_ne!(*k.value_key().0, *k.as_bytes());
        assert_eq!(*k.value_key().0, *key().value_key().0);
    }

    #[test]
    fn round_trip_and_fresh_nonces() {
        let sk = key().value_key();
        let a = sk.seal(b"hunter2");
        let b = sk.seal(b"hunter2");
        assert_ne!(a, b);
        assert_eq!(a.len(), NONCE_LEN + 7 + TAG_LEN);
        assert_eq!(&sk.open(&a).unwrap()[..], b"hunter2");
    }

    #[test]
    fn rejects_tampering_and_wrong_key() {
        let k = key();
        let mut p = k.value_key().seal(b"hunter2");
        assert_eq!(k.file_key().open(&p).unwrap_err(), Error::Auth);
        let last = p.len() - 1;
        p[last] ^= 1;
        assert_eq!(k.value_key().open(&p).unwrap_err(), Error::Auth);
        assert!(matches!(
            k.value_key().open(&p[..39]),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn deterministic_with_fixed_nonce() {
        let sk = key().value_key();
        assert_eq!(
            sk.seal_with_nonce(&[1; 24], b"x"),
            sk.seal_with_nonce(&[1; 24], b"x")
        );
    }
}
