//! `SLXKEY[v1:...]`: the master key wrapped under an Argon2id passphrase key.

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use super::{
    Error,
    aead::{KEY_LEN, MasterKey, NONCE_LEN, SubKey, TAG_LEN, random},
    codec,
};

pub const KEY_PREFIX: &str = "SLXKEY[v1:";
const KDF_ARGON2ID: u8 = 0x01;
const SALT_LEN: usize = 16;
const HEADER_LEN: usize = 1 + 4 + 4 + 1 + SALT_LEN;
const PAYLOAD_LEN: usize = HEADER_LEN + NONCE_LEN + KEY_LEN + TAG_LEN;

pub const MEM_KIB_MIN: u32 = 19 * 1024;
pub const MEM_KIB_MAX: u32 = 1024 * 1024;
pub const PASSES: std::ops::RangeInclusive<u32> = 2..=10;
pub const LANES: std::ops::RangeInclusive<u8> = 1..=8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub mem_kib: u32,
    pub passes: u32,
    pub lanes: u8,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            mem_kib: 64 * 1024,
            passes: 3,
            lanes: 1,
        }
    }
}

impl KdfParams {
    /// Cheapest accepted parameters; for tests.
    pub const MIN: Self = Self {
        mem_kib: MEM_KIB_MIN,
        passes: 2,
        lanes: 1,
    };

    /// Bounds are checked before running Argon2, so a hostile repository
    /// cannot demand unbounded memory or time.
    pub fn validate(&self) -> Result<(), Error> {
        if !(MEM_KIB_MIN..=MEM_KIB_MAX).contains(&self.mem_kib)
            || !PASSES.contains(&self.passes)
            || !LANES.contains(&self.lanes)
        {
            return Err(Error::Unsupported("KDF parameters"));
        }
        Ok(())
    }

    fn derive(&self, passphrase: &[u8], salt: &[u8]) -> Result<SubKey, Error> {
        self.validate()?;
        let params = Params::new(self.mem_kib, self.passes, self.lanes.into(), Some(KEY_LEN))
            .map_err(|_| Error::Unsupported("KDF parameters"))?;
        let mut out = Zeroizing::new([0; KEY_LEN]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase, salt, &mut out[..])
            .map_err(|_| Error::Unsupported("KDF input"))?;
        Ok(SubKey::from_bytes(*out))
    }
}

/// A structurally valid key envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEnvelope {
    pub params: KdfParams,
    salt: [u8; SALT_LEN],
    sealed: Vec<u8>,
}

impl KeyEnvelope {
    pub fn parse(text: &str) -> Result<Self, Error> {
        let b64 = text
            .strip_prefix("SLXKEY[")
            .ok_or(Error::Malformed("missing SLXKEY[ prefix"))?
            .strip_suffix(']')
            .ok_or(Error::Malformed("missing closing bracket"))?;
        let (version, b64) = b64
            .split_once(':')
            .ok_or(Error::Malformed("missing version"))?;
        if version != "v1" {
            return Err(Error::Unsupported("key envelope version"));
        }
        if b64.len() > (PAYLOAD_LEN * 4).div_ceil(3) {
            return Err(Error::Malformed("key envelope length"));
        }
        let p = codec::b64_decode(b64)?;
        if p.len() != PAYLOAD_LEN {
            return Err(Error::Malformed("key envelope length"));
        }
        if p[0] != KDF_ARGON2ID {
            return Err(Error::Unsupported("KDF"));
        }
        let params = KdfParams {
            mem_kib: u32::from_be_bytes(p[1..5].try_into().unwrap()),
            passes: u32::from_be_bytes(p[5..9].try_into().unwrap()),
            lanes: p[9],
        };
        params.validate()?;
        Ok(Self {
            params,
            salt: p[10..HEADER_LEN].try_into().unwrap(),
            sealed: p[HEADER_LEN..].to_vec(),
        })
    }

    /// Runs Argon2id; a wrong passphrase is [`Error::Auth`].
    pub fn unwrap_key(&self, passphrase: &[u8]) -> Result<MasterKey, Error> {
        let key = self
            .params
            .derive(passphrase, &self.salt)?
            .open(&self.sealed)?;
        Ok(MasterKey::from_bytes(key[..].try_into().unwrap()))
    }
}

/// Wrap `master` under `passphrase` with a fresh salt and nonce.
pub fn wrap(master: &MasterKey, passphrase: &[u8], params: KdfParams) -> Result<String, Error> {
    wrap_with(master, passphrase, params, &random(), &random())
}

/// Deterministic variant for test vectors.
#[doc(hidden)]
pub fn wrap_with(
    master: &MasterKey,
    passphrase: &[u8],
    params: KdfParams,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<String, Error> {
    let sealed = params
        .derive(passphrase, salt)?
        .seal_with_nonce(nonce, master.as_bytes());
    let mut p = Vec::with_capacity(PAYLOAD_LEN);
    p.push(KDF_ARGON2ID);
    p.extend_from_slice(&params.mem_kib.to_be_bytes());
    p.extend_from_slice(&params.passes.to_be_bytes());
    p.push(params.lanes);
    p.extend_from_slice(salt);
    p.extend_from_slice(&sealed);
    Ok(format!("{KEY_PREFIX}{}]", codec::b64_encode(&p)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_and_unwrap() {
        let master = MasterKey::generate();
        let text = wrap(&master, b"correct horse", KdfParams::MIN).unwrap();
        let env = KeyEnvelope::parse(&text).unwrap();
        assert_eq!(env.params, KdfParams::MIN);
        let back = env.unwrap_key(b"correct horse").unwrap();
        assert_eq!(back.as_bytes(), master.as_bytes());
        assert_eq!(env.unwrap_key(b"wrong").unwrap_err(), Error::Auth);
    }

    #[test]
    fn parameter_bounds() {
        let ok = KdfParams::MIN;
        for bad in [
            KdfParams {
                mem_kib: MEM_KIB_MIN - 1,
                ..ok
            },
            KdfParams {
                mem_kib: MEM_KIB_MAX + 1,
                ..ok
            },
            KdfParams { passes: 1, ..ok },
            KdfParams { passes: 11, ..ok },
            KdfParams { lanes: 0, ..ok },
            KdfParams { lanes: 9, ..ok },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
            assert!(wrap(&MasterKey::generate(), b"p", bad).is_err());
        }
        assert!(KdfParams::default().validate().is_ok());
        assert!(
            KdfParams {
                mem_kib: MEM_KIB_MAX,
                passes: 10,
                lanes: 8
            }
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn hostile_parameters_rejected_before_argon2() {
        // 4 GiB of memory requested by a tampered envelope.
        let mut p = vec![KDF_ARGON2ID];
        p.extend_from_slice(&(4 * 1024 * 1024u32).to_be_bytes());
        p.extend_from_slice(&3u32.to_be_bytes());
        p.push(1);
        p.resize(PAYLOAD_LEN, 0);
        let text = format!("{KEY_PREFIX}{}]", codec::b64_encode(&p));
        assert_eq!(
            KeyEnvelope::parse(&text).unwrap_err(),
            Error::Unsupported("KDF parameters")
        );
        p[0] = 0x02;
        let text = format!("{KEY_PREFIX}{}]", codec::b64_encode(&p));
        assert_eq!(
            KeyEnvelope::parse(&text).unwrap_err(),
            Error::Unsupported("KDF")
        );
    }

    #[test]
    fn structural_errors() {
        assert!(KeyEnvelope::parse("SLXKEY[v1:AAAA]").is_err());
        assert!(KeyEnvelope::parse("SLXKEY[v2:AAAA]").is_err());
        assert!(KeyEnvelope::parse("SLX[v1:str:AAAA]").is_err());
    }
}
