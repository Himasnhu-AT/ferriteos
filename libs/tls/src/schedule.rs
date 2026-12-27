//! TLS 1.3 key schedule (RFC 8446 section 7) over the crypto crate, for SHA-256 and SHA-384 suites.

use crypto::hkdf;
use crypto::hmac::Hmac;
use crypto::sha2::{Sha256, Sha384};

use crate::handshake::HS_MESSAGE_HASH;
use crate::{CipherSuite, Error, IV_LEN, MAX_HASH};

/// A hash-sized secret or digest (up to 48 bytes).
#[derive(Clone, Copy)]
pub struct Secret {
    bytes: [u8; MAX_HASH],
    len: usize,
}

impl Secret {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Wraps up to 48 bytes (the longest hash output); panics on a longer slice, which is a
    /// programming error, not an input error.
    pub fn from_slice(s: &[u8]) -> Secret {
        let mut bytes = [0u8; MAX_HASH];
        bytes[..s.len()].copy_from_slice(s);
        Secret {
            bytes,
            len: s.len(),
        }
    }

    /// Overwrites the bytes with zeros (best effort, see the crypto crate's caveat).
    pub fn wipe(&mut self) {
        crypto::ct::wipe(&mut self.bytes);
    }
}

impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Secret({} bytes)", self.len)
    }
}

/// Running transcript hash. Until the cipher suite is known both hashes run.
#[derive(Clone)]
pub struct Transcript {
    sha256: Sha256,
    sha384: Sha384,
    suite: Option<CipherSuite>,
}

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}

impl Transcript {
    pub fn new() -> Self {
        Transcript {
            sha256: Sha256::new(),
            sha384: Sha384::new(),
            suite: None,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self.suite {
            None => {
                self.sha256.update(data);
                self.sha384.update(data);
            }
            Some(CipherSuite::Aes256GcmSha384) => self.sha384.update(data),
            Some(_) => self.sha256.update(data),
        }
    }

    /// Fixes the hash once the ServerHello chose the suite.
    pub fn select(&mut self, suite: CipherSuite) {
        self.suite = Some(suite);
    }

    /// Replaces everything absorbed so far, which must be exactly the first ClientHello, by the
    /// message_hash message that stands for it after a HelloRetryRequest (RFC 8446 section 4.4.1).
    pub fn replace_with_message_hash(&mut self) -> Result<(), Error> {
        let suite = self.suite.ok_or(Error::WrongState)?;
        let hello = self.hash()?;
        *self = Transcript::new();
        self.select(suite);
        self.update(&[HS_MESSAGE_HASH, 0, 0, suite.hash_len() as u8]);
        self.update(hello.as_slice());
        Ok(())
    }

    /// Hash of everything absorbed so far (the state is not consumed).
    pub fn hash(&self) -> Result<Secret, Error> {
        match self.suite {
            Some(CipherSuite::Aes256GcmSha384) => {
                Ok(Secret::from_slice(&self.sha384.clone().finalize()))
            }
            Some(_) => Ok(Secret::from_slice(&self.sha256.clone().finalize())),
            None => Err(Error::WrongState),
        }
    }
}

fn hash_empty(suite: CipherSuite) -> Secret {
    match suite {
        CipherSuite::Aes256GcmSha384 => Secret::from_slice(&Sha384::digest(&[])),
        _ => Secret::from_slice(&Sha256::digest(&[])),
    }
}

fn extract(suite: CipherSuite, salt: &[u8], ikm: &[u8]) -> Secret {
    match suite {
        CipherSuite::Aes256GcmSha384 => Secret::from_slice(&hkdf::extract::<Sha384>(salt, ikm)),
        _ => Secret::from_slice(&hkdf::extract::<Sha256>(salt, ikm)),
    }
}

/// HKDF-Expand-Label into `out`.
pub fn expand_label(
    suite: CipherSuite,
    secret: &Secret,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let r = match suite {
        CipherSuite::Aes256GcmSha384 => {
            hkdf::expand_label::<Sha384>(secret.as_slice(), label, context, out)
        }
        _ => hkdf::expand_label::<Sha256>(secret.as_slice(), label, context, out),
    };
    r.map_err(|_| Error::Crypto)
}

/// Derive-Secret(secret, label, transcript hash).
pub fn derive_secret(
    suite: CipherSuite,
    secret: &Secret,
    label: &[u8],
    transcript_hash: &Secret,
) -> Result<Secret, Error> {
    let mut out = [0u8; MAX_HASH];
    let n = suite.hash_len();
    expand_label(
        suite,
        secret,
        label,
        transcript_hash.as_slice(),
        &mut out[..n],
    )?;
    Ok(Secret { bytes: out, len: n })
}

/// The early secret with no PSK: HKDF-Extract(0, 0^Hash.length).
pub fn early_secret(suite: CipherSuite) -> Secret {
    extract(suite, &[], &[0u8; MAX_HASH][..suite.hash_len()])
}

/// Handshake secret from the ECDHE shared secret (no PSK).
pub fn handshake_secret(suite: CipherSuite, ecdhe: &[u8; 32]) -> Result<Secret, Error> {
    let early = early_secret(suite);
    let derived = derive_secret(suite, &early, b"derived", &hash_empty(suite))?;
    Ok(extract(suite, derived.as_slice(), ecdhe))
}

/// Master secret from the handshake secret.
pub fn master_secret(suite: CipherSuite, handshake: &Secret) -> Result<Secret, Error> {
    let derived = derive_secret(suite, handshake, b"derived", &hash_empty(suite))?;
    Ok(extract(
        suite,
        derived.as_slice(),
        &[0u8; MAX_HASH][..suite.hash_len()],
    ))
}

/// The handshake secret and the traffic secrets for the handshake, client's then server's.
/// `transcript` covers ClientHello to ServerHello.
pub fn handshake_traffic(
    suite: CipherSuite,
    ecdhe: &[u8; 32],
    transcript: &Secret,
) -> Result<(Secret, Secret, Secret), Error> {
    let hs = handshake_secret(suite, ecdhe)?;
    let client = derive_secret(suite, &hs, b"c hs traffic", transcript)?;
    let server = derive_secret(suite, &hs, b"s hs traffic", transcript)?;
    Ok((hs, client, server))
}

/// The traffic secrets for application data, client's then server's. `transcript` covers ClientHello
/// to the server's Finished.
pub fn application_traffic(
    suite: CipherSuite,
    handshake: &Secret,
    transcript: &Secret,
) -> Result<(Secret, Secret), Error> {
    let master = master_secret(suite, handshake)?;
    let client = derive_secret(suite, &master, b"c ap traffic", transcript)?;
    let server = derive_secret(suite, &master, b"s ap traffic", transcript)?;
    Ok((client, server))
}

/// AEAD key (up to 32 bytes, `key_len` valid) and IV derived from a traffic secret.
pub struct TrafficKeys {
    pub key: [u8; 32],
    pub key_len: usize,
    pub iv: [u8; IV_LEN],
}

pub fn traffic_keys(suite: CipherSuite, secret: &Secret) -> Result<TrafficKeys, Error> {
    let mut key = [0u8; 32];
    let key_len = suite.key_len();
    expand_label(suite, secret, b"key", &[], &mut key[..key_len])?;
    let mut iv = [0u8; IV_LEN];
    expand_label(suite, secret, b"iv", &[], &mut iv)?;
    Ok(TrafficKeys { key, key_len, iv })
}

/// Finished verify_data: HMAC(finished_key, transcript hash) with
/// finished_key = HKDF-Expand-Label(base_key, "finished", "", Hash.length).
pub fn finished_verify_data(
    suite: CipherSuite,
    base_secret: &Secret,
    transcript_hash: &Secret,
) -> Result<Secret, Error> {
    let n = suite.hash_len();
    let mut fk = [0u8; MAX_HASH];
    expand_label(suite, base_secret, b"finished", &[], &mut fk[..n])?;
    let out = match suite {
        CipherSuite::Aes256GcmSha384 => {
            Secret::from_slice(&Hmac::<Sha384>::mac(&fk[..n], transcript_hash.as_slice()))
        }
        _ => Secret::from_slice(&Hmac::<Sha256>::mac(&fk[..n], transcript_hash.as_slice())),
    };
    crypto::ct::wipe(&mut fk);
    Ok(out)
}

/// The next traffic secret after a KeyUpdate: HKDF-Expand-Label(secret, "traffic upd", "", Hash.length).
pub fn next_traffic_secret(suite: CipherSuite, secret: &Secret) -> Result<Secret, Error> {
    let n = suite.hash_len();
    let mut out = [0u8; MAX_HASH];
    expand_label(suite, secret, b"traffic upd", &[], &mut out[..n])?;
    Ok(Secret { bytes: out, len: n })
}
