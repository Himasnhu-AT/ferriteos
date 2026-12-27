//! Public keys and signatures in the forms certificates and handshakes carry them: which algorithm
//! goes with which key, and their strict DER encodings. The arithmetic is in the crypto crate.

use crypto::HashAlg::{self, Sha256, Sha384, Sha512};
use crypto::ecdsa::{self, EcCurve};
use crypto::{ed25519, rsa};

use crate::Error;
use crate::config::*;
use crate::der::{self, Der, TAG_BIT_STRING, TAG_INTEGER, TAG_NULL, TAG_OID, TAG_SEQUENCE, Tlv};
use crate::schedule::Secret;

/// Longest SubjectPublicKeyInfo of a [`Key`] that can verify: RSA with 4096 bits and a four-byte
/// exponent.
pub const MAX_SPKI_LEN: usize = 552;

const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
/// sha256WithRSAEncryption, sha384With..., sha512With... end in 11, 12, 13.
const OID_PKCS1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
/// ecdsa-with-SHA256, SHA384 and SHA512 end in 2, 3, 4.
const OID_ECDSA_SHA2: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03];

fn bad(rule: &'static str) -> Error {
    Error::BadCertificate(rule)
}

/// A public key out of a SubjectPublicKeyInfo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key<'a> {
    Ed25519(&'a [u8; 32]),
    /// An uncompressed point, checked to be on the curve.
    Ec(EcCurve, &'a [u8]),
    Rsa(rsa::PublicKey<'a>),
    /// A key that cannot verify anything here, and why.
    Unsupported(&'static str),
}

/// The algorithm of a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigAlg {
    Ed25519,
    Ecdsa(HashAlg),
    RsaPkcs1(HashAlg),
    /// Only in handshakes: certificates signed this way are not supported.
    RsaPss(HashAlg),
    /// One that is not implemented, and why.
    Unsupported(&'static str),
}

impl SigAlg {
    /// Reads the AlgorithmIdentifier of a certificate signature.
    pub fn parse(seq: Tlv) -> Result<SigAlg, Error> {
        let mut d = Der::new(seq.value);
        let oid = d.expect(TAG_OID, "signature algorithm OID")?.value;
        let (alg, null) = match oid.split_last() {
            _ if oid == OID_ED25519 => (SigAlg::Ed25519, false),
            Some((2, OID_ECDSA_SHA2)) => (SigAlg::Ecdsa(Sha256), false),
            Some((3, OID_ECDSA_SHA2)) => (SigAlg::Ecdsa(Sha384), false),
            Some((4, OID_ECDSA_SHA2)) => (SigAlg::Ecdsa(Sha512), false),
            Some((11, OID_PKCS1)) => (SigAlg::RsaPkcs1(Sha256), true),
            Some((12, OID_PKCS1)) => (SigAlg::RsaPkcs1(Sha384), true),
            Some((13, OID_PKCS1)) => (SigAlg::RsaPkcs1(Sha512), true),
            Some((5, OID_PKCS1)) => return Ok(SigAlg::Unsupported("SHA-1 signature")),
            Some((10, OID_PKCS1)) => {
                return Ok(SigAlg::Unsupported("RSA-PSS signature on a certificate"));
            }
            _ => return Ok(SigAlg::Unsupported("unknown signature algorithm")),
        };
        // RFC 4055, 5758 and 8410: NULL for RSA, nothing for the others.
        if null
            && !d
                .expect(TAG_NULL, "RSA parameters must be NULL")?
                .value
                .is_empty()
        {
            return Err(bad("NULL with contents"));
        }
        d.finish("signature algorithm parameters")?;
        Ok(alg)
    }
}

/// The value of a positive INTEGER, without the zero byte in front that DER may need.
fn positive<'a>(d: &mut Der<'a>) -> Result<&'a [u8], Error> {
    match der::integer_bytes(d.expect(TAG_INTEGER, "expected INTEGER")?)? {
        [0, v @ ..] if !v.is_empty() => Ok(v),
        [0] => Err(bad("INTEGER is zero")),
        v if v[0] < 0x80 => Ok(v),
        _ => Err(bad("negative INTEGER")),
    }
}

impl<'a> Key<'a> {
    /// Reads a SubjectPublicKeyInfo. A malformed one is an error; a key of a kind or size that is not
    /// implemented is [`Key::Unsupported`], and an error only where it would have to verify something.
    pub fn parse(spki: Tlv<'a>) -> Result<Key<'a>, Error> {
        let mut s = Der::new(spki.value);
        let mut alg = Der::new(s.expect(TAG_SEQUENCE, "SPKI algorithm")?.value);
        let bits = der::bit_string_whole_bytes(s.expect(TAG_BIT_STRING, "SPKI key")?)?;
        s.finish("data in SPKI")?;
        let oid = alg.expect(TAG_OID, "SPKI algorithm OID")?.value;
        if oid == OID_ED25519 {
            alg.finish("Ed25519 parameters must be absent")?;
            let key = bits.try_into();
            return key
                .map(Key::Ed25519)
                .map_err(|_| bad("Ed25519 public key is not 32 bytes"));
        }
        if oid == OID_EC {
            let curve = alg.expect(TAG_OID, "EC parameters are not a named curve")?;
            alg.finish("data after the curve name")?;
            let curve = match curve.value {
                OID_P256 => EcCurve::P256,
                OID_P384 => EcCurve::P384,
                _ => {
                    return Ok(Key::Unsupported(
                        "EC key on a curve other than P-256 and P-384",
                    ));
                }
            };
            if !ecdsa::is_public_key(curve, bits) {
                return Err(bad("EC key is not an uncompressed point on its curve"));
            }
            return Ok(Key::Ec(curve, bits));
        }
        if oid != OID_RSA {
            return Ok(Key::Unsupported("unknown kind of public key"));
        }
        if !alg
            .expect(TAG_NULL, "RSA parameters must be NULL")?
            .value
            .is_empty()
        {
            return Err(bad("NULL with contents"));
        }
        alg.finish("data after the RSA parameters")?;
        let mut d = Der::new(bits);
        let mut seq = Der::new(d.expect(TAG_SEQUENCE, "RSAPublicKey")?.value);
        d.finish("data after RSAPublicKey")?;
        let (n, e) = (positive(&mut seq)?, positive(&mut seq)?);
        seq.finish("data in RSAPublicKey")?;
        match rsa::PublicKey::new(n, e) {
            Ok(k) => Ok(Key::Rsa(k)),
            Err(crypto::Error::BadLength) => Ok(Key::Unsupported(
                "RSA key that is not 2048, 3072 or 4096 bits long, or with an exponent over 32 bits",
            )),
            Err(_) => Err(bad("RSA modulus or exponent out of range")),
        }
    }

    /// Verifies a certificate signature.
    pub fn verify(&self, alg: SigAlg, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let ok = match (*self, alg) {
            (Key::Unsupported(why), _) | (_, SigAlg::Unsupported(why)) => {
                return Err(Error::UnsupportedCertificateAlgorithm(why));
            }
            (Key::Ed25519(k), SigAlg::Ed25519) => {
                let sig = sig.try_into();
                sig.is_ok_and(|sig| ed25519::verify(k, msg, sig).is_ok())
            }
            (Key::Ec(curve, point), SigAlg::Ecdsa(hash)) => {
                let (mut r, mut s) = ([0; 48], [0; 48]);
                let n = curve.scalar_len();
                ecdsa_halves(sig, &mut r[..n], &mut s[..n]).is_ok()
                    && ecdsa::verify(curve, hash, point, msg, &r[..n], &s[..n]).is_ok()
            }
            (Key::Rsa(k), SigAlg::RsaPkcs1(hash)) => k.verify_pkcs1(hash, msg, sig).is_ok(),
            (Key::Rsa(k), SigAlg::RsaPss(hash)) => k.verify_pss(hash, msg, sig).is_ok(),
            // the signature is of another kind than the key
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(Error::BadCertificateSignature)
        }
    }

    /// Verifies a CertificateVerify signature. The scheme has to be one we offered for handshakes and
    /// the one that belongs to this key: in TLS 1.3 an ECDSA scheme names its curve.
    pub fn verify_handshake(&self, scheme: u16, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let alg = match (*self, scheme) {
            (Key::Unsupported(why), _) => return Err(Error::UnsupportedCertificateAlgorithm(why)),
            (Key::Ed25519(_), SIG_ED25519) => SigAlg::Ed25519,
            (Key::Ec(EcCurve::P256, _), SIG_ECDSA_SECP256R1_SHA256) => SigAlg::Ecdsa(Sha256),
            (Key::Ec(EcCurve::P384, _), SIG_ECDSA_SECP384R1_SHA384) => SigAlg::Ecdsa(Sha384),
            (Key::Rsa(_), SIG_RSA_PSS_RSAE_SHA256) => SigAlg::RsaPss(Sha256),
            (Key::Rsa(_), SIG_RSA_PSS_RSAE_SHA384) => SigAlg::RsaPss(Sha384),
            (Key::Rsa(_), SIG_RSA_PSS_RSAE_SHA512) => SigAlg::RsaPss(Sha512),
            _ => return Err(Error::UnsupportedSignatureScheme),
        };
        self.verify(alg, msg, sig)
            .map_err(|_| Error::BadCertificateVerify)
    }
}

/// Splits an Ecdsa-Sig-Value (SEQUENCE of two positive INTEGERs) into r and s of a fixed length.
fn ecdsa_halves(sig: &[u8], r: &mut [u8], s: &mut [u8]) -> Result<(), Error> {
    let mut d = Der::new(sig);
    let mut seq = Der::new(d.expect(TAG_SEQUENCE, "ECDSA signature")?.value);
    d.finish("data after the ECDSA signature")?;
    for out in [r, s] {
        let v = positive(&mut seq)?;
        let at = out.len().checked_sub(v.len());
        out[at.ok_or(bad("ECDSA signature too long"))?..].copy_from_slice(v);
    }
    seq.finish("data in the ECDSA signature")
}

/// Room for what a CertificateVerify signs.
pub const MAX_SIGNED_LEN: usize = 64 + 34 + crate::MAX_HASH;

/// What the server's CertificateVerify signs (RFC 8446 section 4.4.3): 64 spaces, a label, a zero byte
/// and the hash of the transcript up to its Certificate.
pub fn server_signed_content<'b>(
    transcript: &Secret,
    out: &'b mut [u8; MAX_SIGNED_LEN],
) -> &'b [u8] {
    let hash = transcript.as_slice();
    out[..64].fill(0x20);
    out[64..98].copy_from_slice(b"TLS 1.3, server CertificateVerify\0");
    out[98..98 + hash.len()].copy_from_slice(hash);
    &out[..98 + hash.len()]
}

/// A leaf key kept for the CertificateVerify, after the message it came in is gone.
#[derive(Clone, Copy)]
pub struct StoredKey {
    spki: [u8; MAX_SPKI_LEN],
    len: usize,
}

impl StoredKey {
    /// Keeps `spki`, the whole element. A key we cannot verify with is refused.
    pub fn new(spki: &[u8]) -> Result<StoredKey, Error> {
        let mut out = StoredKey {
            spki: [0; MAX_SPKI_LEN],
            len: spki.len(),
        };
        if let Key::Unsupported(why) = parse_spki(spki)? {
            return Err(Error::UnsupportedCertificateAlgorithm(why));
        }
        out.spki
            .get_mut(..spki.len())
            .ok_or(bad("SPKI too long"))?
            .copy_from_slice(spki);
        Ok(out)
    }

    pub fn key(&self) -> Result<Key<'_>, Error> {
        parse_spki(&self.spki[..self.len])
    }
}

fn parse_spki(spki: &[u8]) -> Result<Key<'_>, Error> {
    let mut d = Der::new(spki);
    let key = Key::parse(d.expect(TAG_SEQUENCE, "subjectPublicKeyInfo")?)?;
    d.finish("data after subjectPublicKeyInfo")?;
    Ok(key)
}
