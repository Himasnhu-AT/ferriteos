//! RSA signature verification (RFC 8017): PKCS#1 v1.5 for certificates, PSS for TLS 1.3 handshakes.
//! Verification only, and not constant time: its inputs are public.

use crate::mont::{self, Modulus};
use crate::{Error, HashAlg};

/// Largest modulus in bytes (4096 bits).
pub const MAX_MODULUS_LEN: usize = 512;

/// A public key: a modulus of 2048, 3072 or 4096 bits and an odd exponent from 3 up to 32 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey<'a> {
    n: &'a [u8],
    e: u32,
}

impl<'a> PublicKey<'a> {
    /// Takes both numbers in big-endian form without leading zeros. `Error::BadLength` for another
    /// size of modulus or exponent, `Error::InvalidEncoding` for a leading zero (or a modulus whose
    /// top bit is clear) and for an even number or the exponent 1.
    pub fn new(n: &'a [u8], e: &[u8]) -> Result<PublicKey<'a>, Error> {
        if !matches!(n.len(), 256 | 384 | 512) || !matches!(e.len(), 1..=4) {
            return Err(Error::BadLength);
        }
        let value = e.iter().fold(0, |v, &b| v << 8 | u32::from(b));
        if n[0] < 0x80 || n[n.len() - 1] & 1 == 0 || e[0] == 0 || value < 3 || value & 1 == 0 {
            return Err(Error::InvalidEncoding);
        }
        Ok(PublicKey { n, e: value })
    }

    /// Length of the modulus and of every signature, in bytes.
    pub fn modulus_len(&self) -> usize {
        self.n.len()
    }

    /// sig^e mod n into `out` (as long as the modulus). A signature of another length or not below n
    /// is refused.
    fn open(&self, sig: &[u8], out: &mut [u8]) -> Result<(), Error> {
        fn run<const N: usize>(n: &[u8], e: u32, sig: &[u8], out: &mut [u8]) -> Result<(), Error> {
            let n = Modulus::<N>::new(mont::from_be_bytes(n).ok_or(Error::BadLength)?);
            let sig = mont::from_be_bytes(sig).ok_or(Error::BadSignature)?;
            if n.is_reduced(&sig) == 0 {
                return Err(Error::BadSignature);
            }
            let sig = n.enter(&sig);
            let mut r = sig;
            for i in (0..e.ilog2()).rev() {
                r = n.mul(&r, &r);
                if e >> i & 1 == 1 {
                    r = n.mul(&r, &sig);
                }
            }
            mont::to_be_bytes(&n.leave(&r), out);
            Ok(())
        }
        match self.n.len() {
            256 => run::<32>(self.n, self.e, sig, out),
            384 => run::<48>(self.n, self.e, sig, out),
            _ => run::<64>(self.n, self.e, sig, out),
        }
    }

    /// RSASSA-PKCS1-v1_5 (RFC 8017 section 8.2.2). The whole encoded message is rebuilt and compared,
    /// so there is no padding to parse and nothing to hide in it.
    pub fn verify_pkcs1(&self, hash: HashAlg, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let k = self.n.len();
        let (mut got, mut want) = ([0; MAX_MODULUS_LEN], [0xff; MAX_MODULUS_LEN]);
        self.open(sig, &mut got[..k])?;
        let digest = hash.digest(&[msg]);
        // DigestInfo: SEQUENCE { SEQUENCE { OID, NULL }, OCTET STRING }
        let (id, len) = match hash {
            HashAlg::Sha256 => (1, 32),
            HashAlg::Sha384 => (2, 48),
            HashAlg::Sha512 => (3, 64),
        };
        let mut prefix =
            *b"\x30\x00\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x00\x05\x00\x04\x00";
        prefix[1] = 17 + len;
        prefix[14] = id;
        prefix[18] = len;
        let hash_at = k - digest.as_ref().len();
        let prefix_at = hash_at - prefix.len();
        want[0] = 0;
        want[1] = 1;
        want[prefix_at - 1] = 0;
        want[prefix_at..hash_at].copy_from_slice(&prefix);
        want[hash_at..k].copy_from_slice(digest.as_ref());
        if got[..k] == want[..k] {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }

    /// RSASSA-PSS (RFC 8017 section 8.1.2) as TLS 1.3 uses it: MGF1 with the same hash, and a salt
    /// exactly as long as the digest.
    pub fn verify_pss(&self, hash: HashAlg, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let k = self.n.len();
        let h_len = hash.output_len();
        let mut em = [0; MAX_MODULUS_LEN];
        self.open(sig, &mut em[..k])?;
        let (db, rest) = em[..k].split_at_mut(k - h_len - 1);
        let (h, trailer) = rest.split_at(h_len);
        // The encoded message has one bit less than the modulus, so the top bit is always clear.
        if trailer != [0xbc] || db[0] & 0x80 != 0 {
            return Err(Error::BadSignature);
        }
        for (i, chunk) in (0u32..).zip(db.chunks_mut(h_len)) {
            let mask = hash.digest(&[h, &i.to_be_bytes()]);
            for (d, m) in chunk.iter_mut().zip(mask.as_ref()) {
                *d ^= m;
            }
        }
        db[0] &= 0x7f;
        let (padding, salt) = db.split_at(db.len() - h_len);
        let Some((1, zeros)) = padding.split_last() else {
            return Err(Error::BadSignature);
        };
        let digest = hash.digest(&[msg]);
        let again = hash.digest(&[&[0; 8], digest.as_ref(), salt]);
        if zeros.iter().all(|&b| b == 0) && again.as_ref() == h {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }
}
