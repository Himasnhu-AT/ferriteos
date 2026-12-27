//! ECDSA signature verification on P-256 and P-384 (FIPS 186-5 section 6.4). Verification only, and
//! not constant time: its inputs are public.

use crate::weierstrass::{Curve, P256, P384};
use crate::{Error, HashAlg, mont};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcCurve {
    P256,
    P384,
}

impl EcCurve {
    /// Length of a coordinate, and of each half of a signature.
    pub const fn scalar_len(self) -> usize {
        match self {
            EcCurve::P256 => 32,
            EcCurve::P384 => 48,
        }
    }

    /// Length of an uncompressed public key: 04, x, y.
    pub const fn public_len(self) -> usize {
        1 + 2 * self.scalar_len()
    }
}

/// Verifies the signature (r, s) over `msg`. `public` is an uncompressed point; `r` and `s` are
/// big-endian and exactly [`EcCurve::scalar_len`] bytes long. A digest longer than the group order is
/// cut to its leftmost bits, as the standard says.
///
/// `Error::InvalidEncoding` for a public key that is not a point on the curve, `Error::BadLength` for
/// an r or s of another length, `Error::BadSignature` for everything else.
pub fn verify(
    curve: EcCurve,
    hash: HashAlg,
    public: &[u8],
    msg: &[u8],
    r: &[u8],
    s: &[u8],
) -> Result<(), Error> {
    let digest = hash.digest(&[msg]);
    match curve {
        EcCurve::P256 => verify_on(&P256, public, digest.as_ref(), r, s),
        EcCurve::P384 => verify_on(&P384, public, digest.as_ref(), r, s),
    }
}

/// True when `public` is an uncompressed point on the curve.
pub fn is_public_key(curve: EcCurve, public: &[u8]) -> bool {
    match curve {
        EcCurve::P256 => P256.decode(public).is_some(),
        EcCurve::P384 => P384.decode(public).is_some(),
    }
}

fn verify_on<const N: usize>(
    c: &Curve<N>,
    public: &[u8],
    digest: &[u8],
    r: &[u8],
    s: &[u8],
) -> Result<(), Error> {
    let q = c.decode(public).ok_or(Error::InvalidEncoding)?;
    let r = mont::from_be_bytes::<N>(r).ok_or(Error::BadLength)?;
    let s = mont::from_be_bytes::<N>(s).ok_or(Error::BadLength)?;
    for v in [&r, &s] {
        if mont::is_zero(v) == 1 || c.n.is_reduced(v) == 0 {
            return Err(Error::BadSignature);
        }
    }
    let e = mont::reduce_be_bytes(&digest[..digest.len().min(8 * N)], &c.n.m);
    // 1/s in Montgomery form: multiplying it with a plain number gives a plain number.
    let w = c.n.invert(&c.n.enter(&s));
    let mut u1 = [0; 48];
    let mut u2 = [0; 48];
    let (u1, u2) = (&mut u1[..8 * N], &mut u2[..8 * N]);
    mont::to_be_bytes(&c.n.mul(&e, &w), u1);
    mont::to_be_bytes(&c.n.mul(&r, &w), u2);
    let point = c.mul_two_public(u1, c.generator(), u2, &q);
    let (mut x, mut y) = ([0; 48], [0; 48]);
    if !c.to_affine(&point, &mut x[..8 * N], &mut y[..8 * N]) {
        return Err(Error::BadSignature);
    }
    if mont::reduce_be_bytes(&x[..8 * N], &c.n.m) == r {
        Ok(())
    } else {
        Err(Error::BadSignature)
    }
}
