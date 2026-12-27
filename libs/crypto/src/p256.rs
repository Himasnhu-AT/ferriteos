//! Diffie-Hellman on NIST P-256 (SEC 1, SP 800-186), for TLS servers that do not take X25519.
//!
//! The scalar multiplication is constant time. Points travel uncompressed (04, x, y); one that is
//! not exactly that, or not on the curve, is refused. The curve has prime order, so a valid point
//! has no small-order trap and the shared secret of valid inputs always exists.

use crate::Error;
use crate::mont;
use crate::weierstrass::{Curve, Point};

/// Length of a secret scalar and of a shared secret.
pub const SECRET_LEN: usize = 32;
/// Length of a public key: 04, x, y.
pub const PUBLIC_LEN: usize = 65;

static CURVE: Curve<4> = Curve::new(
    [
        0xffff_ffff_ffff_ffff,
        0x0000_0000_ffff_ffff,
        0x0000_0000_0000_0000,
        0xffff_ffff_0000_0001,
    ],
    [
        0xf3b9_cac2_fc63_2551,
        0xbce6_faad_a717_9e84,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_0000_0000,
    ],
    [
        0x3bce_3c3e_27d2_604b,
        0x651d_06b0_cc53_b0f6,
        0xb3eb_bd55_7698_86bc,
        0x5ac6_35d8_aa3a_93e7,
    ],
    [
        0xf4a1_3945_d898_c296,
        0x7703_7d81_2deb_33a0,
        0xf8bc_e6e5_63a4_40f2,
        0x6b17_d1f2_e12c_4247,
    ],
    [
        0xcbb6_4068_37bf_51f5,
        0x2bce_3357_6b31_5ece,
        0x8ee7_eb4a_7c0f_9e16,
        0x4fe3_42e2_fe1a_7f9b,
    ],
);

/// A secret scalar from 48 uniformly random bytes: their value modulo n - 1, plus one (FIPS 186-5
/// A.2.1). Every input gives a valid scalar, and the bias is below 2^-128.
pub fn secret_from_random(random: &[u8; 48]) -> [u8; SECRET_LEN] {
    let mut n_minus_1 = CURVE.n.m;
    n_minus_1[0] -= 1; // n is odd
    let mut k = mont::reduce_be_bytes(random, &n_minus_1);
    let mut carry = 1;
    for limb in &mut k {
        let (v, c) = limb.overflowing_add(carry);
        *limb = v;
        carry = u64::from(c);
    }
    let mut out = [0; SECRET_LEN];
    mont::to_be_bytes(&k, &mut out);
    out
}

/// Refuses a scalar that is zero or not below the group order.
fn check_secret(secret: &[u8; SECRET_LEN]) -> Result<(), Error> {
    let k = mont::from_be_bytes::<4>(secret).ok_or(Error::BadLength)?;
    if CURVE.n.is_reduced(&k) & (mont::is_zero(&k) ^ 1) == 1 {
        Ok(())
    } else {
        Err(Error::InvalidScalar)
    }
}

fn encode(p: &Point<4>) -> Result<[u8; PUBLIC_LEN], Error> {
    let mut out = [0; PUBLIC_LEN];
    out[0] = 4;
    let (x, y) = out[1..].split_at_mut(32);
    if CURVE.to_affine(p, x, y) {
        Ok(out)
    } else {
        Err(Error::InvalidEncoding)
    }
}

/// The public key of `secret`. `Error::InvalidScalar` when the secret is not in 1..n.
pub fn public_key(secret: &[u8; SECRET_LEN]) -> Result<[u8; PUBLIC_LEN], Error> {
    check_secret(secret)?;
    encode(&CURVE.mul(secret, CURVE.generator()))
}

/// The shared secret (the x coordinate of secret * peer). `Error::InvalidEncoding` when `peer` is
/// not an uncompressed point on the curve, `Error::InvalidScalar` when the secret is not in 1..n.
pub fn ecdh(secret: &[u8; SECRET_LEN], peer: &[u8; PUBLIC_LEN]) -> Result<[u8; 32], Error> {
    check_secret(secret)?;
    if peer[0] != 4 {
        return Err(Error::InvalidEncoding);
    }
    let point = CURVE
        .point_at(&peer[1..33], &peer[33..])
        .ok_or(Error::InvalidEncoding)?;
    let mut shared = encode(&CURVE.mul(secret, &point))?;
    let mut x = [0; 32];
    x.copy_from_slice(&shared[1..33]);
    crate::ct::wipe(&mut shared);
    Ok(x)
}
