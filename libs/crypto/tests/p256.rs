//! P-256 ECDH: RFC 5903 vector, tables from OpenSSL and a Python model, refused inputs.
mod common;
use common::nist::{P256_BASE, P256_ECDH, P256_WIDE};
use common::*;
use crypto::Error;
use crypto::p256::{ecdh, public_key, secret_from_random};

const N: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const P: &str = "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff";

/// The keys of RFC 5903 section 8.1. The shared secret was recomputed with the Python model.
#[test]
fn rfc5903_8_1() {
    let i = arr("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433");
    let r = arr("c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53");
    let gi = arr(
        "04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180\
         5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3",
    );
    let gr = arr(
        "04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63\
         56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab",
    );
    let shared = arr("d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de");
    assert_eq!(public_key(&i), Ok(gi));
    assert_eq!(public_key(&r), Ok(gr));
    assert_eq!(ecdh(&i, &gr), Ok(shared));
    assert_eq!(ecdh(&r, &gi), Ok(shared));
}

#[test]
fn openssl_table() {
    for (a, pa, b, pb, shared) in P256_ECDH {
        assert_eq!(public_key(&arr(a)), Ok(arr(pa)));
        assert_eq!(public_key(&arr(b)), Ok(arr(pb)));
        assert_eq!(ecdh(&arr(a), &arr(pb)), Ok(arr(shared)));
        assert_eq!(ecdh(&arr(b), &arr(pa)), Ok(arr(shared)));
    }
}

#[test]
fn base_point_multiples() {
    let one = arr(P256_BASE[0].0);
    let g = public_key(&one).unwrap();
    for (k, want) in P256_BASE {
        let want: [u8; 65] = arr(want);
        assert_eq!(public_key(&arr(k)), Ok(want), "k = {k}");
        assert_eq!(ecdh(&arr(k), &g).unwrap(), want[1..33], "k = {k}");
        assert_eq!(ecdh(&one, &want).unwrap(), want[1..33], "1 * point");
    }
}

#[test]
fn secrets_from_random_bytes() {
    for (random, want) in P256_WIDE {
        assert_eq!(secret_from_random(&arr(random)), arr(want), "{random}");
        assert!(public_key(&arr(want)).is_ok());
    }
}

#[test]
fn bad_scalars_are_refused() {
    let g = public_key(&arr(P256_BASE[0].0)).unwrap();
    let n: [u8; 32] = arr(N);
    let mut above = n;
    above[31] += 1;
    for k in [[0; 32], n, above, [0xff; 32]] {
        assert_eq!(public_key(&k), Err(Error::InvalidScalar));
        assert_eq!(ecdh(&k, &g), Err(Error::InvalidScalar));
    }
}

#[test]
fn bad_points_are_refused() {
    let k = arr(P256_ECDH[0].0);
    let good: [u8; 65] = arr(P256_ECDH[1].1);
    assert!(ecdh(&k, &good).is_ok());
    // Any single flipped bit: another form byte, or a point off the curve.
    for bit in 0..good.len() * 8 {
        let mut bad = good;
        bad[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(ecdh(&k, &bad), Err(Error::InvalidEncoding), "bit {bit}");
    }
    assert_eq!(ecdh(&k, &[0; 65]), Err(Error::InvalidEncoding));
    let mut zero = [0; 65];
    zero[0] = 4;
    assert_eq!(ecdh(&k, &zero), Err(Error::InvalidEncoding));
    // x = 0 is on the curve (y = sqrt(b)); its other spelling x = p is not canonical.
    let y = "66485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4";
    let at_zero = arr(&format!("04{:064}{y}", 0));
    assert!(ecdh(&k, &at_zero).is_ok());
    let not_reduced = arr(&format!("04{P}{y}"));
    assert_eq!(ecdh(&k, &not_reduced), Err(Error::InvalidEncoding));
}
