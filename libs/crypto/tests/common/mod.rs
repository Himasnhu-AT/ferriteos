#![allow(dead_code)]
#![allow(clippy::type_complexity)]
//! Test helpers: hex decoding and the generated vector tables.

pub mod nist;
pub mod oracle;
pub mod py;
pub mod sc;
pub mod sig;

pub fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex digit"))
        .collect()
}

pub fn arr<const N: usize>(s: &str) -> [u8; N] {
    let v = hex(s);
    assert_eq!(v.len(), N, "wrong vector length");
    let mut a = [0u8; N];
    a.copy_from_slice(&v);
    a
}

/// The test message of length `i` used by the digest-of-digests vectors.
pub fn pattern(i: usize) -> Vec<u8> {
    (0..i).map(|j| (j * 31 + i) as u8).collect()
}

use crypto::{Aead, Error};

/// Seal, then check that every single-bit change of tag, ciphertext and AAD (and a few other
/// edits) makes `open` fail with `AuthFailed` and leaves the buffer exactly as it was.
pub fn flip_everything<A: Aead>(c: &A, nonce: &[u8; 12], aad: &[u8], pt: &[u8]) {
    let mut ct = pt.to_vec();
    let tag = c.seal(nonce, aad, &mut ct).unwrap();
    // every bit of the tag
    for bit in 0..128 {
        let mut t = tag;
        t[bit / 8] ^= 1 << (bit % 8);
        let mut b = ct.clone();
        assert_eq!(
            c.open(nonce, aad, &mut b, &t),
            Err(Error::AuthFailed),
            "tag bit {bit}"
        );
        assert_eq!(b, ct, "buffer must be untouched after a failed open");
    }
    // every bit of the ciphertext
    for bit in 0..ct.len() * 8 {
        let mut b = ct.clone();
        b[bit / 8] ^= 1 << (bit % 8);
        let before = b.clone();
        assert_eq!(
            c.open(nonce, aad, &mut b, &tag),
            Err(Error::AuthFailed),
            "ct bit {bit}"
        );
        assert_eq!(b, before, "no plaintext released");
    }
    // every bit of the AAD
    for bit in 0..aad.len() * 8 {
        let mut a = aad.to_vec();
        a[bit / 8] ^= 1 << (bit % 8);
        let mut b = ct.clone();
        assert_eq!(
            c.open(nonce, &a, &mut b, &tag),
            Err(Error::AuthFailed),
            "aad bit {bit}"
        );
        assert_eq!(b, ct);
    }
    // truncation and extension of the AAD or ciphertext
    if !aad.is_empty() {
        let mut b = ct.clone();
        assert!(c.open(nonce, &aad[1..], &mut b, &tag).is_err());
    }
    let mut b = ct.clone();
    assert!(c.open(nonce, &[aad, &[0]].concat(), &mut b, &tag).is_err());
    if !ct.is_empty() {
        let mut b = ct[1..].to_vec();
        assert!(c.open(nonce, aad, &mut b, &tag).is_err());
    }
    // wrong nonce
    let mut n2 = *nonce;
    n2[11] ^= 0x80;
    let mut b = ct.clone();
    assert!(c.open(&n2, aad, &mut b, &tag).is_err());
    // and the unmodified message still opens
    let mut b = ct.clone();
    c.open(nonce, aad, &mut b, &tag).unwrap();
    assert_eq!(b, pt);
}
