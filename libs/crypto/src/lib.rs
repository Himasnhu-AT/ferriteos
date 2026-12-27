// SPDX-License-Identifier: BSD-3-Clause
//! Cryptographic primitives for Ferrite (docs/ROADMAP.md, M18), written from scratch for the TLS 1.3
//! client and the signed install records.
//!
//! The crate is `no_std`, allocation-free and `forbid(unsafe_code)`. Every operation that touches
//! a secret avoids secret-dependent branches and secret-dependent memory indexes: the code is
//! constant time **by construction and by review**. It has **not** been measured (no dudect or
//! similar), and nothing here erases secrets from memory when a value is dropped (that needs
//! `unsafe` or a dependency).
//!
//! # Stable API
//!
//! | Item | Purpose |
//! |---|---|
//! | [`Error`] | the one error type: every failure is a named variant |
//! | [`Hash`] | trait of the streaming hashes: `new`, `update`, `finalize`, `digest`; `Clone` forks a state |
//! | [`sha2::Sha256`], [`sha2::Sha384`], [`sha2::Sha512`] | FIPS 180-4 hashes, also inherent `new/update/finalize/digest` |
//! | [`hmac::Hmac`]`<H>` | RFC 2104: `new(key)`, `update`, `finalize`, `verify(tag)`, `mac(key, data)`; `Clone` |
//! | [`hkdf::extract`], [`hkdf::expand`] | RFC 5869 over any [`Hash`] |
//! | [`hkdf::expand_label`], [`hkdf::derive_secret`] | TLS 1.3 `HKDF-Expand-Label` and `Derive-Secret` (RFC 8446 section 7.1) |
//! | [`chacha20::xor_stream`] | RFC 8439 ChaCha20 stream cipher (key, counter, nonce) |
//! | [`poly1305::Poly1305`] | RFC 8439 one-time authenticator |
//! | [`chacha20poly1305::ChaCha20Poly1305`] | RFC 8439 AEAD: `seal` returns a detached tag, `open` verifies first and decrypts only on success |
//! | [`aes_gcm::AesGcm`] | AES-128/256-GCM (`new_128`, `new_256`), same `seal`/`open` shape; `seal_iv`/`open_iv` take any non-empty IV |
//! | [`Aead`] | trait shared by both AEADs (12-byte nonce, 16-byte tag, in place) |
//! | [`x25519::x25519`], [`x25519::x25519_base`] | RFC 7748; the shared secret is refused when it is all zero |
//! | [`ed25519::public_key`], [`ed25519::sign`], [`ed25519::verify`] | RFC 8032 pure Ed25519; verification is strict |
//! | [`p256::public_key`], [`p256::ecdh`], [`p256::secret_from_random`] | ECDH on NIST P-256; points are uncompressed and must be on the curve |
//! | [`ecdsa::verify`] | ECDSA verification on P-256 and P-384 with any SHA-2 hash; r and s have a fixed length |
//! | [`rsa::PublicKey`] | RSA verification, 2048, 3072 and 4096 bits: `verify_pkcs1` and `verify_pss` |
//! | [`ct::eq`] | constant-time slice comparison |
//!
//! AEAD calling convention: `seal(&self, nonce, aad, buf) -> Result<[u8; 16], Error>` encrypts
//! `buf` in place and returns the tag; `open(&self, nonce, aad, buf, tag) -> Result<(), Error>`
//! authenticates first and decrypts `buf` in place only if the tag is valid. When it fails, `buf`
//! is left byte-for-byte unchanged and no plaintext is released.
#![no_std]
#![forbid(unsafe_code)]

pub mod aes;
pub mod aes_gcm;
pub mod chacha20;
pub mod chacha20poly1305;
pub mod ct;
pub mod ecdsa;
pub mod ed25519;
mod fe25519;
mod ghash;
mod hash_alg;
pub mod hkdf;
pub mod hmac;
mod mont;
pub mod p256;
pub mod poly1305;
pub mod rsa;
pub mod sha2;
mod sha2_consts;
mod weierstrass;
pub mod x25519;

pub use hash_alg::{Digest, HashAlg};

/// Everything that can go wrong. Flat, so tests and logs name the exact reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// AEAD tag mismatch (or the tag has the wrong length). Nothing was decrypted.
    AuthFailed,
    /// The input is longer than the algorithm allows (AEAD message limits, HKDF label or info).
    InputTooLong,
    /// More output was requested than the algorithm can produce (HKDF: 255 blocks).
    OutputTooLong,
    /// A key, salt, IV or similar has an unacceptable length (empty IV, short HKDF PRK).
    BadLength,
    /// X25519 produced the all-zero value: the peer sent a low-order point.
    ZeroSharedSecret,
    /// A point encoding is not canonical, not on the curve, or otherwise malformed.
    InvalidEncoding,
    /// A point of small order (order dividing 8) was supplied where it is not acceptable.
    SmallOrderPoint,
    /// The scalar half of a signature is not reduced modulo the group order.
    NonCanonicalScalar,
    /// The signature does not verify.
    BadSignature,
    /// A secret scalar is zero or not below the group order.
    InvalidScalar,
}

/// A streaming hash function. `Clone` forks the running state, which TLS needs to read the
/// transcript hash in the middle of a handshake.
pub trait Hash: Clone {
    /// Internal block size in bytes (HMAC key block).
    const BLOCK_LEN: usize;
    /// Digest size in bytes.
    const OUTPUT_LEN: usize;
    /// The digest as a fixed array (`[u8; OUTPUT_LEN]`).
    type Output: Copy + AsRef<[u8]> + AsMut<[u8]>;
    /// A fresh state.
    fn new() -> Self;
    /// Absorb `data`.
    fn update(&mut self, data: &[u8]);
    /// Finish and return the digest.
    fn finalize(self) -> Self::Output;
    /// An all-zero digest value, to be filled in by callers.
    fn zero_output() -> Self::Output;
    /// One-shot digest.
    fn digest(data: &[u8]) -> Self::Output {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

/// AEAD with a 12-byte nonce and a 16-byte detached tag, in place.
pub trait Aead {
    /// Nonce length in bytes (always 12).
    const NONCE_LEN: usize = 12;
    /// Tag length in bytes (always 16).
    const TAG_LEN: usize = 16;
    /// Encrypt `buf` in place and return the tag.
    fn seal(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> Result<[u8; 16], Error>;
    /// Verify the tag, then decrypt `buf` in place. On error `buf` is untouched.
    fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), Error>;
}
