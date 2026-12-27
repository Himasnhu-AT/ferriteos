//! Stored password hashes in the PHC string format:
//! `$argon2id$v=19$m=<KiB>,t=<passes>,p=<lanes>$<salt, base64>$<hash, base64>`
//! (standard alphabet, no padding). Parsing is strict: anything but exactly this shape, with
//! canonical decimals and canonical base64, is an error.

use crate::argon2::{self, Block, Params};
use alloc::{string::String, vec::Vec};

pub const HASH_LEN: usize = 32;
pub const MIN_STORED_SALT: usize = 8;
pub const MAX_STORED_SALT: usize = 64;
pub const MIN_STORED_HASH: usize = 16;
pub const MAX_STORED_HASH: usize = 64;
/// Salt length used for new hashes (RFC 9106 recommends 128 bits).
pub const NEW_SALT_LEN: usize = 16;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            s.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    s
}

/// Strict decode: no padding, no foreign characters, no length that cannot come from an encoder,
/// and unused trailing bits must be zero (so every byte string has exactly one encoding).
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for ch in s.bytes() {
        let v = B64.iter().position(|&c| c == ch)? as u32;
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if acc != 0 {
        return None;
    }
    Some(out)
}

/// Equality without an early exit on the first differing byte. Lengths are not secret.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    core::hint::black_box(diff) == 0
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PhcError {
    Syntax,
    Algorithm,
    Version,
    Params,
    Salt,
    Hash,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PasswordHash {
    params: Params,
    salt: Vec<u8>,
    hash: Vec<u8>,
}

/// Canonical unsigned decimal: digits only, no sign, no leading zero, fits u32.
fn dec(s: &str) -> Option<u32> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

impl PasswordHash {
    /// Hashes a password with a caller-supplied random salt (this crate has no entropy source).
    /// The salt must be 8..=64 bytes (the range parse() accepts), so what is created can be stored.
    pub fn create(
        params: Params,
        password: &[u8],
        salt: &[u8],
        scratch: &mut [Block],
    ) -> Result<PasswordHash, argon2::Error> {
        if salt.len() < argon2::MIN_SALT_LEN || salt.len() > MAX_STORED_SALT {
            return Err(argon2::Error::BadSaltLength);
        }
        let mut hash = alloc::vec![0u8; HASH_LEN];
        argon2::argon2id(&params, password, salt, &[], &[], scratch, &mut hash)?;
        Ok(PasswordHash {
            params,
            salt: salt.to_vec(),
            hash,
        })
    }

    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    /// True if the password matches. Err only for caller problems (scratch too small).
    pub fn verify(&self, password: &[u8], scratch: &mut [Block]) -> Result<bool, argon2::Error> {
        let mut got = alloc::vec![0u8; self.hash.len()];
        argon2::argon2id(
            &self.params,
            password,
            &self.salt,
            &[],
            &[],
            scratch,
            &mut got,
        )?;
        Ok(ct_eq(&got, &self.hash))
    }

    pub fn encode(&self) -> String {
        alloc::format!(
            "$argon2id$v=19${}${}${}",
            self.params,
            b64_encode(&self.salt),
            b64_encode(&self.hash)
        )
    }

    pub fn parse(s: &str) -> Result<PasswordHash, PhcError> {
        let mut it = s.split('$');
        let (Some(""), Some(alg), Some(ver), Some(par), Some(salt), Some(hash), None) = (
            it.next(),
            it.next(),
            it.next(),
            it.next(),
            it.next(),
            it.next(),
            it.next(),
        ) else {
            return Err(PhcError::Syntax);
        };
        if alg != "argon2id" {
            return Err(PhcError::Algorithm);
        }
        if ver != "v=19" {
            return Err(PhcError::Version);
        }
        let mut f = par.split(',');
        let (Some(m), Some(t), Some(p), None) = (f.next(), f.next(), f.next(), f.next()) else {
            return Err(PhcError::Params);
        };
        let (Some(m), Some(t), Some(p)) = (
            m.strip_prefix("m=").and_then(dec),
            t.strip_prefix("t=").and_then(dec),
            p.strip_prefix("p=").and_then(dec),
        ) else {
            return Err(PhcError::Params);
        };
        let params = Params { m_kib: m, t, p };
        params.validate().map_err(|_| PhcError::Params)?;
        let salt = b64_decode(salt).ok_or(PhcError::Salt)?;
        if !(MIN_STORED_SALT..=MAX_STORED_SALT).contains(&salt.len()) {
            return Err(PhcError::Salt);
        }
        let hash = b64_decode(hash).ok_or(PhcError::Hash)?;
        if !(MIN_STORED_HASH..=MAX_STORED_HASH).contains(&hash.len()) {
            return Err(PhcError::Hash);
        }
        Ok(PasswordHash { params, salt, hash })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: Params = Params {
        m_kib: 16,
        t: 1,
        p: 1,
    };

    fn make(pw: &[u8]) -> PasswordHash {
        let mut mem = alloc::vec![argon2::ZERO_BLOCK; P.blocks()];
        PasswordHash::create(P, pw, &[9; 16], &mut mem).unwrap()
    }

    #[test]
    fn base64_roundtrip_all_lengths() {
        for n in 0..40usize {
            let d: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            let e = b64_encode(&d);
            assert_eq!(b64_decode(&e).unwrap(), d, "len {n}");
        }
        assert_eq!(b64_encode(b"Man"), "TWFu");
        assert_eq!(b64_encode(b"Ma"), "TWE");
        assert_eq!(b64_encode(b"M"), "TQ");
    }

    #[test]
    fn base64_is_strict() {
        assert!(b64_decode("TQ==").is_none(), "padding");
        assert!(b64_decode("TR").is_none(), "non-zero trailing bits");
        assert!(b64_decode("TWF").is_none(), "non-zero trailing bits");
        assert!(b64_decode("T").is_none(), "impossible length");
        assert!(b64_decode("TW Fu").is_none());
        assert!(b64_decode("TW-u").is_none(), "url-safe alphabet");
        assert!(b64_decode("TWFu\n").is_none());
        assert_eq!(b64_decode("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn ct_eq_semantics() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"xbc"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(!ct_eq(b"", b"a"));
    }

    #[test]
    fn create_verify_and_roundtrip_through_string() {
        let h = make(b"hunter2");
        let s = h.encode();
        assert!(s.starts_with("$argon2id$v=19$m=16,t=1,p=1$"));
        let back = PasswordHash::parse(&s).unwrap();
        assert_eq!(back, h);
        let mut mem = alloc::vec![argon2::ZERO_BLOCK; P.blocks()];
        assert_eq!(back.verify(b"hunter2", &mut mem), Ok(true));
        assert_eq!(back.verify(b"hunter3", &mut mem), Ok(false));
        assert_eq!(back.verify(b"", &mut mem), Ok(false));
        assert_eq!(
            back.verify(b"hunter2\0", &mut mem),
            Ok(false),
            "NUL is part of the password"
        );
        assert_eq!(back.verify(b"HUNTER2", &mut mem), Ok(false));
    }

    #[test]
    fn same_password_different_salt_differs() {
        let mut mem = alloc::vec![argon2::ZERO_BLOCK; P.blocks()];
        let a = PasswordHash::create(P, b"pw", &[1; 16], &mut mem).unwrap();
        let b = PasswordHash::create(P, b"pw", &[2; 16], &mut mem).unwrap();
        assert_ne!(a.encode(), b.encode());
    }

    #[test]
    fn verify_reports_small_scratch_not_mismatch() {
        let h = make(b"x");
        let mut mem = alloc::vec![argon2::ZERO_BLOCK; 3];
        assert_eq!(
            h.verify(b"x", &mut mem),
            Err(argon2::Error::ScratchTooSmall)
        );
    }

    #[test]
    fn parse_rejects_malformed() {
        let good = make(b"x").encode();
        assert!(PasswordHash::parse(&good).is_ok());
        let parts: Vec<&str> = good.split('$').collect();
        let (salt, hash) = (parts[4], parts[5]);
        let cases: &[(String, PhcError)] = &[
            (String::new(), PhcError::Syntax),
            ("x".into(), PhcError::Syntax),
            (alloc::format!("{good}$"), PhcError::Syntax),
            (alloc::format!(" {good}"), PhcError::Syntax),
            (alloc::format!("{good}\n"), PhcError::Hash),
            (good.replace("argon2id", "argon2i"), PhcError::Algorithm),
            (good.replace("argon2id", "argon2d"), PhcError::Algorithm),
            (good.replace("v=19", "v=16"), PhcError::Version),
            (
                good.replace("m=16,t=1,p=1", "t=1,m=16,p=1"),
                PhcError::Params,
            ),
            (good.replace("m=16,t=1,p=1", "m=16,t=1"), PhcError::Params),
            (
                good.replace("m=16,t=1,p=1", "m=16,t=1,p=1,x=2"),
                PhcError::Params,
            ),
            (good.replace("m=16", "m=016"), PhcError::Params),
            (good.replace("m=16", "m=+16"), PhcError::Params),
            (good.replace("m=16", "m=4294967296"), PhcError::Params),
            (good.replace("m=16", "m=7"), PhcError::Params),
            (good.replace("m=16", "m=999999999"), PhcError::Params),
            (good.replace("t=1", "t=0"), PhcError::Params),
            (good.replace("p=1", "p=0"), PhcError::Params),
            (good.replace("t=1", "t=999"), PhcError::Params),
            (good.replace(salt, "AAAA"), PhcError::Salt),
            (
                good.replace(salt, &alloc::format!("{salt}=")),
                PhcError::Salt,
            ),
            (good.replace(hash, "AAAA"), PhcError::Hash),
            (good.replace(hash, "AAAAAAAAAAAAAAAAAAAA"), PhcError::Hash), // 15 bytes: too short
            (
                good.replace(hash, &alloc::format!("{hash}=")),
                PhcError::Hash,
            ),
        ];
        for (s, want) in cases {
            assert_eq!(PasswordHash::parse(s), Err(*want), "{s:?}");
        }
    }
}
