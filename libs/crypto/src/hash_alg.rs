//! The hash functions of the SHA-2 family as a value, for signature algorithms that come with one.

use crate::Hash;
use crate::sha2::{Sha256, Sha384, Sha512};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

/// A digest of any of them.
#[derive(Clone, Copy)]
pub struct Digest {
    bytes: [u8; 64],
    len: usize,
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl HashAlg {
    pub const fn output_len(self) -> usize {
        match self {
            HashAlg::Sha256 => 32,
            HashAlg::Sha384 => 48,
            HashAlg::Sha512 => 64,
        }
    }

    /// The digest of the concatenation of `parts`.
    pub fn digest(self, parts: &[&[u8]]) -> Digest {
        fn run<H: Hash>(parts: &[&[u8]]) -> Digest {
            let mut h = H::new();
            for p in parts {
                h.update(p);
            }
            let out = h.finalize();
            let mut bytes = [0; 64];
            bytes[..H::OUTPUT_LEN].copy_from_slice(out.as_ref());
            Digest {
                bytes,
                len: H::OUTPUT_LEN,
            }
        }
        match self {
            HashAlg::Sha256 => run::<Sha256>(parts),
            HashAlg::Sha384 => run::<Sha384>(parts),
            HashAlg::Sha512 => run::<Sha512>(parts),
        }
    }
}
