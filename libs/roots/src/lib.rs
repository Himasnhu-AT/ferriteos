//! The certificate authorities that a program on this system trusts to vouch for servers.
//!
//! [`STORE`] is data in the form of `tls::x509::RootStore`, compiled into each program that uses it.
//! `roots.txt` next to it lists the contents, the origin and the licence;
//! `scripts/make-root-store.py` writes all of it.
#![no_std]
#![forbid(unsafe_code)]

pub static STORE: &[u8] = include_bytes!("../roots.der");

/// When the list in [`STORE`] was made, in Unix seconds. A clock that shows an earlier time is wrong,
/// and no validity period can be checked with it.
pub const MADE: u64 = days(include_bytes!("../roots.day")) * 86400;

/// The number on the only line of the file; anything else does not compile.
const fn days(text: &[u8]) -> u64 {
    let mut value = 0;
    let mut i = 0;
    while text[i] != b'\n' {
        assert!(text[i].is_ascii_digit());
        value = value * 10 + (text[i] - b'0') as u64;
        i += 1;
    }
    assert!(i > 0 && i + 1 == text.len());
    value
}
