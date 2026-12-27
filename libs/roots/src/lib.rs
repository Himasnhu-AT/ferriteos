//! The certificate authorities that a program on this system trusts to vouch for servers.
//!
//! [`STORE`] is data in the form of `tls::x509::RootStore`, compiled into each program that uses it.
//! `roots.txt` next to it lists the contents and the origin; `scripts/make-root-store.py` writes both.
#![no_std]
#![forbid(unsafe_code)]

pub static STORE: &[u8] = include_bytes!("../roots.der");
