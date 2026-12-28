//! Authentication for Ferrite OS: Argon2id password hashing (RFC 9106, implemented here with a
//! BLAKE2b core, no external crates), constant-time comparison, a failed-login backoff state
//! machine and a strictly parsed passwd/group/shadow database that yields `perm::Cred`.
//!
//! No unsafe code, no I/O, no clock and no randomness: callers pass the time, the salt and the
//! scratch memory, which keeps everything host-testable and usable in a small-stack service.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
extern crate alloc;
pub mod accounts;
pub mod argon2;
pub mod auth;
pub mod blake2b;
pub mod confirm;
pub mod defaults;
pub mod firstboot;
pub mod lockout;
pub mod patience;
pub mod phc;
pub mod sysfs;
pub mod units;
pub mod userdb;
