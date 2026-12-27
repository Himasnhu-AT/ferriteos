//! Services described by files: what a unit file says ([Unit::parse]), in which order units start and which
//! of them cannot ([Manager::new]), and when each is started, asked to stop, killed and started again
//! ([Manager]). Pure logic: the service manager does the starting and killing, and passes in the time.
//!
//! A unit file has one `key = value` per line; blank lines and lines that start with `#` are skipped:
//!
//! ```text
//! # answers on the terminal
//! run = /usr/bin/greeter --loud
//! user = alice
//! needs = vfsd
//! restart = on-failure
//! ```
//!
//! Its name is the file's name without `.unit`. Nothing is guessed: an unknown key, a key given twice and a
//! value that does not fit are errors that name the line. The units that are built into the image go
//! through the same parser. Only they may leave out `user` (they are part of the system), and only they may
//! say `with`, the unit they live and die with.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

pub mod accounts;
mod manager;
mod unit;
pub mod wire;
pub use manager::{Action, Failure, Lookup, Manager, Problem, State};
pub use unit::*;
