//! Windows for programs: the protocol a program and the window server speak ([`proto`]), the server's
//! state machine ([`server`]), and the rectangles and damage regions the desktop is built on
//! ([`geom`]). Pure logic with no hardware or kernel access, so it is tested and fuzzed on the host.
//! What the windows look like, and where they are, is `deskui`'s business.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod geom;
pub mod proto;
pub mod server;

pub use geom::{Rect, Region};
