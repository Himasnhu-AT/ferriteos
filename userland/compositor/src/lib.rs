//! The compositor: the process that draws the desktop, the login screen and the windows of programs,
//! and that gets what is typed and pointed at.
//!
//! The kernel starts it with one capability for each device ([device]) and starts another one when
//! it ends. It keeps no state that outlives it, so a new one always begins at the login screen.
//! [desktop] is the desktop itself, [windows] the end of the window server that programs talk to,
//! [daemon] how `deskd` is started, which runs the sessions.
//!
//! Passwords pass through here on their way to `authd`. Nothing that was typed is ever printed.
//!
//! This is a library so that the boot test of the window server (`userland/windowcheck`) runs the
//! same code without a screen.
#![no_std]

extern crate alloc;

pub mod daemon;
pub mod desktop;
pub mod device;
pub mod windows;
