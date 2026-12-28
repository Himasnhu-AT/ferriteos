//! The Linux side of running Linux programs: what an aarch64 Linux program expects of the system
//! it runs on, as data and arithmetic that can be tested on the host.
//!
//! The kernel (`kernel/src/linux`) owns the processes and their memory; this crate owns the numbers:
//! which calls exist and which Ferrite call's authority each one needs ([calls]), the error numbers
//! ([errno]), what is on the stack when a program starts ([stack]), the rules of the heap and of
//! mmap's arguments ([mem]), clocks ([time]), descriptors ([files]), the files the kernel makes up
//! ([tree], [proc]), forking and waiting ([process]), the order in which processes
//! that share a file session use it ([turns]) and the layouts of the structures that calls fill in
//! ([layout]). Everything is little endian and 64-bit.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod calls;
pub mod errno;
pub mod files;
pub mod layout;
pub mod mem;
pub mod proc;
pub mod process;
pub mod stack;
pub mod time;
pub mod tree;
pub mod turns;

/// Bytes of a page, as told to programs (AT_PAGESZ).
pub const PAGE: u64 = 4096;
