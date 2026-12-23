//! Ferrite filesystem (ffs), format version 2: a checksummed copy-on-write filesystem over a block
//! device. It stores numbered inodes and their contents; names, permissions and path resolution
//! are the business of the `vfs` crate, and the `persist` crate joins the two.
//!
//! # On-disk format
//!
//! All integers are little-endian. Blocks are [BLOCK_SIZE] = 4096 bytes and addressed by a u32.
//!
//! **Pointers.** A pointer is 8 bytes: `block u32, crc u32`. `crc` is the CRC32C of the block
//! number (4 bytes) followed by the 4096 bytes of the block it points to. Block 0 is never pointed
//! to: `(0, 0)` is the null pointer and reads as 4096 zero bytes. Because the parent holds the
//! checksum of the child, a write that the device acknowledged and never performed, a write that
//! landed on another block and bit rot are all detected when the block is read.
//!
//! **Streams.** A stream is a sequence of bytes: `size u64` and a root pointer. Its blocks are the
//! leaves of a radix tree with 512 pointers per indirect block. The height of the tree follows from
//! the size: it is the smallest `h` with `512^h` leaves enough for `size`; height 0 means the root
//! pointer points at the only data block. A null pointer anywhere is a hole. Bytes of the last leaf
//! past `size` are zero, and pointers to leaves past `size` are null.
//!
//! **Superblocks.** Blocks 0 and 1 are the two superblock slots; generation `g` is written to slot
//! `g % 2`. Layout: `magic "FERRITE2"` at 0, `version u32 = 2` at 8, `state u32` at 12 (0 in use,
//! 1 being formatted), `block size u32 = 4096` at 16, `total blocks u64` at 24, `generation u64` at
//! 32, `clock u64` at 40, the inode table stream (`size u64, pointer`) at 48, the metadata stream
//! (`size u64, pointer`; the tree's list of protected paths) at 64, CRC32C of bytes 0..508 at 508.
//! Every other byte of the block is zero. Everything fits in the first 512-byte sector.
//!
//! **Inodes.** The inode table is a stream of 64-byte records, a whole number of blocks long; inode
//! `n` is record `n`. Record: `kind u8` at 0 (0 free, 1 file, 2 directory, 3 symbolic link), `mode
//! u16` at 2, `uid u32` at 4, `gid u32` at 8, `nlink u32` at 12, the contents (`size u64,
//! pointer`) at 16, `mtime u64` at 32, `ctime u64` at 40. Unused bytes are zero, a free record is
//! all zero. Directory entries and symlink targets are the contents of their inode.
//!
//! # Commits
//!
//! There is no journal. A block that is reachable from the last committed superblock is never
//! written: changes go to free blocks, up to and including new indirect blocks and new inode table
//! blocks. [Volume::commit] then
//!
//! 1. writes the new blocks,
//! 2. flushes,
//! 3. writes the superblock of generation `g + 1` to the slot that does not hold generation `g`,
//! 4. flushes,
//! 5. reads that superblock back and compares it.
//!
//! A power cut before 3 is complete leaves generation `g`, after it generation `g + 1`. Blocks that
//! a transaction stops using become free only after it has committed. The superblocks are the only
//! blocks nothing else holds a checksum of, which is what step 5 is for: a superblock write that the
//! device dropped or put elsewhere fails the commit instead of going unnoticed until the next mount
//! finds the previous generation.
//!
//! # Free space
//!
//! There is no on-disk allocation map. [Volume::mount] walks the pointer blocks (not the data
//! blocks of files) and marks what they reach, which is also the consistency check: a block
//! referenced twice or a pointer outside the volume fails the mount. Inodes of files with no links
//! (unlinked while open when the machine stopped) are not walked: their blocks are free.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod cache;
mod crc;
mod error;
mod format;
mod probe;
mod volume;

pub use crc::{Crc32c, crc32c};
pub use error::{Error, IoError};
pub use format::{Inode, Kind, Ptr, Stream, Super, block_crc};
pub use probe::{Probe, format, probe};
pub use volume::{Stats, Volume};

/// Size of a device block in bytes.
pub const BLOCK_SIZE: usize = 4096;
/// One block's worth of bytes.
pub type Block = [u8; BLOCK_SIZE];
/// Largest stream in bytes.
pub const MAX_SIZE: u64 = 1 << 48;

/// A device of fixed-size blocks. Writes may be cached by the device until [BlockDevice::flush]
/// returns; the filesystem relies on flush as its only ordering barrier.
pub trait BlockDevice {
    /// Number of blocks on the device.
    fn block_count(&self) -> u64;
    /// Reads block `block` into `buf`.
    fn read_block(&mut self, block: u64, buf: &mut Block) -> Result<(), IoError>;
    /// Writes block `block` from `buf` (may be cached).
    fn write_block(&mut self, block: u64, buf: &Block) -> Result<(), IoError>;
    /// Makes every previously completed write durable before returning.
    fn flush(&mut self) -> Result<(), IoError>;

    /// Reads the consecutive blocks from `first` into `buf`, a whole number of blocks long.
    /// Devices that can do this in one request override it.
    fn read_blocks(&mut self, first: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let (blocks, rest) = buf.as_chunks_mut::<BLOCK_SIZE>();
        if !rest.is_empty() {
            return Err(IoError::OutOfRange);
        }
        for (i, b) in blocks.iter_mut().enumerate() {
            self.read_block(first + i as u64, b)?;
        }
        Ok(())
    }
    /// Writes `buf`, a whole number of blocks long, to the consecutive blocks from `first`.
    fn write_blocks(&mut self, first: u64, buf: &[u8]) -> Result<(), IoError> {
        let (blocks, rest) = buf.as_chunks::<BLOCK_SIZE>();
        if !rest.is_empty() {
            return Err(IoError::OutOfRange);
        }
        for (i, b) in blocks.iter().enumerate() {
            self.write_block(first + i as u64, b)?;
        }
        Ok(())
    }
}
