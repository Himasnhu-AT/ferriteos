//! The file service's tree on a disk: a [vfs::Vfs] whose files live in an ffs volume.
//!
//! [open] decides, explicitly, what to do with the disk it is given: a disk that is entirely zero
//! is formatted (as is one whose formatting was cut short), a disk with a valid volume is mounted,
//! and anything else is an error. A disk that fails verification is never reformatted: that would
//! destroy what might still be recovered. A read-only disk is never written at all.
//!
//! The tree it returns keeps names, owners and modes in memory and file contents on the disk, in
//! the page cache as far as they have been read. [vfs::Vfs::commit] makes what has changed durable
//! in one crash-atomic transaction: after a power cut the disk holds the tree as it was before or
//! after it. The cost of a commit follows the size of the change: the inode table blocks of the
//! nodes that changed, the directory blocks of the names that changed and the blocks of the file
//! contents that changed, each with the indirect blocks above them.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod dir;
mod store;

pub use store::{MAX_METADATA, OpenError, Opened, Options, Origin, open};
