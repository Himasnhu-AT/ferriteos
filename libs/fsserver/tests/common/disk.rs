//! Where the tree under test keeps its files. These test files are compiled twice: on their own
//! with the tree in memory, and as modules of `on_disk.rs` with the files on an ffs volume.
#![allow(dead_code)]
use ffs::{BLOCK_SIZE, Block, BlockDevice, IoError};
use std::collections::BTreeMap;

pub fn on_disk() -> bool {
    env!("CARGO_CRATE_NAME") == "on_disk"
}

/// A blank disk that only takes memory for the blocks that are written.
struct Sparse(BTreeMap<u64, Box<Block>>);

impl BlockDevice for Sparse {
    fn block_count(&self) -> u64 {
        8192
    }
    fn read_block(&mut self, block: u64, buf: &mut Block) -> Result<(), IoError> {
        match self.0.get(&block) {
            Some(b) => buf.copy_from_slice(&b[..]),
            None => buf.fill(0),
        }
        Ok(())
    }
    fn write_block(&mut self, block: u64, buf: &Block) -> Result<(), IoError> {
        let mut b = Box::new([0; BLOCK_SIZE]);
        b.copy_from_slice(buf);
        self.0.insert(block, b);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

fn on_a_disk(capacity: usize) -> vfs::Vfs {
    // contents are charged to the byte, as in memory, so the tests' numbers hold for both
    let options = persist::Options {
        capacity: Some((capacity, capacity)),
        charge_unit: 1,
        ..persist::Options::default()
    };
    persist::open(Sparse(BTreeMap::new()), options).unwrap().vfs
}

/// An empty file service on a volume of 32 MiB whose capacity is no limit, so that it gets full block by
/// block.
pub fn server_that_fills_up() -> fsserver::Server {
    let options = persist::Options {
        capacity: Some((1 << 30, 1 << 30)),
        ..persist::Options::default()
    };
    let mut s = fsserver::Server::new(1 << 20);
    *s.vfs_mut() = persist::open(Sparse(BTreeMap::new()), options).unwrap().vfs;
    s
}

/// An empty file service, as [fsserver::Server::new] makes it.
pub fn server(capacity: usize) -> fsserver::Server {
    let mut s = fsserver::Server::new(capacity);
    if on_disk() {
        *s.vfs_mut() = on_a_disk(capacity);
    }
    s
}
