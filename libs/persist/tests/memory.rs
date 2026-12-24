//! The memory a tree needs for its names. Alone in its binary: the allocator counts everything.
use ffs::{BLOCK_SIZE, Block, BlockDevice, IoError};
use persist::{MAX_METADATA, Options, open};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use vfs::Errno;

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
/// The disk's own blocks are the device, not memory of the file service.
static DEVICE: AtomicBool = AtomicBool::new(false);

// SAFETY: every call goes to the system allocator unchanged; the counters are atomics.
unsafe impl GlobalAlloc for Counting {
    // SAFETY: the contract is the system allocator's, which the call is passed on to.
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if !DEVICE.load(Relaxed) {
            PEAK.fetch_max(LIVE.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        }
        // SAFETY: the caller's layout, passed on.
        unsafe { System.alloc(l) }
    }
    // SAFETY: as for `alloc`.
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if !DEVICE.load(Relaxed) {
            LIVE.fetch_sub(l.size(), Relaxed);
        }
        // SAFETY: `p` came from `alloc` above with this layout.
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static ALLOC: Counting = Counting;

struct Sparse(u64, HashMap<u64, Box<Block>>);
impl BlockDevice for Sparse {
    fn block_count(&self) -> u64 {
        self.0
    }
    fn read_block(&mut self, b: u64, buf: &mut Block) -> Result<(), IoError> {
        match self.1.get(&b) {
            Some(d) => buf.copy_from_slice(&d[..]),
            None => buf.fill(0),
        }
        Ok(())
    }
    fn write_block(&mut self, b: u64, buf: &Block) -> Result<(), IoError> {
        DEVICE.store(true, Relaxed);
        self.1.insert(b, Box::new(*buf));
        DEVICE.store(false, Relaxed);
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        Ok(())
    }
}

/// vfsd sets aside three times MAX_METADATA for the tree, beside 8 MiB and its page cache.
#[test]
fn a_tree_with_as_many_names_as_it_may_have_fits_the_memory_set_aside_for_it() {
    let blocks = (256 << 20) / BLOCK_SIZE as u64;
    let options = Options {
        cache_blocks: 64,
        ..Options::default()
    };
    let mut vfs = open(Sparse(blocks, HashMap::new()), options).unwrap().vfs;
    assert_eq!(vfs.metadata_capacity, MAX_METADATA);
    // short names cost the most memory for what they are charged
    let mut files = 0;
    'full: for d in 0.. {
        let dir = format!("/{d:x}");
        if vfs.mkdir("/", &dir, 0o755).is_err() {
            break;
        }
        for f in 0..512 {
            match vfs.create_file("/", &format!("{dir}/{f:x}"), 0o644) {
                Ok(_) => files += 1,
                Err(Errno::NoSpace) => break 'full,
                Err(e) => panic!("{e:?}"),
            }
        }
        vfs.commit().unwrap();
        while vfs.idle() {}
    }
    assert!(files > 55_000, "only {files} files fit");
    let peak = PEAK.load(Relaxed);
    assert!(
        peak < 3 * MAX_METADATA,
        "{files} files took {} KiB of memory",
        peak >> 10
    );
}
