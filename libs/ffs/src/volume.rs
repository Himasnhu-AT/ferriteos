//! A mounted volume: inodes and their contents, changed in transactions.
use crate::cache::Cache;
use crate::format::{
    FANOUT, INODE_SIZE, INODES_PER_BLOCK, Inode, Kind, MAX_INODES, Ptr, STATE_IN_USE, Stream,
    Super, block_crc, height_for, leaves_for, span,
};
use crate::{BLOCK_SIZE, Block, BlockDevice, Error, MAX_SIZE};
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

const BS: u64 = BLOCK_SIZE as u64;
/// Blocks per device request when reading or writing runs of them.
const RUN: usize = 16;
/// New blocks kept in memory before they are written out ahead of the commit.
const SPILL: usize = 256;
/// Indirect blocks of removed contents looked at per [Volume::idle] call.
const IDLE_BUDGET: usize = 16;

/// Counters since the volume was mounted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Block reads answered from the cache.
    pub cache_hits: u64,
    /// Blocks read from the device.
    pub device_reads: u64,
    /// Blocks written to the device, superblocks included.
    pub device_writes: u64,
    pub flushes: u64,
}

/// Which blocks are in use. Rebuilt at every mount.
struct Map {
    words: Vec<u64>,
    total: u32,
    free: u32,
    /// Where the search for the next free block starts, so consecutive allocations are
    /// consecutive on the disk.
    cursor: u32,
}

impl Map {
    fn new(total: u32) -> Result<Map, Error> {
        let n = (total as usize).div_ceil(64);
        let mut words = Vec::new();
        words.try_reserve_exact(n).map_err(|_| Error::OutOfMemory)?;
        words.resize(n, 0);
        let mut m = Map {
            words,
            total,
            free: total,
            cursor: 2,
        };
        m.claim(0)?;
        m.claim(1)?;
        Ok(m)
    }

    /// Marks a block that a pointer on the disk names.
    fn claim(&mut self, b: u32) -> Result<(), Error> {
        if b >= self.total {
            return Err(Error::Corrupt("pointer outside the volume"));
        }
        let (w, bit) = (b as usize / 64, 1u64 << (b % 64));
        if self.words[w] & bit != 0 {
            return Err(Error::Corrupt("block referenced twice"));
        }
        self.words[w] |= bit;
        self.free -= 1;
        Ok(())
    }

    fn release(&mut self, b: u32) {
        let (w, bit) = (b as usize / 64, 1u64 << (b % 64));
        debug_assert!(self.words[w] & bit != 0);
        if self.words[w] & bit != 0 {
            self.words[w] &= !bit;
            self.free += 1;
        }
    }

    fn take(&mut self) -> Result<u32, Error> {
        if self.free == 0 {
            return Err(Error::NoSpace);
        }
        let mut b = self.cursor;
        loop {
            if b >= self.total {
                b = 2;
            }
            let w = self.words[b as usize / 64];
            if w == u64::MAX {
                b = (b / 64 + 1) * 64;
                continue;
            }
            if w & (1 << (b % 64)) == 0 {
                self.claim(b)?;
                self.cursor = b + 1;
                return Ok(b);
            }
            b += 1;
        }
    }
}

/// Indirect blocks and partial leaves read before an operation starts to change anything, so
/// that a read error or a checksum mismatch leaves the volume exactly as it was.
type Loaded = BTreeMap<u32, Box<Block>>;

/// A mounted volume.
///
/// Changes belong to the running transaction until [Volume::commit]. Reading sees them at once.
pub struct Volume<D: BlockDevice> {
    dev: D,
    read_only: bool,
    poisoned: bool,
    total_blocks: u64,
    generation: u64,
    clock: u64,
    itable: Stream,
    meta: Stream,
    /// The inode table, decoded. Its length is a whole number of table blocks.
    inodes: Vec<Inode>,
    dirty_inodes: BTreeSet<u32>,
    meta_dirty: bool,
    map: Map,
    /// Blocks no operation that makes the volume fuller may use: what deleting and committing
    /// need when everything else is taken.
    reserve: u32,
    /// Blocks of the running transaction that have not been written to the device yet.
    fresh: BTreeMap<u32, Box<Block>>,
    /// Blocks the running transaction stopped using. Free once it has committed.
    freed: Vec<u32>,
    /// Subtrees the running transaction cut off whole. To be freed once it has committed.
    detached: Vec<(Ptr, u8)>,
    /// Subtrees nothing refers to any more, waiting to be walked and freed.
    reclaim: Vec<(Ptr, u8)>,
    cache: Cache,
    stats: Stats,
}

/// Largest metadata stream that is read into memory.
const MAX_META: u64 = 1 << 20;

impl<D: BlockDevice> Volume<D> {
    /// Mounts the volume on `dev`, with room for `cache_blocks` blocks in the page cache.
    ///
    /// Of the two superblock slots the valid one with the higher generation is used. Everything
    /// it reaches except the data blocks of files is read and checked; any problem is an error,
    /// there is no repair and no falling back to the other slot. Nothing is written.
    pub fn mount(mut dev: D, read_only: bool, cache_blocks: usize) -> Result<Volume<D>, Error> {
        let mut best: Option<Super> = None;
        for slot in 0..2 {
            let mut b = [0u8; BLOCK_SIZE];
            dev.read_block(slot, &mut b)?;
            let Ok(s) = Super::decode(&b) else { continue };
            if s.state != STATE_IN_USE || s.generation % 2 != slot {
                continue;
            }
            if best.is_none_or(|have| have.generation < s.generation) {
                best = Some(s);
            }
        }
        let sb = best.ok_or(Error::Corrupt("no valid superblock"))?;
        if sb.total_blocks > dev.block_count() {
            return Err(Error::Corrupt(
                "the device is smaller than the volume on it",
            ));
        }
        let total = sb.total_blocks as u32;
        let mut v = Volume {
            dev,
            read_only,
            poisoned: false,
            total_blocks: sb.total_blocks,
            generation: sb.generation,
            clock: sb.clock,
            itable: sb.itable,
            meta: sb.meta,
            inodes: Vec::new(),
            dirty_inodes: BTreeSet::new(),
            meta_dirty: false,
            map: Map::new(total)?,
            reserve: (total / 32).clamp(32, 1024).min(total / 4),
            fresh: BTreeMap::new(),
            freed: Vec::new(),
            detached: Vec::new(),
            reclaim: Vec::new(),
            cache: Cache::new(cache_blocks),
            stats: Stats::default(),
        };
        if sb.itable.size > sb.total_blocks * BS {
            return Err(Error::Corrupt("inode table larger than the volume"));
        }
        v.mark(sb.itable)?;
        v.mark(sb.meta)?;
        let slots = sb.itable.size as usize / INODE_SIZE;
        if slots == 0 {
            return Err(Error::Corrupt("empty inode table"));
        }
        v.inodes
            .try_reserve_exact(slots)
            .map_err(|_| Error::OutOfMemory)?;
        let mut block = [0u8; BLOCK_SIZE];
        for leaf in 0..slots / INODES_PER_BLOCK {
            v.read_stream(sb.itable, leaf as u64 * BS, &mut block)?;
            for rec in block.chunks_exact(INODE_SIZE) {
                v.inodes.push(Inode::decode(rec)?);
            }
        }
        for ino in 0..slots {
            let i = v.inodes[ino];
            match i.kind {
                None => {}
                Some(_) if i.nlink == 0 => {
                    // unlinked while it was open, and then the machine stopped
                    v.inodes[ino] = Inode::default();
                    v.dirty_inodes.insert(ino as u32);
                }
                Some(_) => v.mark(i.data)?,
            }
        }
        Ok(v)
    }

    /// Marks every block a stream refers to as in use, reading only its indirect blocks.
    fn mark(&mut self, s: Stream) -> Result<(), Error> {
        self.mark_tree(s.root, height_for(s.size), 0, leaves_for(s.size))
    }

    fn mark_tree(&mut self, p: Ptr, h: u8, base: u64, leaves: u64) -> Result<(), Error> {
        if p.is_null() {
            if p.crc != 0 {
                return Err(Error::Corrupt("null pointer with a checksum"));
            }
            return Ok(());
        }
        if base >= leaves {
            return Err(Error::Corrupt("pointer past the end of a stream"));
        }
        self.map.claim(p.block)?;
        if h == 0 {
            return Ok(());
        }
        let mut node = [0u8; BLOCK_SIZE];
        self.read_ptr(p, &mut node)?;
        let step = span(h - 1);
        for c in 0..FANOUT {
            self.mark_tree(
                Ptr::get(&node, c as usize * 8),
                h - 1,
                base + c * step,
                leaves,
            )?;
        }
        Ok(())
    }

    pub fn read_only(&self) -> bool {
        self.read_only
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    /// The clock value of the last commit.
    pub fn clock(&self) -> u64 {
        self.clock
    }
    pub fn total_blocks(&self) -> u64 {
        self.total_blocks
    }
    /// Blocks that hold nothing. Blocks of removed contents count once [Volume::idle] has got to
    /// them.
    pub fn free_blocks(&self) -> u64 {
        u64::from(self.map.free)
    }
    /// Blocks kept back for deleting and committing.
    pub fn reserved_blocks(&self) -> u64 {
        u64::from(self.reserve)
    }
    pub fn stats(&self) -> Stats {
        self.stats
    }
    pub fn device_mut(&mut self) -> &mut D {
        &mut self.dev
    }
    pub fn into_device(self) -> D {
        self.dev
    }

    /// The inode records, by number.
    pub fn inodes(&self) -> &[Inode] {
        &self.inodes
    }

    fn check_change(&self) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        Ok(())
    }

    fn inode(&self, ino: u32) -> Result<Inode, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        Ok(*self.inodes.get(ino as usize).ok_or(Error::TooLarge)?)
    }

    /// Makes sure `blocks` blocks can be taken without touching the reserve, freeing what is
    /// waiting to be freed if that is what it takes.
    fn ensure_space(&mut self, blocks: u64) -> Result<(), Error> {
        let need = blocks + u64::from(self.reserve);
        while u64::from(self.map.free) < need {
            if self.reclaim.is_empty() {
                return Err(Error::NoSpace);
            }
            self.reclaim_one();
        }
        Ok(())
    }

    /// NoSpace unless there is room for one more inode or directory entry.
    pub fn reserve_node(&mut self) -> Result<(), Error> {
        self.check_change()?;
        // a directory block and an inode table block, each with its path
        self.ensure_space(12)
    }

    /// Sets everything about an inode except its contents. The inode table grows as needed.
    #[allow(clippy::too_many_arguments)]
    pub fn set_inode(
        &mut self,
        ino: u32,
        kind: Kind,
        mode: u16,
        uid: u32,
        gid: u32,
        nlink: u32,
        mtime: u64,
        ctime: u64,
    ) -> Result<(), Error> {
        self.check_change()?;
        self.grow_table(ino)?;
        let i = &mut self.inodes[ino as usize];
        *i = Inode {
            kind: Some(kind),
            mode,
            uid,
            gid,
            nlink,
            mtime,
            ctime,
            data: i.data,
        };
        self.dirty_inodes.insert(ino);
        Ok(())
    }

    fn grow_table(&mut self, ino: u32) -> Result<(), Error> {
        let ino = ino as usize;
        if ino >= MAX_INODES {
            return Err(Error::TooLarge);
        }
        if ino >= self.inodes.len() {
            let want = (ino / INODES_PER_BLOCK + 1) * INODES_PER_BLOCK;
            self.inodes
                .try_reserve(want - self.inodes.len())
                .map_err(|_| Error::OutOfMemory)?;
            self.inodes.resize(want, Inode::default());
            // every new table block has to exist, also one that holds only free records
            let first = self.itable.size as usize / INODE_SIZE;
            for n in (first..want).step_by(INODES_PER_BLOCK) {
                self.dirty_inodes.insert(n as u32);
            }
        }
        Ok(())
    }

    /// Length of an inode's contents.
    pub fn size(&self, ino: u32) -> Result<u64, Error> {
        Ok(self.inode(ino)?.data.size)
    }

    /// Fills `buf` with the contents of `ino` from `offset`. The range must lie inside them.
    pub fn read(&mut self, ino: u32, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        let s = self.inode(ino)?.data;
        if offset
            .checked_add(buf.len() as u64)
            .is_none_or(|end| end > s.size)
        {
            return Err(Error::TooLarge);
        }
        self.read_stream(s, offset, buf)
    }

    /// Writes `data` into the contents of `ino` at `offset`, growing them as needed. On an error
    /// nothing has changed.
    pub fn write(&mut self, ino: u32, offset: u64, data: &[u8]) -> Result<(), Error> {
        self.write_contents(ino, offset, data, true)
    }

    /// [Volume::write] for the contents that describe the tree (directory entries, symlink
    /// targets), which are written while a commit is put together: they may use the reserve, so
    /// a change that was accepted can be committed on a full volume.
    pub fn write_reserved(&mut self, ino: u32, offset: u64, data: &[u8]) -> Result<(), Error> {
        self.write_contents(ino, offset, data, false)
    }

    fn write_contents(
        &mut self,
        ino: u32,
        offset: u64,
        data: &[u8],
        check: bool,
    ) -> Result<(), Error> {
        self.check_change()?;
        self.grow_table(ino)?;
        let mut s = self.inode(ino)?.data;
        self.write_stream(&mut s, offset, data, check)?;
        self.inodes[ino as usize].data = s;
        self.dirty_inodes.insert(ino);
        self.spill()
    }

    /// Sets the length of the contents of `ino`. New bytes are a hole and read as zero; what is
    /// cut off is freed after the commit. On an error nothing has changed.
    pub fn set_len(&mut self, ino: u32, len: u64) -> Result<(), Error> {
        self.check_change()?;
        self.grow_table(ino)?;
        let mut s = self.inode(ino)?.data;
        if len > MAX_SIZE {
            return Err(Error::TooLarge);
        }
        if len > s.size {
            self.grow(&mut s, len)?;
        } else if len < s.size {
            self.shrink(&mut s, len)?;
        } else {
            return Ok(());
        }
        self.inodes[ino as usize].data = s;
        self.dirty_inodes.insert(ino);
        Ok(())
    }

    /// Makes `data` the whole contents of `ino`. On an error the old contents are untouched.
    pub fn replace(&mut self, ino: u32, data: &[u8]) -> Result<(), Error> {
        self.check_change()?;
        self.grow_table(ino)?;
        let old = self.inode(ino)?.data;
        let mut new = Stream::default();
        self.write_stream(&mut new, 0, data, true)?;
        self.detach(old.root, height_for(old.size));
        self.inodes[ino as usize].data = new;
        self.dirty_inodes.insert(ino);
        self.spill()
    }

    /// Gives `to` the contents of `from`, which becomes empty. Constant time: no block is read
    /// or written.
    pub fn transfer(&mut self, from: u32, to: u32) -> Result<(), Error> {
        self.check_change()?;
        self.grow_table(from)?;
        self.grow_table(to)?;
        let moved = self.inode(from)?.data;
        let old = self.inode(to)?.data;
        if from == to {
            return Err(Error::TooLarge);
        }
        self.detach(old.root, height_for(old.size));
        self.inodes[to as usize].data = moved;
        self.inodes[from as usize].data = Stream::default();
        self.dirty_inodes.insert(from);
        self.dirty_inodes.insert(to);
        Ok(())
    }

    /// Frees an inode and its contents. Freeing what is free does nothing.
    pub fn remove(&mut self, ino: u32) -> Result<(), Error> {
        self.check_change()?;
        let Some(i) = self.inodes.get(ino as usize).copied() else {
            return Ok(());
        };
        if i == Inode::default() {
            return Ok(());
        }
        self.detach(i.data.root, height_for(i.data.size));
        self.inodes[ino as usize] = Inode::default();
        self.dirty_inodes.insert(ino);
        Ok(())
    }

    /// The contents of the metadata stream.
    pub fn read_meta(&mut self) -> Result<Vec<u8>, Error> {
        // it has no holes, so a size the volume could not hold is damage, not something to allocate
        if self.meta.size > MAX_META.min(self.total_blocks * BS) {
            return Err(Error::Corrupt("metadata stream of an impossible size"));
        }
        let len = usize::try_from(self.meta.size).map_err(|_| Error::TooLarge)?;
        let mut out = Vec::new();
        out.try_reserve_exact(len).map_err(|_| Error::OutOfMemory)?;
        out.resize(len, 0);
        self.read_stream(self.meta, 0, &mut out)?;
        Ok(out)
    }

    /// Replaces the contents of the metadata stream.
    pub fn write_meta(&mut self, data: &[u8]) -> Result<(), Error> {
        self.check_change()?;
        let old = self.meta;
        let mut new = Stream::default();
        self.write_stream(&mut new, 0, data, false)?;
        self.detach(old.root, height_for(old.size));
        self.meta = new;
        self.meta_dirty = true;
        Ok(())
    }

    /// Makes the running transaction durable; `clock` is stored with it. Nothing is written when
    /// there is nothing to commit. After an error the volume refuses all further use.
    pub fn commit(&mut self, clock: u64) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        if self.dirty_inodes.is_empty()
            && !self.meta_dirty
            && self.fresh.is_empty()
            && self.freed.is_empty()
            && self.detached.is_empty()
        {
            return Ok(());
        }
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let done = self.commit_inner(clock);
        if done.is_err() {
            self.poisoned = true;
        }
        done
    }

    fn commit_inner(&mut self, clock: u64) -> Result<(), Error> {
        // the table blocks that hold a changed record, each written once
        let leaves: BTreeSet<usize> = self
            .dirty_inodes
            .iter()
            .map(|&n| n as usize / INODES_PER_BLOCK)
            .collect();
        let mut table = self.itable;
        let mut block = [0u8; BLOCK_SIZE];
        for leaf in leaves {
            let recs = &self.inodes[leaf * INODES_PER_BLOCK..(leaf + 1) * INODES_PER_BLOCK];
            for (rec, out) in recs.iter().zip(block.chunks_exact_mut(INODE_SIZE)) {
                rec.encode(out);
            }
            self.write_stream(&mut table, leaf as u64 * BS, &block, false)?;
        }
        self.itable = table;
        self.write_fresh()?;
        self.dev.flush()?;
        self.stats.flushes += 1;
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::Corrupt("generation counter exhausted"))?;
        let sb = Super {
            state: STATE_IN_USE,
            total_blocks: self.total_blocks,
            generation,
            clock,
            itable: self.itable,
            meta: self.meta,
        };
        let slot = generation % 2;
        let written = sb.encode();
        self.dev.write_block(slot, &written)?;
        self.stats.device_writes += 1;
        self.dev.flush()?;
        self.stats.flushes += 1;
        // nothing points at a superblock with a checksum, so a write of it that the device dropped
        // would show only as the previous generation at the next mount: it is read back instead
        self.dev.read_block(slot, &mut block)?;
        self.stats.device_reads += 1;
        if block != written {
            return Err(Error::Checksum { block: slot as u32 });
        }
        self.generation = generation;
        self.clock = clock;
        self.dirty_inodes.clear();
        self.meta_dirty = false;
        for b in self.freed.drain(..) {
            self.map.release(b);
        }
        self.reclaim.append(&mut self.detached);
        Ok(())
    }

    /// Frees some of the blocks of removed contents; true if more are waiting.
    pub fn idle(&mut self) -> bool {
        for _ in 0..IDLE_BUDGET {
            if self.reclaim.is_empty() {
                return false;
            }
            self.reclaim_one();
        }
        !self.reclaim.is_empty()
    }

    fn reclaim_one(&mut self) {
        let Some((p, h)) = self.reclaim.pop() else {
            return;
        };
        if h > 0 {
            let mut node = [0u8; BLOCK_SIZE];
            // what cannot be read cannot be walked: those blocks stay taken until the next mount
            if self.read_ptr(p, &mut node).is_ok() {
                for c in 0..FANOUT as usize {
                    let child = Ptr::get(&node, c * 8);
                    if child.is_null() {
                        continue;
                    }
                    if h == 1 {
                        self.map.release(child.block);
                    } else {
                        self.reclaim.push((child, h - 1));
                    }
                }
            }
        }
        self.map.release(p.block);
    }

    fn detach(&mut self, p: Ptr, h: u8) {
        if p.is_null() {
            return;
        }
        if h == 0 {
            self.free_block(p.block);
        } else {
            self.detached.push((p, h));
        }
    }

    /// The running transaction stops using `block`.
    fn free_block(&mut self, block: u32) {
        if self.fresh.remove(&block).is_some() {
            // it never reached the device and no committed state knows it: free at once
            self.map.release(block);
        } else {
            self.freed.push(block);
        }
    }

    /// Stores new contents for the block `old` points at (or for a new block) and returns the
    /// pointer to them. A block of this transaction that is still in memory is changed in place;
    /// anything else gets a new block and `old` is freed.
    fn put_block(&mut self, old: Ptr, data: &Block) -> Result<Ptr, Error> {
        if !old.is_null() {
            if let Some(b) = self.fresh.get_mut(&old.block) {
                b.copy_from_slice(data);
                return Ok(Ptr {
                    block: old.block,
                    crc: block_crc(old.block, data),
                });
            }
        }
        let block = self.map.take()?;
        let mut b = Box::new([0u8; BLOCK_SIZE]);
        b.copy_from_slice(data);
        self.fresh.insert(block, b);
        if !old.is_null() {
            self.freed.push(old.block);
        }
        Ok(Ptr {
            block,
            crc: block_crc(block, data),
        })
    }

    /// Writes out the blocks held in memory, neighbours in one request, and moves them into the
    /// page cache.
    fn write_fresh(&mut self) -> Result<(), Error> {
        let mut run = vec![0u8; RUN * BLOCK_SIZE];
        let (mut first, mut n) = (0u32, 0usize);
        for (&block, data) in &self.fresh {
            if n > 0 && (n == RUN || block != first + n as u32) {
                self.dev
                    .write_blocks(u64::from(first), &run[..n * BLOCK_SIZE])?;
                n = 0;
            }
            if n == 0 {
                first = block;
            }
            run[n * BLOCK_SIZE..(n + 1) * BLOCK_SIZE].copy_from_slice(&data[..]);
            n += 1;
        }
        if n > 0 {
            self.dev
                .write_blocks(u64::from(first), &run[..n * BLOCK_SIZE])?;
        }
        self.stats.device_writes += self.fresh.len() as u64;
        for (block, data) in core::mem::take(&mut self.fresh) {
            self.cache.put(block, block_crc(block, &data), &data);
        }
        Ok(())
    }

    /// Keeps the memory a transaction uses bounded. New blocks are not reachable from the last
    /// commit, so they may be written at any time before the next one.
    fn spill(&mut self) -> Result<(), Error> {
        if self.fresh.len() < SPILL {
            return Ok(());
        }
        let done = self.write_fresh();
        if done.is_err() {
            self.poisoned = true;
        }
        done
    }

    /// Reads the block `p` points at, verified against `p`.
    fn read_ptr(&mut self, p: Ptr, out: &mut Block) -> Result<(), Error> {
        if p.is_null() {
            out.fill(0);
            return Ok(());
        }
        if let Some(b) = self.fresh.get(&p.block) {
            out.copy_from_slice(&b[..]);
            return Ok(());
        }
        if let Some(b) = self.cache.get(p.block, p.crc) {
            out.copy_from_slice(b);
            self.stats.cache_hits += 1;
            return Ok(());
        }
        if u64::from(p.block) >= self.total_blocks || p.block < 2 {
            return Err(Error::Corrupt("pointer outside the volume"));
        }
        self.dev.read_block(u64::from(p.block), out)?;
        self.stats.device_reads += 1;
        if block_crc(p.block, out) != p.crc {
            return Err(Error::Checksum { block: p.block });
        }
        self.cache.put(p.block, p.crc, out);
        Ok(())
    }

    /// The pointers to leaves `first..first + out.len()` of a tree of height `h` rooted at `p`,
    /// whose first leaf is number `base`. `out` starts as null pointers.
    fn leaf_ptrs(
        &mut self,
        p: Ptr,
        h: u8,
        base: u64,
        first: u64,
        out: &mut [Ptr],
    ) -> Result<(), Error> {
        if p.is_null() {
            return Ok(());
        }
        let end = first + out.len() as u64;
        if h == 0 {
            if (first..end).contains(&base) {
                out[(base - first) as usize] = p;
            }
            return Ok(());
        }
        let mut node = [0u8; BLOCK_SIZE];
        self.read_ptr(p, &mut node)?;
        let step = span(h - 1);
        let lo = first.saturating_sub(base) / step;
        let hi = ((end - 1 - base) / step).min(FANOUT - 1);
        for c in lo..=hi {
            self.leaf_ptrs(
                Ptr::get(&node, c as usize * 8),
                h - 1,
                base + c * step,
                first,
                out,
            )?;
        }
        Ok(())
    }

    fn read_stream(&mut self, s: Stream, offset: u64, buf: &mut [u8]) -> Result<(), Error> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset + buf.len() as u64;
        let mut leaf = offset / BS;
        let last = (end - 1) / BS;
        let mut run = vec![0u8; RUN * BLOCK_SIZE];
        while leaf <= last {
            let n = (last - leaf + 1).min(RUN as u64) as usize;
            let mut ptrs = [Ptr::NULL; RUN];
            let ptrs = &mut ptrs[..n];
            self.leaf_ptrs(s.root, height_for(s.size), 0, leaf, ptrs)?;
            let run = &mut run[..n * BLOCK_SIZE];
            let (blocks, _) = run.as_chunks_mut::<BLOCK_SIZE>();
            let mut i = 0;
            while i < n {
                let p = ptrs[i];
                let in_memory = p.is_null()
                    || self.fresh.contains_key(&p.block)
                    || self.cache.contains(p.block, p.crc);
                if in_memory {
                    self.read_ptr(p, &mut blocks[i])?;
                    i += 1;
                    continue;
                }
                // neighbours on the disk that are not in memory come in one request
                let mut k = 1;
                while i + k < n {
                    let q = ptrs[i + k];
                    if q.is_null()
                        || q.block != p.block.wrapping_add(k as u32)
                        || self.fresh.contains_key(&q.block)
                        || self.cache.contains(q.block, q.crc)
                    {
                        break;
                    }
                    k += 1;
                }
                if p.block < 2 || u64::from(p.block) + k as u64 > self.total_blocks {
                    return Err(Error::Corrupt("pointer outside the volume"));
                }
                self.dev
                    .read_blocks(u64::from(p.block), blocks[i..i + k].as_flattened_mut())?;
                self.stats.device_reads += k as u64;
                for (q, data) in ptrs[i..i + k].iter().zip(&blocks[i..i + k]) {
                    if block_crc(q.block, data) != q.crc {
                        return Err(Error::Checksum { block: q.block });
                    }
                    self.cache.put(q.block, q.crc, data);
                }
                i += k;
            }
            let run_start = leaf * BS;
            let from = offset.max(run_start);
            let to = end.min(run_start + (n as u64) * BS);
            buf[(from - offset) as usize..(to - offset) as usize]
                .copy_from_slice(&run[(from - run_start) as usize..(to - run_start) as usize]);
            leaf += n as u64;
        }
        Ok(())
    }

    /// Reads what a change to leaves `first..=last` of a tree will need from the old tree: every
    /// indirect block on the way, and the leaves in `partial`.
    fn load(
        &mut self,
        p: Ptr,
        h: u8,
        base: u64,
        (first, last): (u64, u64),
        partial: &[u64],
        out: &mut Loaded,
    ) -> Result<(), Error> {
        if p.is_null() || (h == 0 && !partial.contains(&base)) {
            return Ok(());
        }
        let mut b = Box::new([0u8; BLOCK_SIZE]);
        self.read_ptr(p, &mut b)?;
        if h > 0 {
            let step = span(h - 1);
            let lo = first.saturating_sub(base) / step;
            let hi = ((last - base) / step).min(FANOUT - 1);
            for c in lo..=hi {
                let child = Ptr::get(&b[..], c as usize * 8);
                self.load(child, h - 1, base + c * step, (first, last), partial, out)?;
            }
        }
        out.insert(p.block, b);
        Ok(())
    }

    /// Raises the height of a stream's tree to what `len` bytes need, and sets its size.
    fn grow(&mut self, s: &mut Stream, len: u64) -> Result<(), Error> {
        let (have, want) = (height_for(s.size), height_for(len));
        if !s.root.is_null() && want > have {
            self.ensure_space(u64::from(want - have))?;
            for _ in have..want {
                let mut node = [0u8; BLOCK_SIZE];
                s.root.put(&mut node, 0);
                s.root = self.put_block(Ptr::NULL, &node)?;
            }
        }
        s.size = len;
        Ok(())
    }

    fn shrink(&mut self, s: &mut Stream, len: u64) -> Result<(), Error> {
        let h = height_for(s.size);
        if len == 0 {
            self.detach(s.root, h);
            *s = Stream::default();
            return Ok(());
        }
        let keep = leaves_for(len);
        let edge = keep - 1;
        let mut loaded = Loaded::new();
        let tail = (len % BS) as usize;
        let partial: &[u64] = if tail != 0 { &[edge] } else { &[] };
        self.load(s.root, h, 0, (edge, edge), partial, &mut loaded)?;
        let mut root = self.cut(s.root, h, 0, keep, tail, &loaded)?;
        // what is left fits a lower tree: the levels above it hold one pointer, to child 0
        for level in (height_for(len) + 1..=h).rev() {
            if root.is_null() {
                break;
            }
            let mut node = [0u8; BLOCK_SIZE];
            // what `cut` has just changed is in `fresh`; only an untouched root is in `loaded`
            match loaded
                .get(&root.block)
                .filter(|_| !self.fresh.contains_key(&root.block))
            {
                Some(b) => node.copy_from_slice(&b[..]),
                None => self.read_ptr(root, &mut node)?,
            }
            debug_assert!(level > 0);
            self.free_block(root.block);
            root = Ptr::get(&node, 0);
        }
        *s = Stream { size: len, root };
        Ok(())
    }

    /// Cuts the subtree at `p` down to the leaves before `keep`, zeroing the last one from `tail`
    /// on if `tail` is not 0. Everything read comes from `loaded`.
    fn cut(
        &mut self,
        p: Ptr,
        h: u8,
        base: u64,
        keep: u64,
        tail: usize,
        loaded: &Loaded,
    ) -> Result<Ptr, Error> {
        if p.is_null() {
            return Ok(p);
        }
        if h == 0 {
            if tail == 0 {
                return Ok(p);
            }
            let mut leaf = **loaded
                .get(&p.block)
                .ok_or(Error::Corrupt("leaf was not loaded"))?;
            leaf[tail..].fill(0);
            return self.put_block(p, &leaf);
        }
        let mut node = **loaded
            .get(&p.block)
            .ok_or(Error::Corrupt("indirect block was not loaded"))?;
        let before = node;
        let step = span(h - 1);
        let edge = (keep - 1 - base) / step;
        for c in edge + 1..FANOUT {
            let at = c as usize * 8;
            self.detach(Ptr::get(&node, at), h - 1);
            Ptr::NULL.put(&mut node, at);
        }
        let at = edge as usize * 8;
        let child = self.cut(
            Ptr::get(&node, at),
            h - 1,
            base + edge * step,
            keep,
            tail,
            loaded,
        )?;
        child.put(&mut node, at);
        if node == before {
            return Ok(p);
        }
        self.put_block(p, &node)
    }

    /// Writes into a stream. With `check_space` the blocks needed are checked against the free
    /// space first; without it (the commit's own writes) the reserve may be used. Either way a
    /// read error or NoSpace from the check leaves everything as it was.
    fn write_stream(
        &mut self,
        s: &mut Stream,
        offset: u64,
        data: &[u8],
        check_space: bool,
    ) -> Result<(), Error> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(Error::TooLarge)?;
        if end > MAX_SIZE {
            return Err(Error::TooLarge);
        }
        if data.is_empty() {
            if end > s.size {
                self.grow(s, end)?;
            }
            return Ok(());
        }
        let (first, last) = (offset / BS, (end - 1) / BS);
        let new_size = s.size.max(end);
        let h = height_for(new_size);
        if check_space {
            let leaves = last - first + 1;
            // the leaves, and on every level the indirect blocks above them; a taller tree also
            // needs the levels that put the old root below the new one
            let indirect = u64::from(h) * (leaves / FANOUT + 2) + u64::from(h);
            self.ensure_space(leaves + indirect)?;
        }
        let mut partial = [u64::MAX; 2];
        if offset % BS != 0 || (end < (first + 1) * BS && end < s.size) {
            partial[0] = first;
        }
        if end % BS != 0 && end < s.size {
            partial[1] = last;
        }
        let mut loaded = Loaded::new();
        let have = height_for(s.size);
        // an append past the last leaf still goes through the old tree's indirect blocks
        if first < span(have) {
            let old_last = last.min(span(have) - 1);
            self.load(s.root, have, 0, (first, old_last), &partial, &mut loaded)?;
        }
        // nothing below reads the disk
        let mut grown = *s;
        self.grow(&mut grown, new_size)?;
        grown.root = self.write_tree(grown.root, h, 0, offset, data, &loaded)?;
        *s = grown;
        Ok(())
    }

    fn write_tree(
        &mut self,
        p: Ptr,
        h: u8,
        base: u64,
        offset: u64,
        data: &[u8],
        loaded: &Loaded,
    ) -> Result<Ptr, Error> {
        let end = offset + data.len() as u64;
        if h == 0 {
            let start = base * BS;
            let from = offset.max(start);
            let to = end.min(start + BS);
            let mut leaf = [0u8; BLOCK_SIZE];
            if (from, to) != (start, start + BS) {
                if let Some(old) = loaded.get(&p.block).filter(|_| !p.is_null()) {
                    leaf.copy_from_slice(&old[..]);
                } else if let Some(old) = self.fresh.get(&p.block).filter(|_| !p.is_null()) {
                    leaf.copy_from_slice(&old[..]);
                }
            }
            leaf[(from - start) as usize..(to - start) as usize]
                .copy_from_slice(&data[(from - offset) as usize..(to - offset) as usize]);
            return self.put_block(p, &leaf);
        }
        let mut node = [0u8; BLOCK_SIZE];
        if !p.is_null() {
            match loaded.get(&p.block) {
                Some(b) => node.copy_from_slice(&b[..]),
                // an indirect block this very operation made, to make the tree taller
                None => match self.fresh.get(&p.block) {
                    Some(b) => node.copy_from_slice(&b[..]),
                    None => return Err(Error::Corrupt("indirect block was not loaded")),
                },
            }
        }
        let step = span(h - 1);
        let (first, last) = (offset / BS, (end - 1) / BS);
        let lo = first.saturating_sub(base) / step;
        let hi = ((last - base) / step).min(FANOUT - 1);
        for c in lo..=hi {
            let at = c as usize * 8;
            let child = self.write_tree(
                Ptr::get(&node, at),
                h - 1,
                base + c * step,
                offset,
                data,
                loaded,
            )?;
            child.put(&mut node, at);
        }
        self.put_block(p, &node)
    }
}
