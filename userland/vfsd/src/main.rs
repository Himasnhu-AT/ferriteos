//! The file service: receives requests on its bootstrap endpoint (handle 0), tells clients apart by
//! the badge of the capability they used, and answers over each client's reply endpoint.
//!
//! Who a client acts as is not up to the client: a badge acts as the user it was bound to over the
//! control channel, which is the unbadged send capability (badge 0) that only the creator of the
//! endpoint holds, and passes on to the login authority. Whoever starts sandboxed applications has a
//! narrower one, badge CONTROL_APPS, which can bind nobody but them. A badge nobody bound gets EACCES from its
//! first request and nothing else; there is no default user. Binding, unbinding and the rules
//! around them are in fsserver (host-tested); this program only moves messages. All filesystem
//! logic is in fsproto::server (host-tested); this program only moves messages, capabilities and
//! shared memory.
//!
//! With `--disk` the tree is kept on the block device (see the `persist` crate): a blank disk is
//! formatted, a valid one is mounted and checked, anything else is a fatal error with the reason
//! printed, and every change is committed to the disk before the request that made it is
//! answered. A read-only disk with a filesystem on it is served read-only. Without
//! `--disk` the tree lives in memory only. If `--disk` is given on a machine with no block device
//! the service says so and runs in memory.
#![no_std]
#![no_main]

extern crate alloc;

use core::ptr::{read_volatile, write_volatile};
use ffs::{BLOCK_SIZE, BlockDevice, IoError};
use fsproto::wire::*;
use fsserver::{Buf, Channel, MAX_SESSIONS, Outbox, Sent, Server};
use linked_list_allocator::LockedHeap;
use persist::{Options, Origin};
use sandbox::report::Reports;
use userland::*;

/// The heap of a file service without a disk: the tree (up to FS_CAPACITY) and room to grow a file.
const HEAP_SIZE: usize = 4 * 1024 * 1024;
const FS_CAPACITY: usize = 1024 * 1024;
/// With a disk the heap is shared memory, sized for the disk: the page cache, the block bitmap and
/// the names and inodes of the tree. It is mapped here, above the sessions' buffers, in objects of
/// the largest size the kernel makes; a process may hold 1024 mappings.
const DISK_HEAP_BASE: u64 = SHM_BASE + 0x0100_0000;
const SHM_CHUNK_PAGES: u64 = 64;
const SHM_CHUNK: usize = SHM_CHUNK_PAGES as usize * 4096;
const MAX_DISK_HEAP: usize = 88 * 1024 * 1024;
const MAX_CACHE_BLOCKS: usize = 6144;
/// Address-space spacing of the per-session shared buffers (BUF_SIZE rounded up generously).
const SLOT_STRIDE: u64 = 0x1_0000;
/// What blk_open answers when another process holds the disk.
const EBUSY_BLK: i64 = -16;
/// How long a client has to take a reply before it is treated as dead: as long as the client itself
/// waits for it, so one that is alive but slow to get to its receive is not dropped. Nobody waits
/// for a session's client in the meantime (see [Outbox]).
const REPLY_TIMEOUT_MS: u64 = CALL_TIMEOUT_MS;
/// The clock tick of the kernel.
const TICK_MS: u64 = 10;
/// Refusals of unbound badges that can be waiting to be taken at once; further ones are dropped.
const MAX_REFUSALS: usize = 4;
/// The place in the [Outbox] of the answer to the holder of the applications' control channel.
const APPS_ANSWER: usize = MAX_SESSIONS + MAX_REFUSALS;

/// Freed blocks of common sizes are kept on a list per size and handed out again. The allocator
/// behind it searches its free memory first-fit, which gets slower with every hole the page cache
/// leaves, and a request makes many small allocations.
struct Classes {
    heap: LockedHeap,
    free: [core::sync::atomic::AtomicUsize; CLASSES],
}

/// 16 bytes to 128 KiB, in powers of two.
const CLASSES: usize = 14;

fn class_of(layout: core::alloc::Layout) -> Option<(usize, core::alloc::Layout)> {
    let size = layout.size().max(16).checked_next_power_of_two()?;
    let class = size.trailing_zeros() as usize - 4;
    if class >= CLASSES || layout.align() > size.min(4096) {
        return None;
    }
    let block = core::alloc::Layout::from_size_align(size, size.min(4096)).ok()?;
    Some((class, block))
}

// SAFETY: every block handed out comes from `heap` with a layout that covers the one asked for
// (class_of rounds size up and checks alignment, and gives the same answer when the block comes
// back), and is on at most one list. vfsd has one thread, so the lists are not raced.
unsafe impl core::alloc::GlobalAlloc for Classes {
    // SAFETY: the contract of GlobalAlloc::alloc; see the comment on this impl.
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        use core::sync::atomic::Ordering::Relaxed;
        let Some((class, block)) = class_of(layout) else {
            // SAFETY: the caller's contract, passed on unchanged.
            return unsafe { self.heap.alloc(layout) };
        };
        let head = self.free[class].load(Relaxed);
        if head != 0 {
            // SAFETY: a block on a list is unused, at least 16 bytes long and aligned for a usize,
            // and dealloc stored the next block's address in its first word.
            self.free[class].store(unsafe { *(head as *const usize) }, Relaxed);
            return head as *mut u8;
        }
        // SAFETY: `block` has a non-zero size.
        unsafe { self.heap.alloc(block) }
    }

    // SAFETY: the contract of GlobalAlloc::dealloc; see the comment on this impl.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        use core::sync::atomic::Ordering::Relaxed;
        let Some((class, _)) = class_of(layout) else {
            // SAFETY: a layout without a class was allocated from `heap` as it is.
            return unsafe { self.heap.dealloc(ptr, layout) };
        };
        // SAFETY: the caller has given the block up, and it is large and aligned enough for a usize.
        unsafe { *ptr.cast::<usize>() = self.free[class].load(Relaxed) };
        self.free[class].store(ptr as usize, Relaxed);
    }
}

#[global_allocator]
static ALLOC: Classes = Classes {
    heap: LockedHeap::empty(),
    free: [const { core::sync::atomic::AtomicUsize::new(0) }; CLASSES],
};

#[unsafe(link_section = ".bss.heap")]
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

/// A client's transfer buffer in shared memory. Accessed with volatile reads and writes: the client
/// can modify it at any time, so it is never exposed as a Rust slice.
struct ShmBuf {
    base: *mut u8,
}

impl Buf for ShmBuf {
    fn len(&self) -> usize {
        BUF_SIZE
    }
    fn copy_out(&self, off: usize, dst: &mut [u8]) {
        assert!(off + dst.len() <= BUF_SIZE);
        // single bytes up to the first aligned word, then words, then the bytes that are left
        let head = (off.wrapping_neg() % 8).min(dst.len());
        let (head, rest) = dst.split_at_mut(head);
        let (words, tail) = rest.as_chunks_mut::<8>();
        let mut at = off;
        for d in head {
            *d = self.get::<u8>(at);
            at += 1;
        }
        for w in words {
            *w = self.get::<u64>(at).to_ne_bytes();
            at += 8;
        }
        for d in tail {
            *d = self.get::<u8>(at);
            at += 1;
        }
    }
    fn copy_in(&mut self, off: usize, src: &[u8]) {
        assert!(off + src.len() <= BUF_SIZE);
        let head = (off.wrapping_neg() % 8).min(src.len());
        let (head, rest) = src.split_at(head);
        let (words, tail) = rest.as_chunks::<8>();
        let mut at = off;
        for s in head {
            self.put(at, *s);
            at += 1;
        }
        for w in words {
            self.put(at, u64::from_ne_bytes(*w));
            at += 8;
        }
        for s in tail {
            self.put(at, *s);
            at += 1;
        }
    }
}

impl ShmBuf {
    fn get<T: Copy>(&self, at: usize) -> T {
        assert!(at + size_of::<T>() <= BUF_SIZE && at.is_multiple_of(align_of::<T>()));
        // SAFETY: base..base+BUF_SIZE is the mapped buffer, base is page-aligned, and the value
        // lies inside it and is aligned (checked above). Only called for u8 and u64, for which
        // any bit pattern a client may put there is valid.
        unsafe { read_volatile(self.base.add(at).cast::<T>()) }
    }
    fn put<T: Copy>(&mut self, at: usize, value: T) {
        assert!(at + size_of::<T>() <= BUF_SIZE && at.is_multiple_of(align_of::<T>()));
        // SAFETY: as in get; the shared object was mapped writable.
        unsafe { write_volatile(self.base.add(at).cast::<T>(), value) };
    }
}

/// The disk behind the block-device system calls, in 4 KiB filesystem blocks.
struct KernelDisk {
    blocks: u64,
}

/// Most bytes one block system call moves.
const BLK_RUN: usize = BLK_MAX_BLOCKS * BLOCK_SIZE;

impl BlockDevice for KernelDisk {
    fn block_count(&self) -> u64 {
        self.blocks
    }
    fn read_block(&mut self, block: u64, buf: &mut [u8; BLOCK_SIZE]) -> Result<(), IoError> {
        if block >= self.blocks {
            return Err(IoError::OutOfRange);
        }
        match blk_read(block, buf) {
            0 => Ok(()),
            _ => Err(IoError::Device),
        }
    }
    fn write_block(&mut self, block: u64, buf: &[u8; BLOCK_SIZE]) -> Result<(), IoError> {
        if block >= self.blocks {
            return Err(IoError::OutOfRange);
        }
        match blk_write(block, buf) {
            0 => Ok(()),
            _ => Err(IoError::Device),
        }
    }
    fn read_blocks(&mut self, first: u64, buf: &mut [u8]) -> Result<(), IoError> {
        for (i, run) in buf.chunks_mut(BLK_RUN).enumerate() {
            if blk_read(first + (i * BLK_MAX_BLOCKS) as u64, run) != 0 {
                return Err(IoError::Device);
            }
        }
        Ok(())
    }
    fn write_blocks(&mut self, first: u64, buf: &[u8]) -> Result<(), IoError> {
        for (i, run) in buf.chunks(BLK_RUN).enumerate() {
            if blk_write(first + (i * BLK_MAX_BLOCKS) as u64, run) != 0 {
                return Err(IoError::Device);
            }
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        match blk_flush() {
            0 => Ok(()),
            _ => Err(IoError::Device),
        }
    }
}

fn fatal(what: &str) -> ! {
    print(what);
    exit(1)
}

/// The disk of this run, claimed but not looked at yet.
struct Claimed {
    disk: KernelDisk,
    read_only: bool,
}

/// Claims the block device. None when the machine has none, which is said out loud; any other
/// problem is fatal. Runs before there is a heap, so it must not allocate.
fn claim_disk() -> Option<Claimed> {
    let (blocks, read_only) = blk_open();
    if blocks == ENODEV {
        print("vfsd: no block device: files live in memory only and are lost at power off\n");
        return None;
    }
    if blocks <= 0 {
        print(match blocks {
            EBUSY_BLK => "vfsd: cannot claim the disk: another process holds it\n",
            _ => "vfsd: cannot claim the disk: the kernel does not allow it\n",
        });
        exit(1);
    }
    Some(Claimed {
        disk: KernelDisk {
            blocks: blocks as u64,
        },
        read_only,
    })
}

/// How much heap a file service for a disk of `blocks` blocks gets, and how many of its blocks
/// the page cache may hold.
fn disk_memory(blocks: u64) -> (usize, usize) {
    let bytes = usize::try_from(blocks)
        .unwrap_or(usize::MAX)
        .saturating_mul(BLOCK_SIZE);
    let cache = (bytes / BLOCK_SIZE).min(MAX_CACHE_BLOCKS);
    let tree = 3 * (bytes / 8).clamp(1 << 20, persist::MAX_METADATA);
    let heap = (8 << 20) + cache * (BLOCK_SIZE + 64) + bytes / BLOCK_SIZE / 8 + tree;
    (heap.min(MAX_DISK_HEAP).next_multiple_of(SHM_CHUNK), cache)
}

/// Maps `size` bytes of shared memory at DISK_HEAP_BASE and makes them the heap.
fn init_disk_heap(size: usize) {
    for at in (0..size).step_by(SHM_CHUNK) {
        let h = shm_create(SHM_CHUNK_PAGES);
        if h < 0 || shm_map(h as u64, DISK_HEAP_BASE + at as u64) < 0 {
            print("vfsd: FATAL: not enough memory for the file service\n");
            exit(1);
        }
        // the mapping keeps the memory
        cap_close(h as u64);
    }
    // SAFETY: DISK_HEAP_BASE..+size was mapped writable just now, holds nothing else, is never
    // unmapped, and is handed to the allocator exactly once, before any allocation.
    unsafe { ALLOC.heap.lock().init(DISK_HEAP_BASE as *mut u8, size) };
}

/// Brings the disk up as the policy in `persist` says. A disk that cannot be used is fatal, and
/// nothing is written to one that failed verification.
fn open_disk(claimed: Claimed, cache_blocks: usize, server: &mut Server) {
    let blocks = claimed.disk.blocks;
    let options = Options {
        read_only: claimed.read_only,
        cache_blocks,
        ..Options::default()
    };
    match persist::open(claimed.disk, options) {
        Ok(o) => {
            let stats = o.vfs.fs_stats().unwrap_or_default();
            let (generation, bytes) = (stats.generation, o.vfs.used_bytes());
            match o.origin {
                Origin::Formatted => print(&alloc::format!(
                    "vfsd: formatted a blank disk ({blocks} blocks of 4096 bytes)\n"
                )),
                Origin::Mounted if claimed.read_only => print(&alloc::format!(
                    "vfsd: mounted the disk read-only: filesystem check clean, generation {generation} ({bytes} bytes of files)\n"
                )),
                Origin::Mounted => print(&alloc::format!(
                    "vfsd: mounted the disk: filesystem check clean, generation {generation} ({bytes} bytes of files)\n"
                )),
            }
            *server.vfs_mut() = o.vfs;
        }
        Err(e) => fatal(&alloc::format!(
            "vfsd: FATAL: the disk is not usable and was left untouched: {e}\n"
        )),
    }
}

/// Makes whatever has changed durable (nothing happens when nothing has, and never without a
/// disk). Failing to is fatal: stopping is better than telling clients that data is safe when it
/// is not.
fn commit(server: &mut Server) {
    if let Err(e) = server.vfs_mut().commit() {
        print(&alloc::format!(
            "vfsd: FATAL: cannot save the tree to the disk: {e}\n"
        ));
        exit(3);
    }
}

#[derive(Clone, Copy)]
struct Link {
    /// Send capability for answering this client (-1 = none yet).
    reply: i64,
    base: Option<*mut u8>,
    /// The slot's address range holds a mapping (it is unmapped when the session ends, so the slot
    /// can be used again).
    mapped: bool,
}

/// An answer its client has not taken yet.
struct Owed {
    /// The capability to answer on. A session's belongs to its [Link]; a refusal's belongs to this.
    to: i64,
    reply: Reply,
    /// The capability handed over with the reply (Delegate), closed once the answer is settled.
    xfer: u64,
    badge: u64,
    gave: Gave,
}

/// What a request left behind that its client can only learn of from the answer. It is undone if the
/// answer is never taken: nobody else knows of it.
#[derive(Clone, Copy)]
enum Gave {
    Nothing,
    /// The file that Open opened.
    File(u32),
    /// The badge that Delegate made.
    Session(u64),
}

/// Answers on a control channel. The holder of the root channel is trusted to be receiving, and is
/// waited for; the one who starts applications is served like any client, through the outbox.
fn answer_control(
    server: &mut Server,
    links: &mut [Link; MAX_SESSIONS],
    outbox: &mut Outbox<Owed>,
    (channel, ctl_reply): (Channel, &mut i64),
    reply: Reply,
    xfer: u64,
) {
    if channel == Channel::Apps {
        let o = Owed {
            to: *ctl_reply,
            reply,
            xfer,
            badge: CONTROL_APPS,
            gave: Gave::Nothing,
        };
        if let Some((o, sent)) = offer(outbox, APPS_ANSWER, o) {
            apps_answered(server, links, outbox, ctl_reply, o, sent);
        }
        return;
    }
    let mut m = [0u8; MAX_MSG];
    let sent = match reply.encode(&mut m) {
        Ok(n) => send_timeout(*ctl_reply as u64, &m[..n], xfer, REPLY_TIMEOUT_MS),
        Err(_) => -1,
    };
    if sent != 0 {
        print("vfsd: control client unresponsive\n");
        cap_close(*ctl_reply as u64);
        *ctl_reply = -1;
    }
}

/// What follows once the holder of the applications' channel has taken an answer, or has not: then it is
/// gone or stuck, and the applications it started end with it.
fn apps_answered(
    server: &mut Server,
    links: &mut [Link; MAX_SESSIONS],
    outbox: &mut Outbox<Owed>,
    ctl_reply: &mut i64,
    o: Owed,
    outcome: Sent,
) {
    if o.xfer != NO_CAP {
        cap_close(o.xfer);
    }
    if outcome != Sent::Taken {
        print("vfsd: whoever starts applications is gone or stuck, ending their sessions\n");
        cap_close(*ctl_reply as u64);
        *ctl_reply = -1;
        end_applications(server, links, outbox);
    }
}

/// Ends every session that was started over the applications' channel.
fn end_applications(
    server: &mut Server,
    links: &mut [Link; MAX_SESSIONS],
    outbox: &mut Outbox<Owed>,
) {
    for badge in server.bound_over(Channel::Apps) {
        let _ = server.unbind(badge); // ENOENT: a delegate that went with its parent
    }
    release_ended(server, links, outbox);
}

/// The first attempt to hand over an answer. Returns it if that settled it; else it is in the outbox.
fn offer(outbox: &mut Outbox<Owed>, key: usize, o: Owed) -> Option<(Owed, Sent)> {
    outbox.offer(key, uptime_ms() + REPLY_TIMEOUT_MS, o, try_reply)
}

/// One attempt to hand a client its answer, with the capability that goes with it. Only a
/// client that is in its receive already gets it: nobody is waited for.
fn try_reply(o: &Owed) -> Sent {
    let mut m = [0u8; MAX_MSG];
    let Ok(n) = o.reply.encode(&mut m) else {
        return Sent::Gone;
    };
    match send_timeout(o.to as u64, &m[..n], o.xfer, 0) {
        0 => Sent::Taken,
        ETIMEDOUT => Sent::Waiting,
        _ => Sent::Gone,
    }
}

/// Lines about sessions that were dropped, for the confined ones and for the others: a client can bring one
/// about with every second request, and an application must not use up what is said about the others.
static DROPPED: [Reports; 2] = [const { Reports::new() }; 2];

fn say_dropped(server: &Server, badge: u64, outcome: Sent) {
    let confined = server.root_of(badge).is_some();
    let Some(unsaid) = DROPPED[usize::from(confined)].admit(uptime_ms()) else {
        return;
    };
    let why = if outcome == Sent::Gone {
        "client exited before taking its answer"
    } else {
        "client unresponsive"
    };
    if unsaid == 0 {
        print(&alloc::format!("vfsd: {why}, dropping session\n"));
    } else {
        print(&alloc::format!(
            "vfsd: {why}, dropping session ({unsaid} more since the last such line)\n"
        ));
    }
}

/// What follows once an answer has been taken or given up on.
fn settle(
    server: &mut Server,
    links: &mut [Link; MAX_SESSIONS],
    outbox: &mut Outbox<Owed>,
    key: usize,
    o: Owed,
    // what the last attempt to hand the answer over came to; nothing is sent from here
    outcome: Sent,
) {
    if key >= MAX_SESSIONS {
        cap_close(o.to as u64); // a refusal: there is no session behind it
        return;
    }
    if outcome != Sent::Taken {
        // the client is gone or stuck: forget it and release what it held open
        say_dropped(server, o.badge, outcome);
        // the session's files are closed with it
        if let Gave::Session(child) = o.gave {
            let _ = server.revoke(o.badge, child);
        }
        release(server, links, outbox, o.badge);
    }
    if o.xfer != NO_CAP {
        cap_close(o.xfer);
    }
}

/// The client attaches a new reply endpoint while an answer is owed to it: it will never take that
/// one, and goes on with its session.
fn withdraw(server: &mut Server, slot: usize, o: Owed) {
    let undone = match o.gave {
        Gave::Nothing => true,
        Gave::File(handle) => server.close_handle(slot, handle),
        Gave::Session(child) => server.revoke(o.badge, child).is_ok(),
    };
    if !undone {
        print("vfsd: cannot undo a request whose answer was not taken\n");
    }
    if o.xfer != NO_CAP {
        cap_close(o.xfer);
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let want_disk = match args(ptr, len) {
        Ok(a) if a.is_empty() => false,
        Ok(a) if a.len() == 1 && a.get(0) == Some("--disk") => true,
        _ => {
            print("usage: vfsd [--disk]\n");
            exit(2)
        }
    };
    let claimed = if want_disk { claim_disk() } else { None };
    let cache_blocks = match &claimed {
        Some(c) => {
            let (heap, cache) = disk_memory(c.disk.blocks);
            init_disk_heap(heap);
            cache
        }
        None => {
            // SAFETY: HEAP is a private static handed to the allocator exactly once, before any
            // allocation (the other initialisation is in the other arm of this match).
            unsafe {
                ALLOC
                    .heap
                    .lock()
                    .init((&raw mut HEAP).cast::<u8>(), HEAP_SIZE)
            };
            0
        }
    };
    let mut server = Server::new(FS_CAPACITY);
    if let Some(c) = claimed {
        open_disk(c, cache_blocks, &mut server);
    }
    // what clients know files by (Ident) is not saved, and a client can outlive this process: the
    // numbers of this run start above anything an earlier run of this boot can have handed out
    let base = (uptime_ms() + 1) << 32;
    server.vfs_mut().set_id_base(base);
    server.set_session_base(base); // the same goes for the numbers of sessions
    let mut links = [Link {
        reply: -1,
        base: None,
        mapped: false,
    }; MAX_SESSIONS];
    print("vfsd: serving\n");
    // the reply endpoints of the two control channels (-1 = not attached)
    let (mut root_reply, mut apps_reply): (i64, i64) = (-1, -1);
    let mut outbox: Outbox<Owed> = Outbox::new();
    let mut buf = [0u8; 256];
    // the storage may have work it put off (freeing the blocks of a large removed file)
    let mut work = true;
    // when that was last done
    let mut worked = 0;
    // the last look for a request found none
    let mut quiet = false;
    loop {
        // a slot whose session has ended is empty before it can be given to another
        release_ended(&server, &mut links, &mut outbox);
        // what a session that ended let go of
        commit(&mut server);
        // one answer is tried again between two requests, and all of them when nobody asks anything
        for _ in 0..if quiet { outbox.len() } else { outbox.due() } {
            let mut outcome = Sent::Waiting;
            let settled = outbox.turn(uptime_ms(), |o| {
                outcome = try_reply(o);
                outcome
            });
            let Some((key, o, _)) = settled else {
                continue;
            };
            work |= outcome != Sent::Taken; // a session may have ended here
            if key == APPS_ANSWER {
                let reply = &mut apps_reply;
                apps_answered(&mut server, &mut links, &mut outbox, reply, o, outcome);
            } else {
                settle(&mut server, &mut links, &mut outbox, key, o, outcome);
            }
        }
        // with answers still to deliver or work put off, only look for a request: until the next tick, or
        // until a client that was not there for its answer comes for it
        let wait = if outbox.is_empty() && !work {
            FOREVER
        } else {
            0
        };
        let (n, cap, badge) = recv_full(0, &mut buf, wait);
        quiet = n == ETIMEDOUT;
        if quiet {
            // not for every client that comes for its answer: once per clock tick is often enough
            let now = uptime_ms();
            if work && (outbox.is_empty() || now >= worked + TICK_MS) {
                work = server.vfs_mut().idle();
                worked = now;
            }
            continue;
        }
        if n < 0 {
            print("vfsd: receive failed\n");
            exit(1);
        }
        let msg = &buf[..n as usize];
        if let Some(channel) = Channel::of(badge) {
            work = true; // unbinding a session closes its files
            let ctl_reply = match channel {
                Channel::Root => &mut root_reply,
                Channel::Apps => &mut apps_reply,
            };
            control(
                &mut server,
                &mut links,
                &mut outbox,
                (channel, ctl_reply),
                msg,
                cap,
            );
            continue;
        }
        let Ok(slot) = server.session_for(badge) else {
            // a badge nobody bound (or too many clients): no session. The only thing a client can
            // be told is the refusal of its attach request, which carries the capability to answer on.
            refuse(&mut outbox, msg, cap, badge);
            continue;
        };
        // long paths are in the session's buffer, if it has one yet
        let window = links[slot].base.map(|base| ShmBuf { base });
        let mut scratch = alloc::vec::Vec::new();
        let window = window.as_ref().map(|w| w as &dyn Buf);
        let req = match fsserver::decode_request(msg, window, &mut scratch) {
            Ok(r) => r,
            Err(_) => {
                if cap >= 0 {
                    cap_close(cap as u64);
                }
                if links[slot].reply >= 0 && outbox.free_key(slot..slot + 1).is_some() {
                    let o = Owed {
                        to: links[slot].reply,
                        reply: Reply::err(EPROTO),
                        xfer: NO_CAP,
                        badge,
                        gave: Gave::Nothing,
                    };
                    if let Some((o, sent)) = offer(&mut outbox, slot, o) {
                        settle(&mut server, &mut links, &mut outbox, slot, o, sent);
                    }
                }
                continue;
            }
        };
        if let Some(old) = outbox.take(slot) {
            // a client waits for each answer before it asks again. One that did not has given up
            // on the answer: attaching a new reply endpoint is fine, anything else ends the session.
            if matches!(req, Request::AttachReply) && cap >= 0 {
                withdraw(&mut server, slot, old);
            } else {
                settle(
                    &mut server,
                    &mut links,
                    &mut outbox,
                    slot,
                    old,
                    Sent::Waiting,
                );
                if cap >= 0 {
                    cap_close(cap as u64);
                }
                continue;
            }
        }
        // reads and lookups are the bulk of the traffic: they need no clock and leave no work behind
        // anything that can let go of a file may leave blocks to free
        work |= !matches!(
            req,
            Request::Read { .. }
                | Request::Stat { .. }
                | Request::Lstat { .. }
                | Request::Fstat { .. }
                | Request::Readlink { .. }
                | Request::ReadDir { .. }
                | Request::Owner { .. }
                | Request::Whoami
                | Request::StatFs
        );
        if req.mutates() {
            // whatever this request changes is stamped with the time it was made
            server.vfs_mut().now = clock_secs();
        }
        let link = &mut links[slot];
        // the capability to hand over with the reply (Delegate), closed here once sent
        let mut xfer = NO_CAP;
        let mut gave = Gave::Nothing;
        let reply = match req {
            Request::Delegate => {
                if cap >= 0 {
                    cap_close(cap as u64);
                }
                if link.reply < 0 {
                    continue;
                }
                match server.delegate(badge) {
                    Ok(child) => {
                        // vfsd's own handle 0 is the unbadged endpoint: derive a send capability for the new badge
                        let c = cap_derive_badged(0, R_SEND | R_GRANT, child);
                        if c < 0 {
                            let _ = server.revoke(badge, child);
                            Reply::err(EMFILE)
                        } else {
                            xfer = c as u64;
                            gave = Gave::Session(child);
                            Reply::new(OK, child, 0)
                        }
                    }
                    Err(e) => Reply::err(e),
                }
            }
            Request::Revoke { badge: child } => {
                if cap >= 0 {
                    cap_close(cap as u64);
                }
                if link.reply < 0 {
                    continue;
                }
                match server.revoke(badge, child) {
                    Ok(()) => {
                        release_ended(&server, &mut links, &mut outbox);
                        Reply::new(OK, 0, 0)
                    }
                    Err(e) => Reply::err(e),
                }
            }
            Request::AttachReply => {
                if cap < 0 {
                    continue; // nothing to answer on
                }
                if link.reply >= 0 {
                    cap_close(link.reply as u64);
                }
                link.reply = cap;
                // the client starts over and attaches its buffer next. The files stay open
                close_window(link);
                match server.session_number(slot) {
                    Some(n) => Reply::new(OK, n, 0),
                    None => Reply::err(EPROTO),
                }
            }
            Request::AttachShm { pages } => {
                if cap < 0 || link.reply < 0 {
                    if cap >= 0 {
                        cap_close(cap as u64);
                    }
                    continue;
                }
                let va = SHM_BASE + slot as u64 * SLOT_STRIDE;
                let r = if pages as usize != BUF_PAGES {
                    Reply::err(EINVAL)
                } else if link.mapped {
                    Reply::err(EBUSY)
                } else if shm_map_exact(cap as u64, va, BUF_PAGES as u64, true) < 0 {
                    // `pages` is only what the client says: the kernel checks the size of the
                    // object and that the capability allows the replies to be written into it
                    Reply::err(EINVAL)
                } else {
                    link.mapped = true;
                    link.base = Some(va as *mut u8);
                    Reply::new(OK, 0, 0)
                };
                cap_close(cap as u64);
                r
            }
            other => {
                if cap >= 0 {
                    cap_close(cap as u64); // requests carry no capability: do not let clients fill our table
                }
                match (link.reply >= 0, link.base) {
                    (true, Some(base)) => {
                        let r = server.handle(slot, other, &mut ShmBuf { base });
                        match other {
                            Request::Open { .. } if r.status == OK => {
                                gave = Gave::File(r.a as u32);
                                r
                            }
                            Request::Lock { handle, exclusive }
                                if r.status == EAGAIN
                                    && release_dead_holders(
                                        &mut server,
                                        &mut links,
                                        &mut outbox,
                                        (slot, handle, exclusive),
                                    ) =>
                            {
                                server.handle(slot, other, &mut ShmBuf { base })
                            }
                            _ => r,
                        }
                    }
                    (true, None) => Reply::err(EPROTO), // not attached to shared memory yet
                    (false, _) => continue,
                }
            }
        };
        // what changed is on the disk before anyone is told it succeeded
        commit(&mut server);
        let o = Owed {
            to: links[slot].reply,
            reply,
            xfer,
            badge,
            gave,
        };
        if o.to < 0 {
            if xfer != NO_CAP {
                cap_close(xfer);
            }
            continue;
        }
        if let Some((o, sent)) = offer(&mut outbox, slot, o) {
            settle(&mut server, &mut links, &mut outbox, slot, o, sent);
        }
    }
}

/// Ends the session of this badge: closes its handles, its reply endpoint and unmaps its window.
fn release(
    server: &mut Server,
    links: &mut [Link; MAX_SESSIONS],
    outbox: &mut Outbox<Owed>,
    badge: u64,
) {
    server.close_session(badge);
    release_ended(server, links, outbox);
}

/// Empties the slots whose session has ended, with whatever else it took along (what it delegated). A
/// slot is given out for the next session as it is, so nothing of the last one may be left in it: a reply
/// endpoint would get answers that are not its client's, and a window would be read as the new client's.
fn release_ended(server: &Server, links: &mut [Link; MAX_SESSIONS], outbox: &mut Outbox<Owed>) {
    for (slot, link) in links.iter_mut().enumerate() {
        if (link.reply >= 0 || link.mapped) && server.badge_of(slot).is_none() {
            release_link(link, outbox, slot);
        }
    }
}

/// A lock was refused: of the sessions holding what is in the way, those whose client has died
/// are ended, which releases their locks. Nobody tells the service that a client was killed, so
/// this is where it is found out. True if a session was ended.
fn release_dead_holders(
    server: &mut Server,
    links: &mut [Link; MAX_SESSIONS],
    outbox: &mut Outbox<Owed>,
    (slot, handle, exclusive): (usize, u32, bool),
) -> bool {
    let mut released = false;
    for holder in server.lock_holders(slot, handle, exclusive) {
        let reply = links[holder].reply;
        if holder != slot && reply >= 0 && peer_dead(reply as u64) == 1 {
            let Some(badge) = server.badge_of(holder) else {
                continue;
            };
            release(server, links, outbox, badge);
            released = true;
        }
    }
    released
}

/// Closes a session slot's reply endpoint and unmaps its shared buffer, so the slot can serve the
/// next client. An answer still owed to the session goes with it.
fn release_link(link: &mut Link, outbox: &mut Outbox<Owed>, slot: usize) {
    if let Some(o) = outbox.take(slot)
        && o.xfer != NO_CAP
    {
        cap_close(o.xfer);
    }
    if link.reply >= 0 {
        cap_close(link.reply as u64);
    }
    link.reply = -1;
    close_window(link);
}

/// Unmaps a session's shared buffer, if it has one.
fn close_window(link: &mut Link) {
    if let Some(base) = link.base.take()
        && shm_unmap(base as u64) < 0
    {
        print("vfsd: cannot unmap a session window\n");
        exit(2);
    }
    link.mapped = false;
}

/// Answers the refusal of an attach request from a badge without a session, and drops anything else.
fn refuse(outbox: &mut Outbox<Owed>, msg: &[u8], cap: i64, badge: u64) {
    if cap < 0 {
        return;
    }
    if matches!(Request::decode(msg), Ok(Request::AttachReply)) {
        let o = Owed {
            to: cap,
            reply: Reply::err(EACCES),
            xfer: NO_CAP,
            badge,
            gave: Gave::Nothing,
        };
        if try_reply(&o) == Sent::Waiting
            && let Some(key) = outbox.free_key(MAX_SESSIONS..MAX_SESSIONS + MAX_REFUSALS)
        {
            outbox.park(key, uptime_ms() + REPLY_TIMEOUT_MS, o);
            return;
        }
    }
    cap_close(cap as u64);
}

/// One message on a control channel.
fn control(
    server: &mut Server,
    links: &mut [Link; MAX_SESSIONS],
    outbox: &mut Outbox<Owed>,
    (channel, ctl_reply): (Channel, &mut i64),
    msg: &[u8],
    cap: i64,
) {
    let req = Request::decode(msg);
    let attach = matches!(req, Ok(Request::AttachReply));
    if attach && cap < 0 {
        return; // nothing to answer on
    }
    if channel == Channel::Apps
        && let Some(old) = outbox.take(APPS_ANSWER)
    {
        // it asks again without having taken its answer: as for a session, only a new reply endpoint
        // is fine then
        let outcome = if attach { Sent::Taken } else { Sent::Waiting };
        apps_answered(server, links, outbox, ctl_reply, old, outcome);
    }
    if attach {
        if *ctl_reply >= 0 {
            cap_close(*ctl_reply as u64);
        }
        *ctl_reply = cap;
        if channel == Channel::Apps {
            // whoever attaches starts anew: nobody tells the service that the last holder died
            end_applications(server, links, outbox);
        }
        let ok = Reply::new(OK, 0, 0);
        answer_control(server, links, outbox, (channel, ctl_reply), ok, NO_CAP);
        return;
    }
    if cap >= 0 {
        cap_close(cap as u64);
    }
    if *ctl_reply < 0 {
        return; // nothing to answer on
    }
    let Ok(req) = req else {
        let refused = Reply::err(EPROTO);
        answer_control(server, links, outbox, (channel, ctl_reply), refused, NO_CAP);
        return;
    };
    let (mut reply, named) = server.control_on(channel, req);
    // a session the service named: the answer carries the capability for it
    let mut xfer = NO_CAP;
    if let Some(badge) = named {
        let c = cap_derive_badged(0, R_SEND | R_GRANT, badge);
        if c < 0 {
            let _ = server.unbind(badge);
            reply = Reply::err(EMFILE);
        } else {
            xfer = c as u64;
        }
    }
    // whoever unbinds a badge hears of it when the sessions that ended have let go of everything
    release_ended(server, links, outbox);
    answer_control(server, links, outbox, (channel, ctl_reply), reply, xfer);
}
