//! virtio-blk driver (polled, one request in flight): 512-byte sector read/write and FLUSH.
//!
//! A caller waiting for the device polls for a moment and then sleeps between polls, so a slow
//! request does not keep its CPU's interrupts masked. A request that exceeds its deadline fails with
//! [BlkError::Timeout] and stays outstanding; later requests wait for it to finish before they touch
//! the queue or the bounce buffer, so the disk works again as soon as the device does.
//!
//! Request validation, status mapping and the 4096-byte block adapter live in the host-tested
//! `blkdev` crate; this file only moves requests across the virtqueue.
use crate::mm::{frame, phys_to_virt, virt_to_phys};
use crate::virtio::{self, Queue, QueueError, Transport};
use blkdev::{
    BLOCK_SIZE, BlkError, BlockDevice, Geometry, SECTOR_SIZE, T_FLUSH, T_IN, T_OUT, request_header,
    status_to_result,
};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use virtq::Buf;

const DEVICE_ID: u32 = 2;
const QN: usize = 8;
const F_RO: u32 = 1 << 5;
const F_FLUSH: u32 = 1 << 9;
/// Pages of the bounce buffer: caller memory is never handed to the device, so a caller bug or a
/// timed-out request cannot make the device scribble over kernel memory it does not own.
const BOUNCE_PAGES: usize = 16;
const BOUNCE_BYTES: usize = BOUNCE_PAGES * 4096;
const STATUS_PENDING: u8 = 0xff; // not a valid virtio-blk status: tells us the device never wrote one
/// How long a waiter polls before it starts sleeping between polls (well under a 10 ms tick).
const SPIN_MS: u64 = 2;
/// How long a request may take before its caller gets [BlkError::Timeout].
const TIMEOUT_MS: u64 = 10_000;
/// How long a later request waits for one that timed out, before it times out itself.
const STALE_WAIT_MS: u64 = 1_000;

/// Gives up the CPU until the next timer tick. Whatever runs meanwhile (the idle thread, if nothing
/// else) has interrupts enabled, also when the caller has them masked. A killed caller sleeps too:
/// it has to see its request through before it can die.
fn sleep_tick() {
    crate::sched::sleep_tick_uninterruptible();
}

#[derive(Debug, PartialEq, Eq)]
pub enum InitError {
    /// No virtio-mmio slot holds a block device.
    NoDevice,
    /// The device rejected our feature set.
    Negotiation,
    NoMemory,
    /// The device does not offer a queue large enough for us.
    Queue,
    /// Config space reports 0 sectors.
    ZeroCapacity,
}

/// The request that took longest since the start: milliseconds, and its type in the lower 32 bits. The file
/// service answers nobody while it waits for the disk, so this says whether a slow answer was the disk's.
static SLOWEST: AtomicU64 = AtomicU64::new(0);

pub struct BlockDev {
    t: Transport,
    geo: Geometry,
    q: Queue<QN>,
    /// request header at +0 (16 bytes), status byte at +16
    io: usize,
    bounce: usize,
}

impl BlockDev {
    /// Probes the virtio-mmio slots for the first block device and brings it up.
    pub fn init() -> Result<BlockDev, InitError> {
        let base = *virtio::find(DEVICE_ID).first().ok_or(InitError::NoDevice)?;
        let (t, offered, accepted) =
            Transport::begin_with(base, F_RO | F_FLUSH).ok_or(InitError::Negotiation)?;
        // config space: capacity (le64, in 512-byte sectors) at offset 0x100; static, so no generation check
        let capacity_sectors =
            virtio::rd(base, 0x100) as u64 | (virtio::rd(base, 0x104) as u64) << 32;
        if capacity_sectors == 0 {
            return Err(InitError::ZeroCapacity);
        }
        let mem = phys_to_virt(frame::alloc_contig(1 + BOUNCE_PAGES).ok_or(InitError::NoMemory)?);
        let q = t.queue::<QN>(0).map_err(|e| match e {
            QueueError::NoMemory => InitError::NoMemory,
            QueueError::Unsupported => InitError::Queue,
        })?;
        t.driver_ok();
        Ok(BlockDev {
            t,
            geo: Geometry {
                capacity_sectors,
                // read-only is a device property: honour it even if the driver did not ack the bit
                read_only: offered & F_RO != 0,
                flush: accepted & F_FLUSH != 0,
            },
            q,
            io: mem,
            bounce: mem + 4096,
        })
    }

    pub fn geometry(&self) -> Geometry {
        self.geo
    }

    /// A request was handed to the device and its completion has not been seen yet.
    fn in_flight(&self) -> bool {
        self.q.outstanding() != 0
    }

    /// Runs one request to completion. `data` is the byte count in the bounce buffer
    /// (device-writable for reads); 0 for FLUSH.
    fn submit(
        &mut self,
        ty: u32,
        sector: u64,
        data: usize,
        device_writes: bool,
    ) -> Result<(), BlkError> {
        let t0 = crate::desktop::uptime_ms();
        self.start(ty, sector, data, device_writes)?;
        self.t.notify(0);
        let done = self.wait_done(TIMEOUT_MS);
        let took = crate::desktop::uptime_ms() - t0;
        SLOWEST.fetch_max(took << 32 | u64::from(ty), Ordering::Relaxed);
        done?;
        // SAFETY: status byte in the io frame, written by the device before the used entry.
        let s = unsafe { ((self.io + 16) as *const u8).read_volatile() };
        status_to_result(s)
    }

    /// Makes sure the queue and the bounce buffer are ours: a request that timed out earlier has
    /// to finish first. The queue is notified again, in case the device never saw that request.
    fn settle(&mut self) -> Result<(), BlkError> {
        if self.q.fault().is_some() {
            return Err(BlkError::DeviceBroken);
        }
        if self.in_flight() {
            self.t.notify(0);
            // its status is dropped: that caller was already told Timeout
            self.wait_done(STALE_WAIT_MS)?;
        }
        Ok(())
    }

    /// Puts one request on the queue, without notifying the device.
    fn start(
        &mut self,
        ty: u32,
        sector: u64,
        data: usize,
        device_writes: bool,
    ) -> Result<(), BlkError> {
        self.settle()?;
        let status = self.io + 16;
        let hdr = request_header(ty, sector);
        // SAFETY: the io frame is private to this driver, and no request is in flight (settle), so
        // the device is not using it.
        unsafe {
            core::ptr::copy_nonoverlapping(hdr.as_ptr(), self.io as *mut u8, hdr.len());
            (status as *mut u8).write_volatile(STATUS_PENDING);
        }
        // the device wants physical addresses
        let pa = |va: usize| virt_to_phys(va) as u64;
        let header = Buf::readable(pa(self.io), hdr.len() as u32);
        let status = Buf::writable(pa(status), 1);
        let added = if data > 0 {
            let bounce = Buf {
                addr: pa(self.bounce),
                len: data as u32,
                device_writes,
            };
            self.q.add(0, &[header, bounce, status])
        } else {
            self.q.add(0, &[header, status])
        };
        // the queue is empty, so this only fails when the device has broken the protocol
        added.map_err(|_| BlkError::DeviceBroken)
    }

    /// Waits until the device has finished the request on the queue, at most `timeout_ms`.
    fn wait_done(&mut self, timeout_ms: u64) -> Result<(), BlkError> {
        let t0 = crate::desktop::uptime_ms();
        loop {
            // the length in the completion is ignored: legacy devices may report it wrong
            match self.q.pop() {
                Ok(None) => {}
                Ok(Some(_)) => {
                    self.t.ack_interrupts();
                    return Ok(());
                }
                Err(_) => {
                    self.t.ack_interrupts();
                    return Err(BlkError::DeviceBroken);
                }
            }
            let waited = crate::desktop::uptime_ms() - t0;
            if waited >= timeout_ms {
                return Err(BlkError::Timeout);
            }
            if waited < SPIN_MS {
                core::hint::spin_loop();
            } else {
                sleep_tick();
            }
        }
    }
}

impl BlockDevice for BlockDev {
    fn capacity_sectors(&self) -> u64 {
        self.geo.capacity_sectors
    }

    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlkError> {
        self.geo.check_io(sector, buf.len(), false)?;
        let mut s = sector;
        for chunk in buf.chunks_mut(BOUNCE_BYTES) {
            self.submit(T_IN, s, chunk.len(), true)?;
            // SAFETY: bounce holds BOUNCE_BYTES >= chunk.len() bytes the device just filled.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.bounce as *const u8,
                    chunk.as_mut_ptr(),
                    chunk.len(),
                )
            };
            s += (chunk.len() / SECTOR_SIZE) as u64;
        }
        Ok(())
    }

    fn write(&mut self, sector: u64, buf: &[u8]) -> Result<(), BlkError> {
        self.geo.check_io(sector, buf.len(), true)?;
        let mut s = sector;
        for chunk in buf.chunks(BOUNCE_BYTES) {
            self.settle()?;
            // SAFETY: bounce holds BOUNCE_BYTES >= chunk.len() bytes and no request is in flight.
            unsafe {
                core::ptr::copy_nonoverlapping(chunk.as_ptr(), self.bounce as *mut u8, chunk.len())
            };
            self.submit(T_OUT, s, chunk.len(), false)?;
            s += (chunk.len() / SECTOR_SIZE) as u64;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), BlkError> {
        self.geo.check_flush()?;
        self.submit(T_FLUSH, 0, 0, false)
    }
}

/// Brings up the disk of a normal boot, without writing to it. A disk that is too small or cannot
/// be read is reported and left unused: the machine boots without it.
#[cfg(not(feature = "selftest"))]
pub fn probe() -> Option<BlockDev> {
    let mut dev = match BlockDev::init() {
        Ok(d) => d,
        Err(InitError::NoDevice) => {
            crate::println!("virtio-blk: no device attached");
            return None;
        }
        Err(e) => panic!("virtio-blk: device present but init failed: {e:?}"),
    };
    // until [install] says otherwise: a disk that fails one of the checks below is still a disk
    ATTACHED.store(true, Ordering::Release);
    let geo = dev.geometry();
    let cap = geo.capacity_sectors;
    if cap < 128 {
        crate::println!(
            "virtio-blk: the disk has {cap} sectors and at least 128 are needed; continuing without it"
        );
        return None;
    }
    let mut sec = [0u8; SECTOR_SIZE];
    for s in [0, cap - 1] {
        if let Err(e) = dev.read(s, &mut sec) {
            crate::println!(
                "virtio-blk: cannot read sector {s}: {e:?}; continuing without the disk"
            );
            return None;
        }
    }
    let mode = if geo.read_only { ", read-only" } else { "" };
    crate::println!("virtio-blk: {cap} sectors{mode}");
    Some(dev)
}

#[cfg(feature = "selftest")]
mod selftest;
#[cfg(feature = "selftest")]
pub use selftest::selftest;

enum Slot {
    Absent,
    Idle(BlockDev),
    /// A thread has taken the device out to run a request, and may be asleep waiting for it.
    Busy(Geometry),
}

/// The one device, kept after the boot self-test for the file service (the driver stays in the
/// kernel, like the network driver: EL0 has no way to map device registers or get DMA memory).
/// The lock is only held to look at or swap the slot, never across a request: see [with_dev].
static DEV: spin::Mutex<Slot> = spin::Mutex::new(Slot::Absent);
/// Threads waiting for the device. While there are any, a newcomer waits too, so a process that
/// issues one request after the other cannot keep the shutdown flush out.
static WAITERS: AtomicUsize = AtomicUsize::new(0);

fn geometry() -> Option<Geometry> {
    crate::sched::without_irq(|| match &*DEV.lock() {
        Slot::Absent => None,
        Slot::Idle(d) => Some(d.geometry()),
        Slot::Busy(g) => Some(*g),
    })
}
/// True when the machine has a block device that the boot brought up.
#[cfg(all(feature = "selftest", feature = "dev-accounts"))]
pub fn present() -> bool {
    geometry().is_some()
}

/// A device was found, whether or not the self-test accepted it.
static ATTACHED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// True when the machine has a block device at all, usable or not. A disk that cannot be used is
/// not the same as no disk: the system on it has accounts, so nothing may run in its place.
pub fn attached() -> bool {
    ATTACHED.load(Ordering::Acquire)
}

const NO_OWNER: u64 = u64::MAX;
/// Thread id of the process that holds the device (see [claim]).
static OWNER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(NO_OWNER);

/// Keeps the device the self-test brought up.
pub fn install(dev: BlockDev) {
    *DEV.lock() = Slot::Idle(dev);
}

#[derive(Debug, PartialEq, Eq)]
pub enum ClaimError {
    NoDevice,
    /// A device is attached and the boot self-test did not accept it.
    Unusable,
    /// Another live process holds the device.
    Busy,
}

/// What the holder of the device is told about it.
pub struct Claim {
    /// Capacity in 4 KiB blocks.
    pub blocks: u64,
    /// The device refuses writes: the holder can only serve what is on it.
    pub read_only: bool,
}

/// Gives the device to process `id` (at most one live holder: two file services on one disk
/// would corrupt it). A holder that has died (`alive` says so) loses it. A read-only device can
/// be claimed like any other; writes to it fail. Callers decide who may ask; this only enforces
/// exclusivity.
pub fn claim(id: u32, alive: impl Fn(u32) -> bool) -> Result<Claim, ClaimError> {
    crate::sched::without_irq(|| {
        let geo = geometry().ok_or(if attached() {
            ClaimError::Unusable
        } else {
            ClaimError::NoDevice
        })?;
        // compare-and-swap: two CPUs may both find the previous holder dead, only one may take over
        let mut cur = OWNER.load(Ordering::Acquire);
        loop {
            if cur != NO_OWNER && cur != u64::from(id) && alive(cur as u32) {
                return Err(ClaimError::Busy);
            }
            match OWNER.compare_exchange(cur, u64::from(id), Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Ok(Claim {
                        blocks: geo.capacity_sectors / blkdev::SECTORS_PER_BLOCK,
                        read_only: geo.read_only,
                    });
                }
                Err(now) => cur = now,
            }
        }
    })
}

/// True when process `id` is the holder.
pub fn holds(id: u32) -> bool {
    OWNER.load(Ordering::Acquire) == u64::from(id)
}

/// Takes the device out of its slot, waiting while another thread (on this or another CPU) has it.
fn take_dev() -> Result<BlockDev, BlkError> {
    let t0 = crate::desktop::uptime_ms();
    let mut waiting = false;
    let r = loop {
        {
            let mut g = DEV.lock();
            match &*g {
                Slot::Absent => break Err(BlkError::DeviceBroken),
                Slot::Idle(d) if waiting || WAITERS.load(Ordering::Relaxed) == 0 => {
                    let busy = Slot::Busy(d.geometry());
                    if let Slot::Idle(d) = core::mem::replace(&mut *g, busy) {
                        break Ok(d);
                    }
                }
                _ => {}
            }
        }
        if crate::sched::killed_user() || crate::desktop::uptime_ms() - t0 >= TIMEOUT_MS {
            break Err(BlkError::Timeout);
        }
        if !waiting {
            waiting = true;
            WAITERS.fetch_add(1, Ordering::Relaxed);
        }
        sleep_tick();
    };
    if waiting {
        WAITERS.fetch_sub(1, Ordering::Relaxed);
    }
    r
}

#[cfg(all(feature = "selftest", feature = "dev-accounts"))]
/// The idle device, taken out of service for a boot self-test: whoever asks for it waits, as behind
/// a slow request, until this is dropped.
pub struct Held(Option<BlockDev>);

#[cfg(all(feature = "selftest", feature = "dev-accounts"))]
pub fn hold() -> Option<Held> {
    crate::sched::without_irq(take_dev)
        .ok()
        .map(|d| Held(Some(d)))
}

#[cfg(all(feature = "selftest", feature = "dev-accounts"))]
impl Drop for Held {
    fn drop(&mut self) {
        if let Some(dev) = self.0.take() {
            crate::sched::without_irq(|| *DEV.lock() = Slot::Idle(dev));
        }
    }
}

#[cfg(all(feature = "selftest", feature = "dev-accounts"))]
/// How many threads are waiting for the device.
pub fn waiters() -> usize {
    WAITERS.load(Ordering::Relaxed)
}

/// Runs f on the device. IRQs stay masked while this thread runs, so a kill cannot tear it down
/// from the timer interrupt with the device taken out; they are served whenever it sleeps.
fn with_dev<R>(f: impl FnOnce(&mut BlockDev) -> Result<R, BlkError>) -> Result<R, BlkError> {
    crate::sched::without_irq(|| {
        let mut dev = take_dev()?;
        let r = f(&mut dev);
        *DEV.lock() = Slot::Idle(dev);
        r
    })
}

/// Reads the filesystem blocks (4096 bytes each) from `block` on that fill `buf`.
pub fn read_blocks(block: u64, buf: &mut [u8]) -> Result<(), BlkError> {
    with_dev(|d| {
        let s = block
            .checked_mul(blkdev::SECTORS_PER_BLOCK)
            .ok_or(BlkError::OutOfRange)?;
        if buf.is_empty() || !buf.len().is_multiple_of(BLOCK_SIZE) {
            return Err(BlkError::BadBlockBuffer);
        }
        d.read(s, buf)
    })
}

/// Writes `buf`, whole filesystem blocks, from block `block` on.
pub fn write_blocks(block: u64, buf: &[u8]) -> Result<(), BlkError> {
    with_dev(|d| {
        let s = block
            .checked_mul(blkdev::SECTORS_PER_BLOCK)
            .ok_or(BlkError::OutOfRange)?;
        if buf.is_empty() || !buf.len().is_multiple_of(BLOCK_SIZE) {
            return Err(BlkError::BadBlockBuffer);
        }
        d.write(s, buf)
    })
}

pub fn flush() -> Result<(), BlkError> {
    with_dev(|d| d.flush())
}

/// Called before the machine stops: makes everything written so far durable. Silent when there is
/// no (writable) device; a failure is reported, there is nothing else left to do about it.
pub fn shutdown_flush() {
    if !geometry().is_some_and(|g| !g.read_only) {
        return;
    }
    let done = flush();
    let slowest = SLOWEST.load(Ordering::Relaxed);
    let what = match slowest as u32 {
        T_FLUSH => "flush",
        T_OUT => "write",
        _ => "read",
    };
    crate::println!(
        "virtio-blk: the slowest request took {} ms ({what})",
        slowest >> 32
    );
    match done {
        Ok(()) => crate::println!("virtio-blk: flushed at shutdown"),
        Err(e) => crate::println!("virtio-blk: FLUSH AT SHUTDOWN FAILED: {e:?}"),
    }
}
