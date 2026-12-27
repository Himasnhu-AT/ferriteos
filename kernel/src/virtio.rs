//! Minimal virtio-mmio transport (legacy v1 and modern v2), polled, shared by all virtio drivers.
//!
//! The split virtqueue itself (descriptors, rings, barriers, validation of what the device writes
//! back) is the host-tested `virtq` crate; this file gives it DMA memory and tells the device where
//! the memory is. When to notify, how long to wait and what to do on a timeout is up to each driver.
use crate::mm::{frame, phys_to_virt};
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};
use virtq::{RING_BYTES, RingMemory, USED_OFFSET, Virtqueue};

pub const MMIO_BASE: usize = crate::mm::mmio(0x0a00_0000);
pub const SLOTS: usize = 32;
pub const STRIDE: usize = 0x200;

pub fn rd(base: usize, off: usize) -> u32 {
    // SAFETY: virtio-mmio register inside the device-mapped window (physical 0x0a00_0000..0x0a00_4000).
    unsafe { ((base + off) as *const u32).read_volatile() }
}
pub fn wr(base: usize, off: usize, v: u32) {
    // SAFETY: virtio-mmio register inside the device-mapped window.
    unsafe { ((base + off) as *mut u32).write_volatile(v) }
}

/// Returns the base addresses of every virtio-mmio device with this device id.
pub fn find(device_id: u32) -> Vec<usize> {
    (0..SLOTS)
        .map(|i| MMIO_BASE + i * STRIDE)
        .filter(|&b| rd(b, 0) == 0x7472_6976 && rd(b, 8) == device_id)
        .collect()
}

/// The two frames of one virtqueue. Only [Transport::queue] makes one, from frames it allocated, and
/// only [free_queue] gives them back.
pub struct Ring {
    pa: usize,
}

impl Ring {
    fn at<T>(&self, off: usize) -> *mut T {
        assert!(off.is_multiple_of(size_of::<T>()) && off + size_of::<T>() <= RING_BYTES);
        (phys_to_virt(self.pa) + off) as *mut T
    }

    fn read<T: Copy>(&self, off: usize) -> T {
        // SAFETY: `at` keeps the access aligned and inside the frames this ring owns; volatile,
        // because the device writes the same memory.
        unsafe { self.at::<T>(off).read_volatile() }
    }

    fn write<T: Copy>(&mut self, off: usize, v: T) {
        // SAFETY: as in `read`.
        unsafe { self.at::<T>(off).write_volatile(v) }
    }
}

impl RingMemory for Ring {
    fn read16(&self, off: usize) -> u16 {
        self.read(off)
    }
    fn read32(&self, off: usize) -> u32 {
        self.read(off)
    }
    fn write16(&mut self, off: usize, v: u16) {
        self.write(off, v)
    }
    fn write32(&mut self, off: usize, v: u32) {
        self.write(off, v)
    }
    fn write64(&mut self, off: usize, v: u64) {
        self.write(off, v)
    }
}

pub type Queue<const N: usize> = Virtqueue<Ring, N>;

#[derive(Debug, PartialEq, Eq)]
pub enum QueueError {
    NoMemory,
    /// The device does not offer a queue of the requested size.
    Unsupported,
}

/// Selects queue `idx` and reads how many descriptors it can have.
fn rd_queue_max(base: usize, idx: u32) -> u32 {
    wr(base, 0x30, idx);
    rd(base, 0x34)
}

/// Frees the memory of a queue. Only after the device has been reset: until then it may write there.
pub fn free_queue<const N: usize>(q: Queue<N>) {
    let ring = q.into_memory();
    frame::free(ring.pa);
    frame::free(ring.pa + 4096);
}

#[derive(Clone, Copy)]
pub struct Transport {
    pub base: usize,
    pub version: u32,
}

impl Transport {
    /// Reset + feature negotiation (we accept no optional features except VERSION_1).
    pub fn begin(base: usize) -> Option<Self> {
        Self::begin_with(base, 0).map(|(t, _, _)| t)
    }

    /// Like `begin`, but also accepts the device-specific feature bits (0..32) in `want` that the
    /// device offers. Returns the transport, the offered low feature word and the accepted one.
    pub fn begin_with(base: usize, want: u32) -> Option<(Self, u32, u32)> {
        let version = rd(base, 4);
        wr(base, 0x70, 0);
        wr(base, 0x70, 1 | 2); // ACKNOWLEDGE | DRIVER
        let (offered, accepted);
        if version == 2 {
            wr(base, 0x14, 0);
            offered = rd(base, 0x10);
            accepted = offered & want;
            wr(base, 0x24, 1);
            wr(base, 0x20, 1); // VIRTIO_F_VERSION_1
            wr(base, 0x24, 0);
            wr(base, 0x20, accepted);
            wr(base, 0x70, 1 | 2 | 8); // FEATURES_OK
            if rd(base, 0x70) & 8 == 0 {
                return None;
            }
        } else {
            // legacy: a single 32-bit feature word, no FEATURES_OK handshake
            offered = rd(base, 0x10);
            accepted = offered & want;
            if want != 0 {
                wr(base, 0x20, accepted);
            }
        }
        Some((Transport { base, version }, offered, accepted))
    }

    /// Allocates queue `idx` with `N` descriptors and hands its memory to the device.
    pub fn queue<const N: usize>(&self, idx: u32) -> Result<Queue<N>, QueueError> {
        if rd_queue_max(self.base, idx) < N as u32 {
            return Err(QueueError::Unsupported);
        }
        let pa = frame::alloc_contig(RING_BYTES / 4096).ok_or(QueueError::NoMemory)?;
        self.queue_in(idx, pa)
    }

    /// Like [Transport::queue], in the RING_BYTES of memory at `pa`, which the caller owns and the
    /// device does not use.
    pub fn queue_in<const N: usize>(&self, idx: u32, pa: usize) -> Result<Queue<N>, QueueError> {
        let b = self.base;
        if rd_queue_max(b, idx) < N as u32 {
            return Err(QueueError::Unsupported);
        }
        let q = Queue::<N>::new(Ring { pa });
        wr(b, 0x38, N as u32);
        if self.version == 1 {
            wr(b, 0x28, 4096);
            wr(b, 0x3c, 4096);
            wr(b, 0x40, (pa / 4096) as u32);
        } else {
            let reg = |off: usize, addr: usize| {
                wr(b, off, addr as u32);
                wr(b, off + 4, (addr as u64 >> 32) as u32);
            };
            reg(0x80, pa);
            reg(0x90, pa + Queue::<N>::AVAIL_OFFSET);
            reg(0xa0, pa + USED_OFFSET);
            wr(b, 0x44, 1);
        }
        Ok(q)
    }

    pub fn driver_ok(&self) {
        let s = if self.version == 2 {
            1 | 2 | 8 | 4
        } else {
            1 | 2 | 4
        };
        fence(Ordering::SeqCst);
        wr(self.base, 0x70, s);
    }

    pub fn notify(&self, queue: u32) {
        fence(Ordering::SeqCst);
        wr(self.base, 0x50, queue);
    }

    pub fn ack_interrupts(&self) {
        let s = rd(self.base, 0x60);
        if s != 0 {
            wr(self.base, 0x64, s);
        }
    }
}
