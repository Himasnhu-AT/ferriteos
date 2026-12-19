//! Physical frame allocator: one bit per 4 KiB frame.
use super::{BOOT_RAM_SIZE, MAX_RAM_SIZE, PAGE, RAM_BASE};
use spin::Mutex;

/// Frames the bitmap has room for (the most RAM the kernel uses).
const MAX_FRAMES: usize = MAX_RAM_SIZE / PAGE;
const WORDS: usize = MAX_FRAMES / 64;

struct Frames {
    /// 1 = used. All zero in the image (it is in .bss); [init] marks everything used first.
    bits: [u64; WORDS],
    free: usize,
    /// Every frame below this index is used: searches start here.
    first_free: usize,
    /// Frames the machine has, from the RAM base: the bits past this stay used.
    frames: usize,
}

static FRAMES_ALLOC: Mutex<Frames> = Mutex::new(Frames {
    bits: [0; WORDS],
    free: 0,
    first_free: 0,
    frames: 0,
});

impl Frames {
    fn is_used(&self, i: usize) -> bool {
        self.bits[i / 64] >> (i % 64) & 1 == 1
    }
    fn set(&mut self, i: usize, used: bool) {
        let m = 1u64 << (i % 64);
        if used {
            self.bits[i / 64] |= m
        } else {
            self.bits[i / 64] &= !m
        }
    }
}

/// Runs f on the allocator with IRQs masked. The scheduler frees frames (reaping dead processes)
/// from inside the timer interrupt path, so a thread preempted while it holds this lock would
/// deadlock the CPU: every access must therefore be IRQ-masked.
fn with_frames<R>(f: impl FnOnce(&mut Frames) -> R) -> R {
    crate::sched::without_irq(|| f(&mut FRAMES_ALLOC.lock()))
}

/// Marks everything from first_free to the end of the boot RAM (the RAM the early boot map covers)
/// as free; the rest of RAM comes with [add_ram] once it is mapped.
pub fn init(first_free: usize) {
    with_frames(|f| {
        f.bits.fill(!0);
        let boot = BOOT_RAM_SIZE / PAGE;
        let start = (first_free - RAM_BASE).div_ceil(PAGE);
        for i in start..boot {
            f.set(i, false);
        }
        f.frames = boot;
        f.free = boot - start;
        f.first_free = start;
    })
}

/// Hands `bytes` of mapped RAM that start at `from` (the end of what [init] covered, or of what an
/// earlier call added) to the allocator.
pub fn add_ram(from: usize, bytes: usize) {
    with_frames(|f| {
        let first = (from - RAM_BASE) / PAGE;
        assert!(first == f.frames, "RAM is added past a gap: {from:#x}");
        let n = bytes / PAGE;
        assert!(
            first + n <= MAX_FRAMES,
            "more RAM than the allocator has room for"
        );
        for i in first..first + n {
            f.set(i, false);
        }
        f.frames += n;
        f.free += n;
        f.first_free = f.first_free.min(first);
    })
}

/// Takes n frames starting at addr out of circulation (they must all be free). For fixed regions
/// such as the kernel stack arena.
pub fn reserve(addr: usize, n: usize) {
    with_frames(|f| {
        let first = (addr - RAM_BASE) / PAGE;
        for i in first..first + n {
            assert!(
                !f.is_used(i),
                "reserved frame {:#x} is already in use",
                RAM_BASE + i * PAGE
            );
            f.set(i, true);
        }
        f.free -= n;
    })
}

pub fn free_count() -> usize {
    with_frames(|f| f.free)
}
/// Frames the machine has (RAM from the base of RAM, kernel image and stack arena included).
pub fn total() -> usize {
    with_frames(|f| f.frames)
}

/// Physical address of the highest free frame (boot test of RAM beyond the boot map), or None when
/// nothing is free.
#[cfg(feature = "selftest")]
pub fn highest_free() -> Option<usize> {
    with_frames(|f| {
        (0..f.frames)
            .rev()
            .find(|&i| !f.is_used(i))
            .map(|i| RAM_BASE + i * PAGE)
    })
}

/// Takes the frame at `addr` if it is free (boot test: the highest frame of a big machine).
#[cfg(feature = "selftest")]
pub fn take(addr: usize) -> bool {
    with_frames(|f| {
        let i = (addr - RAM_BASE) / PAGE;
        if i >= f.frames || f.is_used(i) {
            return false;
        }
        f.set(i, true);
        f.free -= 1;
        true
    })
}

/// Allocates n physically contiguous zeroed frames; returns the physical address.
pub fn alloc_contig(n: usize) -> Option<usize> {
    let addr = with_frames(|f| {
        if n == 0 {
            return None;
        }
        let found = kvm::bitmap::find_run(&f.bits, f.first_free, n);
        let first = found.run?;
        for j in first..first + n {
            f.set(j, true);
        }
        f.first_free = if first == found.first_clear {
            first + n
        } else {
            found.first_clear
        };
        f.free -= n;
        Some(RAM_BASE + first * PAGE)
    })?;
    // SAFETY: the frames were marked used above, so nothing else references them; RAM is mapped RW
    // in the linear map. Zeroed outside the lock so large allocations do not keep interrupts masked.
    unsafe { core::ptr::write_bytes(super::phys_to_virt(addr) as *mut u8, 0, n * PAGE) };
    Some(addr)
}

pub fn alloc() -> Option<usize> {
    alloc_contig(1)
}

/// Frames that more than one owner holds (a private page shared by a fork, a page of a file
/// mapped private): their number of holders beyond the first. A frame that is not in this table has
/// one holder. Kept apart from the bitmap so the common case costs nothing.
static EXTRA_HOLDERS: Mutex<alloc::collections::BTreeMap<usize, u32>> =
    Mutex::new(alloc::collections::BTreeMap::new());
static SHARED_FRAMES: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

fn with_holders<R>(f: impl FnOnce(&mut alloc::collections::BTreeMap<usize, u32>) -> R) -> R {
    crate::sched::without_irq(|| f(&mut EXTRA_HOLDERS.lock()))
}

/// Adds a holder to a frame that is in use.
pub fn share(addr: usize) {
    with_holders(|m| {
        *m.entry(addr).or_insert(0) += 1;
        SHARED_FRAMES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    })
}

/// Whether anyone else holds the frame (so a writer has to copy it first).
pub fn is_shared(addr: usize) -> bool {
    SHARED_FRAMES.load(core::sync::atomic::Ordering::Relaxed) != 0
        && with_holders(|m| m.contains_key(&addr))
}

/// Gives up one hold on a frame: the last holder frees it. Whoever adds holders with [share] gives
/// them up with this; a frame with one holder is freed by it as by [free].
pub fn release(addr: usize) {
    let last = SHARED_FRAMES.load(core::sync::atomic::Ordering::Relaxed) == 0
        || with_holders(|m| match m.get_mut(&addr) {
            None => true,
            Some(n) => {
                SHARED_FRAMES.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
                if *n == 1 {
                    m.remove(&addr);
                } else {
                    *n -= 1;
                }
                false
            }
        });
    if last {
        free(addr);
    }
}

/// How many extra holds the frames in use have (boot test: all given back).
#[cfg(feature = "selftest")]
pub fn shared_holds() -> usize {
    SHARED_FRAMES.load(core::sync::atomic::Ordering::Relaxed)
}

pub fn free(addr: usize) {
    with_frames(|f| {
        let i = (addr - RAM_BASE) / PAGE;
        assert!(i < f.frames, "free of {addr:#x}, which is not RAM");
        assert!(f.is_used(i), "double free of frame {addr:#x}");
        f.set(i, false);
        f.first_free = f.first_free.min(i);
        f.free += 1;
    })
}
