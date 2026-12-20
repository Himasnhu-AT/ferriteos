//! Kernel thread stacks with guard pages.
//!
//! Every thread stack lives in a fixed arena at the top of RAM, carved into slots of one guard page
//! plus STACK_PAGES stack pages. The arena is mapped with 4 KiB pages in the kernel's linear map before
//! the MMU is switched on (`mmu::boot_map`), and the guard page of every slot is left unmapped there
//! for good. Stack addresses are kernel virtual addresses; the arena geometry is in physical addresses. A stack overflow
//! therefore ends in a translation fault on the guard page instead of silently overwriting the
//! neighbouring slot or the heap.
//!
//! Why a fixed arena instead of remapping arbitrary frames at run time: RAM above the kernel image is
//! mapped with 2 MiB blocks, and replacing a live block by a table needs break-before-make, which
//! would unmap the very memory the running thread may be using. A pre-split arena never needs a live
//! remap, so no TLB maintenance can race with a running stack.
//!
//! Limitation: a single frame larger than one page can step over the guard page without touching it
//! (no stack probes); such a frame would land in the slot below.
use super::{BOOT_RAM_SIZE, PAGE, RAM_BASE, phys_to_virt};
use spin::Mutex;

/// Usable stack pages per thread (64 KiB).
pub const STACK_PAGES: usize = 16;
/// Pages per slot: one guard page below the stack.
const SLOT_PAGES: usize = STACK_PAGES + 1;
const SLOT_BYTES: usize = SLOT_PAGES * PAGE;
/// Number of slots; bounds the number of live threads (the scheduler allows at most as many).
pub const SLOTS: usize = 1024;
const L2_SPAN: usize = 2 * 1024 * 1024;
/// The arena as the host-tested layout crate sees it (physical addresses).
pub const ARENA: kvm::Arena = kvm::Arena {
    ram_base: RAM_BASE as u64,
    ram_size: BOOT_RAM_SIZE as u64,
    slots: SLOTS as u64,
    slot_pages: SLOT_PAGES as u64,
};
/// 2 MiB regions of the arena (the arena is mapped with 4 KiB pages, see `mmu::boot_map`).
pub const L2_ENTRIES: usize = ARENA.l2_entries() as usize;
/// Physical start of the arena: the top of RAM, 2 MiB aligned.
pub const ARENA_BASE: usize = ARENA.base() as usize;

const _: () = assert!(ARENA_BASE.is_multiple_of(L2_SPAN));
const _: () = assert!(
    crate::sched::MAX_THREADS <= SLOTS,
    "more threads than kernel stack slots"
);

/// Frames the frame allocator must not hand out (the arena proper).
pub const ARENA_FRAMES: usize = SLOTS * SLOT_PAGES;

/// Slot whose guard page contains the kernel virtual address addr, if any.
pub fn guard_slot(addr: usize) -> Option<usize> {
    let pa = kvm::virt_to_phys(addr as u64).ok()? as usize;
    ARENA
        .is_guard(pa as u64)
        .then(|| (pa - ARENA_BASE) / SLOT_BYTES)
}

/// Which slots are in use: bit i set = slot i in use.
pub struct Used([u64; SLOTS / 64]);

impl Used {
    fn first_free(&self) -> Option<usize> {
        self.0
            .iter()
            .enumerate()
            .find(|(_, w)| **w != !0)
            .map(|(i, w)| i * 64 + (!*w).trailing_zeros() as usize)
            .filter(|&s| s < SLOTS)
    }
    fn is_used(&self, slot: usize) -> bool {
        self.0[slot / 64] >> (slot % 64) & 1 == 1
    }
    fn set(&mut self, slot: usize) {
        self.0[slot / 64] |= 1 << (slot % 64);
    }
    fn clear(&mut self, slot: usize) {
        self.0[slot / 64] &= !(1 << (slot % 64));
    }
    #[cfg(feature = "selftest")]
    fn count(&self) -> usize {
        self.0.iter().map(|w| w.count_ones() as usize).sum()
    }
}

static USED: Mutex<Used> = Mutex::new(Used([0; SLOTS / 64]));

/// The scheduler reaps (drops) stacks inside the timer IRQ path, so the bitmap is only touched with
/// IRQs masked: a thread preempted while holding the lock would deadlock the reaper (on the same CPU;
/// other CPUs just spin until it is released).
fn with_used<R>(f: impl FnOnce(&mut Used) -> R) -> R {
    crate::sched::without_irq(|| f(&mut USED.lock()))
}

/// An owned kernel stack; the slot is released on drop.
pub struct KStack {
    slot: usize,
}

impl KStack {
    /// Takes a free slot and zeroes its stack. None when all SLOTS slots are in use.
    pub fn alloc() -> Option<KStack> {
        let slot = with_used(|u| {
            let slot = u.first_free()?;
            u.set(slot);
            Some(slot)
        })?;
        let s = KStack { slot };
        // SAFETY: the slot was just claimed exclusively; its stack pages are mapped RW and lie inside the arena.
        unsafe { core::ptr::write_bytes(s.base() as *mut u8, 0, STACK_PAGES * PAGE) };
        Some(s)
    }
    /// Lowest usable (virtual) address, just above the guard page.
    fn base(&self) -> usize {
        phys_to_virt(ARENA_BASE + self.slot * SLOT_BYTES + PAGE)
    }
    /// One past the highest usable (virtual) address; stacks grow down from here.
    pub fn top(&self) -> usize {
        self.base() + STACK_PAGES * PAGE
    }
    #[cfg(feature = "selftest")]
    /// Virtual address of this stack's guard page.
    pub fn guard(&self) -> usize {
        self.base() - PAGE
    }
}

impl Drop for KStack {
    fn drop(&mut self) {
        with_used(|u| {
            assert!(
                u.is_used(self.slot),
                "double free of kernel stack slot {}",
                self.slot
            );
            u.clear(self.slot);
        });
    }
}

#[cfg(feature = "selftest")]
pub fn free_slots() -> usize {
    with_used(|u| SLOTS - u.count())
}

/// Boot-time checks: slots exhaust and recycle, guard pages are really unmapped, stacks are mapped.
#[cfg(feature = "selftest")]
pub fn selftest() {
    use super::mmu;
    use alloc::vec::Vec;
    // Every free slot is claimed under one hold of the bitmap lock: with several CPUs, a thread
    // reaped on another CPU would otherwise free a slot between counting and claiming (the vector
    // is sized up front so no allocation happens inside the section).
    let mut held: Vec<KStack> = Vec::with_capacity(SLOTS);
    let free = with_used(|u| {
        let free = SLOTS - u.count();
        for slot in 0..SLOTS {
            if !u.is_used(slot) {
                u.set(slot);
                held.push(KStack { slot });
            }
        }
        free
    });
    assert_eq!(held.len(), free, "slot count does not match free_slots");
    assert!(
        KStack::alloc().is_none(),
        "allocation succeeded with no free slot"
    );
    for s in &held {
        assert!(
            !mmu::is_mapped(s.guard()),
            "guard page below {:#x} is mapped",
            s.top()
        );
        assert!(
            mmu::is_mapped(s.guard() + PAGE),
            "stack bottom is not mapped"
        );
        assert!(mmu::is_mapped(s.top() - 1), "stack top is not mapped");
        assert!(s.top().is_multiple_of(16));
        assert_eq!(guard_slot(s.guard()), Some(s.slot));
        assert_eq!(guard_slot(s.guard() + PAGE), None);
    }
    drop(held);
    assert_eq!(free_slots(), free, "stack slots leaked");
    assert!(
        !mmu::is_mapped(mmu::boot_guard()),
        "boot stack guard page is mapped"
    );
    assert!(
        mmu::is_mapped(mmu::boot_guard() + PAGE),
        "boot stack is not mapped"
    );
    crate::println!("selftest: kernel stack guard pages OK ({SLOTS} slots, boot stack guarded)");
}
