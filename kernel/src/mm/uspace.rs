//! Per-process address spaces: a private level-1 table (TTBR0) holding only user pages (EL0
//! accessible) in the window starting at USER_BASE. The kernel is in TTBR1 and shared by all.
use super::{PAGE, frame, mmu, phys_to_virt};
use alloc::{sync::Arc, vec::Vec};
use sandbox::quota::{Charge, Meter, Refused};

/// First user virtual address of the image window (L1 index 4 = 4 GiB): the program, its stack and
/// shared memory. The rest of the user half is mapped only by `mmap` (see [lazy]).
pub const USER_BASE: usize = 0x1_0000_0000;
/// One past the last user address (one 1 GiB L1 slot).
pub const USER_END: usize = USER_BASE + (1 << 30);

mod lazy;
pub use lazy::*;

const L2_SPAN: usize = 1 << 21;
const AP_EL0_RW: u64 = 0b01 << 6;
const AP_EL0_RO: u64 = 0b11 << 6;

#[allow(clippy::enum_variant_names)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Perm {
    ReadOnly,
    ReadWrite,
    ReadExec,
}

#[derive(Debug)]
pub enum MapError {
    OutOfMemory,
    BadAddress,
    Overlap,
    /// The page tables the mapping needs would exceed the job's page quota (or the frame reserve).
    Quota(Refused),
    /// The caller's check between pages said to stop.
    Interrupted,
}

/// Physical frames shared between processes; freed when the last capability and mapping is gone.
pub struct Shm {
    pub frames: Vec<usize>,
    /// The pages are charged to the creating job until the last user lets go.
    _charge: Charge<Arc<Meter>>,
}

/// Why shared memory could not be created.
#[derive(Debug)]
pub enum ShmError {
    Quota(Refused),
    NoMemory,
}

static LIVE_SHM: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(feature = "selftest")]
pub fn live_shm() -> usize {
    LIVE_SHM.load(core::sync::atomic::Ordering::Relaxed)
}

impl Shm {
    /// Creates `pages` zeroed pages, charged to `meter`. Unprivileged jobs (`reserve`) can never take
    /// the last frames of the machine.
    pub fn new(pages: usize, meter: &Arc<Meter>, reserve: bool) -> Result<Shm, ShmError> {
        let charge = Charge::new(meter.clone(), pages, frame::free_count(), reserve)
            .map_err(ShmError::Quota)?;
        let mut frames = Vec::new();
        for _ in 0..pages {
            match zero_frame() {
                Some(f) => frames.push(f),
                None => {
                    for f in frames {
                        frame::free(f);
                    }
                    return Err(ShmError::NoMemory);
                }
            }
        }
        LIVE_SHM.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Ok(Shm {
            frames,
            _charge: charge,
        })
    }
}

/// Copies between the kernel and shared memory, from its start. A process that has the memory mapped
/// can write to it at the same time, so every word is accessed once and what is read has to be
/// checked in the copy. Both panic if the memory is smaller than the copy.
impl Shm {
    fn word(&self, i: usize) -> *mut u64 {
        let frame = self.frames[i / (PAGE / 8)];
        (phys_to_virt(frame) as *mut u64).wrapping_add(i % (PAGE / 8))
    }

    pub fn copy_in(&self, from: &[u8]) {
        for (i, bytes) in from.chunks(8).enumerate() {
            let at = self.word(i);
            match bytes.try_into() {
                // SAFETY: `word` is aligned and inside a frame that this object owns; the kernel
                // never makes a Rust reference to it, and the volatile access is one store.
                Ok(word) => unsafe { at.write_volatile(u64::from_ne_bytes(word)) },
                Err(_) => {
                    for (k, b) in bytes.iter().enumerate() {
                        // SAFETY: as above; k is below 8.
                        unsafe { at.cast::<u8>().add(k).write_volatile(*b) };
                    }
                }
            }
        }
    }

    pub fn copy_out(&self, to: &mut [u8]) {
        for (i, bytes) in to.chunks_mut(8).enumerate() {
            // SAFETY: as in copy_in; the volatile access is one load.
            let word = unsafe { self.word(i).read_volatile() }.to_ne_bytes();
            bytes.copy_from_slice(&word[..bytes.len()]);
        }
    }
}

impl Drop for Shm {
    fn drop(&mut self) {
        LIVE_SHM.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
        for &f in &self.frames {
            frame::release(f);
        }
    }
}

/// Shared-memory mappings one address space can hold at a time. A mapping costs kernel heap but,
/// unlike the object itself, no quota page, and one object can be mapped any number of times.
pub const MAX_SHM_MAPPINGS: usize = 1024;

/// Window of user addresses where shared memory can be mapped.
pub const SHM_BASE: usize = USER_BASE + 0x1000_0000;
pub const SHM_END: usize = USER_BASE + 0x2000_0000;

pub struct AddrSpace {
    l1: usize,
    /// Shared-memory objects mapped here; keeps the frames alive while mapped.
    pins: Vec<(usize, Arc<Shm>)>,
    /// Frames holding page tables and mapped pages; freed on drop.
    owned: Vec<usize>,
    /// Level-3 tables created for shared-memory mappings; freed when the last mapping in them goes,
    /// or on drop.
    shm_tables: Vec<ShmTable>,
    /// Ranges mapped by `mmap`, sorted, which fill with pages when they are touched.
    regions: Vec<Region>,
    /// Where the pages mapped lazily are charged (and whether the frame reserve applies).
    meter: Option<(Arc<Meter>, bool)>,
    /// Pages charged to `meter` by this space, not counting those of its image.
    lazy_pages: usize,
    /// What the process asked to happen on each signal (see [crate::signal]): kept here because
    /// its threads share it, a fork copies it and an exec leaves it behind.
    pub sig: [crate::signal::SigAction; crate::signal::NSIG],
    /// Set for a process that runs a Linux program: what its system calls keep (see
    /// [crate::linux]). It is here for the same reason.
    pub linux: Option<crate::linux::Process>,
}

struct ShmTable {
    /// Index of the table in the level-2 table.
    l2i: usize,
    frame: usize,
    /// The table is charged to the job that asked for the mapping for as long as it exists.
    _charge: Charge<Arc<Meter>>,
}

/// Makes page-table writes visible to the hardware walkers before the mappings are used.
fn publish_tables() {
    // SAFETY: barriers only: the store barrier completes the descriptor writes for every CPU's table
    // walker and the isb keeps later instructions from running ahead of it.
    unsafe { core::arch::asm!("dsb ishst", "isb", options(nostack)) };
}

/// Drops the cached translations (leaf and table walks) of every CPU after descriptors were cleared.
fn invalidate_tlbs() {
    // SAFETY: invalidates the cached translations of every CPU (inner-shareable broadcast) for the
    // address space that was just changed; barriers order the table writes before the
    // invalidation and the invalidation before any later access.
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nostack)
        )
    };
}

/// How many pages a long loop over an address space handles between two calls of its caller's check.
pub const PAGES_PER_CHECK: usize = 64;

fn zero_frame() -> Option<usize> {
    let f = frame::alloc()?;
    // SAFETY: f is a freshly allocated frame inside RAM, mapped RW in the kernel's linear map.
    unsafe { core::ptr::write_bytes(phys_to_virt(f) as *mut u8, 0, PAGE) };
    Some(f)
}

impl AddrSpace {
    pub fn new() -> Option<AddrSpace> {
        // The kernel lives in TTBR1, so a user root starts empty: nothing of the kernel is reachable
        // through TTBR0.
        let l1 = zero_frame()?;
        Some(AddrSpace {
            l1,
            pins: Vec::new(),
            owned: alloc::vec![l1],
            shm_tables: Vec::new(),
            regions: Vec::new(),
            meter: None,
            lazy_pages: 0,
            sig: [crate::signal::SigAction::default(); crate::signal::NSIG],
            linux: None,
        })
    }

    #[cfg(feature = "selftest")]
    /// Level-1 entry i of this space's root (for the boot self-test).
    pub fn l1_entry(&self, i: usize) -> u64 {
        assert!(i < 512, "level-1 index {i} out of range");
        // SAFETY: l1 is a table frame owned by this space, mapped RW in the linear map; i < 512.
        unsafe { (phys_to_virt(self.l1) as *const u64).add(i).read() }
    }

    pub fn root(&self) -> usize {
        self.l1
    }

    fn next_table(&mut self, table: usize, idx: usize, create: bool) -> Option<usize> {
        let slot = (phys_to_virt(table) as *mut u64).wrapping_add(idx);
        // SAFETY: table is a page-table frame we own, mapped RW in the linear map.
        let e = unsafe { slot.read() };
        if e & 1 != 0 {
            return Some((e & 0x0000_ffff_ffff_f000) as usize);
        }
        if !create {
            return None;
        }
        let t = zero_frame()?;
        self.owned.push(t);
        // SAFETY: slot lies inside our own table frame.
        unsafe { slot.write(t as u64 | mmu::DESC_TABLE) };
        Some(t)
    }

    /// Maps one page at va to the physical frame pa with the given user permissions.
    pub fn map_page(&mut self, va: usize, pa: usize, perm: Perm) -> Result<(), MapError> {
        if !(USER_LO..USER_HI).contains(&va) || !va.is_multiple_of(PAGE) {
            return Err(MapError::BadAddress);
        }
        let l1i = (va >> 30) & 0x1ff;
        let l2 = self
            .next_table(self.l1, l1i, true)
            .ok_or(MapError::OutOfMemory)?;
        let l3 = self
            .next_table(l2, (va >> 21) & 0x1ff, true)
            .ok_or(MapError::OutOfMemory)?;
        let slot = (phys_to_virt(l3) as *mut u64).wrapping_add((va >> 12) & 0x1ff);
        // SAFETY: slot is inside a table frame we own.
        if unsafe { slot.read() } & 1 != 0 {
            return Err(MapError::Overlap);
        }
        let attrs = match perm {
            Perm::ReadOnly => AP_EL0_RO | mmu::DESC_UXN,
            Perm::ReadWrite => AP_EL0_RW | mmu::DESC_UXN,
            Perm::ReadExec => AP_EL0_RO,
        };
        // SAFETY: as above; the kernel never executes user pages (PXN).
        unsafe { slot.write(pa as u64 | mmu::DESC_PAGE_ATTRS | mmu::DESC_PXN | attrs) };
        Ok(())
    }

    /// Allocates fresh zeroed frames for [va, va+len) and copies data into the start of the range.
    pub fn map_new(
        &mut self,
        va: usize,
        len: usize,
        perm: Perm,
        data: &[u8],
    ) -> Result<(), MapError> {
        self.map_new_at(va, len, perm, 0, data)
    }

    /// Like [AddrSpace::map_new], with data copied to va + at. at must be less than a page.
    pub fn map_new_at(
        &mut self,
        va: usize,
        len: usize,
        perm: Perm,
        at: usize,
        data: &[u8],
    ) -> Result<(), MapError> {
        self.map_new_checked(va, len, perm, at, data, &mut || true)
    }

    /// Like [AddrSpace::map_new_at], calling `go_on` every [PAGES_PER_CHECK] pages, for a range
    /// whose length a caller chose. False stops the mapping ([MapError::Interrupted]); what was
    /// allocated by then belongs to the space and is freed with it.
    pub fn map_new_checked(
        &mut self,
        va: usize,
        len: usize,
        perm: Perm,
        at: usize,
        data: &[u8],
        go_on: &mut dyn FnMut() -> bool,
    ) -> Result<(), MapError> {
        let pages = len.div_ceil(PAGE);
        for p in 0..pages {
            if p != 0 && p.is_multiple_of(PAGES_PER_CHECK) && !go_on() {
                return Err(MapError::Interrupted);
            }
            let f = zero_frame().ok_or(MapError::OutOfMemory)?;
            self.owned.push(f);
            let lo = p * PAGE;
            // the part of the data that falls into this page, as offsets into the range
            let (from, to) = (lo.max(at), (lo + PAGE).min(at + data.len()));
            if from < to {
                let part = &data[from - at..to - at];
                // SAFETY: f is a private frame and part ends at or before the end of the page.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        part.as_ptr(),
                        (phys_to_virt(f) + (from - lo)) as *mut u8,
                        part.len(),
                    )
                };
            }
            self.map_page(va + lo, f, perm)?;
        }
        publish_tables();
        Ok(())
    }

    /// Frames this space owns: image, stack and page tables (what a job is charged for the process).
    pub fn owned_pages(&self) -> usize {
        self.owned.len()
    }

    /// Pages of address space in use, whether there is memory behind them yet or not.
    pub fn mapped_pages(&self) -> usize {
        let lazy: usize = self.regions.iter().map(|r| (r.end - r.start) / PAGE).sum();
        // the image of a Ferrite program is no region
        lazy.max(self.owned.len())
    }

    /// Maps a shared-memory object at va (inside the SHM window). Fails if any page is already mapped.
    /// The page tables the mapping needs are charged to `meter` (with the frame reserve if
    /// `reserve`). All or nothing: on any error no page of the object is mapped.
    pub fn map_shm(
        &mut self,
        va: usize,
        shm: &Arc<Shm>,
        writable: bool,
        meter: &Arc<Meter>,
        reserve: bool,
    ) -> Result<(), MapError> {
        self.map_shm_failing(va, shm, writable, meter, reserve, None)
    }

    /// [AddrSpace::map_shm] with fault injection for the boot self-test: the allocation of the
    /// `fail_at`-th new page table (counting from 0) finds no frame.
    fn map_shm_failing(
        &mut self,
        va: usize,
        shm: &Arc<Shm>,
        writable: bool,
        meter: &Arc<Meter>,
        reserve: bool,
        fail_at: Option<usize>,
    ) -> Result<(), MapError> {
        let len = shm.frames.len() * PAGE;
        if va < SHM_BASE
            || va.checked_add(len).is_none_or(|e| e > SHM_END)
            || !va.is_multiple_of(PAGE)
        {
            return Err(MapError::BadAddress);
        }
        if (0..shm.frames.len()).any(|i| self.translate(va + i * PAGE).is_some()) {
            return Err(MapError::Overlap);
        }
        if self.pins.len() >= MAX_SHM_MAPPINGS || self.pins.try_reserve(1).is_err() {
            return Err(MapError::OutOfMemory);
        }
        let perm = if writable {
            Perm::ReadWrite
        } else {
            Perm::ReadOnly
        };
        // Everything that can fail happens before the first page becomes reachable: all missing
        // level-3 tables are charged and allocated first, and linked only once all of them exist.
        let l2 = self
            .next_table(self.l1, (va >> 30) & 0x1ff, true)
            .ok_or(MapError::OutOfMemory)?;
        let mut fresh: Vec<ShmTable> = Vec::new();
        for l2i in (va >> 21) & 0x1ff..=((va + len - 1) >> 21) & 0x1ff {
            if self.next_table(l2, l2i, false).is_some() {
                continue;
            }
            let table = Charge::new(meter.clone(), 1, frame::free_count(), reserve)
                .map_err(MapError::Quota)
                .and_then(|charge| {
                    let f = if cfg!(feature = "selftest") && fail_at == Some(fresh.len()) {
                        None
                    } else {
                        zero_frame()
                    };
                    Ok(ShmTable {
                        l2i,
                        frame: f.ok_or(MapError::OutOfMemory)?,
                        _charge: charge,
                    })
                });
            match table {
                Ok(t) => fresh.push(t),
                Err(e) => {
                    for t in &fresh {
                        frame::free(t.frame);
                    }
                    return Err(e);
                }
            }
        }
        for t in &fresh {
            let slot = (phys_to_virt(l2) as *mut u64).wrapping_add(t.l2i);
            // SAFETY: slot lies inside our own level-2 table frame and its entry was empty.
            unsafe { slot.write(t.frame as u64 | mmu::DESC_TABLE) };
        }
        self.shm_tables.append(&mut fresh);
        // pinned before the first leaf is written: no mapped page is ever without its pin
        self.pins.push((va, shm.clone()));
        for (i, &f) in shm.frames.iter().enumerate() {
            self.map_page(va + i * PAGE, f, perm)?;
        }
        publish_tables();
        Ok(())
    }

    /// Removes the shared-memory mapping that starts exactly at va; false if there is none. The
    /// pages become inaccessible at once; the frames are freed when the last capability and mapping
    /// of the object is gone.
    pub fn unmap_shm(&mut self, va: usize) -> bool {
        let Some(i) = self.pins.iter().position(|(v, _)| *v == va) else {
            return false;
        };
        let (_, shm) = self.pins.remove(i);
        for p in 0..shm.frames.len() {
            self.clear_page(va + p * PAGE);
        }
        // tables that no longer map anything are unlinked now and freed after the invalidation
        let mut empty: Vec<ShmTable> = Vec::new();
        let mut i = 0;
        while i < self.shm_tables.len() {
            let (l2i, table) = (self.shm_tables[i].l2i, self.shm_tables[i].frame);
            // SAFETY: the frame is a level-3 table owned by this space: 512 descriptors.
            let entries =
                unsafe { core::slice::from_raw_parts(phys_to_virt(table) as *const u64, 512) };
            if entries.iter().any(|&e| e != 0) {
                i += 1;
                continue;
            }
            if let Some(l2) = self.next_table(self.l1, (va >> 30) & 0x1ff, false) {
                let slot = (phys_to_virt(l2) as *mut u64).wrapping_add(l2i);
                // SAFETY: slot lies inside our own level-2 table frame.
                unsafe { slot.write(0) };
            }
            empty.push(self.shm_tables.swap_remove(i));
        }
        invalidate_tlbs();
        for t in empty {
            frame::free(t.frame);
        }
        true
    }

    /// Clears the level-3 entry of a mapped page (no TLB maintenance: the caller does it).
    fn clear_page(&mut self, va: usize) {
        let mut t = self.l1;
        for shift in [30, 21] {
            let idx = (va >> shift) & 0x1ff;
            // SAFETY: t is a table frame owned by this space, idx < 512.
            let e = unsafe { (phys_to_virt(t) as *const u64).add(idx).read() };
            if e & 1 == 0 {
                return;
            }
            t = (e & 0x0000_ffff_ffff_f000) as usize;
        }
        let slot = (phys_to_virt(t) as *mut u64).wrapping_add((va >> 12) & 0x1ff);
        // SAFETY: slot is inside a level-3 table frame owned by this space.
        unsafe { slot.write(0) };
    }

    /// Physical address of a mapped user page, and whether it is writable.
    pub fn translate(&self, va: usize) -> Option<(usize, bool)> {
        if !(USER_LO..USER_HI).contains(&va) {
            return None;
        }
        let mut t = self.l1;
        for (shift, last) in [(30, false), (21, false), (12, true)] {
            let idx = (va >> shift) & 0x1ff;
            // SAFETY: t is a table frame owned by this space.
            let e = unsafe { (phys_to_virt(t) as *const u64).add(idx).read() };
            if e & 1 == 0 {
                return None;
            }
            if last {
                // user accessible only if AP[1] is set
                if e & (1 << 6) == 0 {
                    return None;
                }
                return Some((
                    (e & 0x0000_ffff_ffff_f000) as usize + (va & (PAGE - 1)),
                    e & (1 << 7) == 0,
                ));
            }
            t = (e & 0x0000_ffff_ffff_f000) as usize;
        }
        None
    }
}

impl Drop for AddrSpace {
    fn drop(&mut self) {
        release_space(self);
        for t in &self.shm_tables {
            frame::free(t.frame);
        }
    }
}

/// Boot self-test of shared-memory mapping failures: whichever page-table allocation fails, and
/// when the job's quota refuses the tables, nothing of the object is mapped or pinned and nothing
/// stays allocated or charged.
#[cfg(feature = "selftest")]
pub fn selftest() {
    let frames = frame::free_count();
    let meter = Arc::new(Meter::new(64));
    let shm = Arc::new(Shm::new(16, &meter, false).expect("shm"));
    let held = meter.used();
    let mut space = AddrSpace::new().expect("address space");
    // eight pages on each side of a 2 MiB boundary: the mapping needs two level-3 tables
    let va = SHM_BASE + (2 << 20) - 8 * PAGE;
    let unmapped = |s: &AddrSpace| (0..16).all(|p| s.translate(va + p * PAGE).is_none());
    for fail_at in 0..2 {
        let r = space.map_shm_failing(va, &shm, true, &meter, false, Some(fail_at));
        assert!(
            matches!(r, Err(MapError::OutOfMemory)),
            "failing table {fail_at}: {r:?}"
        );
        assert!(
            unmapped(&space),
            "failing table {fail_at} left pages mapped"
        );
        assert_eq!(Arc::strong_count(&shm), 1, "failing table {fail_at} pinned");
        assert!(space.shm_tables.is_empty() && meter.used() == held);
    }
    let small = Arc::new(Meter::new(1));
    let r = space.map_shm(va, &shm, true, &small, false);
    assert!(
        matches!(r, Err(MapError::Quota(Refused::JobLimit))),
        "two tables against a one-page quota: {r:?}"
    );
    assert!(unmapped(&space) && Arc::strong_count(&shm) == 1 && small.used() == 0);
    space
        .map_shm(va, &shm, true, &meter, false)
        .expect("map after the failures");
    assert!((0..16).all(|p| space.translate(va + p * PAGE) == Some((shm.frames[p], true))));
    assert_eq!(meter.used(), held + 2, "page tables are not charged");
    assert!(space.unmap_shm(va));
    assert!(unmapped(&space));
    assert_eq!(meter.used(), held, "empty page tables are still charged");
    drop(space);
    drop(shm);
    assert_eq!(meter.used(), 0);
    assert_eq!(
        frame::free_count(),
        frames,
        "mapping self-test leaked frames"
    );
    crate::println!(
        "selftest: shared-memory mapping OK (all or nothing on table allocation failure, page tables charged and released)"
    );
}
