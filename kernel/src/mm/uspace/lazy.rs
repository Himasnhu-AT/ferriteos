//! Memory that is mapped when it is first touched, and shared copy-on-write.
//!
//! An address space keeps a list of [Region]s: ranges that were mapped with `mmap` and have no
//! pages yet. The first access to a page of one is a translation fault, which [AddrSpace::resolve]
//! answers by giving the page a frame (zeroed, or the frame of a shared-memory object). A page that
//! is private and may be written is marked copy-on-write when something else can see the same frame
//! (after a fork, or a private mapping of shared memory): its entry is read-only with the software
//! bit [COW] set, and the first write copies the frame, or just makes the entry writable if nobody
//! else holds it any more.
//!
//! The same routine serves two callers: the abort handler of a user thread, and the kernel's copies
//! to and from user memory ([AddrSpace::read], [AddrSpace::write], [AddrSpace::ensure]), which never
//! take a fault of their own: they ask for the page instead, so a system call that writes into a page
//! that is still copy-on-write copies it first and cannot change what another process sees.
//!
//! Accounting: a page is charged to the job's meter when its frame is taken (not when the range is
//! mapped, so a program can reserve more address space than it has memory for) and credited when
//! it is unmapped or the space ends. A copy of a copy-on-write page replaces a frame the space was
//! already charged for, so it costs nothing more. When the meter refuses, the fault is not resolved
//! and the access raises SIGSEGV, like one to an address that is not mapped: a handler can give memory
//! back, and without one the process is ended.
use super::*;
use alloc::collections::BTreeMap;

/// Pages of a mapping can be read.
pub const PROT_READ: u8 = 1;
/// Pages of a mapping can be written.
pub const PROT_WRITE: u8 = 2;
/// Pages of a mapping can be executed. Never together with [PROT_WRITE].
pub const PROT_EXEC: u8 = 4;

/// First address a user mapping may have. Below it lie the null page and everything a null
/// pointer plus an offset can reach.
pub const USER_LO: usize = 0x10_0000;
/// One past the last address of the 39-bit user half.
pub const USER_HI: usize = 1 << 39;
/// Where `mmap` looks for room when the caller names no address: the low gigabytes, below the
/// image window at [USER_BASE].
pub const MMAP_BASE: usize = 0x1000_0000;
/// The end of that range.
pub const MMAP_END: usize = USER_BASE;
/// Most regions one address space holds: they live on the kernel heap.
pub const MAX_REGIONS: usize = 256;

/// Software bit of a page-table entry: the page is writable but its entry is read-only, because
/// its frame may be held by something else; a write must look first.
pub(super) const COW: u64 = 1 << 55;
const FRAME_MASK: u64 = 0x0000_ffff_ffff_f000;

/// What backs the pages of a region.
#[derive(Clone)]
pub enum Backing {
    /// Zero-filled memory, private to the space.
    Anon,
    /// Pages of a shared-memory object, starting at its page `first`. `shared`: writes reach the
    /// object and everyone who maps it; otherwise the mapping is private and copy-on-write, and the
    /// object does not change.
    Shm {
        shm: Arc<Shm>,
        first: usize,
        shared: bool,
    },
}

impl Backing {
    /// Do the frames of the mapping belong to something else (so this space only references them)?
    fn is_shared(&self) -> bool {
        matches!(self, Backing::Shm { shared: true, .. })
    }
}

/// A mapped range of one space: [start, end), page aligned.
#[derive(Clone)]
pub struct Region {
    pub start: usize,
    pub end: usize,
    pub prot: u8,
    pub backing: Backing,
}

/// Why a mapping call failed.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum VmError {
    /// Not page aligned, empty, outside the user half, W and X together, or outside the object.
    Invalid,
    /// No room, or too many regions.
    NoSpace,
    /// A fixed range that is already mapped (or is the image window).
    Exists,
    /// A range that is not mapped (mprotect).
    NotMapped,
}

/// What a faulting access wanted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Access {
    Read,
    Write,
    Exec,
}

/// Page-table attributes of a user leaf for `prot`. `cow`: a writable page whose entry is read-only
/// until a write has looked at who holds the frame.
fn attrs(prot: u8, cow: bool) -> u64 {
    let writable = prot & PROT_WRITE != 0;
    // no protection at all: the page stays mapped but EL0 can neither read nor write it
    let ap = if prot == 0 {
        0
    } else if writable && !cow {
        AP_EL0_RW
    } else {
        AP_EL0_RO
    };
    let xn = if prot & PROT_EXEC != 0 {
        0
    } else {
        mmu::DESC_UXN
    };
    mmu::DESC_PAGE_ATTRS | mmu::DESC_PXN | ap | xn | if writable && cow { COW } else { 0 }
}

/// Copies a whole frame.
fn copy_frame(from: usize, to: usize) {
    // SAFETY: both are whole frames in RAM, mapped RW in the linear map; every caller has just allocated
    // `to`, so nothing else refers to it.
    unsafe {
        core::ptr::copy_nonoverlapping(
            phys_to_virt(from) as *const u8,
            phys_to_virt(to) as *mut u8,
            PAGE,
        )
    };
}

/// Makes what was written to a frame visible to instruction fetches, before [fetch_anew].
fn clean_code(frame: usize) {
    for line in (0..PAGE).step_by(64) {
        // SAFETY: cache maintenance by address on a frame in RAM, mapped in the linear map.
        unsafe {
            core::arch::asm!("dc cvau, {}", in(reg) phys_to_virt(frame + line), options(nostack))
        };
    }
}

/// No CPU goes on with instructions it fetched before the last [clean_code].
fn fetch_anew() {
    // SAFETY: barriers plus an instruction-cache invalidate; no other effect.
    unsafe { core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack)) };
}

/// Drops the cached translation of one page on every CPU.
fn flush_page(va: usize) {
    // SAFETY: invalidates by address for all address spaces on every CPU (inner-shareable broadcast);
    // barriers order the table write before it and the invalidation before later accesses.
    unsafe {
        core::arch::asm!(
            "dsb ishst",
            "tlbi vaae1is, {a}",
            "dsb ish",
            "isb",
            a = in(reg) (va >> 12) as u64,
            options(nostack)
        )
    };
}

fn frame_of(e: u64) -> usize {
    (e & FRAME_MASK) as usize
}

fn table_is_empty(table: usize) -> bool {
    // SAFETY: the frame is a page table owned by the space: 512 descriptors.
    unsafe { core::slice::from_raw_parts(phys_to_virt(table) as *const u64, 512) }
        .iter()
        .all(|&e| e == 0)
}

impl AddrSpace {
    /// Sets the meter pages are charged to when they are mapped lazily; `reserve`: leave the frames
    /// the system keeps back.
    pub fn set_meter(&mut self, meter: Arc<Meter>, reserve: bool) {
        self.meter = Some((meter, reserve));
    }

    fn region_index(&self, va: usize) -> Option<usize> {
        let i = self.regions.partition_point(|r| r.end <= va);
        (i < self.regions.len() && self.regions[i].start <= va).then_some(i)
    }

    /// The level-3 entry of `va`; `create`: build the tables on the way.
    fn leaf(&mut self, va: usize, create: bool) -> Option<*mut u64> {
        let l2 = self.next_table(self.l1, (va >> 30) & 0x1ff, create)?;
        let l3 = self.next_table(l2, (va >> 21) & 0x1ff, create)?;
        Some((phys_to_virt(l3) as *mut u64).wrapping_add((va >> 12) & 0x1ff))
    }

    /// Calls `f` for every present leaf entry in [a, b). Skips what has no tables.
    fn for_present(&mut self, a: usize, b: usize, mut f: impl FnMut(usize, *mut u64)) {
        let mut va = a;
        while va < b {
            let end = b.min((va | (L2_SPAN - 1)) + 1);
            if self.leaf(va, false).is_none() {
                va = end;
                continue;
            }
            while va < end {
                if let Some(slot) = self.leaf(va, false) {
                    // SAFETY: slot lies in a level-3 table this space owns.
                    if unsafe { slot.read() } & 1 != 0 {
                        f(va, slot);
                    }
                }
                va += PAGE;
            }
        }
    }

    /// Is any of [start, end) taken: by a region, or by the image window?
    fn range_taken(&self, start: usize, end: usize) -> bool {
        (start < USER_END && end > USER_BASE)
            || self.regions.iter().any(|r| r.start < end && r.end > start)
    }

    /// The lowest free range of `pages` pages in the mmap area.
    fn find_room(&self, pages: usize) -> Option<usize> {
        let len = pages.checked_mul(PAGE)?;
        let mut at = MMAP_BASE;
        for r in &self.regions {
            if r.end <= at {
                continue;
            }
            if r.start >= at.checked_add(len)? {
                break;
            }
            at = r.end;
        }
        (at.checked_add(len)? <= MMAP_END).then_some(at)
    }

    /// Maps `pages` pages lazily: at `fixed` if given (which must be free), else where there is room.
    /// Returns the address. No frame is taken until a page is touched.
    pub fn mmap(
        &mut self,
        fixed: Option<usize>,
        pages: usize,
        prot: u8,
        backing: Backing,
    ) -> Result<usize, VmError> {
        if pages == 0 || prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0 || prot > 7 {
            return Err(VmError::Invalid);
        }
        // somebody can always write to shared memory, here or in another process, so it never holds code
        if backing.is_shared() && prot & PROT_EXEC != 0 {
            return Err(VmError::Invalid);
        }
        if let Backing::Shm { shm, first, .. } = &backing
            && first
                .checked_add(pages)
                .is_none_or(|e| e > shm.frames.len())
        {
            return Err(VmError::Invalid);
        }
        if self.regions.len() >= MAX_REGIONS || self.regions.try_reserve(1).is_err() {
            return Err(VmError::NoSpace);
        }
        let len = pages.checked_mul(PAGE).ok_or(VmError::Invalid)?;
        let start = match fixed {
            Some(a) => {
                if !a.is_multiple_of(PAGE)
                    || a < USER_LO
                    || a.checked_add(len).is_none_or(|e| e > USER_HI)
                {
                    return Err(VmError::Invalid);
                }
                if self.range_taken(a, a + len) {
                    return Err(VmError::Exists);
                }
                a
            }
            None => self.find_room(pages).ok_or(VmError::NoSpace)?,
        };
        let at = self.regions.partition_point(|r| r.end <= start);
        self.regions.insert(
            at,
            Region {
                start,
                end: start + len,
                prot,
                backing,
            },
        );
        Ok(start)
    }

    /// Splits the region that contains `at` (strictly inside) into two there.
    fn split_at(&mut self, at: usize) -> Result<(), VmError> {
        let Some(i) = self.region_index(at) else {
            return Ok(());
        };
        let r = &self.regions[i];
        if r.start == at {
            return Ok(());
        }
        if self.regions.len() >= MAX_REGIONS || self.regions.try_reserve(1).is_err() {
            return Err(VmError::NoSpace);
        }
        let mut right = self.regions[i].clone();
        right.start = at;
        if let Backing::Shm { first, .. } = &mut right.backing {
            *first += (at - self.regions[i].start) / PAGE;
        }
        self.regions[i].end = at;
        self.regions.insert(i + 1, right);
        Ok(())
    }

    /// Unmaps [start, start + pages): the parts of regions inside it go, and with them their pages.
    /// What is not mapped there is skipped. Page tables that no longer map anything are freed too.
    pub fn munmap(&mut self, start: usize, pages: usize) -> Result<(), VmError> {
        let len = pages.checked_mul(PAGE).ok_or(VmError::Invalid)?;
        let end = start.checked_add(len).ok_or(VmError::Invalid)?;
        if pages == 0 || !start.is_multiple_of(PAGE) || start < USER_LO || end > USER_HI {
            return Err(VmError::Invalid);
        }
        self.split_at(start)?;
        self.split_at(end)?;
        // regions are sorted: the ones inside [start, end) are contiguous in the list
        let first = self.regions.partition_point(|r| r.end <= start);
        let last = self.regions.partition_point(|r| r.start < end);
        let gone: Vec<Region> = self.regions.drain(first..last).collect();
        let mut released: Vec<usize> = Vec::new();
        for r in &gone {
            let shared = r.backing.is_shared();
            self.for_present(r.start, r.end, |_, slot| {
                // SAFETY: slot is a present leaf of this space.
                let e = unsafe { slot.read() };
                // SAFETY: as above; the page stops being reachable here.
                unsafe { slot.write(0) };
                if !shared {
                    released.push(frame_of(e));
                }
            });
        }
        let mut tables = Vec::new();
        for r in &gone {
            self.unlink_empty_tables(r.start, r.end, &mut tables);
        }
        if !gone.is_empty() {
            invalidate_tlbs();
        }
        released.append(&mut tables);
        self.give_back(released);
        Ok(())
    }

    /// Takes out of the tree the page tables of [a, b) that map nothing any more, and puts their frames
    /// in `out`; the caller invalidates before it frees them. The image window keeps its tables:
    /// shared-memory mappings have their own bookkeeping for theirs.
    fn unlink_empty_tables(&mut self, a: usize, b: usize, out: &mut Vec<usize>) {
        let mut va = a & !(L2_SPAN - 1);
        while va < b {
            let next = va + L2_SPAN;
            if (USER_BASE..USER_END).contains(&va) {
                va = next;
                continue;
            }
            let (i1, i2) = ((va >> 30) & 0x1ff, (va >> 21) & 0x1ff);
            if let Some(l2) = self.next_table(self.l1, i1, false) {
                if let Some(l3) = self.next_table(l2, i2, false)
                    && table_is_empty(l3)
                {
                    // SAFETY: the slot lies inside our own level-2 table.
                    unsafe { (phys_to_virt(l2) as *mut u64).add(i2).write(0) };
                    out.push(l3);
                }
                // the level-2 table goes with the last range of its gigabyte
                if (next >= b || next.is_multiple_of(1 << 30)) && table_is_empty(l2) {
                    // SAFETY: the slot lies inside our own level-1 table.
                    unsafe { (phys_to_virt(self.l1) as *mut u64).add(i1).write(0) };
                    out.push(l2);
                }
            }
            va = next;
        }
    }

    /// Gives up the frames of the private anonymous pages that lie wholly inside [start, start + len):
    /// the range stays mapped and reads as zeros again, and nothing is charged for it any more.
    pub fn discard(&mut self, start: usize, len: usize) {
        let Some(end) = start.checked_add(len) else {
            return;
        };
        let (start, end) = (start.next_multiple_of(PAGE), end & !(PAGE - 1));
        let ranges: Vec<(usize, usize)> = self
            .regions
            .iter()
            .filter(|r| matches!(r.backing, Backing::Anon) && r.start < end && r.end > start)
            .map(|r| (r.start.max(start), r.end.min(end)))
            .collect();
        let mut released: Vec<usize> = Vec::new();
        for &(a, b) in &ranges {
            self.for_present(a, b, |_, slot| {
                // SAFETY: slot is a present leaf of this space.
                let e = unsafe { slot.read() };
                // SAFETY: as above; the next access faults and gets a fresh page.
                unsafe { slot.write(0) };
                released.push(frame_of(e));
            });
        }
        if !released.is_empty() {
            invalidate_tlbs();
        }
        self.give_back(released);
    }

    /// Gives up the holds this space has on private frames that left its tables.
    fn give_back(&mut self, frames: Vec<usize>) {
        if frames.is_empty() {
            return;
        }
        let mut count: BTreeMap<usize, usize> = BTreeMap::new();
        for &f in &frames {
            *count.entry(f).or_insert(0) += 1;
        }
        self.owned.retain(|f| match count.get_mut(f) {
            Some(n) if *n > 0 => {
                *n -= 1;
                false
            }
            _ => true,
        });
        for &f in &frames {
            frame::release(f);
        }
        if let Some((m, _)) = &self.meter {
            let c = frames.len().min(self.lazy_pages);
            self.lazy_pages -= c;
            m.credit(c);
        }
    }

    /// Changes the protection of [start, start + pages), which must be mapped by regions throughout.
    pub fn mprotect(&mut self, start: usize, pages: usize, prot: u8) -> Result<(), VmError> {
        let len = pages.checked_mul(PAGE).ok_or(VmError::Invalid)?;
        let end = start.checked_add(len).ok_or(VmError::Invalid)?;
        if pages == 0
            || !start.is_multiple_of(PAGE)
            || start < USER_LO
            || end > USER_HI
            || prot > 7
            || prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0
        {
            return Err(VmError::Invalid);
        }
        // covered without a gap, and shared-memory mappings may not gain a right the capability
        // did not give, nor become code (the right was checked when they were made: writable shared pages only exist
        // in a mapping made with it, so a shared region keeps its own ceiling)
        let mut at = start;
        while at < end {
            let i = self.region_index(at).ok_or(VmError::NotMapped)?;
            let r = &self.regions[i];
            if r.backing.is_shared()
                && (prot & PROT_EXEC != 0 || prot & PROT_WRITE != 0 && r.prot & PROT_WRITE == 0)
            {
                return Err(VmError::Invalid);
            }
            at = r.end;
        }
        self.split_at(start)?;
        self.split_at(end)?;
        let first = self.regions.partition_point(|r| r.end <= start);
        let last = self.regions.partition_point(|r| r.start < end);
        if prot & PROT_EXEC != 0 {
            for i in first..last {
                self.detach(i)?;
            }
        }
        let mut exec_pages: Vec<usize> = Vec::new();
        for i in first..last {
            self.regions[i].prot = prot;
            let (a, b, shared) = {
                let r = &self.regions[i];
                (r.start, r.end, r.backing.is_shared())
            };
            self.for_present(a, b, |va, slot| {
                // SAFETY: slot is a present leaf of this space.
                let e = unsafe { slot.read() };
                let new = frame_of(e) as u64 | attrs(prot, !shared);
                // SAFETY: as above.
                unsafe { slot.write(new) };
                if prot & PROT_EXEC != 0 {
                    exec_pages.push(va);
                }
            });
        }
        invalidate_tlbs();
        for va in exec_pages {
            if let Some((pa, _)) = self.translate(va) {
                clean_code(pa & !(PAGE - 1));
            }
        }
        fetch_anew();
        Ok(())
    }

    /// Gives region `i`, a private view of a shared object, its own copy of the pages it has read through
    /// the object's frames. Whoever holds the object can go on writing to those, and what is about to be
    /// run must not change under way.
    fn detach(&mut self, i: usize) -> Result<(), VmError> {
        let r = &self.regions[i];
        let (a, b) = (r.start, r.end);
        let Backing::Shm {
            shm,
            first,
            shared: false,
        } = r.backing.clone()
        else {
            return Ok(());
        };
        let mut theirs: Vec<(usize, *mut u64, u64)> = Vec::new();
        self.for_present(a, b, |va, slot| {
            // SAFETY: slot is a present leaf of this space.
            let e = unsafe { slot.read() };
            if frame_of(e) == shm.frames[first + (va - a) / PAGE] {
                theirs.push((va, slot, e));
            }
        });
        for (va, slot, e) in theirs {
            if !self.replace_with_copy(va, slot, e, 0) {
                return Err(VmError::NoSpace);
            }
        }
        Ok(())
    }

    /// Answers a fault of `acc` at `va`: true if the page is there now and the access can be tried
    /// again, false if the access is an error (nothing maps the address, the mapping does not allow it,
    /// or no memory or quota is left for the page; [AddrSpace::take_refused] tells about a quota).
    pub fn resolve(&mut self, va: usize, acc: Access) -> bool {
        if !(USER_LO..USER_HI).contains(&va) {
            return false;
        }
        let page = va & !(PAGE - 1);
        if let Some(slot) = self.leaf(page, false) {
            // SAFETY: slot lies in a level-3 table this space owns.
            let e = unsafe { slot.read() };
            if e & 1 != 0 {
                let writable = e & (1 << 7) == 0;
                return match acc {
                    Access::Write if !writable && e & COW != 0 => self.break_cow(page, slot),
                    Access::Write => writable,
                    Access::Read => e & (1 << 6) != 0,
                    Access::Exec => e & mmu::DESC_UXN == 0,
                };
            }
        }
        let Some(i) = self.region_index(page) else {
            return false;
        };
        let (prot, backing) = (self.regions[i].prot, self.regions[i].backing.clone());
        let allowed = match acc {
            Access::Read => prot & (PROT_READ | PROT_WRITE | PROT_EXEC) != 0,
            Access::Write => prot & PROT_WRITE != 0,
            Access::Exec => prot & PROT_EXEC != 0,
        };
        if !allowed {
            return false;
        }
        // charge for the data page and the tables it may need, give back what was not used
        const WORST: usize = 3;
        if let Some((m, reserve)) = &self.meter
            && m.charge(WORST, frame::free_count(), *reserve).is_err()
        {
            self.refused = Some(page);
            return false;
        }
        let before = self.owned.len();
        let done = self.install(page, i, prot, &backing, acc);
        let used = (self.owned.len() - before).min(WORST);
        if let Some((m, _)) = &self.meter {
            m.credit(WORST - used);
            self.lazy_pages += used;
        }
        if done {
            publish_tables();
        }
        done
    }

    /// The page that [AddrSpace::resolve] last had no quota for, if nobody has asked since. For the audit
    /// log, which must not be written to with this space locked.
    pub fn take_refused(&mut self) -> Option<usize> {
        self.refused.take()
    }

    /// Gives `page` its frame, by what backs the region.
    fn install(&mut self, page: usize, i: usize, prot: u8, backing: &Backing, acc: Access) -> bool {
        let Some(slot) = self.leaf(page, true) else {
            return false;
        };
        let entry = match backing {
            Backing::Anon => {
                let Some(f) = zero_frame() else { return false };
                self.owned.push(f);
                f as u64 | attrs(prot, false)
            }
            Backing::Shm { shm, first, shared } => {
                let f = shm.frames[first + (page - self.regions[i].start) / PAGE];
                if *shared {
                    f as u64 | attrs(prot, false)
                } else if acc == Access::Write || prot & PROT_EXEC != 0 {
                    // a write gets a page of its own, and so does code: whoever holds the object can go
                    // on writing to its frames
                    let Some(n) = frame::alloc() else {
                        return false;
                    };
                    copy_frame(f, n);
                    if prot & PROT_EXEC != 0 {
                        clean_code(n);
                        fetch_anew();
                    }
                    self.owned.push(n);
                    n as u64 | attrs(prot, false)
                } else {
                    frame::share(f);
                    self.owned.push(f);
                    f as u64 | attrs(prot, true)
                }
            }
        };
        // SAFETY: slot is the (absent) leaf of page in a table this space owns.
        unsafe { slot.write(entry) };
        true
    }

    /// A write to a page whose entry is read-only because its frame may be shared.
    fn break_cow(&mut self, page: usize, slot: *mut u64) -> bool {
        // SAFETY: slot is a present leaf of this space.
        let e = unsafe { slot.read() };
        let f = frame_of(e);
        if !frame::is_shared(f) {
            // nobody else holds it: the page is ours alone
            // SAFETY: as above.
            unsafe { slot.write(e & !(1 << 7) & !COW) };
            flush_page(page);
            return true;
        }
        self.replace_with_copy(page, slot, e, 1 << 7 | COW)
    }

    /// Puts a copy of its frame in the place of the one that `page` has, which others hold too. `e` is what
    /// its entry holds; the bits `clear` of it are cleared.
    fn replace_with_copy(&mut self, page: usize, slot: *mut u64, e: u64, clear: u64) -> bool {
        let f = frame_of(e);
        let Some(n) = frame::alloc() else {
            return false;
        };
        let Some(at) = self.owned.iter().rposition(|&x| x == f) else {
            frame::free(n);
            return false;
        };
        copy_frame(f, n);
        self.owned[at] = n;
        let new = (e & !FRAME_MASK & !clear) | n as u64;
        // SAFETY: as above. The old entry is gone from every CPU before its frame can be freed.
        unsafe { slot.write(new) };
        flush_page(page);
        frame::release(f);
        true
    }

    /// The physical address behind `va` for a copy by the kernel, resolving what is not there yet
    /// (a page to read or a write to a copy-on-write page).
    fn user_pa(&mut self, va: usize, write: bool) -> Option<usize> {
        for _ in 0..3 {
            match self.translate(va) {
                Some((pa, w)) if w || !write => return Some(pa),
                _ => {
                    let acc = if write { Access::Write } else { Access::Read };
                    if !self.resolve(va, acc) {
                        return None;
                    }
                }
            }
        }
        None
    }

    /// The physical address behind `va`, mapping the page first if it is not there yet.
    pub fn pa_of(&mut self, va: usize, write: bool) -> Option<usize> {
        self.user_pa(va, write)
    }

    /// Makes every page of [va, va + len) present (and writable if `write`), for a system call that
    /// is about to use the range.
    pub fn ensure(&mut self, va: usize, len: usize, write: bool) -> bool {
        let Some(end) = va.checked_add(len) else {
            return false;
        };
        let mut cur = va;
        while cur < end {
            if self.user_pa(cur, write).is_none() {
                return false;
            }
            cur = (cur | (PAGE - 1)) + 1;
        }
        true
    }

    /// Copies len bytes from user memory; fails unless every page is mapped for EL0.
    pub fn read(&mut self, va: usize, len: usize) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        out.try_reserve_exact(len).ok()?;
        let mut cur = va;
        let end = va.checked_add(len)?;
        while cur < end {
            let pa = self.user_pa(cur, false)?;
            let n = (PAGE - (cur & (PAGE - 1))).min(end - cur);
            // SAFETY: pa..pa+n is inside a mapped user frame (RAM, linear-mapped for the kernel).
            out.extend_from_slice(unsafe {
                core::slice::from_raw_parts(phys_to_virt(pa) as *const u8, n)
            });
            cur += n;
        }
        Some(out)
    }

    /// Copies bytes into user memory; fails unless every page is mapped writable for EL0 (after the
    /// copy-on-write pages in the range have been copied).
    pub fn write(&mut self, va: usize, data: &[u8]) -> bool {
        let mut cur = va;
        let mut off = 0;
        while off < data.len() {
            let Some(pa) = self.user_pa(cur, true) else {
                return false;
            };
            let n = (PAGE - (cur & (PAGE - 1))).min(data.len() - off);
            // SAFETY: pa..pa+n is inside a writable user frame this space holds alone.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    data.as_ptr().add(off),
                    phys_to_virt(pa) as *mut u8,
                    n,
                )
            };
            cur += n;
            off += n;
        }
        true
    }

    /// Is `va` a page whose frame belongs to a shared-memory object (so a copy shares it for real)?
    pub(crate) fn is_shared_page(&self, va: usize) -> bool {
        self.region_index(va)
            .is_some_and(|i| self.regions[i].backing.is_shared())
            || self
                .pins
                .iter()
                .any(|(s, shm)| (*s..*s + shm.frames.len() * PAGE).contains(&va))
    }

    /// A copy of this space for a forked process: the same pages, copy-on-write. Every private page
    /// is shared with the copy and made read-only in both (marked, if it was writable); shared
    /// memory stays shared. The caller's page tables are changed, and every CPU's cached copy of
    /// them is dropped before this returns.
    pub fn fork(&mut self) -> Option<AddrSpace> {
        let mut child = AddrSpace::new()?;
        child.regions.try_reserve(self.regions.len()).ok()?;
        child.regions.extend(self.regions.iter().cloned());
        child.pins.try_reserve(self.pins.len()).ok()?;
        child.pins.extend(self.pins.iter().cloned());
        child.sig = self.sig;
        let mut ok = true;
        'walk: for i1 in 0..512usize {
            // SAFETY: l1 is a table frame owned by this space.
            let e1 = unsafe { (phys_to_virt(self.l1) as *const u64).add(i1).read() };
            if e1 & 1 == 0 {
                continue;
            }
            let Some(c2) = child.next_table(child.l1, i1, true) else {
                ok = false;
                break;
            };
            for i2 in 0..512usize {
                // SAFETY: the level-2 table named by an entry of ours is one of our frames.
                let e2 = unsafe { (phys_to_virt(frame_of(e1)) as *const u64).add(i2).read() };
                if e2 & 1 == 0 {
                    continue;
                }
                let Some(c3) = child.next_table(c2, i2, true) else {
                    ok = false;
                    break 'walk;
                };
                for i3 in 0..512usize {
                    let slot = (phys_to_virt(frame_of(e2)) as *mut u64).wrapping_add(i3);
                    // SAFETY: the level-3 table is one of our frames.
                    let e = unsafe { slot.read() };
                    if e & 1 == 0 {
                        continue;
                    }
                    let va = (i1 << 30) | (i2 << 21) | (i3 << 12);
                    let mut entry = e;
                    if !self.is_shared_page(va) {
                        if e & (1 << 7) == 0 {
                            entry = e | (1 << 7) | COW;
                            // SAFETY: as above: the parent's page becomes read-only too.
                            unsafe { slot.write(entry) };
                        }
                        frame::share(frame_of(e));
                        child.owned.push(frame_of(e));
                    }
                    // SAFETY: c3 is a table the child owns.
                    unsafe {
                        (phys_to_virt(c3) as *mut u64).add(i3).write(entry);
                    }
                }
            }
        }
        // the parent's pages are read-only now: no CPU may keep writing through an old entry
        invalidate_tlbs();
        publish_tables();
        ok.then_some(child)
    }
}

/// Credits what a space charged lazily, and gives up its frames (a frame another space holds too
/// lives on there).
pub(super) fn release_space(s: &mut AddrSpace) {
    for &f in &s.owned {
        frame::release(f);
    }
    if let Some((m, _)) = &s.meter {
        m.credit(s.lazy_pages);
    }
}
