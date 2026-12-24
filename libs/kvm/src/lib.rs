//! Kernel virtual-memory layout: the higher-half address arithmetic, AArch64 stage-1 descriptor
//! encoding, the kernel page-table builder and an auditor that proves W^X over a built table.
//!
//! The kernel lives in the TTBR1 half. Every physical address PA below 512 GiB is reachable at
//! exactly one kernel virtual address, KBASE + PA (a linear map). The kernel image is linked at
//! KBASE + its load address, so one formula converts code, statics, stacks, heap and frames alike.
//!
//! Everything that can be decided without touching hardware lives here so it is covered by host
//! tests: checked address conversion, descriptor encode/decode, layout validation, the table
//! builder (over the [TableMem] trait, which the kernel implements with its static tables) and the
//! auditor, which the kernel also runs over its live tables at boot.
#![no_std]
#![forbid(unsafe_code)]

pub mod bitmap;

/// 4 KiB translation granule.
pub const PAGE: u64 = 4096;
/// Bytes mapped by one level-2 entry.
pub const L2_SPAN: u64 = 2 * 1024 * 1024;
/// Bytes mapped by one level-1 entry.
pub const L1_SPAN: u64 = 1024 * 1024 * 1024;
/// Entries per translation table.
pub const ENTRIES: usize = 512;
/// Physical addresses covered by one TTBR (39-bit address space, TCR.T0SZ = T1SZ = 25).
pub const SPACE: u64 = 1 << 39;
/// First kernel virtual address (the bottom of the TTBR1 range for T1SZ = 25).
pub const KBASE: u64 = 0xFFFF_FF80_0000_0000;
/// RAM that the image window maps with 4 KiB pages: the kernel image, its boot stack and slack.
pub const IMAGE_WINDOW: u64 = 6 * L2_SPAN;
/// Level-2 tables (of 4 KiB pages) needed for the image window.
pub const IMAGE_TABLES: usize = (IMAGE_WINDOW / L2_SPAN) as usize;

/// Why an address could not be converted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrError {
    /// The physical address does not fit the 39-bit space the kernel map covers.
    PhysOutOfRange(u64),
    /// The address is not in the kernel (TTBR1) range.
    NotKernelVirt(u64),
}

/// Kernel virtual address of a physical address.
pub const fn phys_to_virt(pa: u64) -> Result<u64, AddrError> {
    if pa >= SPACE {
        return Err(AddrError::PhysOutOfRange(pa));
    }
    Ok(KBASE + pa)
}

/// Physical address behind a kernel virtual address. Low (user or identity) addresses are an error,
/// never silently accepted.
pub const fn virt_to_phys(va: u64) -> Result<u64, AddrError> {
    if va < KBASE {
        return Err(AddrError::NotKernelVirt(va));
    }
    Ok(va - KBASE)
}

// ---------------------------------------------------------------------------------------------
// Descriptors
// ---------------------------------------------------------------------------------------------

const VALID: u64 = 1;
const NOT_BLOCK: u64 = 1 << 1; // table (levels 1-2) or page (level 3)
const ATTR_SHIFT: u64 = 2;
const ATTR_MASK: u64 = 0b111 << ATTR_SHIFT;
const AP_EL0: u64 = 1 << 6; // AP[1]: EL0 may access
const AP_RO: u64 = 1 << 7; // AP[2]: read only
const SH_INNER: u64 = 3 << 8;
const AF: u64 = 1 << 10;
const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;
const ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
/// MAIR index of device memory (nGnRE).
pub const ATTR_DEVICE: u64 = 0;
/// MAIR index of normal write-back memory.
pub const ATTR_NORMAL: u64 = 1;

/// What a kernel mapping allows. All of them are EL1-only and never executable from EL0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Perm {
    /// MMIO: read/write, never executable.
    Device,
    /// Kernel code: read + execute.
    Text,
    /// Constants: read only.
    Rodata,
    /// Data, bss, stacks, heap, frames: read/write, never executable.
    Data,
    /// The temporary identity mapping used only to switch the MMU on: read + execute.
    BootText,
}

/// Why a descriptor could not be encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescError {
    /// The output address is not aligned to the size the level maps.
    Misaligned { pa: u64, align: u64 },
    /// The output address does not fit the 39-bit space.
    OutOfRange(u64),
    /// Only levels 1 (1 GiB block), 2 (2 MiB block) and 3 (4 KiB page) have leaf descriptors.
    BadLevel(u8),
}

/// Bytes mapped by a leaf at the given level.
pub const fn level_span(level: u8) -> Option<u64> {
    match level {
        1 => Some(L1_SPAN),
        2 => Some(L2_SPAN),
        3 => Some(PAGE),
        _ => None,
    }
}

/// Encodes a leaf descriptor (block at level 1/2, page at level 3).
pub const fn leaf(level: u8, pa: u64, perm: Perm) -> Result<u64, DescError> {
    let Some(span) = level_span(level) else {
        return Err(DescError::BadLevel(level));
    };
    if pa >= SPACE {
        return Err(DescError::OutOfRange(pa));
    }
    if !pa.is_multiple_of(span) {
        return Err(DescError::Misaligned { pa, align: span });
    }
    let (attr, access) = match perm {
        Perm::Device => (ATTR_DEVICE << ATTR_SHIFT, PXN | UXN),
        Perm::Text | Perm::BootText => (
            (ATTR_NORMAL << ATTR_SHIFT) | SH_INNER | AP_RO,
            UXN, // EL1 may execute, EL0 never
        ),
        Perm::Rodata => ((ATTR_NORMAL << ATTR_SHIFT) | SH_INNER | AP_RO, PXN | UXN),
        Perm::Data => ((ATTR_NORMAL << ATTR_SHIFT) | SH_INNER, PXN | UXN),
    };
    let kind = if level == 3 { NOT_BLOCK } else { 0 };
    Ok(pa | VALID | kind | attr | AF | access)
}

/// Encodes a table descriptor pointing at the next-level table.
pub const fn table(pa: u64) -> Result<u64, DescError> {
    if pa >= SPACE {
        return Err(DescError::OutOfRange(pa));
    }
    if !pa.is_multiple_of(PAGE) {
        return Err(DescError::Misaligned { pa, align: PAGE });
    }
    Ok(pa | VALID | NOT_BLOCK)
}

/// A decoded translation-table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    Invalid,
    Table { pa: u64 },
    Leaf(Leaf),
}

/// A decoded leaf descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leaf {
    pub level: u8,
    pub pa: u64,
    pub attr_index: u64,
    pub read_only: bool,
    pub el0_access: bool,
    pub el1_exec: bool,
    pub el0_exec: bool,
}

impl Leaf {
    /// Bytes this leaf maps.
    pub const fn span(&self) -> u64 {
        match level_span(self.level) {
            Some(s) => s,
            None => 0,
        }
    }
    /// True when EL1 can both write and execute the mapping, or EL0 can (the W^X rule).
    pub const fn violates_wx(&self) -> bool {
        let el1_write = !self.read_only;
        let el0_write = !self.read_only && self.el0_access;
        (el1_write && self.el1_exec) || (el0_write && self.el0_exec)
    }
}

/// Decodes a raw descriptor found at the given level (1-3).
pub const fn decode(level: u8, raw: u64) -> Entry {
    if raw & VALID == 0 {
        return Entry::Invalid;
    }
    let is_table_or_page = raw & NOT_BLOCK != 0;
    if level < 3 && is_table_or_page {
        return Entry::Table {
            pa: raw & ADDR_MASK,
        };
    }
    if level == 3 && !is_table_or_page {
        return Entry::Invalid; // reserved encoding at level 3
    }
    let span_mask = match level_span(level) {
        Some(s) => !(s - 1) & ADDR_MASK,
        None => return Entry::Invalid,
    };
    Entry::Leaf(Leaf {
        level,
        pa: raw & span_mask,
        attr_index: (raw & ATTR_MASK) >> ATTR_SHIFT,
        read_only: raw & AP_RO != 0,
        el0_access: raw & AP_EL0 != 0,
        el1_exec: raw & PXN == 0,
        el0_exec: raw & UXN == 0,
    })
}

// ---------------------------------------------------------------------------------------------
// Layout
// ---------------------------------------------------------------------------------------------

/// Fixed arena of kernel thread stacks at the top of RAM: slots of one guard page plus stack pages.
/// The arena is mapped with 4 KiB pages and every guard page stays unmapped for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arena {
    pub ram_base: u64,
    pub ram_size: u64,
    pub slots: u64,
    pub slot_pages: u64,
}

impl Arena {
    pub const fn slot_bytes(&self) -> u64 {
        self.slot_pages * PAGE
    }
    /// 2 MiB regions the arena occupies.
    pub const fn l2_entries(&self) -> u64 {
        (self.slots * self.slot_bytes()).div_ceil(L2_SPAN)
    }
    /// Physical start of the arena (top of RAM, 2 MiB aligned when RAM is).
    pub const fn base(&self) -> u64 {
        self.ram_base + self.ram_size - self.l2_entries() * L2_SPAN
    }
    /// End of the used slots.
    pub const fn end(&self) -> u64 {
        self.base() + self.slots * self.slot_bytes()
    }
    /// True when pa lies in a slot's guard page.
    pub const fn is_guard(&self, pa: u64) -> bool {
        pa >= self.base() && pa < self.end() && (pa - self.base()) % self.slot_bytes() < PAGE
    }
    /// True when pa lies in the 2 MiB regions mapped with 4 KiB pages for the arena.
    pub const fn in_window(&self, pa: u64) -> bool {
        pa >= self.base() && pa < self.base() + self.l2_entries() * L2_SPAN
    }
}

/// Physical layout the kernel map is built from (all addresses physical).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub ram_base: u64,
    /// RAM the early boot map covers (the kernel image, the boot stack, the stack arena at its top).
    pub ram_size: u64,
    /// RAM past `ram_size`, mapped later (see [build_extra_ram]) as 2 MiB data blocks: no image, no
    /// guard pages. Not part of what [build_kernel_map] builds. Zero when the machine has no more.
    pub extra_ram: u64,
    pub text: (u64, u64),
    pub rodata: (u64, u64),
    pub kernel_end: u64,
    /// Unmapped guard page below the boot stack.
    pub boot_guard: u64,
    pub arena: Arena,
}

/// Why a layout is unusable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutError {
    /// RAM base or size is not 2 MiB aligned, or RAM is empty or does not fit the address space.
    BadRam,
    /// The extra RAM is not a whole number of 2 MiB blocks, or does not fit the address space.
    BadExtraRam,
    /// A section boundary is not page aligned or the sections are out of order or empty.
    BadSections,
    /// The image (including bss and boot stack) does not fit the image window at the RAM base.
    ImageTooLarge,
    /// The boot guard is not a page inside the image beyond rodata.
    BadBootGuard,
    /// The stack arena is empty, overlaps the image window, or leaves RAM.
    BadArena,
}

impl Layout {
    /// Checks every invariant the builder relies on.
    pub const fn validate(&self) -> Result<(), LayoutError> {
        let ram_end = self.ram_base + self.ram_size;
        if self.ram_size == 0
            || !self.ram_base.is_multiple_of(L2_SPAN)
            || !self.ram_size.is_multiple_of(L2_SPAN)
            || !self.ram_base.is_multiple_of(L1_SPAN)
            || ram_end > SPACE
        {
            return Err(LayoutError::BadRam);
        }
        if !self.extra_ram.is_multiple_of(L2_SPAN) || ram_end + self.extra_ram > SPACE {
            return Err(LayoutError::BadExtraRam);
        }
        let (ts, te) = self.text;
        let (rs, re) = self.rodata;
        if !ts.is_multiple_of(PAGE)
            || !te.is_multiple_of(PAGE)
            || !rs.is_multiple_of(PAGE)
            || !re.is_multiple_of(PAGE)
            || !self.kernel_end.is_multiple_of(PAGE)
            || ts >= te
            || te > rs
            || rs >= re
            || re > self.kernel_end
            || ts < self.ram_base
        {
            return Err(LayoutError::BadSections);
        }
        if self.kernel_end > self.ram_base + IMAGE_WINDOW {
            return Err(LayoutError::ImageTooLarge);
        }
        if !self.boot_guard.is_multiple_of(PAGE)
            || self.boot_guard < re
            || self.boot_guard + PAGE > self.kernel_end
        {
            return Err(LayoutError::BadBootGuard);
        }
        let a = &self.arena;
        if a.slots == 0
            || a.slot_pages < 2
            || a.ram_base != self.ram_base
            || a.ram_size != self.ram_size
            || a.l2_entries() * L2_SPAN > self.ram_size
            || !a.base().is_multiple_of(L2_SPAN)
            || a.base() < self.ram_base + IMAGE_WINDOW
        {
            return Err(LayoutError::BadArena);
        }
        Ok(())
    }

    /// End of all RAM, boot RAM and extra RAM.
    pub const fn ram_end(&self) -> u64 {
        self.ram_base + self.ram_size + self.extra_ram
    }

    /// What the kernel map must allow at a physical page, or None when the page must be unmapped.
    /// RAM only; device pages are always [Perm::Device].
    pub const fn ram_page_perm(&self, pa: u64) -> Option<Perm> {
        if pa == self.boot_guard || self.arena.is_guard(pa) {
            return None;
        }
        if pa >= self.text.0 && pa < self.text.1 {
            return Some(Perm::Text);
        }
        if pa >= self.rodata.0 && pa < self.rodata.1 {
            return Some(Perm::Rodata);
        }
        Some(Perm::Data)
    }
}

// ---------------------------------------------------------------------------------------------
// Tables
// ---------------------------------------------------------------------------------------------

/// The statically allocated tables the kernel owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    /// TTBR1 root.
    L1,
    /// Level-2 table of the RAM gigabyte.
    L2,
    /// Level-2 table of the g-th gigabyte of the address space (g >= 2), for RAM that is mapped
    /// after boot ([build_extra_ram]).
    Ram(usize),
    /// 4 KiB-page table i of the image window.
    Image(usize),
    /// 4 KiB-page table k of the stack arena.
    Arena(usize),
    /// Temporary TTBR0 root with the identity map used to switch the MMU on.
    BootL1,
}

/// Table memory as the builder and auditor see it.
pub trait TableMem {
    /// Physical address of table t.
    fn pa(&self, t: Table) -> u64;
    /// Writes entry idx of table t.
    fn write(&mut self, t: Table, idx: usize, v: u64);
    /// Reads entry idx of the table at physical address table_pa; None when that is not one of the
    /// tables this memory holds.
    fn read(&self, table_pa: u64, idx: usize) -> Option<u64>;
}

/// Why the tables could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildError {
    Layout(LayoutError),
    Desc(DescError),
}

impl From<LayoutError> for BuildError {
    fn from(e: LayoutError) -> Self {
        BuildError::Layout(e)
    }
}
impl From<DescError> for BuildError {
    fn from(e: DescError) -> Self {
        BuildError::Desc(e)
    }
}

/// Fills L1, L2, the image tables and the arena tables. Every entry of every table is written, so
/// the memory need not be zeroed beforehand. Device memory occupies the first gigabyte, RAM follows.
pub fn build_kernel_map(layout: &Layout, mem: &mut impl TableMem) -> Result<(), BuildError> {
    layout.validate()?;
    let dev_gb = layout.ram_base / L1_SPAN; // L1 index of the RAM gigabyte
    if dev_gb != 1 {
        // The builder maps one device gigabyte at index 0 and one RAM gigabyte at index 1.
        return Err(LayoutError::BadRam.into());
    }
    if layout.ram_size > L1_SPAN {
        return Err(LayoutError::BadRam.into());
    }
    for i in 0..ENTRIES {
        let v = match i {
            0 => leaf(1, 0, Perm::Device)?,
            1 => table(mem.pa(Table::L2))?,
            _ => 0,
        };
        mem.write(Table::L1, i, v);
    }
    let arena_first = ((layout.arena.base() - layout.ram_base) / L2_SPAN) as usize;
    let arena_count = layout.arena.l2_entries() as usize;
    let ram_blocks = (layout.ram_size / L2_SPAN) as usize;
    for i in 0..ENTRIES {
        let pa = layout.ram_base + i as u64 * L2_SPAN;
        let v = if i < IMAGE_TABLES {
            table(mem.pa(Table::Image(i)))?
        } else if (arena_first..arena_first + arena_count).contains(&i) {
            table(mem.pa(Table::Arena(i - arena_first)))?
        } else if i < ram_blocks {
            leaf(2, pa, Perm::Data)?
        } else {
            0
        };
        mem.write(Table::L2, i, v);
    }
    for b in 0..IMAGE_TABLES {
        for j in 0..ENTRIES {
            let pa = layout.ram_base + (b * ENTRIES + j) as u64 * PAGE;
            let v = match layout.ram_page_perm(pa) {
                Some(p) => leaf(3, pa, p)?,
                None => 0,
            };
            mem.write(Table::Image(b), j, v);
        }
    }
    for k in 0..arena_count {
        for j in 0..ENTRIES {
            let pa = layout.arena.base() + (k * ENTRIES + j) as u64 * PAGE;
            let v = match layout.ram_page_perm(pa) {
                Some(p) => leaf(3, pa, p)?,
                None => 0,
            };
            mem.write(Table::Arena(k), j, v);
        }
    }
    Ok(())
}

/// The gigabytes of the address space (level-1 indexes) the extra RAM of `layout` needs a level-2
/// table in, other than the RAM gigabyte that [build_kernel_map] already has one for (index 1).
/// Empty when there is no extra RAM.
pub fn extra_ram_gigabytes(layout: &Layout) -> core::ops::Range<usize> {
    if layout.extra_ram == 0 {
        return 0..0;
    }
    let first = (layout.ram_base + layout.ram_size).div_ceil(L1_SPAN) as usize;
    let last = ((layout.ram_end() - 1) / L1_SPAN) as usize;
    first.max(2)..last + 1
}

/// Maps the extra RAM of `layout` with 2 MiB data blocks, after [build_kernel_map] and with the
/// MMU on. The level-2 tables named by [extra_ram_gigabytes] must exist and be zeroed
/// (`mem.pa(Table::Ram(g))` is their address); the ones that already existed (the RAM gigabyte) only
/// get the entries they did not have. Writes the level-1 entry of each new table last, so a table is
/// complete before it can be walked. Returns how many blocks it mapped.
pub fn build_extra_ram(layout: &Layout, mem: &mut impl TableMem) -> Result<u64, BuildError> {
    layout.validate()?;
    if layout.ram_base != L1_SPAN || layout.ram_size > L1_SPAN {
        return Err(LayoutError::BadRam.into());
    }
    let first_block = layout.ram_base + layout.ram_size;
    let mut blocks = 0;
    let mut pa = first_block;
    while pa < layout.ram_end() {
        let g = (pa / L1_SPAN) as usize;
        let t = if g == 1 { Table::L2 } else { Table::Ram(g) };
        mem.write(
            t,
            ((pa % L1_SPAN) / L2_SPAN) as usize,
            leaf(2, pa, Perm::Data)?,
        );
        blocks += 1;
        pa += L2_SPAN;
    }
    for g in extra_ram_gigabytes(layout) {
        mem.write(Table::L1, g, table(mem.pa(Table::Ram(g)))?);
    }
    Ok(blocks)
}

/// Fills the temporary TTBR0 table: the device gigabyte read/write, the RAM gigabyte read + execute
/// (identity). It exists only to keep the program counter valid for the few instructions between
/// turning the MMU on and jumping to the higher half; it must never be left installed.
pub fn build_boot_identity(layout: &Layout, mem: &mut impl TableMem) -> Result<(), BuildError> {
    layout.validate()?;
    if layout.ram_base != L1_SPAN {
        return Err(LayoutError::BadRam.into());
    }
    for i in 0..ENTRIES {
        let v = match i {
            0 => leaf(1, 0, Perm::Device)?,
            1 => leaf(1, L1_SPAN, Perm::BootText)?,
            _ => 0,
        };
        mem.write(Table::BootL1, i, v);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Walking and auditing
// ---------------------------------------------------------------------------------------------

/// Which half of the address space a root translates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Half {
    /// TTBR0: addresses 0 .. 2^39.
    Low,
    /// TTBR1: addresses KBASE ..
    High,
}

impl Half {
    const fn offset(self, va: u64) -> Option<u64> {
        match self {
            Half::Low if va < SPACE => Some(va),
            Half::High if va >= KBASE => Some(va - KBASE),
            _ => None,
        }
    }
}

/// Why a translation failed (what the hardware would report as a translation fault).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The address is outside the range this root translates.
    OutOfRange(u64),
    /// An entry on the path is invalid, at the given level.
    Invalid { level: u8 },
    /// A table address does not belong to the table memory (corrupt table pointer).
    BadTable { pa: u64 },
}

/// Result of a successful walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Translation {
    pub pa: u64,
    pub leaf: Leaf,
}

/// Walks the tables from root_pa for va.
pub fn translate(
    mem: &impl TableMem,
    root_pa: u64,
    half: Half,
    va: u64,
) -> Result<Translation, Fault> {
    let off = half.offset(va).ok_or(Fault::OutOfRange(va))?;
    let mut t = root_pa;
    for level in 1..=3u8 {
        let shift = 12 + 9 * (3 - level as u64);
        let idx = ((off >> shift) & 0x1ff) as usize;
        let raw = mem.read(t, idx).ok_or(Fault::BadTable { pa: t })?;
        match decode(level, raw) {
            Entry::Invalid => return Err(Fault::Invalid { level }),
            Entry::Table { pa } if level < 3 => t = pa,
            Entry::Table { .. } => return Err(Fault::Invalid { level }),
            Entry::Leaf(l) => {
                let within = off & (l.span() - 1);
                return Ok(Translation {
                    pa: l.pa + within,
                    leaf: l,
                });
            }
        }
    }
    Err(Fault::Invalid { level: 3 })
}

/// A violated invariant found by [audit_kernel_map].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditError {
    Layout(LayoutError),
    /// A mapping is both writable and executable.
    WriteExec {
        va: u64,
    },
    /// A kernel mapping is reachable from EL0 or executable from EL0.
    UserReachable {
        va: u64,
    },
    /// A leaf is not at KBASE + its physical address.
    NotLinear {
        va: u64,
        pa: u64,
    },
    /// A page that must be unmapped (guard) translates.
    GuardMapped {
        pa: u64,
    },
    /// A page has different permissions than the layout demands (or is unmapped).
    WrongPerm {
        pa: u64,
        want: Perm,
    },
    /// A device or RAM page has the wrong memory attributes.
    WrongAttr {
        pa: u64,
    },
    /// The walk failed where a mapping was required.
    Fault {
        va: u64,
        fault: Fault,
    },
    /// Something is mapped beyond the end of RAM or beyond the device gigabyte.
    Stray {
        va: u64,
    },
}

/// Counts of what [audit_kernel_map] checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AuditReport {
    pub pages_checked: u64,
    pub guards_checked: u64,
    pub text_pages: u64,
}

const fn perm_matches(l: &Leaf, p: Perm) -> bool {
    match p {
        Perm::Device => l.attr_index == ATTR_DEVICE && !l.read_only && !l.el1_exec,
        Perm::Text | Perm::BootText => l.attr_index == ATTR_NORMAL && l.read_only && l.el1_exec,
        Perm::Rodata => l.attr_index == ATTR_NORMAL && l.read_only && !l.el1_exec,
        Perm::Data => l.attr_index == ATTR_NORMAL && !l.read_only && !l.el1_exec,
    }
}

/// Audits a built (or live) kernel map: every RAM page has exactly the permissions the layout
/// demands, guard pages are unmapped, nothing is writable and executable, nothing is reachable from
/// EL0, every leaf is at KBASE + PA, devices are device memory, and nothing is mapped past RAM.
pub fn audit_kernel_map(
    layout: &Layout,
    mem: &impl TableMem,
    root_pa: u64,
) -> Result<AuditReport, AuditError> {
    layout.validate().map_err(AuditError::Layout)?;
    let mut rep = AuditReport::default();
    let fault = |va, fault| AuditError::Fault { va, fault };
    // Every leaf the walk can reach: enumerate the tables, check structural rules per leaf.
    for i1 in 0..ENTRIES {
        let va1 = KBASE + i1 as u64 * L1_SPAN;
        let raw = mem
            .read(root_pa, i1)
            .ok_or(fault(va1, Fault::BadTable { pa: root_pa }))?;
        match decode(1, raw) {
            Entry::Invalid => {}
            Entry::Leaf(l) => check_leaf(&l, va1)?,
            Entry::Table { pa: t2 } => {
                for i2 in 0..ENTRIES {
                    let va2 = va1 + i2 as u64 * L2_SPAN;
                    let raw = mem
                        .read(t2, i2)
                        .ok_or(fault(va2, Fault::BadTable { pa: t2 }))?;
                    match decode(2, raw) {
                        Entry::Invalid => {}
                        Entry::Leaf(l) => check_leaf(&l, va2)?,
                        Entry::Table { pa: t3 } => {
                            for i3 in 0..ENTRIES {
                                let va3 = va2 + i3 as u64 * PAGE;
                                let raw = mem
                                    .read(t3, i3)
                                    .ok_or(fault(va3, Fault::BadTable { pa: t3 }))?;
                                if let Entry::Leaf(l) = decode(3, raw) {
                                    check_leaf(&l, va3)?;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    // Every device page, RAM page and guard page against the layout, through full walks.
    let ram_end = layout.ram_base + layout.ram_size;
    let mut pa = layout.ram_base;
    while pa < ram_end {
        let va = KBASE + pa;
        match layout.ram_page_perm(pa) {
            None => {
                if translate(mem, root_pa, Half::High, va).is_ok() {
                    return Err(AuditError::GuardMapped { pa });
                }
                rep.guards_checked += 1;
            }
            Some(want) => {
                let t = translate(mem, root_pa, Half::High, va).map_err(|f| fault(va, f))?;
                if t.pa != pa {
                    return Err(AuditError::NotLinear { va, pa: t.pa });
                }
                if !perm_matches(&t.leaf, want) {
                    return Err(AuditError::WrongPerm { pa, want });
                }
                if want == Perm::Text {
                    rep.text_pages += 1;
                }
                rep.pages_checked += 1;
            }
        }
        pa += PAGE;
    }
    // Device gigabyte: sampled at every 2 MiB (a 1 GiB block, so each sample takes the same path).
    let mut pa = 0;
    while pa < layout.ram_base {
        let va = KBASE + pa;
        let t = translate(mem, root_pa, Half::High, va).map_err(|f| fault(va, f))?;
        if t.pa != pa || !perm_matches(&t.leaf, Perm::Device) {
            return Err(AuditError::WrongAttr { pa });
        }
        pa += L2_SPAN;
    }
    // The extra RAM, mapped later with 2 MiB blocks: linear, data permissions, no gaps. The first
    // and the last byte of every block go through a full walk.
    let mut pa = ram_end;
    while pa < layout.ram_end() {
        for at in [pa, pa + L2_SPAN - 1] {
            let va = KBASE + at;
            let t = translate(mem, root_pa, Half::High, va).map_err(|f| fault(va, f))?;
            if t.pa != at {
                return Err(AuditError::NotLinear { va, pa: t.pa });
            }
            if !perm_matches(&t.leaf, Perm::Data) {
                return Err(AuditError::WrongPerm {
                    pa: at,
                    want: Perm::Data,
                });
            }
        }
        rep.pages_checked += L2_SPAN / PAGE;
        pa += L2_SPAN;
    }
    // Nothing beyond RAM.
    let ram_end = layout.ram_end();
    for probe in [ram_end, ram_end + L2_SPAN, SPACE - PAGE] {
        if probe < SPACE && translate(mem, root_pa, Half::High, KBASE + probe).is_ok() {
            return Err(AuditError::Stray { va: KBASE + probe });
        }
    }
    Ok(rep)
}

fn check_leaf(l: &Leaf, va: u64) -> Result<(), AuditError> {
    if l.violates_wx() {
        return Err(AuditError::WriteExec { va });
    }
    if l.el0_access || l.el0_exec {
        return Err(AuditError::UserReachable { va });
    }
    if va != KBASE + l.pa {
        return Err(AuditError::NotLinear { va, pa: l.pa });
    }
    Ok(())
}

/// Audits the temporary identity table: nothing writable in RAM, nothing user reachable, and no
/// mapping other than the device and RAM gigabytes.
pub fn audit_boot_identity(mem: &impl TableMem, root_pa: u64) -> Result<(), AuditError> {
    for i in 0..ENTRIES {
        let va = i as u64 * L1_SPAN;
        let raw = mem.read(root_pa, i).ok_or(AuditError::Fault {
            va,
            fault: Fault::BadTable { pa: root_pa },
        })?;
        match (i, decode(1, raw)) {
            (_, Entry::Invalid) => {}
            (0, Entry::Leaf(l)) if perm_matches(&l, Perm::Device) && l.pa == 0 => {}
            (1, Entry::Leaf(l)) if perm_matches(&l, Perm::BootText) && l.pa == L1_SPAN => {
                if l.violates_wx() || l.el0_access || l.el0_exec {
                    return Err(AuditError::WriteExec { va });
                }
            }
            _ => return Err(AuditError::Stray { va }),
        }
    }
    Ok(())
}
