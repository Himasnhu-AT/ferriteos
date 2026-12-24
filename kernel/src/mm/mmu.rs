//! Higher-half kernel map: page tables, MMU enable and the boot-time audit.
//!
//! The kernel image is linked at KBASE + its physical address and all RAM and devices are reachable
//! at KBASE + PA through TTBR1 (a linear map, W^X for the image, guard pages left unmapped). The
//! layout logic, descriptor encoding and the W^X audit live in the host-tested `kvm` crate; this
//! file only owns the static tables, the system registers and the early-boot sequence:
//!
//! 1. boot.rs starts at the physical load address with the MMU off and calls [boot_map], which
//!    builds the TTBR1 tables and a temporary TTBR0 identity table (read + execute only, devices and
//!    the RAM gigabyte) and loads MAIR/TCR/TTBR0/TTBR1.
//! 2. boot.rs turns the MMU on, jumps to the higher-half address of the next instruction and moves
//!    the stack pointer into the linear map.
//! 3. [drop_identity] (first thing in kmain) installs the empty TTBR0 root. From then on the kernel
//!    has no identity mapping and kernel threads have no user-half mapping at all.
use super::{BOOT_RAM_SIZE, MAX_RAM_SIZE, RAM_BASE, kstack};
use core::{
    arch::asm,
    cell::UnsafeCell,
    sync::atomic::{AtomicUsize, Ordering},
};
use kvm::{Layout, Table, TableMem};

#[repr(C, align(4096))]
struct Tbl(UnsafeCell<[u64; 512]>);
// SAFETY: tables are written only during single-core early boot (before any secondary CPU is started,
// see smp.rs), and read-only afterwards; the secondary CPUs only read them (hardware walks).
unsafe impl Sync for Tbl {}
impl Tbl {
    const fn new() -> Self {
        Tbl(UnsafeCell::new([0; 512]))
    }
    fn ptr(&self) -> *mut u64 {
        self.0.get() as *mut u64
    }
}

static L1: Tbl = Tbl::new();
static L2: Tbl = Tbl::new();
/// 4 KiB-page tables for the kernel image window.
static IMAGE: [Tbl; kvm::IMAGE_TABLES] = [const { Tbl::new() }; kvm::IMAGE_TABLES];
/// 4 KiB-page tables for the kernel stack arena (guard pages stay unmapped, see mm::kstack).
static ARENA_L3: [Tbl; kstack::L2_ENTRIES] = [const { Tbl::new() }; kstack::L2_ENTRIES];
/// Gigabytes of address space the kernel map can have a level-2 table for (RAM goes up to [MAX_RAM_SIZE]
/// from the RAM base).
const GIGABYTES: usize = RAM_BASE / (1 << 30) + MAX_RAM_SIZE / (1 << 30);
/// Physical address of the level-2 table of gigabyte g (2 and up) that [map_extra_ram] allocated, or
/// 0 when there is none. Written once, before any other CPU is started.
static EXTRA_L2: [AtomicUsize; GIGABYTES] = [const { AtomicUsize::new(0) }; GIGABYTES];
/// Temporary TTBR0 identity table, live only between enabling the MMU and [drop_identity].
static BOOT_L1: Tbl = Tbl::new();
/// All-zero TTBR0 root used by kernel threads: every low address faults.
static EMPTY_L1: Tbl = Tbl::new();

// The tables the builder addresses by index must exist in the numbers it expects.
const _: () = assert!(kstack::L2_ENTRIES == kstack::ARENA.l2_entries() as usize);

fn table_ptr(t: Table) -> *mut u64 {
    match t {
        Table::L1 => L1.ptr(),
        Table::L2 => L2.ptr(),
        Table::Image(i) => IMAGE[i].ptr(),
        Table::Arena(k) => ARENA_L3[k].ptr(),
        Table::BootL1 => BOOT_L1.ptr(),
        // only after the MMU is on: these are frames, reached through the linear map
        Table::Ram(g) => super::phys_to_virt(EXTRA_L2[g].load(Ordering::Relaxed)) as *mut u64,
    }
}

fn all_tables() -> impl Iterator<Item = Table> {
    [Table::L1, Table::L2, Table::BootL1]
        .into_iter()
        .chain((0..kvm::IMAGE_TABLES).map(Table::Image))
        .chain((0..kstack::L2_ENTRIES).map(Table::Arena))
        .chain(
            (2..GIGABYTES)
                .filter(|&g| EXTRA_L2[g].load(Ordering::Relaxed) != 0)
                .map(Table::Ram),
        )
}

/// The static tables as the builder sees them before the MMU is on: each table's address is its
/// physical address, because the early code runs at the physical load address.
struct BootTables;
impl TableMem for BootTables {
    fn pa(&self, t: Table) -> u64 {
        table_ptr(t) as u64
    }
    fn write(&mut self, t: Table, idx: usize, v: u64) {
        // SAFETY: BootTables exists only in boot_map (single core, MMU off, nothing else touching the
        // tables); idx < 512 by the builder's construction, so the write is inside the table.
        unsafe { table_ptr(t).add(idx).write(v) };
    }
    fn read(&self, table_pa: u64, idx: usize) -> Option<u64> {
        all_tables()
            .find(|&t| self.pa(t) == table_pa)
            // SAFETY: idx < 512 and the table is one of our statics.
            .map(|t| unsafe { table_ptr(t).add(idx).read() })
    }
}

#[cfg(feature = "selftest")]
/// The static tables after the higher-half switch: addresses of statics are kernel virtual
/// addresses, so a table's physical address is its virtual address minus KBASE. Read only.
struct LiveTables;
#[cfg(feature = "selftest")]
impl TableMem for LiveTables {
    fn pa(&self, t: Table) -> u64 {
        match kvm::virt_to_phys(table_ptr(t) as u64) {
            Ok(pa) => pa,
            Err(e) => panic!("page table {t:?} is not in the kernel half: {e:?}"),
        }
    }
    fn write(&mut self, t: Table, _idx: usize, _v: u64) {
        panic!("write to live page table {t:?}: the kernel tables are read-only after boot");
    }
    fn read(&self, table_pa: u64, idx: usize) -> Option<u64> {
        all_tables()
            .find(|&t| self.pa(t) == table_pa)
            // SAFETY: idx < 512 and the table is one of our statics, immutable after boot.
            .map(|t| unsafe { table_ptr(t).add(idx).read() })
    }
}

pub(super) const DESC_TABLE: u64 = 0b11;
pub(super) const DESC_PAGE_ATTRS: u64 = DESC_TABLE | (1 << 2) | (3 << 8) | (1 << 10);
pub(super) const DESC_PXN: u64 = 1 << 53;
pub(super) const DESC_UXN: u64 = 1 << 54;

unsafe extern "C" {
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_start: u8;
    static __rodata_end: u8;
    static __kernel_end: u8;
    static __boot_guard: u8;
}

/// Physical address of the all-zero TTBR0 root used by kernel threads.
pub fn empty_root() -> usize {
    super::virt_to_phys(EMPTY_L1.ptr() as usize)
}

/// Physical address of the temporary identity root. It is never modified after boot_map; a secondary
/// CPU installs it as TTBR0 while it turns its MMU on (see smp.rs and boot.rs), then drops to the
/// empty root like the boot CPU.
pub fn boot_root() -> usize {
    super::virt_to_phys(BOOT_L1.ptr() as usize)
}

/// Installs a new TTBR0 root (a physical address) and flushes this CPU's TLB.
///
/// The flush is local (`vmalle1`) on purpose: every root change on every CPU flushes that CPU, and a
/// user address space is only ever used by one thread, which runs on one CPU at a time. So a CPU
/// never holds entries of a space that is not the one it is running, and a space can be changed by
/// its own thread (see `AddrSpace::unmap_shm`, which broadcasts anyway) without a remote shootdown.
pub fn switch_root(root: usize) {
    // SAFETY: root is a valid level-1 table; the kernel itself runs from TTBR1, which this does not touch.
    unsafe {
        asm!(
            "msr ttbr0_el1, {r}",
            "isb",
            "tlbi vmalle1",
            "dsb nsh",
            "isb",
            r = in(reg) root as u64,
            options(nostack)
        )
    };
}

/// Kernel virtual address of the unmapped guard page below the boot stack.
pub fn boot_guard() -> usize {
    (&raw const __boot_guard) as usize
}

#[cfg(feature = "selftest")]
/// True when a kernel (EL1) read of va translates; probes the live page tables with AT.
pub fn is_mapped(va: usize) -> bool {
    at_probe(va, false)
}

#[cfg(feature = "selftest")]
/// True when a kernel (EL1) write to va would translate (mapped and writable).
pub fn is_writable(va: usize) -> bool {
    at_probe(va, true)
}

#[cfg(feature = "selftest")]
fn at_probe(va: usize, write: bool) -> bool {
    let par: u64;
    // SAFETY: AT only performs a translation and reports the result in PAR_EL1; it never faults.
    unsafe {
        if write {
            asm!("at s1e1w, {va}", "isb", "mrs {par}, par_el1", va = in(reg) va as u64, par = out(reg) par, options(nostack));
        } else {
            asm!("at s1e1r, {va}", "isb", "mrs {par}, par_el1", va = in(reg) va as u64, par = out(reg) par, options(nostack));
        }
    }
    par & 1 == 0 // PAR_EL1.F = 1 means the translation aborted
}

/// Address of the first read-only data page (used by the W^X fault test).
#[cfg(feature = "fault-test")]
pub fn rodata_start() -> usize {
    (&raw const __rodata_start) as usize
}

/// The kernel layout as physical addresses. `delta` is what the linker symbols are above their
/// physical address: 0 while the early boot code runs at the physical load address (adrp yields
/// physical addresses there), KBASE once running in the higher half.
fn image_layout(delta: u64) -> Layout {
    let pa = |p: *const u8| p as u64 - delta;
    Layout {
        ram_base: RAM_BASE as u64,
        ram_size: BOOT_RAM_SIZE as u64,
        // what the early boot code builds is the boot RAM; the RAM past it is mapped (and audited)
        // once the device tree has said how much there is
        extra_ram: if delta == 0 {
            0
        } else {
            (super::ram_size() - BOOT_RAM_SIZE) as u64
        },
        text: (pa(&raw const __text_start), pa(&raw const __text_end)),
        rodata: (pa(&raw const __rodata_start), pa(&raw const __rodata_end)),
        kernel_end: pa(&raw const __kernel_end),
        boot_guard: pa(&raw const __boot_guard),
        arena: kstack::ARENA,
    }
}

/// Reports a fatal early-boot error on the physical UART and stops QEMU. The MMU is off and the
/// image is not relocated, so this must not format (no fmt vtables) or panic.
fn early_fail(msg: &str) -> ! {
    const UART_PA: *mut u32 = 0x0900_0000 as *mut u32;
    for b in msg.bytes() {
        // SAFETY: the PL011 data register on the QEMU virt machine; the MMU is still off.
        unsafe { UART_PA.write_volatile(b as u32) };
    }
    crate::semihosting::exit(1)
}

/// Builds the kernel tables and loads the translation registers. Called from boot.rs at the
/// physical load address with the MMU off (stack = boot stack, bss cleared); it must not panic, and
/// it contains no absolute addresses of its own, which is why it only uses pc-relative code.
#[unsafe(no_mangle)]
extern "C" fn boot_map() {
    let layout = image_layout(0);
    let mut mem = BootTables;
    if kvm::build_kernel_map(&layout, &mut mem).is_err() {
        early_fail("boot: invalid kernel memory layout (kvm::build_kernel_map)\n");
    }
    if kvm::build_boot_identity(&layout, &mut mem).is_err() {
        early_fail("boot: invalid boot identity map (kvm::build_boot_identity)\n");
    }
    let mair: u64 = 0x04 | (0xff << 8); // idx0 Device-nGnRE, idx1 Normal WB
    let mmfr0: u64;
    // SAFETY: reading an ID register has no side effects.
    unsafe { asm!("mrs {}, id_aa64mmfr0_el1", out(reg) mmfr0, options(nomem, nostack)) };
    // 4 KiB granule, 39-bit address spaces on both halves (T0SZ = T1SZ = 25), inner-shareable
    // write-back cacheable walks; TG1 encodes 4 KiB as 0b10. EPD0/EPD1 clear: both halves walk.
    let half = 25 | (1 << 8) | (1 << 10) | (3 << 12);
    let tcr: u64 = half
        | (25 << 16)
        | (1 << 24)
        | (1 << 26)
        | (3 << 28)
        | (0b10 << 30)
        | ((mmfr0 & 0xf) << 32);
    // SAFETY: with the MMU off these writes only configure the translation regime; the tables they
    // point to were fully built above and are never modified again.
    unsafe {
        asm!(
            "msr mair_el1, {mair}",
            "msr tcr_el1, {tcr}",
            "msr ttbr0_el1, {ttbr0}",
            "msr ttbr1_el1, {ttbr1}",
            "isb",
            mair = in(reg) mair,
            tcr = in(reg) tcr,
            ttbr0 = in(reg) BootTables.pa(Table::BootL1),
            ttbr1 = in(reg) BootTables.pa(Table::L1),
            options(nostack)
        )
    };
}

/// The kernel's tables as [kvm::build_extra_ram] writes them once the MMU is on: through the linear map.
struct ExtraMap;
impl TableMem for ExtraMap {
    fn pa(&self, t: Table) -> u64 {
        match t {
            Table::Ram(g) => EXTRA_L2[g].load(Ordering::Relaxed) as u64,
            t => super::virt_to_phys(table_ptr(t) as usize) as u64,
        }
    }
    fn write(&mut self, t: Table, idx: usize, v: u64) {
        assert!(idx < 512);
        // SAFETY: the table is one of the statics or a frame this module allocated and zeroed for
        // the purpose, idx < 512; only the boot CPU runs (see EXTRA_L2) and nothing walks the new
        // entries before the barrier in map_extra_ram.
        unsafe { table_ptr(t).add(idx).write_volatile(v) };
    }
    fn read(&self, _table_pa: u64, _idx: usize) -> Option<u64> {
        None
    }
}

/// Maps the RAM the device tree reports beyond the boot RAM (2 MiB blocks in the linear map, new
/// level-2 tables from the frame allocator) and returns how many bytes that is. Called by
/// [super::init] on the boot CPU before any other CPU starts, after the heap exists.
pub fn map_extra_ram() -> usize {
    let extra = super::ram_size() - BOOT_RAM_SIZE;
    if extra == 0 {
        return 0;
    }
    let layout = image_layout(kvm::KBASE);
    for g in kvm::extra_ram_gigabytes(&layout) {
        let f = super::frame::alloc().expect("a frame for a page table of the RAM map");
        EXTRA_L2[g].store(f, Ordering::Relaxed);
    }
    if let Err(e) = kvm::build_extra_ram(&layout, &mut ExtraMap) {
        panic!("cannot map the RAM past the boot RAM: {e:?}");
    }
    // SAFETY: barriers only: the descriptor writes complete before anything uses the new RAM.
    unsafe { asm!("dsb ishst", "isb", options(nostack)) };
    extra
}

/// Drops the temporary identity mapping: TTBR0 becomes the empty root. Must be the first thing the
/// higher-half kernel does; after it, any access below KBASE faults.
pub fn drop_identity() {
    switch_root(empty_root());
}

#[cfg(feature = "selftest")]
/// Audits the live tables against the layout: exact permissions on every page, W^X, guard pages
/// unmapped, linear VA = KBASE + PA, nothing mapped beyond RAM. Panics with the violation otherwise.
pub fn audit() -> kvm::AuditReport {
    let layout = image_layout(kvm::KBASE);
    match kvm::audit_kernel_map(&layout, &LiveTables, LiveTables.pa(Table::L1)) {
        Ok(r) => r,
        Err(e) => panic!("kernel page-table audit failed: {e:?}"),
    }
}

/// Boot-time checks of the higher-half switch (the page-table audit is the bulk of it).
#[cfg(feature = "selftest")]
pub fn selftest() {
    let r = audit();
    if let Err(e) = kvm::audit_boot_identity(&LiveTables, LiveTables.pa(Table::BootL1)) {
        panic!("boot identity table audit failed: {e:?}");
    }
    let ttbr0: u64;
    // SAFETY: reading a system register has no side effects.
    unsafe { asm!("mrs {}, ttbr0_el1", out(reg) ttbr0, options(nomem, nostack)) };
    assert_eq!(
        ttbr0 as usize,
        empty_root(),
        "TTBR0 is not the empty root: the identity map is still installed"
    );
    // the identity (physical) aliases of the kernel, the heap and the UART are gone
    let text_va = (&raw const __text_start) as usize;
    let text_pa = super::virt_to_phys(text_va);
    for pa in [text_pa, RAM_BASE, super::kernel_end_phys(), 0x0900_0000] {
        assert!(!is_mapped(pa), "identity alias of {pa:#x} is still mapped");
    }
    // the same bytes are reachable (read-only for text) at the higher-half address
    assert!(
        is_mapped(text_va),
        "kernel text is not mapped at its higher-half address"
    );
    assert!(!is_writable(text_va), "kernel text is writable");
    let ro = (&raw const __rodata_start) as usize;
    assert!(is_mapped(ro) && !is_writable(ro), "rodata is not read-only");
    let heap_probe = alloc::boxed::Box::new(0u64);
    assert!(
        is_writable(&*heap_probe as *const u64 as usize),
        "heap is not writable"
    );
    assert!(
        is_writable(super::phys_to_virt(super::kernel_end_phys())),
        "linear map of RAM is not writable"
    );
    // a fresh user address space shares nothing of the kernel (entries 0 and 1 used to be the kernel's)
    let space = super::uspace::AddrSpace::new().expect("address space");
    for i in 0..512 {
        assert_eq!(
            space.l1_entry(i),
            0,
            "fresh user root has entry {i} populated"
        );
    }
    crate::println!(
        "selftest: higher-half map OK ({} pages audited, {} guard pages unmapped, {} text pages RX, no W+X, identity map removed)",
        r.pages_checked,
        r.guards_checked,
        r.text_pages
    );
}
