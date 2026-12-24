//! Memory management: higher-half kernel map (TTBR1, W^X), frame allocator, kernel heap.
//!
//! Physical addresses (frames, device DMA addresses, page-table descriptors) and kernel virtual
//! addresses (everything the CPU dereferences) are different numbers: VA = KBASE + PA. Frames are
//! handed out as physical addresses; use [phys_to_virt] to touch one and [virt_to_phys] to give a
//! kernel buffer to a device.
pub mod frame;
pub mod heap;
pub mod kstack;
pub mod mmu;
pub mod uspace;

pub const RAM_BASE: usize = 0x4000_0000;
/// The RAM the early boot code maps before it can read the device tree: the kernel image, its boot
/// stack and the kernel thread stacks live in it, so a machine needs at least this much. Anything
/// the device tree reports beyond it is mapped by [mmu::map_extra_ram] and given to the frame
/// allocator in [init].
pub const BOOT_RAM_SIZE: usize = 512 * 1024 * 1024;
/// The most RAM the kernel uses (the frame allocator's bitmap and the table bookkeeping are sized
/// for it); a machine with more is used up to here, and the kernel says so.
pub const MAX_RAM_SIZE: usize = 16 * 1024 * 1024 * 1024;

/// RAM in bytes as the device tree reported it (see [set_ram_size]); [BOOT_RAM_SIZE] before that.
static RAM_BYTES: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(BOOT_RAM_SIZE);

/// How much RAM the machine has and the kernel uses, a multiple of 2 MiB from [RAM_BASE].
pub fn ram_size() -> usize {
    RAM_BYTES.load(core::sync::atomic::Ordering::Relaxed)
}

/// Records the RAM size from the device tree. Before [init], once; it must be a multiple of 2 MiB
/// between [BOOT_RAM_SIZE] and [MAX_RAM_SIZE].
pub fn set_ram_size(bytes: usize) {
    assert!(
        (BOOT_RAM_SIZE..=MAX_RAM_SIZE).contains(&bytes) && bytes.is_multiple_of(2 << 20),
        "RAM size {bytes:#x} is not usable"
    );
    RAM_BYTES.store(bytes, core::sync::atomic::Ordering::Relaxed);
}
pub const PAGE: usize = 4096;
pub const HEAP_FRAMES: usize = 32768; // 128 MiB

/// Kernel virtual address of a physical address (RAM or device). Panics on an address outside the
/// 39-bit space the kernel map covers: that is a kernel bug, not a recoverable condition.
pub fn phys_to_virt(pa: usize) -> usize {
    match kvm::phys_to_virt(pa as u64) {
        Ok(va) => va as usize,
        Err(e) => panic!("phys_to_virt({pa:#x}): {e:?}"),
    }
}

/// Physical address behind a kernel virtual address (image, heap, stacks, linear map). Panics on a
/// user or identity address: handing such a pointer to a device would be a kernel bug.
pub fn virt_to_phys(va: usize) -> usize {
    match kvm::virt_to_phys(va as u64) {
        Ok(pa) => pa as usize,
        Err(e) => panic!("virt_to_phys({va:#x}): {e:?}"),
    }
}

/// Kernel virtual address of a device register at physical address pa (the device gigabyte of the
/// linear map). Usable in constants.
pub const fn mmio(pa: usize) -> usize {
    kvm::KBASE as usize + pa
}

unsafe extern "C" {
    static __kernel_end: u8;
}

/// Physical address of the end of the kernel image (first byte the frame allocator may hand out).
pub fn kernel_end_phys() -> usize {
    virt_to_phys(core::ptr::addr_of!(__kernel_end) as usize)
}

pub fn init() {
    frame::init(kernel_end_phys());
    frame::reserve(kstack::ARENA_BASE, kstack::ARENA_FRAMES);
    let base = frame::alloc_contig(HEAP_FRAMES).expect("heap frames");
    // SAFETY: the range was just reserved exclusively for the heap and is mapped RW in the linear map.
    unsafe { crate::ALLOC.init(phys_to_virt(base) as *mut u8, HEAP_FRAMES * PAGE) };
    // the rest of the machine's RAM: mapped first, then handed out
    let mapped = mmu::map_extra_ram();
    frame::add_ram(RAM_BASE + BOOT_RAM_SIZE, mapped);
    crate::println!(
        "mm: higher-half kernel at {:#x}, identity map removed, W^X, {} MiB RAM, {} frames free, heap {} MiB at {:#x}",
        kvm::KBASE + RAM_BASE as u64,
        ram_size() >> 20,
        frame::free_count(),
        (HEAP_FRAMES * PAGE) >> 20,
        phys_to_virt(base)
    );
}
