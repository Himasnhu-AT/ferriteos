//! Ferrite kernel: memory, processes, IPC, the drivers, and the start of the first user programs.
//!
//! A kernel built with the `selftest` feature runs the boot tests of `selftest.rs` on its way up; one
//! built without it (the product) goes straight to the desktop or the console login.
#![no_std]
#![no_main]

extern crate alloc;

mod boot;
mod compositor;
#[cfg(all(feature = "selftest", feature = "dev-accounts"))]
mod compositor_selftest;
mod console;
mod cpu;
#[cfg(feature = "selftest")]
mod deskd;
#[cfg(feature = "selftest")]
mod deskd_selftest;
mod device;
mod display;
mod entropy;
mod futex;
mod fwcfg;
mod gpu;
mod input;
mod ipc;
mod irq;
mod mm;
#[cfg(feature = "selftest")]
mod negtest;
mod netdev;
mod pipe;
mod power;
mod proc;
mod sched;
#[cfg(feature = "selftest")]
mod selftest;
mod semihosting;
mod signal;
mod sys;
mod syscall;
mod trap;
mod virtio;
mod virtio_blk;
mod virtio_net;
mod virtio_rng;

use core::alloc::{GlobalAlloc, Layout};
use linked_list_allocator::LockedHeap;

/// Heap wrapper that masks IRQs during allocation, so a thread preempted inside the allocator can
/// never leave the lock held while another thread tries to allocate.
pub struct IrqSafeHeap(LockedHeap);

impl IrqSafeHeap {
    const fn empty() -> Self {
        IrqSafeHeap(LockedHeap::empty())
    }
    /// # Safety
    /// Same contract as Heap::init: the region must be unused, valid RAM; call once.
    pub unsafe fn init(&self, base: *mut u8, size: usize) {
        // SAFETY: forwarded contract.
        unsafe { self.0.lock().init(base, size) }
    }
    pub fn used(&self) -> usize {
        sched::without_irq(|| self.0.lock().used())
    }
    pub fn free(&self) -> usize {
        sched::without_irq(|| self.0.lock().free())
    }
}

// SAFETY: forwards to LockedHeap (which upholds the GlobalAlloc contract) with IRQs masked.
unsafe impl GlobalAlloc for IrqSafeHeap {
    // SAFETY: the caller upholds the GlobalAlloc::alloc contract; forwarded unchanged with IRQs masked.
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let d = sched::irq_save();
        // SAFETY: same contract as the caller's.
        let p = unsafe { self.0.alloc(l) };
        sched::irq_restore(d);
        p
    }
    // SAFETY: the caller upholds the GlobalAlloc::dealloc contract; forwarded unchanged with IRQs masked.
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let d = sched::irq_save();
        // SAFETY: same contract as the caller's.
        unsafe { self.0.dealloc(p, l) };
        sched::irq_restore(d);
    }
}

#[global_allocator]
static ALLOC: IrqSafeHeap = IrqSafeHeap::empty();

#[unsafe(no_mangle)]
pub extern "C" fn kmain(dtb: usize) -> ! {
    mm::mmu::drop_identity(); // first: from here on nothing is mapped below the higher half
    trap::init();
    println!("Ferrite OS v{} booting", env!("CARGO_PKG_VERSION"));
    println!("  current EL = {}", boot::current_el());
    sys::probe_dtb(dtb); // before mm::init: the heap will cover the blob
    mm::init();
    #[cfg(feature = "selftest")]
    selftest::memory();
    irq::init();
    sched::init();
    console::init_rx();
    irq::enable();
    cpu::start_secondaries();
    #[cfg(feature = "selftest")]
    selftest::scheduling();
    // before the user-mode tests: the login scenario's file service keeps its files on this disk
    #[cfg(feature = "selftest")]
    let disk = selftest::disk();
    #[cfg(not(feature = "selftest"))]
    let disk = virtio_blk::probe();
    if let Some(dev) = disk {
        virtio_blk::install(dev);
    }
    #[cfg(feature = "selftest")]
    selftest::user_mode();
    entropy::init();
    #[cfg(feature = "selftest")]
    selftest::network();
    #[cfg(not(feature = "selftest"))]
    netdev::init("net: no virtio-net device attached");

    if sys::login() {
        // the interactive login owns the serial console until the machine is stopped
        proc::spawn_program_args("login-demo", &["--interactive"])
            .unwrap_or_else(|e| panic!("spawn login-demo: {e}"));
        println!("login: started on the console");
    }
    if !device::init() {
        println!("no display device: headless mode");
        println!("Hello Ferrite");
        if sys::login() {
            // the login on the serial console is the session: stay up, asleep, until the machine is stopped
            loop {
                sched::sleep_ms(1000);
            }
        }
        virtio_blk::shutdown_flush();
        semihosting::exit(0)
    }
    println!("Hello Ferrite");
    // also with a disk the boot could not bring up: the services must know that it is there
    let mut guard = compositor::Guard::start(virtio_blk::attached(), sys::login());
    loop {
        guard.poll();
        sched::sleep_ms(20);
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("\n*** KERNEL PANIC: {info}");
    semihosting::exit(1)
}
