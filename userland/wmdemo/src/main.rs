//! Headless render boot test: renders the `deskui` desktop (anti-aliased fonts, windows, dock, pointer),
//! without and with the windows of programs on it, into a heap framebuffer through `gfx` on aarch64 and
//! compares the FNV-1a checksum of every pixel with the values the host tests pin.
#![no_std]
#![no_main]

extern crate alloc;

use linked_list_allocator::LockedHeap;
use userland::*;

/// The framebuffer (1152x720 pixels, 3.2 MiB) is on the heap: user stacks are only 32 KiB.
const HEAP_SIZE: usize = 5 * 1024 * 1024;

#[global_allocator]
static ALLOC: LockedHeap = LockedHeap::empty();

#[unsafe(link_section = ".bss.heap")]
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    // SAFETY: HEAP is a private static handed to the allocator exactly once, before any allocation.
    unsafe { ALLOC.lock().init((&raw mut HEAP).cast::<u8>(), HEAP_SIZE) };
    let scenes = [
        (
            "desktop",
            deskui::scene::demo_checksum as fn() -> u64,
            deskui::scene::DESK_CHECKSUM,
        ),
        (
            "program windows",
            deskui::scene::windows_checksum,
            deskui::scene::WINDOWS_CHECKSUM,
        ),
    ];
    let mut ok = true;
    for (name, render, want) in scenes {
        let got = render();
        if got == want {
            uprintln!("wm-demo: {name} scene checksum {got:016x} OK");
        } else {
            uprintln!("wm-demo: {name} scene checksum {got:016x} MISMATCH (expected {want:016x})");
            ok = false;
        }
    }
    exit(if ok { 0 } else { 1 });
}
