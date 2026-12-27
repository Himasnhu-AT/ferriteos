//! `compositor [--disk] [--console]`: started by the kernel with the capabilities for the screen, the
//! input devices and the machine, and by nobody else. See the library.
#![no_std]
#![no_main]

extern crate alloc;

use compositor::desktop::Desktop;
use compositor::device::{self, Picture};
use linked_list_allocator::LockedHeap;
use userland::*;

/// Address space for the heap; a page takes memory when it is first used.
const HEAP_SIZE: u64 = 64 * 1024 * 1024;

#[global_allocator]
static ALLOC: LockedHeap = LockedHeap::empty();

fn die(what: &str, e: i64) -> ! {
    uprintln!("compositor: {what} (error {e})");
    exit(1)
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let heap = mmap_anon(HEAP_SIZE, PROT_READ | PROT_WRITE);
    if heap < 0 {
        die("no memory", heap);
    }
    // SAFETY: the mapping was just made, is as large as said, and is used for nothing else.
    unsafe { ALLOC.lock().init(heap as *mut u8, HEAP_SIZE as usize) };
    let (mut disk, mut console) = (false, false);
    let Ok(args) = args(ptr, len) else {
        die("bad arguments", 0)
    };
    for a in args.iter() {
        match a {
            "--disk" => disk = true,
            "--console" => console = true,
            _ => die("usage: compositor [--disk] [--console]", 0),
        }
    }
    run(disk, console)
}

fn picture() -> Picture {
    let mode = device::mode().unwrap_or_else(|e| die("no screen", e));
    Picture::new(mode).unwrap_or_else(|e| die("no memory for the picture", e))
}

fn run(disk: bool, console: bool) -> ! {
    let mut picture = picture();
    let mut desk = Desktop::new(picture.mode(), disk, console);
    let mut said = false;
    loop {
        desk.wait();
        for e in device::events() {
            desk.handle(e);
        }
        match device::mode() {
            Ok(m) if m == picture.mode() => {}
            Ok(m) => {
                // the old picture first: there need not be room for both
                drop(picture);
                picture = Picture::new(m).unwrap_or_else(|e| die("no memory for the picture", e));
                desk.resize(m);
            }
            Err(e) => die("the screen is gone", e),
        }
        desk.tick();
        // repaint only what changed and show just those parts
        let since = uptime_ms();
        let changed = desk.render(&mut picture.canvas());
        if changed.is_empty() {
            continue;
        }
        if let Err(e) = picture.present(&changed)
            && !said
        {
            said = true;
            uprintln!("compositor: the screen does not take the picture (error {e})");
        }
        desk.painted(since);
    }
}
