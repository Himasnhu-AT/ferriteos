#![no_std]
#![no_main]

use userland::*;

static GREETING: &str = "hello from a real ELF in EL0!\n";
static mut COUNTER: u64 = 41;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    stdio::attach();
    print(GREETING);
    // .data and .bss are mapped read/write and initialised by the loader
    // SAFETY: single-threaded process; COUNTER is only touched here.
    let c = unsafe {
        COUNTER += 1;
        COUNTER
    };
    if c == 42 {
        print("data segment ok\n");
    }
    let pid = getpid();
    if pid >= 500 {
        print("pid ok\n");
    }
    exit(0)
}
