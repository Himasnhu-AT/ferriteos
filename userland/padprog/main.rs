//! A program that is mostly data, to test starting big programs from the filesystem. It is compiled
//! by ../build.rs into OUT_DIR/padprog.elf, a few KiB; login-demo stores it on the disk with extra
//! file-backed data added to its last segment (see `stage_padded` there): N bytes at the start of
//! `RESERVE`, each a function of its own address, which are read from the file and loaded with the
//! program. It checks them all, then that the memory after them is zero, and exits with the number of
//! whole MiB it found (so the test sees that the file's contents, and not just its size, arrived).
//! It prints one line and uses the system calls directly.
#![no_std]
#![no_main]

const SYS_WRITE: u64 = 1;
const SYS_EXIT: u64 = 2;
const SYS_STREAM_WRITE: u64 = 24;
const MIB: usize = 1024 * 1024;
const RESERVE_SIZE: usize = 21 * MIB;

/// The only static: the zero-filled end of the program's last segment, which starts on a page.
/// login-demo makes its first N bytes file-backed.
static mut RESERVE: [u8; RESERVE_SIZE] = [0; RESERVE_SIZE];

/// What byte the file holds at address `v`: never 0, so the end of the data is a mismatch.
pub fn pattern(v: usize) -> u8 {
    ((v.wrapping_mul(251) ^ (v >> 12)) as u8) | 1
}

/// A system call whose last argument, if it takes four, is a timeout: none.
fn syscall(n: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    let r;
    // SAFETY: a system call; the pointers among the arguments are valid for the lengths passed.
    unsafe {
        core::arch::asm!("svc #0", inlateout("x0") a0 => r, inlateout("x1") a1 => _, inlateout("x2") a2 => _,
             in("x3") u64::MAX, in("x8") n);
    }
    r
}

fn exit(code: u64) -> ! {
    loop {
        syscall(SYS_EXIT, code, 0, 0);
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    exit(101)
}

/// To standard output (handle 1) if a shell started this program, else to the console.
fn say(s: &[u8]) {
    let (at, len) = (s.as_ptr() as u64, s.len() as u64);
    if syscall(SYS_STREAM_WRITE, 1, at, len) < 0 {
        syscall(SYS_WRITE, 1, at, len);
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    let base = (&raw mut RESERVE).cast::<u8>() as usize;
    let mut n = 0;
    // SAFETY: RESERVE is RESERVE_SIZE bytes of this program's own memory.
    while n < RESERVE_SIZE && unsafe { ((base + n) as *const u8).read_volatile() } == pattern(base + n) {
        n += 1;
    }
    // after the data, the rest of the segment must be zero, as for any zero-filled memory
    let mut tail = n;
    // SAFETY: as above.
    while tail < RESERVE_SIZE && unsafe { ((base + tail) as *const u8).read_volatile() } == 0 {
        tail += 1;
    }
    if tail != RESERVE_SIZE {
        exit(99)
    }
    let mib = n / MIB;
    if n % MIB != 0 || mib == 0 {
        exit(98)
    }
    say(b"padprog: all of the file's data arrived\n");
    exit(mib as u64)
}
