//! A program that is not embedded in the kernel: the boot tests store it as a file and start it
//! from there. It is compiled by ../build.rs into bytes that login-demo and exec-probe include, and
//! uses the system calls directly.
//!
//! It prints who it is running as and what it was given, and exits with status 7. With `probe` as
//! its first argument it prints nothing and reports through its exit status:
//! bits 0..2 its class, bit 2 "the block device is refused", bit 3 "the network is refused",
//! bit 4 "the console is refused", bit 5 "it is confined", bits 8.. its uid.
#![no_std]
#![no_main]

const SYS_WRITE: u64 = 1;
const SYS_EXIT: u64 = 2;
const SYS_NET_INFO: u64 = 19;
const SYS_SANDBOX_INFO: u64 = 21;
const SYS_STREAM_WRITE: u64 = 24;
const SYS_CONSOLE_CAP: u64 = 25;
const SYS_BLK_OPEN: u64 = 60;
const EPERM: i64 = -1;

fn syscall(n: u64, a0: u64, a1: u64, a2: u64) -> (i64, u64) {
    syscall4(n, a0, a1, a2, 0)
}

fn syscall4(n: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> (i64, u64) {
    let (r0, r1);
    // SAFETY: a system call; the pointers among the arguments are valid for the lengths passed.
    unsafe {
        core::arch::asm!("svc #0", inlateout("x0") a0 => r0, inlateout("x1") a1 => r1, inlateout("x2") a2 => _, in("x3") a3, in("x8") n);
    }
    (r0, r1)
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

struct Line {
    buf: [u8; 512],
    len: usize,
}

impl Line {
    fn put(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if let Some(slot) = self.buf.get_mut(self.len) {
                *slot = b;
                self.len += 1;
            }
        }
    }
    fn number(&mut self, mut n: u64) {
        let mut digits = [0u8; 20];
        let mut i = digits.len();
        loop {
            i -= 1;
            digits[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        self.put(&digits[i..]);
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: *const u8, len: usize) -> ! {
    let args: &[u8] = if len == 0 {
        &[]
    } else {
        // SAFETY: the kernel passes the address and length of the argument block on our stack.
        unsafe { core::slice::from_raw_parts(ptr, len) }
    };
    let (class, id) = syscall(SYS_SANDBOX_INFO, 0, 0, 0);
    let uid = id & 0xffff_ffff;
    if args.split(|b| *b == 0).next() == Some(b"probe".as_slice()) {
        let mut info = [0u8; 64];
        let blk = syscall(SYS_BLK_OPEN, 0, 0, 0).0 == EPERM;
        let net = syscall(SYS_NET_INFO, info.as_mut_ptr() as u64, info.len() as u64, 0).0 == EPERM;
        let console = syscall(SYS_WRITE, 1, info.as_ptr() as u64, 0).0 == EPERM;
        // an operation there is none of: a confined caller is refused before it is looked at, and any
        // other is told EINVAL, whether it has the console or not
        let confined = syscall(SYS_CONSOLE_CAP, 2, 0, 0).0 == EPERM;
        let bits = [blk, net, console, confined];
        let refused = bits.iter().rev().fold(0, |n, b| n << 1 | u64::from(*b));
        exit(class as u64 | refused << 2 | uid << 8)
    }
    let mut line = Line {
        buf: [0; 512],
        len: 0,
    };
    line.put(b"diskprog: running as uid ");
    line.number(uid);
    line.put(b" class ");
    line.number(class as u64);
    line.put(b", arguments");
    if let Some(body) = args.strip_suffix(&[0]) {
        for arg in body.split(|b| *b == 0) {
            line.put(b" [");
            line.put(arg);
            line.put(b"]");
        }
    }
    line.put(b"\n");
    // to standard output (handle 1) if a shell started it, else to the console
    let (at, len) = (line.buf.as_ptr() as u64, line.len as u64);
    if syscall4(SYS_STREAM_WRITE, 1, at, len, u64::MAX).0 < 0 {
        syscall(SYS_WRITE, 1, at, len);
    }
    exit(7)
}
