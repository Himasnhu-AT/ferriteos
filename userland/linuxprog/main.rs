//! A Linux program for the boot tests: it knows nothing of Ferrite. It starts the way a C library
//! does, makes Linux system calls by their Linux numbers and checks what comes back. userland/build.rs
//! builds it twice with the linker's own layout, once at a fixed low address and once position
//! independent, and linux-probe starts it. The first argument says what to check.
//!
//! The exit status is 42 when everything was right, 1 after a message when not, and 77 when it could
//! do something no process may do.
#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU64, Ordering};

mod files;

const CLOSE: u64 = 57;
const READ: u64 = 63;
const WRITE: u64 = 64;
const WRITEV: u64 = 66;
const NEWFSTATAT: u64 = 79;
const FSTAT: u64 = 80;
const EXIT: u64 = 93;
const EXIT_GROUP: u64 = 94;
const SET_TID_ADDRESS: u64 = 96;
const SET_ROBUST_LIST: u64 = 99;
const NANOSLEEP: u64 = 101;
const CLOCK_GETTIME: u64 = 113;
const CLOCK_GETRES: u64 = 114;
const CLOCK_NANOSLEEP: u64 = 115;
const SCHED_YIELD: u64 = 124;
const UNAME: u64 = 160;
const GETTIMEOFDAY: u64 = 169;
const GETPID: u64 = 172;
const GETPPID: u64 = 173;
const GETUID: u64 = 174;
const GETEUID: u64 = 175;
const GETTID: u64 = 178;
const BRK: u64 = 214;
const MUNMAP: u64 = 215;
const MMAP: u64 = 222;
const MPROTECT: u64 = 226;
const PRLIMIT64: u64 = 261;
const GETRANDOM: u64 = 278;
const IOCTL: u64 = 29;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const ESRCH: i64 = -3;
const EIO: i64 = -5;
const EBADF: i64 = -9;
const EAGAIN: i64 = -11;
const ENOMEM: i64 = -12;
const EACCES: i64 = -13;
const EFAULT: i64 = -14;
const EEXIST: i64 = -17;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const ENOSYS: i64 = -38;
const EOPNOTSUPP: i64 = -95;

const RW: u64 = 3;
const RX: u64 = 5;
const SHARED: u64 = 1;
const PRIVATE: u64 = 2;
const FIXED: u64 = 0x10;
const ANON: u64 = 0x20;
const NOREPLACE: u64 = 0x10_0000;
const PAGE: u64 = 4096;

// The stack pointer is all a program is given; x0 has to be 0 (it would be a function to call at exit).
global_asm!(
    ".global _start",
    "_start:",
    "mov x29, xzr",
    "mov x30, xzr",
    "mov x1, x0",
    "mov x0, sp",
    // where the linker put the file header, which is where the start of the file was loaded
    "adrp x2, __ehdr_start",
    "add x2, x2, :lo12:__ehdr_start",
    "b start",
);

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    fail("panic")
}

/// A Linux system call. Only x0 is said to change: the kernel must keep every other register.
fn sys(n: u64, a: [u64; 6]) -> i64 {
    let r: i64;
    // SAFETY: the callers pass memory of their own, or addresses that the kernel must refuse.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") a[0] => r, in("x1") a[1], in("x2") a[2],
             in("x3") a[3], in("x4") a[4], in("x5") a[5], options(nostack))
    };
    r
}

fn sys1(n: u64, a: u64) -> i64 {
    sys(n, [a, 0, 0, 0, 0, 0])
}
fn sys2(n: u64, a: u64, b: u64) -> i64 {
    sys(n, [a, b, 0, 0, 0, 0])
}
fn sys3(n: u64, a: u64, b: u64, c: u64) -> i64 {
    sys(n, [a, b, c, 0, 0, 0])
}
fn sys4(n: u64, a: u64, b: u64, c: u64, d: u64) -> i64 {
    sys(n, [a, b, c, d, 0, 0])
}

fn at<T: ?Sized>(x: &T) -> u64 {
    core::ptr::from_ref(x).cast::<u8>() as u64
}
fn at_mut<T: ?Sized>(x: &mut T) -> u64 {
    core::ptr::from_mut(x).cast::<u8>() as u64
}

fn exit(code: u64) -> ! {
    sys1(EXIT_GROUP, code);
    loop {}
}

struct Line {
    buf: [u8; 256],
    len: usize,
}

impl Line {
    fn new() -> Line {
        Line {
            buf: [0; 256],
            len: 0,
        }
    }
    fn put(mut self, s: &[u8]) -> Line {
        for &b in s {
            if let Some(slot) = self.buf.get_mut(self.len) {
                *slot = b;
                self.len += 1;
            }
        }
        self
    }
    fn number(self, n: u64) -> Line {
        let line = if n > 9 { self.number(n / 10) } else { self };
        line.put(&[b'0' + (n % 10) as u8])
    }
    fn print(self) -> i64 {
        sys3(WRITE, 1, at(&self.buf), self.len as u64)
    }
}

fn fail(what: &str) -> ! {
    let line = Line::new().put(b"linuxprog: FAILED: ").put(what.as_bytes());
    line.put(b"\n").print();
    exit(1)
}

fn check(ok: bool, what: &str) {
    if !ok {
        fail(what)
    }
}

fn load(a: u64) -> u64 {
    // SAFETY: a mapped word, or one the test expects to fault on.
    unsafe { (a as *const u64).read_volatile() }
}
fn store(a: u64, v: u64) {
    // SAFETY: as above.
    unsafe { (a as *mut u64).write_volatile(v) }
}

/// The bytes of a C string.
fn string(a: u64) -> &'static [u8] {
    // SAFETY: the kernel puts terminated strings on the stack, which lasts as long as the program.
    unsafe { core::ffi::CStr::from_ptr(a as *const _) }.to_bytes()
}

/// What the stack says at the start.
struct Start {
    argc: u64,
    argv: u64,
    envp: u64,
    auxv: u64,
}

impl Start {
    fn at(sp: u64) -> Start {
        let argc = load(sp);
        let argv = sp + 8;
        let envp = argv + 8 * (argc + 1);
        let mut auxv = envp;
        while load(auxv) != 0 {
            auxv += 8;
        }
        Start {
            argc,
            argv,
            envp,
            auxv: auxv + 8,
        }
    }
    fn arg(&self, i: u64) -> &'static [u8] {
        if i < self.argc {
            string(load(self.argv + 8 * i))
        } else {
            b""
        }
    }
    fn aux(&self, tag: u64) -> Option<u64> {
        let mut a = self.auxv;
        while load(a) != 0 {
            if load(a) == tag {
                return Some(load(a + 8));
            }
            a += 16;
        }
        None
    }
}

/// A position-independent program has to correct the pointers in its data itself, as the start code
/// of a static C library does.
fn relocate(base: u64) {
    const PT_DYNAMIC: u64 = 2;
    const DT_RELA: u64 = 7;
    const DT_RELASZ: u64 = 8;
    const RELATIVE: u64 = 1027;
    let mut ph = base + load(base + 32);
    while load(ph) & 0xffff_ffff != PT_DYNAMIC {
        ph += 56;
    }
    let mut d = base + load(ph + 16);
    let (mut rela, mut size) = (0, 0);
    while load(d) != 0 {
        match load(d) {
            DT_RELA => rela = base + load(d + 8),
            DT_RELASZ => size = load(d + 8),
            _ => {}
        }
        d += 16;
    }
    let mut r = rela;
    while r < rela + size {
        if load(r + 8) == RELATIVE {
            store(base + load(r), base + load(r + 16));
        }
        r += 24;
    }
}

/// Data with pointers in it: right only if the program is where its addresses say.
static WORDS: [&str; 2] = ["one", "two"];
/// Zero-filled memory after the data of the file, page aligned.
#[repr(align(4096))]
struct Pages([u8; 3 * PAGE as usize]);
static mut SPARE: Pages = Pages([0; 3 * PAGE as usize]);
static DATA: AtomicU64 = AtomicU64::new(0x1122_3344_5566_7788);

#[unsafe(no_mangle)]
extern "C" fn start(sp: u64, x0: u64, base: u64) -> ! {
    if cfg!(pie) {
        relocate(base);
    }
    check(x0 == 0, "x0 is not 0 at the start");
    check(sp % 16 == 0, "the stack is not aligned");
    let s = Start::at(sp);
    match s.arg(1) {
        b"hello" => hello(&s),
        b"start" => start_state(&s, base),
        b"memory" => memory(),
        b"calls" => calls(&s),
        b"unknown" => unknown(),
        b"files" => files::files(&s),
        b"no-files" => files::no_files(),
        b"nowhere" => files::nowhere(),
        b"here" => files::here(),
        b"special" => files::special(&s),
        b"forks" => files::forks(),
        b"leave" => files::leave(),
        b"endless" => files::endless(),
        b"share" => files::share(),
        b"refused" => files::refused_files(&s),
        b"no-write" => {
            // no message can come out if this fails: the status says it
            let line = b"linuxprog: FAILED: this may not be printed\n";
            let r = sys3(WRITE, 1, at(line), line.len() as u64);
            let iov = [at(line), line.len() as u64];
            let v = sys3(WRITEV, 1, at(&iov), 1);
            exit(if r == EPERM && v == EPERM { 42 } else { 1 })
        }
        b"no-mmap" => {
            let b = sys1(BRK, 0);
            check(b > 0 && sys1(BRK, b as u64 + PAGE) == b, "the break moved");
            check(anon(0, PAGE, RW, PRIVATE) == EPERM, "mmap was not refused");
        }
        b"no-shm" => {
            check(anon(0, PAGE, RW, PRIVATE) > 0, "a private mapping");
            check(anon(0, PAGE, RW, SHARED) == EPERM, "a shared mapping");
        }
        b"no-rest" => refused(),
        b"sleep" => loop {
            sys2(NANOSLEEP, at(&[1000u64, 0]), 0);
        },
        b"spin" => loop {
            core::hint::spin_loop();
        },
        b"hog" => {
            // reserving more than the job may hold is fine, touching it is not
            let b = sys1(BRK, 0) as u64;
            check(
                sys1(BRK, b + (200 << 20)) as u64 == b + (200 << 20),
                "a large heap",
            );
            for p in 0..(200 << 20) / PAGE {
                store(b + p * PAGE, p);
            }
            exit(77)
        }
        kind => forbidden(kind, base),
    }
    exit(42)
}

fn hello(s: &Start) {
    let mut line = Line::new().put(b"linuxprog: hello from Linux, arguments");
    for i in 2..s.argc {
        line = line.put(b" [").put(s.arg(i)).put(b"]");
    }
    let line = line.put(b"\n");
    let len = line.len as i64;
    check(line.print() == len, "write returned another length");
}

/// Every other call that does what a Ferrite call does, in a process whose filter has none of those.
fn refused() {
    let mut out = [0u64; 2];
    let out = at_mut(&mut out);
    let now = at(&[0u64, 0]);
    let page = anon(0, PAGE, RW, PRIVATE);
    check(page > 0, "a mapping");
    let page = page as u64;
    store(page, 3);
    for (n, a) in [
        (SET_TID_ADDRESS, [0; 4]),
        (NANOSLEEP, [now, 0, 0, 0]),
        (CLOCK_GETTIME, [0, out, 0, 0]),
        (CLOCK_GETTIME, [1, out, 0, 0]),
        (CLOCK_GETTIME, [2, out, 0, 0]),
        (CLOCK_NANOSLEEP, [1, 0, now, 0]),
        (CLOCK_NANOSLEEP, [1, 1, now, 0]),
        (SCHED_YIELD, [0; 4]),
        (GETTIMEOFDAY, [out, 0, 0, 0]),
        (GETPID, [0; 4]),
        (GETPPID, [0; 4]),
        (GETUID, [0; 4]),
        (GETEUID, [0; 4]),
        (GETTID, [0; 4]),
        (MUNMAP, [page, PAGE, 0, 0]),
        (MPROTECT, [page, PAGE, 1, 0]),
        (GETRANDOM, [out, 8, 0, 0]),
    ] {
        if sys4(n, a[0], a[1], a[2], a[3]) != EPERM {
            Line::new()
                .put(b"linuxprog: FAILED: not refused: call ")
                .number(n)
                .put(b"\n")
                .print();
            exit(1)
        }
    }
    check(
        load(out) == 0 && load(out + 8) == 0,
        "a refused call answered",
    );
    store(page, load(page) + 1);
    let b = sys1(BRK, 0) as u64;
    check(
        sys1(BRK, b + PAGE) as u64 == b + PAGE,
        "the break did not move",
    );
    check(
        sys1(BRK, b) as u64 == b + PAGE,
        "the break gave memory back",
    );
}

/// Accesses that must end the program.
fn forbidden(kind: &[u8], base: u64) -> ! {
    match kind {
        b"below-break" => {
            // memory that was given back
            let b = sys1(BRK, 0) as u64;
            sys1(BRK, b + 2 * PAGE);
            store(b + PAGE, 1);
            sys1(BRK, b + PAGE);
            store(b + PAGE, 2);
        }
        b"write-code" => store(start as *const () as u64, 0),
        b"write-headers" => store(base, 0),
        b"run-data" => {
            let page = anon(0, PAGE, RW, PRIVATE) as u64;
            store(page, 0xd65f_03c0_d65f_03c0); // ret; ret
            call(page);
        }
        b"window" => {
            load(0x1_0000_0000);
        }
        b"kernel" => {
            load(0xffff_ff80_4008_0000);
        }
        b"stack-end" => {
            // all of the 8 MiB can be used, and what lies below them is nothing
            let mut here = 0u64;
            let top = at_mut(core::hint::black_box(&mut here));
            for p in 1..(8 << 20) / PAGE - 32 {
                store(top - p * PAGE, 1);
            }
            Line::new().put(b"linuxprog: 8 MiB of stack used\n").print();
            for p in 0..64 {
                store(top - (8 << 20) - p * PAGE, 1);
            }
        }
        _ => fail("an unknown test"),
    }
    exit(77)
}

fn call(code: u64) -> u64 {
    // SAFETY: the code there is a function that returns, or fetching it faults.
    let f = unsafe { core::mem::transmute::<u64, extern "C" fn() -> u64>(code) };
    f()
}

/// What a program is told about itself. Arguments: "start", "", "last"; one variable, TEST=yes.
fn start_state(s: &Start, base: u64) {
    check(s.argc == 4, "argc");
    check(
        s.arg(0) == b"/t/linux",
        "the program's name is not its first argument",
    );
    check(s.arg(2).is_empty() && s.arg(3) == b"last", "the arguments");
    check(
        load(s.argv + 8 * 4) == 0,
        "argv does not end in a null pointer",
    );
    check(string(load(s.envp)) == b"TEST=yes", "the environment");
    check(load(s.envp + 8) == 0, "the environment has another entry");
    let aux = |tag, what| s.aux(tag).unwrap_or_else(|| fail(what));
    check(aux(6, "no AT_PAGESZ") == PAGE, "AT_PAGESZ");
    check(aux(3, "no AT_PHDR") == base + load(base + 32), "AT_PHDR");
    check(aux(4, "no AT_PHENT") == 56, "AT_PHENT");
    check(
        aux(5, "no AT_PHNUM") == load(base + 56) & 0xffff,
        "AT_PHNUM",
    );
    let entry = if cfg!(pie) { base } else { 0 } + load(base + 24);
    check(aux(9, "no AT_ENTRY") == entry, "AT_ENTRY");
    check(aux(7, "no AT_BASE") == 0, "AT_BASE");
    let uid = sys1(GETUID, 0) as u64;
    check(aux(11, "no AT_UID") == uid, "AT_UID");
    check(
        aux(12, "no AT_EUID") == uid && sys1(GETEUID, 0) as u64 == uid,
        "AT_EUID",
    );
    check(aux(23, "no AT_SECURE") == 0, "AT_SECURE");
    check(aux(16, "no AT_HWCAP") & 3 == 3, "AT_HWCAP");
    let random = aux(25, "no AT_RANDOM");
    check(
        load(random) != 0 && load(random) != load(random + 8),
        "AT_RANDOM",
    );
    check(string(aux(31, "no AT_EXECFN")) == b"/t/linux", "AT_EXECFN");
    check(
        string(aux(15, "no AT_PLATFORM")) == b"aarch64",
        "AT_PLATFORM",
    );
    // the segments: data of the file, the zeros after it, pointers in it
    let spare = &raw const SPARE as u64;
    let data = DATA.load(Ordering::Relaxed);
    check(data == 0x1122_3344_5566_7788, "the data of the file");
    for p in 0..3 {
        check(
            load(spare + p * PAGE) == 0,
            "memory after the data is not zero",
        );
    }
    let words = core::hint::black_box(&WORDS);
    check(
        words[0] == "one" && words[1] == "two",
        "pointers in the data",
    );
    let (code, low) = (start as *const () as u64, 0x40_0000..0x1000_0000);
    check(
        low.contains(&code) != cfg!(pie),
        "the program is not where it should be",
    );
}

fn anon(addr: u64, len: u64, prot: u64, flags: u64) -> i64 {
    sys(MMAP, [addr, len, prot, ANON | flags, u64::MAX, 0])
}

fn memory() {
    let brk = |a: u64| sys1(BRK, a) as u64;
    let b = brk(0);
    check(b != 0 && b % PAGE == 0, "the first break");
    check(brk(b + 10_000) == b + 10_000, "the break did not move");
    for i in 0..1250 {
        check(load(b + i * 8) == 0, "the heap is not zero");
        store(b + i * 8, i + 1);
    }
    // in many steps: they are one mapping, whatever their number
    for i in 1..=600 {
        let want = b + 10_000 + i * PAGE;
        check(brk(want) == want, "the break did not move on");
        store(want - 8, i);
    }
    check(
        load(b + 8 * 1249) == 1250,
        "growing the heap lost its contents",
    );
    let end = brk(0);
    check(brk(b - 1) == end, "the break went below the heap");
    check(
        brk(1 << 38) == end && brk(u64::MAX) == end,
        "the break went too far",
    );
    check(brk(b + 8) == b + 8, "the break did not come back");
    check(load(b) == 1, "shrinking the heap lost what is left of it");
    check(
        brk(b + 10_000) == b + 10_000 && load(b + 2 * PAGE) == 0,
        "memory came back dirty",
    );

    let a = anon(0, 3 * PAGE, RW, PRIVATE);
    check(a > 0 && a as u64 % PAGE == 0, "mmap");
    let a = a as u64;
    for p in 0..3 {
        check(load(a + p * PAGE) == 0, "a new mapping is not zero");
        store(a + p * PAGE, p + 1);
    }
    // the middle goes and comes back empty, the rest stays
    check(sys2(MUNMAP, a + PAGE, PAGE) == 0, "munmap");
    check(
        anon(a + PAGE, 1, RW, PRIVATE) as u64 == a + PAGE,
        "a free address was not used",
    );
    check(
        load(a + PAGE) == 0 && load(a + 2 * PAGE) == 3,
        "contents after munmap",
    );
    store(a + PAGE, 7);
    check(
        anon(a + PAGE, 1, RW, PRIVATE | NOREPLACE) == EEXIST,
        "MAP_FIXED_NOREPLACE",
    );
    check(
        anon(a + PAGE, 1, RW, PRIVATE) as u64 != a + PAGE,
        "a hint replaced a mapping",
    );
    check(
        anon(a + PAGE, 1, RW, PRIVATE | FIXED) as u64 == a + PAGE,
        "MAP_FIXED",
    );
    check(
        load(a + PAGE) == 0 && load(a) == 1,
        "MAP_FIXED did not replace one page",
    );
    check(sys3(MPROTECT, a, PAGE, 1) == 0 && load(a) == 1, "mprotect");
    check(
        sys3(MPROTECT, a, PAGE, 7) == EACCES,
        "memory that is writable and executable",
    );
    check(
        anon(0, PAGE, 7, PRIVATE) == EACCES,
        "a mapping that is writable and executable",
    );
    check(
        sys3(MPROTECT, 0x20_0000, PAGE, 1) == ENOMEM,
        "mprotect of nothing",
    );
    check(
        sys3(MPROTECT, a + 1, PAGE, 1) == EINVAL,
        "mprotect of half a page",
    );
    // where a Ferrite program would be is not this program's
    check(
        anon(0x1_0000_0000, PAGE, RW, PRIVATE | FIXED) == ENOMEM,
        "Ferrite's window",
    );
    check(
        anon(0x1_0000_0000 - PAGE, 2 * PAGE, RW, PRIVATE | FIXED) == ENOMEM,
        "into the window",
    );
    let near = anon(0x1_0000_0000, PAGE, RW, PRIVATE) as u64;
    check(
        near as i64 > 0 && !(0x1_0000_0000..0x1_4000_0000).contains(&near),
        "a hint into the window",
    );
    check(brk(0x1_0000_1000) != 0x1_0000_1000, "a break in the window");
    check(anon(0, PAGE, RW, PRIVATE | FIXED) == EPERM, "the null page");
    check(
        anon(0, 1 << 40, RW, PRIVATE) == ENOMEM,
        "a mapping larger than memory",
    );
    check(anon(0, 0, RW, PRIVATE) == EINVAL, "an empty mapping");
    check(
        sys(MMAP, [0, PAGE, 1, PRIVATE, 1, 0]) == ENODEV,
        "mapping the console",
    );
    check(
        sys(MMAP, [0, PAGE, 1, PRIVATE, 9, 0]) == EBADF,
        "mapping no file",
    );
    let shared = anon(0, 2 * PAGE, RW, SHARED);
    check(shared > 0 && load(shared as u64) == 0, "a shared mapping");
    store(shared as u64 + PAGE, 5);
    check(
        sys2(MUNMAP, shared as u64, 2 * PAGE) == 0,
        "unmapping shared memory",
    );
    check(
        anon(0, 1025 * PAGE, RW, SHARED) == ENOMEM,
        "shared memory over the limit",
    );
    check(sys2(MUNMAP, 0, PAGE) == 0, "unmapping nothing");
    check(sys2(MUNMAP, a, 0) == EINVAL, "unmapping zero bytes");

    // code that was just written runs, also when other code was there before
    let code = anon(0, PAGE, RW, PRIVATE) as u64;
    for n in [5u64, 9] {
        check(sys3(MPROTECT, code, PAGE, RW) == 0, "code to data");
        // at the end of the page: mov x0, #n; ret
        store(code + PAGE - 8, 0xd280_0000 | n << 5 | 0xd65f_03c0 << 32);
        check(sys3(MPROTECT, code, PAGE, RX) == 0, "data to code");
        check(call(code + PAGE - 8) == n, "new code did not run");
    }
    // the program's own memory is mapped like any other
    let spare = &raw mut SPARE as u64;
    store(spare + PAGE, 1);
    check(
        sys2(MUNMAP, spare + PAGE, PAGE) == 0,
        "unmapping a page of the program",
    );
    check(
        anon(spare + PAGE, PAGE, RW, PRIVATE | FIXED) as u64 == spare + PAGE,
        "and mapping it",
    );
    check(
        load(spare + PAGE) == 0,
        "the page of the program was not replaced",
    );
    deep(200);
}

/// Uses 1.6 MiB of stack, which has to grow for it.
#[inline(never)]
fn deep(n: u64) {
    let mut frame = [0u8; 8192];
    core::hint::black_box(&mut frame);
    if n > 0 {
        deep(n - 1);
    }
    core::hint::black_box(&frame);
}

/// Arguments: "calls", then "random" if the machine has an entropy source.
fn calls(s: &Start) {
    let line = b"linuxprog: one line in three parts\n";
    let (a, b, c) = (at(line), at(&line[11..]), at(&line[20..]));
    let mut iov = [a, 11, b, 9, c, line.len() as u64 - 20];
    check(sys3(WRITEV, 1, at(&iov), 3) == line.len() as i64, "writev");
    // the first part goes out, the second cannot be read
    let newline = b"linuxprog: a part before a bad pointer\n";
    iov = [at(newline), newline.len() as u64, 16, 8, 0, 0];
    check(
        sys3(WRITEV, 1, at(&iov), 2) == newline.len() as i64,
        "writev to a bad pointer",
    );
    check(
        sys3(WRITEV, 1, at(&iov[2..]), 1) == EFAULT,
        "writev of only a bad pointer",
    );
    check(
        sys3(WRITEV, 1, at(&iov), 1025) == EINVAL,
        "writev of too many parts",
    );
    iov = [a, i64::MAX as u64, a, 1, 0, 0];
    check(
        sys3(WRITEV, 1, at(&iov), 2) == EINVAL,
        "writev of too many bytes",
    );
    check(sys3(WRITEV, 1, at(&iov), 0) == 0, "writev of nothing");
    check(sys3(WRITEV, 1, 16, 1) == EFAULT, "writev of a bad list");

    check(sys3(WRITE, 1, a, 0) == 0, "an empty write");
    check(sys3(WRITE, 1, 16, 5) == EFAULT, "write from the null page");
    check(
        sys3(WRITE, 1, 0xffff_ff80_4008_0000, 5) == EFAULT,
        "write from the kernel",
    );
    check(
        sys3(WRITE, 1, u64::MAX - 2, 5) == EFAULT,
        "write from the end of memory",
    );
    check(
        sys3(WRITE, 7, a, 1) == EBADF && sys3(WRITE, 0, a, 1) == EBADF,
        "write to no file",
    );
    check(sys3(READ, 0, a, 1) == EBADF, "read without an input");
    let mut stat = [0u8; 136];
    stat[128..].fill(0xaa);
    check(sys2(FSTAT, 1, at_mut(&mut stat)) == 0, "fstat");
    check(stat[17] == 0x21, "the console is not a character device"); // 0o020620
    check(stat[128..] == [0xaa; 8], "fstat wrote past the structure");
    check(
        sys2(FSTAT, 0, at_mut(&mut stat)) == EBADF,
        "fstat of a closed file",
    );
    check(sys2(FSTAT, 1, 16) == EFAULT, "fstat to a bad pointer");
    let (empty, name) = (at(b"\0"), at(b"/etc/passwd\0"));
    let stat_at = |path, flags| sys4(NEWFSTATAT, 1, path, at(&stat), flags);
    check(stat_at(empty, 0x1000) == 0, "newfstatat of a descriptor");
    check(stat_at(empty, 0) == ENOENT, "newfstatat of an empty path");
    check(stat_at(empty, 1) == EINVAL, "newfstatat with a bad flag");
    check(stat_at(name, 0) == ENOENT, "newfstatat without files");
    check(sys3(IOCTL, 1, 0x5401, at(&stat)) == ENOTTY, "ioctl");
    check(
        sys3(IOCTL, 7, 0x5401, at(&stat)) == EBADF,
        "ioctl of no file",
    );

    let mut uts = [0u8; 390];
    check(sys1(UNAME, at_mut(&mut uts)) == 0, "uname");
    check(
        uts.starts_with(b"Linux\0") && uts[4 * 65..].starts_with(b"aarch64\0"),
        "uname's text",
    );
    let pid = sys1(GETPID, 0);
    check(
        pid > 0 && sys1(GETTID, 0) == pid && sys1(GETPPID, 0) > 0,
        "process ids",
    );
    let mut word = 0u32;
    check(
        sys1(SET_TID_ADDRESS, at_mut(&mut word)) == pid,
        "set_tid_address",
    );
    check(
        sys2(SET_ROBUST_LIST, a, 24) == 0 && sys2(SET_ROBUST_LIST, a, 23) == EINVAL,
        "robust list",
    );
    check(sys1(SCHED_YIELD, 0) == 0, "sched_yield");
    // the number is 32 bits
    check(
        sys1(GETPID | 1 << 32, 0) == pid,
        "the upper half of the call number was looked at",
    );

    times();

    let mut limit = [0u64; 2];
    let stack = |new, old| sys4(PRLIMIT64, 0, 3, new, old);
    check(
        stack(0, at_mut(&mut limit)) == 0 && limit == [8 << 20; 2],
        "the stack limit",
    );
    check(stack(at(&limit), 0) == 0, "setting a limit to what it is");
    check(stack(at(&[1u64 << 30; 2]), 0) == EPERM, "raising a limit");
    check(sys4(PRLIMIT64, 0, 99, 0, 0) == EINVAL, "a limit on nothing");
    check(
        sys4(PRLIMIT64, 1, 3, 0, 0) == ESRCH,
        "the limits of another process",
    );

    let mut bytes = [0u8; 600];
    let random = |p, len, flags| sys3(GETRANDOM, p, len, flags);
    if s.arg(2) == b"random" {
        check(random(at_mut(&mut bytes), 600, 0) == 600, "getrandom");
        for part in bytes.chunks(100) {
            check(part.iter().any(|b| *b != 0), "getrandom left a part out");
        }
        check(random(16, 8, 0) == EFAULT, "getrandom to a bad pointer");
    } else {
        check(
            random(at_mut(&mut bytes), 600, 0) == EIO,
            "getrandom without a source",
        );
        check(
            random(at_mut(&mut bytes), 8, 1) == EAGAIN,
            "getrandom that may not wait",
        );
    }
    check(
        random(at_mut(&mut bytes), 8, 8) == EINVAL,
        "getrandom with a bad flag",
    );

    check(sys1(CLOSE, 2) == 0 && sys1(CLOSE, 2) == EBADF, "close");
    check(sys3(WRITE, 2, a, 1) == EBADF, "write to a closed file");
    // exit ends a process of one thread, and only the low byte of the status counts
    sys1(EXIT, 42 | 7 << 8);
}

fn times() {
    let mut t = [0u64; 2];
    let mut now = |clock: u64| {
        let r = sys2(CLOCK_GETTIME, clock, at_mut(&mut t));
        check(r == 0 && t[1] < 1_000_000_000, "clock_gettime");
        t[0] * 1_000_000_000 + t[1]
    };
    let before = now(1);
    let nap = [0u64, 20_000_000];
    check(sys2(NANOSLEEP, at(&nap), 0) == 0, "nanosleep");
    let after = now(1);
    check(after - before >= 20_000_000, "nanosleep returned early");
    check(after - before < 5_000_000_000, "nanosleep took seconds");
    let until = after + 20_000_000;
    let until = [until / 1_000_000_000, until % 1_000_000_000];
    check(
        sys4(CLOCK_NANOSLEEP, 1, 1, at(&until), 0) == 0,
        "clock_nanosleep",
    );
    check(
        now(1) >= after + 20_000_000,
        "clock_nanosleep returned early",
    );
    check(
        sys4(CLOCK_NANOSLEEP, 1, 1, at(&[0u64; 2]), 0) == 0,
        "waiting for the past",
    );
    check(
        sys4(CLOCK_NANOSLEEP, 2, 0, at(&nap), 0) == EOPNOTSUPP,
        "sleeping by CPU time",
    );
    check(
        sys2(NANOSLEEP, at(&[0u64, 1_000_000_000]), 0) == EINVAL,
        "a bad nanosecond count",
    );
    check(
        sys2(NANOSLEEP, at(&[u64::MAX, 0]), 0) == EINVAL,
        "a negative sleep",
    );
    check(
        sys2(NANOSLEEP, 16, 0) == EFAULT,
        "nanosleep from a bad pointer",
    );
    let (day, later) = (now(0), now(0));
    check(
        day > 1_577_836_800 * 1_000_000_000 && later >= day,
        "the time of day",
    );
    let mut tv = [0u64; 2];
    check(
        sys2(GETTIMEOFDAY, at_mut(&mut tv), 0) == 0 && tv[1] < 1_000_000,
        "gettimeofday",
    );
    check(
        tv[0] >= day / 1_000_000_000 && tv[0] <= day / 1_000_000_000 + 5,
        "two times of day",
    );
    now(2);
    check(
        sys2(CLOCK_GETTIME, 99, at(&tv)) == EINVAL,
        "a clock that is none",
    );
    check(
        sys2(CLOCK_GETTIME, 1, 16) == EFAULT,
        "clock_gettime to a bad pointer",
    );
    check(
        sys2(CLOCK_GETRES, 1, 0) == 0 && sys2(CLOCK_GETRES, 99, 0) == EINVAL,
        "clock_getres",
    );
}

/// Calls this system does not have: an error each time, and one line in the log for each number. 21,
/// 60 and 63 plus 512 are numbers of Ferrite's own calls or beyond every table.
fn unknown() {
    for n in [293, 293, 293, 21, 60, 575, u32::MAX as u64, 1 << 31] {
        check(
            sys1(n, 0) == ENOSYS,
            "a call that does not exist did something",
        );
    }
}
