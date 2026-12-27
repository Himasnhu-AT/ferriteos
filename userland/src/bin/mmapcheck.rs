#![no_std]
#![no_main]

use userland::*;

const EINVAL: i64 = -22;
const ENOMEM: i64 = -12;
const EEXIST: i64 = -17;
const EPERM: i64 = -1;
const GIB: u64 = 1 << 30;
const MIB: u64 = 1 << 20;

/// mmap, munmap and mprotect with demand paging. One program in two kinds of roles:
///
/// - no argument: the parent. It maps, touches, unmaps and protects memory and checks every value
///   (zero fill, contents, holes, errors, private and shared views of one object, more than 1 GiB of
///   address space at low addresses), then starts the children below and checks that each of them
///   is ended by the kernel for what it did.
/// - `fault KIND`: does one thing a process must not do, and exits 77 if it is allowed to.
/// - `hog`: touches more memory than its job may hold; the quota ends it.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else { exit(100) };
    match (a.get(0), a.get(1)) {
        (Some("fault"), Some(kind)) => fault(kind),
        (Some("hog"), _) => hog(),
        _ => parent(),
    }
}

fn rd(a: u64) -> u8 {
    // SAFETY: only used on addresses the program mapped (the faulting roles read others on purpose).
    unsafe { (a as *const u8).read_volatile() }
}

fn wr(a: u64, v: u8) {
    // SAFETY: as above.
    unsafe { (a as *mut u8).write_volatile(v) }
}

fn check(ok: bool, code: u64, what: &str) {
    if !ok {
        print("mmapcheck: ");
        print(what);
        print("\n");
        exit(code);
    }
}

fn fault(kind: &str) -> ! {
    match kind {
        // an address nothing ever mapped
        "unmapped" => wr(0x2000_0000, 1),
        // a page that was mapped and is gone
        "unmapped-after" => {
            let a = mmap_anon(4 * PAGE_SIZE, PROT_READ | PROT_WRITE) as u64;
            wr(a + PAGE_SIZE, 1);
            munmap(a + PAGE_SIZE, PAGE_SIZE);
            wr(a + PAGE_SIZE, 2);
        }
        // a write to a page made read-only
        "readonly" => {
            let a = mmap_anon(PAGE_SIZE, PROT_READ | PROT_WRITE) as u64;
            wr(a, 1);
            mprotect(a, PAGE_SIZE, PROT_READ);
            wr(a, 2);
        }
        // a read from a page that is not readable
        "none" => {
            let a = mmap_anon(PAGE_SIZE, PROT_READ | PROT_WRITE) as u64;
            wr(a, 1);
            mprotect(a, PAGE_SIZE, 0);
            let _ = rd(a);
        }
        // a write to memory that was only ever mapped for reading
        "readonly-fresh" => {
            let a = mmap_anon(PAGE_SIZE, PROT_READ) as u64;
            let _ = rd(a);
            wr(a, 2);
        }
        // running data
        "noexec" => {
            let a = mmap_anon(PAGE_SIZE, PROT_READ | PROT_WRITE) as u64;
            wr(a, 0xc0);
            // SAFETY: jumps to a page that is not executable, on purpose: the kernel must end the process.
            let f: extern "C" fn() = unsafe { core::mem::transmute(a as usize) };
            f();
        }
        // the null page and what is just above it
        "null" => wr(0, 1),
        "low" => wr(0x8_0000, 1),
        _ => exit(101),
    }
    exit(77)
}

fn hog() -> ! {
    // far more than the 32 MiB a job of unprivileged processes may hold
    let len = 256 * MIB;
    let a = mmap_anon(len, PROT_READ | PROT_WRITE);
    check(a > 0, 120, "the hog cannot map 256 MiB of address space");
    let mut at = a as u64;
    while at < a as u64 + len {
        wr(at, 1);
        at += PAGE_SIZE;
    }
    exit(77)
}

fn parent() -> ! {
    anonymous();
    sparse();
    shared();
    children();
    print("mmapcheck: mmap, demand paging, munmap and mprotect OK\n");
    exit(0)
}

fn anonymous() {
    let a = mmap_anon(4 * PAGE_SIZE, PROT_READ | PROT_WRITE);
    check(
        (0x1000_0000..0x1_0000_0000).contains(&a),
        1,
        "anonymous memory is not in the low gigabytes",
    );
    let a = a as u64;
    for p in 0..4 {
        check(
            rd(a + p * PAGE_SIZE) == 0 && rd(a + p * PAGE_SIZE + 4095) == 0,
            2,
            "fresh memory is not zero",
        );
    }
    for p in 0..4 {
        wr(a + p * PAGE_SIZE + 17, 10 + p as u8);
    }
    // a hole: the neighbours keep their pages
    check(
        munmap(a + PAGE_SIZE, PAGE_SIZE) == 0,
        3,
        "munmap of one page failed",
    );
    check(
        rd(a + 17) == 10 && rd(a + 2 * PAGE_SIZE + 17) == 12 && rd(a + 3 * PAGE_SIZE + 17) == 13,
        4,
        "munmap damaged its neighbours",
    );
    // the hole is free again, and a fixed mapping fills it with fresh zeroes
    check(
        mmap(
            a + PAGE_SIZE,
            PAGE_SIZE,
            PROT_READ | PROT_WRITE | MAP_FIXED,
            NO_CAP,
            0,
        ) == a as i64 + PAGE_SIZE as i64,
        5,
        "a fixed mapping in the hole failed",
    );
    check(
        rd(a + PAGE_SIZE + 17) == 0,
        6,
        "a page mapped again is not zero",
    );
    // fixed never replaces, and never maps what must stay out of reach
    check(
        mmap(a, PAGE_SIZE, PROT_READ | MAP_FIXED, NO_CAP, 0) == EEXIST,
        7,
        "a fixed mapping over a mapping succeeded",
    );
    check(
        mmap(0x1_0000_0000, PAGE_SIZE, PROT_READ | MAP_FIXED, NO_CAP, 0) == EEXIST,
        8,
        "a fixed mapping in the image window succeeded",
    );
    check(
        mmap(0x1000, PAGE_SIZE, PROT_READ | MAP_FIXED, NO_CAP, 0) == EINVAL,
        9,
        "a fixed mapping in the null page succeeded",
    );
    check(
        mmap(a + 1, PAGE_SIZE, PROT_READ | MAP_FIXED, NO_CAP, 0) == EINVAL,
        10,
        "an unaligned fixed mapping succeeded",
    );
    check(
        mmap(a + 1, PAGE_SIZE, PROT_READ, NO_CAP, 0) == EINVAL,
        11,
        "an address without MAP_FIXED was accepted",
    );
    check(
        mmap_anon(0, PROT_READ) == EINVAL,
        12,
        "a mapping of no bytes succeeded",
    );
    check(
        mmap_anon(PAGE_SIZE, PROT_WRITE | PROT_EXEC) == EINVAL,
        13,
        "writable and executable memory was granted",
    );
    check(
        mmap_anon(PAGE_SIZE, 8) == EINVAL,
        14,
        "an unknown protection bit was accepted",
    );
    check(
        mmap_anon(8 * GIB, PROT_READ) == ENOMEM,
        15,
        "more than the low address range was mapped",
    );
    check(
        munmap(a + 1, PAGE_SIZE) == EINVAL,
        16,
        "an unaligned munmap succeeded",
    );
    // mprotect: read-only keeps the contents; making it writable again works; gaps are refused
    check(
        mprotect(a, PAGE_SIZE, PROT_READ) == 0,
        17,
        "mprotect failed",
    );
    check(rd(a + 17) == 10, 18, "mprotect changed the contents");
    check(
        mprotect(a, PAGE_SIZE, PROT_READ | PROT_WRITE) == 0,
        19,
        "mprotect back to writable failed",
    );
    wr(a + 17, 99);
    check(
        rd(a + 17) == 99,
        20,
        "a page made writable again cannot be written",
    );
    check(
        mprotect(a, 5 * PAGE_SIZE, PROT_READ) == ENOMEM,
        21,
        "mprotect over a gap succeeded",
    );
    check(
        mprotect(a, PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC) == EINVAL,
        22,
        "mprotect to W+X succeeded",
    );
    // the kernel itself writes into lazily mapped memory (a system call fills a page nothing has touched)
    let b = mmap_anon(2 * PAGE_SIZE, PROT_READ | PROT_WRITE) as u64;
    // SAFETY: the two pages at b are mapped for this process; the range stays inside them.
    let n = ps(unsafe { core::slice::from_raw_parts_mut((b + PAGE_SIZE - 8) as *mut u8, 4096) });
    check(
        n >= 1,
        23,
        "a system call could not fill memory that was not touched yet",
    );
    check(
        munmap(a, 4 * PAGE_SIZE) == 0 && munmap(b, 2 * PAGE_SIZE) == 0,
        24,
        "munmap of everything failed",
    );
    // what is not mapped is skipped
    check(
        munmap(a, 4 * PAGE_SIZE) == 0,
        25,
        "munmap of what is not mapped failed",
    );
}

/// More than 1 GiB of address space at low addresses, touched here and there.
fn sparse() {
    let len = 2 * GIB + 512 * MIB;
    let a = mmap_anon(len, PROT_READ | PROT_WRITE);
    check(
        a > 0 && (a as u64) < 0x1_0000_0000 && a as u64 + len <= 0x1_0000_0000,
        30,
        "2.5 GiB were not mapped below 4 GiB",
    );
    let a = a as u64;
    let mut off = 0;
    let mut n = 0u8;
    while off < len {
        check(rd(a + off) == 0, 31, "sparse memory is not zero");
        wr(a + off, n);
        wr(a + off + 4095, !n);
        n += 1;
        off += 128 * MIB;
    }
    let (mut off, mut n) = (0, 0u8);
    while off < len {
        check(
            rd(a + off) == n && rd(a + off + 4095) == !n,
            32,
            "sparse memory lost a write",
        );
        n += 1;
        off += 128 * MIB;
    }
    check(munmap(a, len) == 0, 33, "munmap of 2.5 GiB failed");
    // the space is free again
    let b = mmap_anon(len, PROT_READ | PROT_WRITE);
    check(b == a as i64, 34, "the range was not free after munmap");
    check(
        munmap(b as u64, len) == 0,
        35,
        "second munmap of 2.5 GiB failed",
    );
}

fn shared() {
    let h = shm_create(2);
    check(h >= 0, 40, "shm_create failed");
    let h = h as u64;
    let rw = PROT_READ | PROT_WRITE;
    let a = mmap(0, 2 * PAGE_SIZE, rw | MAP_SHARED, h, 0);
    let c = mmap(0, 2 * PAGE_SIZE, PROT_READ | MAP_SHARED, h, 0);
    let b = mmap(0, 2 * PAGE_SIZE, rw, h, 0);
    check(a > 0 && b > 0 && c > 0, 41, "mapping shared memory failed");
    let (a, b, c) = (a as u64, b as u64, c as u64);
    wr(a, 5);
    check(
        rd(c) == 5,
        42,
        "a write through one shared mapping is not seen through another",
    );
    check(
        rd(b) == 5,
        43,
        "a private view does not see the object before it writes",
    );
    // the first write to a private view copies the page
    wr(b, 6);
    check(
        rd(b) == 6 && rd(a) == 5 && rd(c) == 5,
        44,
        "a write to a private view reached the object",
    );
    wr(a, 7);
    check(
        rd(c) == 7 && rd(b) == 6,
        45,
        "a private page still follows the object",
    );
    // a private view of a page nobody read first: the write copies at once
    wr(b + PAGE_SIZE, 8);
    check(
        rd(a + PAGE_SIZE) == 0 && rd(b + PAGE_SIZE) == 8,
        46,
        "a first write to a private view reached the object",
    );
    // an offset into the object
    let d = mmap(0, PAGE_SIZE, PROT_READ | MAP_SHARED, h, PAGE_SIZE);
    check(
        d > 0 && rd(d as u64) == 0,
        47,
        "mapping at an offset failed",
    );
    check(
        mmap(0, 2 * PAGE_SIZE, PROT_READ | MAP_SHARED, h, PAGE_SIZE) == EINVAL,
        48,
        "a mapping past the end of the object succeeded",
    );
    // a capability without the write right maps private (copy-on-write) views but no writable shared one
    let ro = cap_derive(h, 8 /* R_MAP only */);
    check(ro >= 0, 49, "cap_derive failed");
    check(
        mmap(0, PAGE_SIZE, rw | MAP_SHARED, ro as u64, 0) == EPERM,
        50,
        "a writable shared mapping without the write right succeeded",
    );
    let p = mmap(0, PAGE_SIZE, rw, ro as u64, 0);
    check(p > 0, 51, "a private view without the write right failed");
    wr(p as u64, 9);
    check(rd(a) == 7, 52, "a private view reached the object");
    // protecting a shared mapping cannot give it a right it was not made with
    check(
        mprotect(c, PAGE_SIZE, rw) == EINVAL,
        53,
        "a read-only shared mapping was made writable",
    );
    // nor can it be run, however it is asked for; a private view can (programs are loaded that way)
    let rx = PROT_READ | PROT_EXEC;
    check(
        mmap(0, PAGE_SIZE, rx | MAP_SHARED, h, 0) == EINVAL
            && mmap(0, PAGE_SIZE, PROT_EXEC | MAP_SHARED, h, 0) == EINVAL
            && mprotect(a, PAGE_SIZE, rx) == EINVAL
            && mprotect(c, PAGE_SIZE, PROT_EXEC) == EINVAL,
        55,
        "shared memory can be run",
    );
    let x = mmap(0, PAGE_SIZE, rx, h, 0);
    check(
        x > 0 && rd(x as u64) == 7 && munmap(x as u64, PAGE_SIZE) == 0,
        56,
        "a private view cannot be made to run",
    );
    // what a private view runs does not change when the object does: neither in a view made to be run ...
    let x = mmap(0, PAGE_SIZE, rx, h, 0) as u64;
    let before = rd(x);
    wr(a, 10);
    check(
        before == 7 && rd(x) == 7 && rd(c) == 10,
        57,
        "a write to shared memory changed what another view runs",
    );
    // ... nor in one that was read first and is made to run later
    let y = mmap(0, PAGE_SIZE, PROT_READ, h, 0) as u64;
    let before = rd(y);
    check(mprotect(y, PAGE_SIZE, rx) == 0, 58, "mprotect failed");
    wr(a, 11);
    check(
        before == 10 && rd(y) == 10 && rd(c) == 11,
        58,
        "a write to shared memory changed what was made to run",
    );
    for (m, pages) in [
        (a, 2),
        (b, 2),
        (c, 2),
        (d as u64, 1),
        (p as u64, 1),
        (x, 1),
        (y, 1),
    ] {
        check(munmap(m, pages * PAGE_SIZE) == 0, 54, "munmap failed");
    }
    cap_close(h);
    cap_close(ro as u64);
}

fn children() {
    for kind in [
        "unmapped",
        "unmapped-after",
        "readonly",
        "none",
        "readonly-fresh",
        "noexec",
        "null",
        "low",
    ] {
        let pid = spawn_args("mmapcheck", &["fault", kind], NO_CAP, 0);
        check(pid > 0, 60, "cannot start a probe");
        let (got, code) = wait();
        check(got == pid, 61, "wrong child");
        if code == 0 || code == 77 {
            print("mmapcheck: the kernel let a process do this: ");
            print(kind);
            print("\n");
            exit(62);
        }
    }
    let pid = spawn_args("mmapcheck", &["hog"], NO_CAP, 0);
    check(pid > 0, 63, "cannot start the hog");
    let (got, code) = wait();
    check(
        got == pid && code != 0 && code != 77,
        64,
        "the quota did not end the process that took too much memory",
    );
}
