#![no_std]
#![no_main]

use core::arch::asm;
use core::sync::atomic::{AtomicU8, Ordering};
use userland::*;

/// A whole page of initialised data: part of the program image, so it is shared copy-on-write by a
/// fork like the rest of the writable image.
#[repr(C, align(4096))]
struct Page([u8; 4096]);
static mut FILLED: Page = Page([0xaa; 4096]);
static mut WORD: u64 = 0xa0a0_a0a0;

// fork, copy-on-write and exec. One program in four roles:
//
// - no argument: the parent. It starts children (below) and checks what each of them saw and what
//   it could change.
// - `child`: made by fork. Waits until the parent has written first and checks that it still reads the
//   old values (a parent whose write reached the child, through a page that stayed shared or a stale
//   cached translation, fails this), then changes everything itself; asks the kernel to fill
//   a page of its copy (a system call that writes into a copy-on-write page must not reach the parent).
// - `execd ...`: what `child` becomes through exec: sees the new arguments, no old memory and no
//   FP registers, and the capabilities it had.
// - `bomb`: forks until the kernel says no.
// - `holder N`: like `bomb`, but keeps its children alive until the parent says so, and reports how
//   many it got. The parent starts five of them at once: together they would hold more than the
//   kernel allows unprivileged processes in all (sched::MAX_UNPRIVILEGED), though each is within its
//   own job's limit. Then again as one user, who may have fewer (sandbox::MAX_USER_PROCS).
// - `guest`: another user's program, started meanwhile.
entry_with_fp!(run);

extern "C" fn run(ptr: usize, len: usize, fp: u64) -> ! {
    let Ok(a) = args(ptr, len) else { exit(100) };
    match a.get(0) {
        Some("execd") => execd(&a, fp),
        Some("bomb") => bomb(),
        Some("guest") => exit(0),
        Some("holder") => holder(a.get(1).and_then(|s| s.parse().ok()).unwrap_or(0)),
        _ => parent(),
    }
}

fn check(ok: bool, code: u64, what: &str) {
    if !ok {
        print("forkcheck: ");
        print(what);
        print("\n");
        exit(code);
    }
}

fn rd(a: u64) -> u8 {
    // SAFETY: only used on addresses the program mapped.
    unsafe { (a as *const u8).read_volatile() }
}

fn wr(a: u64, v: u8) {
    // SAFETY: as above.
    unsafe { (a as *mut u8).write_volatile(v) }
}

fn flag(a: u64) -> &'static AtomicU8 {
    // SAFETY: a is a byte of shared memory this process mapped; atomics are the only way it is used.
    unsafe { AtomicU8::from_ptr(a as *mut u8) }
}

fn wait_for(a: u64, value: u8, code: u64, what: &str) {
    let t0 = uptime_ms();
    while flag(a).load(Ordering::Acquire) != value {
        check(uptime_ms() < t0 + PATIENCE_MS, code, what);
        yield_now();
    }
}

/// fork() with `v` in a vector register: returns what fork() returned and what the register holds then,
/// in the parent and in the child. One block of assembly, so that no compiled code comes in between.
fn fork_with_fp(v: u64) -> (i64, u64) {
    let (pid, seen): (u64, u64);
    // SAFETY: a system call that takes no arguments; v16 is declared.
    unsafe {
        asm!(
            "dup v16.2d, {v}",
            "svc #0",
            "mov {seen}, v16.d[0]",
            v = in(reg) v,
            seen = lateout(reg) seen,
            in("x8") SYS_FORK,
            lateout("x0") pid,
            out("v16") _,
            options(nostack)
        )
    };
    (pid as i64, seen)
}

fn num(mut n: u64, buf: &mut [u8; 20]) -> &str {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    core::str::from_utf8(&buf[i..]).unwrap_or("0")
}

fn parent() -> ! {
    // memory of four kinds: the image (FILLED, WORD), lazily mapped private memory, shared memory
    let anon = mmap_anon(2 * PAGE_SIZE, PROT_READ | PROT_WRITE);
    check(anon > 0, 1, "mmap failed");
    let anon = anon as u64;
    wr(anon, 0xa1);
    wr(anon + PAGE_SIZE, 0xa2);
    let shm = shm_create(1);
    check(shm >= 0, 2, "shm_create failed");
    let s = mmap(
        0,
        PAGE_SIZE,
        PROT_READ | PROT_WRITE | MAP_SHARED,
        shm as u64,
        0,
    );
    check(s > 0, 3, "mapping shared memory failed");
    let s = s as u64;
    // s[0] counts, s[1] = parent has written, s[2] = child has written
    // SAFETY: the statics are only used by this one thread.
    unsafe {
        (&raw mut WORD).write_volatile(0xa0a0_a0a0);
        (&raw mut FILLED).cast::<u8>().write_volatile(0xaa);
    }
    const PATTERN: u64 = 0x1234_5678_9abc_def0;
    let (pid, fp) = fork_with_fp(PATTERN);
    check(pid >= 0, 4, "fork failed");
    if pid == 0 {
        child(anon, s, fp == PATTERN);
    }
    // the parent writes first
    // SAFETY: as above.
    unsafe { (&raw mut WORD).write_volatile(0xb0b0_b0b0) };
    wr(anon, 0xb1);
    flag(s + 1).store(1, Ordering::Release);
    wait_for(s + 2, 1, 5, "the child did not finish");
    // the child's writes did not reach us; what was shared did
    // SAFETY: as above.
    let word = unsafe { (&raw const WORD).read_volatile() };
    check(
        word == 0xb0b0_b0b0,
        6,
        "the child's write to the image reached the parent",
    );
    check(
        rd(anon) == 0xb1 && rd(anon + PAGE_SIZE) == 0xa2,
        7,
        "the child's write to private memory reached the parent",
    );
    // SAFETY: as above.
    let filled = unsafe { core::slice::from_raw_parts((&raw const FILLED).cast::<u8>(), 4096) };
    check(
        filled.iter().all(|&b| b == 0xaa),
        8,
        "a system call of the child changed a page of the parent",
    );
    check(
        rd(s) == 1,
        9,
        "a write to shared memory did not stay shared across fork",
    );
    check(fp == PATTERN, 10, "the parent's FP registers changed");
    let (got, code) = wait();
    check(
        got == pid && code == 0,
        11,
        "the child failed (see its line above)",
    );

    // fork then exec: arguments, no old memory, no FP registers, capabilities kept
    let pid = fork();
    check(pid >= 0, 12, "second fork failed");
    if pid == 0 {
        let (mut b1, mut b2) = ([0u8; 20], [0u8; 20]);
        let r = exec_embedded(
            "forkcheck",
            &["execd", "arg", num(anon, &mut b1), num(shm as u64, &mut b2)],
        );
        print("forkcheck: exec failed\n");
        exit((-r) as u64 + 1000);
    }
    let (got, code) = wait();
    check(
        got == pid && code == 0,
        13,
        "the exec'd child failed (see its line above)",
    );

    // a missing program leaves the process as it was
    let r = exec_embedded("no-such-program", &[]);
    check(
        r == -2,
        14,
        "exec of a missing program did not fail with ENOENT",
    );

    // the kernel limits what forks can do
    let pid = spawn_args("forkcheck", &["bomb"], NO_CAP, 0);
    check(pid > 0, 15, "cannot start the bomb");
    let (got, code) = wait();
    check(
        got == pid && code == 0,
        16,
        "the fork bomb was not stopped by the job limit",
    );
    fleet(0, LIMIT_UNPRIVILEGED);
    fleet(USER, sandbox::MAX_USER_PROCS as u32);
    munmap(s, PAGE_SIZE);
    cap_close(shm as u64);
    munmap(anon, 2 * PAGE_SIZE);
    print("forkcheck: fork, copy-on-write and exec OK\n");
    exit(0)
}

fn child(anon: u64, s: u64, copied: bool) -> ! {
    // until the parent has written, both see the same; after, the child must still see the old values
    wait_for(s + 1, 1, 20, "the parent did not write");
    // SAFETY: the statics are only used by this thread of this process.
    let word = unsafe { (&raw const WORD).read_volatile() };
    check(
        word == 0xa0a0_a0a0,
        21,
        "the child sees the parent's write to the image",
    );
    check(
        rd(anon) == 0xa1 && rd(anon + PAGE_SIZE) == 0xa2,
        22,
        "the child sees the parent's write to private memory",
    );
    check(copied, 23, "the FP registers were not copied");
    // the child's own writes
    // SAFETY: as above.
    unsafe { (&raw mut WORD).write_volatile(0xc0c0_c0c0) };
    wr(anon, 0xc1);
    wr(anon + PAGE_SIZE, 0xc2);
    // a system call fills a page of the copy that was never written here
    // SAFETY: as above.
    let page = unsafe { core::slice::from_raw_parts_mut((&raw mut FILLED).cast::<u8>(), 4096) };
    check(
        page.iter().all(|&b| b == 0xaa),
        24,
        "the child's copy of the data changed",
    );
    let n = ps(page);
    check(
        n >= 1 && page.iter().any(|&b| b != 0xaa),
        25,
        "ps did not fill the child's page",
    );
    // shared memory stays shared
    wr(s, rd(s) + 1);
    flag(s + 2).store(1, Ordering::Release);
    exit(0)
}

fn execd(a: &spawnargs::Args, fp: u64) -> ! {
    let parse = |i: usize| -> u64 {
        let mut v = 0u64;
        for b in a.get(i).unwrap_or("").bytes() {
            v = v * 10 + u64::from(b - b'0');
        }
        v
    };
    check(
        a.get(1) == Some("arg"),
        30,
        "the exec'd program got other arguments",
    );
    let (anon, shm) = (parse(2), parse(3));
    check(
        fp == 0,
        31,
        "the exec'd program sees FP registers of the old image",
    );
    // what the old image had mapped is gone: the same range is free
    check(
        mmap(anon, 2 * PAGE_SIZE, PROT_READ | MAP_FIXED, NO_CAP, 0) == anon as i64,
        32,
        "the old image's mappings survived exec",
    );
    check(
        cap_derive(shm, 8) >= 0,
        33,
        "a capability did not survive exec",
    );
    check(getpid() != 0, 34, "no pid");
    exit(0)
}

/// Forks until the kernel refuses. The children only wait to be killed.
fn bomb() -> ! {
    let mut children = [0i64; 64];
    let mut n = 0;
    let err = loop {
        let pid = fork();
        if pid == 0 {
            loop {
                sleep_ms(30_000);
            }
        }
        if pid < 0 {
            break pid;
        }
        children[n] = pid;
        n += 1;
        if n == children.len() {
            print("forkcheck: 64 forks and no limit\n");
            exit(1);
        }
    };
    // the job holds at most 32 processes: this one and the children
    check(
        (8..=32).contains(&n),
        40,
        "the job limit did not stop the forks where it should",
    );
    check(err == -11, 41, "the refusal is not EAGAIN");
    for &c in &children[..n] {
        check(kill(c) == 0, 42, "cannot end a child");
    }
    for _ in 0..n {
        let (pid, _) = wait();
        check(pid > 0, 43, "wait failed");
    }
    fork_again(44, n);
    exit(0)
}

/// Can start a child, for a process whose job or user was at a limit until it waited for its `waited`
/// children.
fn fork_again(code: u64, waited: usize) {
    let pid = fork();
    if pid == 0 {
        exit(1) // the boot test counts the processes that end with 0
    }
    if pid < 0 {
        uprintln!(
            "forkcheck: pid {} waited for {waited} children, and fork says {pid}",
            getpid()
        );
    }
    check(
        pid > 0,
        code,
        "a child that was waited for still counts against a limit",
    );
    check(wait() == (pid, 1), code, "the last child failed");
}

/// What the holders and the parent share: a count and an error for each holder, how many have
/// reported, whether they may begin and whether they may let go.
const HOLDERS: usize = 5;
const LIMIT_UNPRIVILEGED: u32 = 128;
/// How long something that has to happen is waited for. Only a failing check waits this long.
const PATIENCE_MS: u64 = 60_000;
/// Whom the second fleet runs as: a user is stopped before the kernel has no room for others.
const USER: u32 = 1000;

fn shared_word(base: u64, index: usize) -> &'static core::sync::atomic::AtomicU32 {
    // SAFETY: base is a page of shared memory this process mapped; atomics are the only way it is used.
    unsafe { core::sync::atomic::AtomicU32::from_ptr((base as *mut u32).add(index)) }
}

fn holder(i: usize) -> ! {
    let base = mmap(0, PAGE_SIZE, PROT_READ | PROT_WRITE | MAP_SHARED, 0, 0);
    check(base > 0, 50, "a holder cannot map the shared page");
    let base = base as u64;
    // not before all holders are there: the first ones could take every process there is for this user, and
    // the parent would be refused the next holder
    let t0 = uptime_ms();
    while shared_word(base, 2).load(Ordering::Acquire) == 0 {
        check(
            uptime_ms() < t0 + PATIENCE_MS,
            55,
            "the holder was never told to begin",
        );
        sleep_ms(10);
    }
    let mut children = [0i64; 64];
    let mut n = 0;
    let err = loop {
        let pid = fork();
        if pid == 0 {
            // killed by the holder
            loop {
                sleep_ms(30_000);
            }
        }
        if pid < 0 {
            break pid;
        }
        children[n] = pid;
        n += 1;
        if n == children.len() {
            uprintln!("forkcheck: holder {i} forked {n} times, pid {}", getpid());
            exit(51);
        }
    };
    shared_word(base, 8 + i).store(n as u32, Ordering::Release);
    shared_word(base, 16 + i).store((-err) as u32, Ordering::Release);
    shared_word(base, 0).fetch_add(1, Ordering::AcqRel);
    let t0 = uptime_ms();
    while shared_word(base, 1).load(Ordering::Acquire) == 0 {
        check(
            uptime_ms() < t0 + PATIENCE_MS,
            52,
            "the holder was never released",
        );
        sleep_ms(10);
    }
    for &c in &children[..n] {
        check(kill(c) == 0, 53, "a holder cannot end a child");
    }
    for _ in 0..n {
        check(wait().0 > 0, 54, "a holder's wait failed");
    }
    // the limits do not count them any more, from the moment the parent knows that they have ended. One
    // that was late and found every place taken has nothing to give back: the others may still have it all
    if n > 0 {
        fork_again(56, n);
    }
    exit(0)
}

/// Five holders at once: each is within its job's limit of 32, together they are over `limit`: what the
/// kernel lets unprivileged processes be in all, or those of one user. The last forks must be refused,
/// and while a user has all it may, another one can still start a program.
fn fleet(uid: u32, limit: u32) {
    let shm = shm_create(1);
    check(shm >= 0, 60, "shm_create failed");
    let base = mmap(
        0,
        PAGE_SIZE,
        PROT_READ | PROT_WRITE | MAP_SHARED,
        shm as u64,
        0,
    );
    check(base > 0, 61, "cannot map the holders' page");
    let base = base as u64;
    let mut pids = [0i64; HOLDERS];
    for (i, pid) in pids.iter_mut().enumerate() {
        let arg = ["0", "1", "2", "3", "4"][i];
        let args = ["holder", arg];
        *pid = if uid == 0 {
            spawn_args("forkcheck", &args, shm as u64, R_MAP | R_WRITE)
        } else {
            spawn_user("forkcheck", &args, shm as u64, R_MAP | R_WRITE, uid)
        };
        check(*pid > 0, 62, "cannot start a holder");
    }
    shared_word(base, 2).store(1, Ordering::Release);
    let t0 = uptime_ms();
    while shared_word(base, 0).load(Ordering::Acquire) < HOLDERS as u32 {
        check(
            uptime_ms() < t0 + PATIENCE_MS,
            63,
            "the holders did not all report",
        );
        sleep_ms(10);
    }
    let counts: [u32; HOLDERS] =
        core::array::from_fn(|i| shared_word(base, 8 + i).load(Ordering::Acquire));
    let errs: [u32; HOLDERS] =
        core::array::from_fn(|i| shared_word(base, 16 + i).load(Ordering::Acquire));
    let total: u32 = counts.iter().sum::<u32>() + HOLDERS as u32;
    if uid != 0 {
        check(
            spawn_user("forkcheck", &["guest"], NO_CAP, 0, uid) == -11,
            69,
            "a user at the limit was let in once more",
        );
        let guest = spawn_user("forkcheck", &["guest"], NO_CAP, 0, uid + 1);
        check(
            guest > 0 && wait() == (guest, 0),
            70,
            "one user kept another from starting a program",
        );
    }
    shared_word(base, 1).store(1, Ordering::Release);
    for _ in 0..HOLDERS {
        let (p, code) = wait();
        check(
            p > 0 && code == 0,
            64,
            "a holder failed (see its line above)",
        );
    }
    check(
        total <= limit,
        65,
        "unprivileged processes went over the limit",
    );
    check(
        total >= limit - 16,
        66,
        "the holders got far fewer processes than the limit allows",
    );
    check(
        counts.iter().any(|c| *c < 31),
        67,
        "no holder was stopped by the limit before its job's",
    );
    check(
        errs.iter().all(|e| *e == 11),
        68,
        "a refusal was not EAGAIN",
    );
    munmap(base, PAGE_SIZE);
    cap_close(shm as u64);
}
