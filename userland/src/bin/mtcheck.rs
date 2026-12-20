#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::*};
use userland::*;

/// The three things of the task at once: a multithreaded program that uses mmap, fork and signals.
///
/// The parent maps a private page and a page of shared memory, forks, and signals the child. The
/// child (the process under test) has 4 threads at work in memory they share: each maps, fills,
/// checks and unmaps memory of its own (mmap/munmap from several threads at once) and counts under a
/// mutex built from futexes. Signals arrive for the child meanwhile; the handler runs in its first
/// thread, wherever the others are. At the end the child checks that nothing was lost (the counter
/// under the mutex is exact, every thread's memory was intact), that it saw the parent's page as it
/// was at the fork and that its own change to it did not reach the parent, and the parent checks the
/// same from outside.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    parent()
}

const PRIVATE_FILL: u8 = 0xaa;
const CHILD_FILL: u8 = 0xbb;
const THREADS: usize = 4;
const MIN_ROUNDS: u64 = 3000;
const REGION: u64 = 256 * 1024;
const SIGNALS_WANTED: u32 = 4;

fn check(ok: bool, code: u64, what: &str) {
    if !ok {
        print("mtcheck: ");
        print(what);
        print("\n");
        exit(code);
    }
}

/// What the parent and the child share (a page of shared memory).
#[repr(C)]
struct Link {
    /// 1 once the child has installed its handler and started its threads.
    ready: AtomicU32,
    /// Signals the child's handler has run.
    acks: AtomicU32,
    /// The thread that ran the handler for the last signal.
    handler_tid: AtomicU64,
    /// The child's first thread.
    leader_tid: AtomicU64,
    /// What the child counted under the mutex, and what its threads counted themselves.
    counted: AtomicU64,
    rounds: AtomicU64,
    /// 1 when the child found everything in order.
    verdict: AtomicU32,
}

static LINK: AtomicU64 = AtomicU64::new(0);

fn link() -> &'static Link {
    // SAFETY: LINK holds the address of a mapped page of shared memory that stays mapped, set before
    // anything that reads it runs.
    unsafe { &*(LINK.load(Relaxed) as *const Link) }
}

fn parent() -> ! {
    let shm = shm_create(1);
    check(shm >= 0, 1, "shm_create failed");
    let m = mmap(
        0,
        PAGE_SIZE,
        PROT_READ | PROT_WRITE | MAP_SHARED,
        shm as u64,
        0,
    );
    check(m > 0, 2, "cannot map the shared page");
    LINK.store(m as u64, Relaxed);
    let page = mmap_anon(PAGE_SIZE, PROT_READ | PROT_WRITE);
    check(page > 0, 3, "cannot map a private page");
    // SAFETY: the page was just mapped writable.
    unsafe { core::ptr::write_bytes(page as *mut u8, PRIVATE_FILL, PAGE_SIZE as usize) };

    let pid = fork();
    check(pid >= 0, 4, "fork failed");
    if pid == 0 {
        child(page as u64);
    }
    // signals, until the child's handler has run enough times; the child is free to be slow
    let t0 = uptime_ms();
    while link().ready.load(Acquire) == 0 {
        check(uptime_ms() < t0 + 30_000, 5, "the child never got ready");
        sleep_ms(5);
    }
    while link().acks.load(Acquire) < SIGNALS_WANTED {
        check(
            uptime_ms() < t0 + 60_000,
            6,
            "the child's handler did not run enough times",
        );
        check(
            kill_signal(pid, SIGUSR1) == 0,
            7,
            "cannot signal the child (it ended too early)",
        );
        sleep_ms(15);
    }
    let (got, code) = wait();
    check(got == pid, 8, "wrong child");
    check(code == 0, 9, "the child failed (see its line above)");
    // the child wrote to its copy of the page: not to ours
    // SAFETY: the page is mapped for this process.
    let mine = unsafe { core::slice::from_raw_parts(page as *const u8, PAGE_SIZE as usize) };
    check(
        mine.iter().all(|b| *b == PRIVATE_FILL),
        10,
        "the child's write reached the parent",
    );
    let l = link();
    check(
        l.verdict.load(Acquire) == 1,
        11,
        "the child did not find everything in order",
    );
    check(
        l.counted.load(Acquire) == l.rounds.load(Acquire)
            && l.rounds.load(Acquire) >= THREADS as u64 * MIN_ROUNDS,
        12,
        "the counter under the mutex lost updates",
    );
    check(
        l.handler_tid.load(Acquire) == l.leader_tid.load(Acquire),
        13,
        "a signal was handled by a thread that is not the first",
    );
    print("mtcheck: threads, mmap, fork and signals OK\n");
    exit(0)
}

// ---- the child ----

struct Work {
    lock: AtomicU32,
    /// Changed only under the lock, and not an atomic: a lock that does not exclude shows here.
    plain: core::cell::UnsafeCell<u64>,
    rounds: AtomicU64,
    stop: AtomicU32,
    done: AtomicU32,
    bad: AtomicU32,
    started: AtomicU32,
}

// SAFETY: the one non-atomic field is only touched with the lock held.
unsafe impl Sync for Work {}

static W: Work = Work {
    lock: AtomicU32::new(0),
    plain: core::cell::UnsafeCell::new(0),
    rounds: AtomicU64::new(0),
    stop: AtomicU32::new(0),
    done: AtomicU32::new(0),
    bad: AtomicU32::new(0),
    started: AtomicU32::new(0),
};

fn lock() {
    if W.lock.compare_exchange(0, 1, Acquire, Relaxed).is_ok() {
        return;
    }
    while W.lock.swap(2, Acquire) != 0 {
        futex_wait(&W.lock, 2, FOREVER);
    }
}

fn unlock() {
    if W.lock.swap(0, Release) == 2 {
        futex_wake(&W.lock, 1);
    }
}

extern "C" fn on_signal(_sig: u64, _frame: u64) {
    link().handler_tid.store(gettid(), Release);
    link().acks.fetch_add(1, AcqRel);
}

extern "C" fn worker(i: usize) -> ! {
    W.started.fetch_add(1, AcqRel);
    let mut rounds = 0u64;
    let mut pass = 0u64;
    // run until told to stop, and at least a minimum, so signals arrive while all four are busy
    while rounds < MIN_ROUNDS || W.stop.load(Acquire) == 0 {
        lock();
        // SAFETY: the lock is held.
        unsafe { *W.plain.get() += 1 };
        unlock();
        rounds += 1;
        if rounds.is_multiple_of(500) {
            // memory of its own, mapped and unmapped while the others do the same
            let at = mmap_anon(REGION, PROT_READ | PROT_WRITE);
            if at <= 0 {
                W.bad.fetch_add(1, AcqRel);
                break;
            }
            let fill = (i as u8 + 1).wrapping_mul(17).wrapping_add(pass as u8);
            // SAFETY: the region was just mapped writable for REGION bytes.
            let region = unsafe { core::slice::from_raw_parts_mut(at as *mut u8, REGION as usize) };
            for step in (0..region.len()).step_by(PAGE_SIZE as usize) {
                region[step] = fill;
            }
            yield_now();
            if region
                .iter()
                .step_by(PAGE_SIZE as usize)
                .any(|b| *b != fill)
                || region[1] != 0
                || munmap(at as u64, REGION) != 0
            {
                W.bad.fetch_add(1, AcqRel);
            }
            pass += 1;
        }
    }
    W.rounds.fetch_add(rounds, AcqRel);
    W.done.fetch_add(1, AcqRel);
    futex_wake(&W.done, u32::MAX);
    thread_exit()
}

fn child(page: u64) -> ! {
    // the page is as the parent left it at the fork, and what is written now is the child's alone
    // SAFETY: the page is mapped (inherited) and writable.
    let mine = unsafe { core::slice::from_raw_parts_mut(page as *mut u8, PAGE_SIZE as usize) };
    check(
        mine.iter().all(|b| *b == PRIVATE_FILL),
        20,
        "the child did not inherit the parent's page",
    );
    mine.fill(CHILD_FILL);
    check(
        sigaction(SIGUSR1, on_signal as *const () as usize, 0) == 0,
        21,
        "sigaction failed",
    );
    link().leader_tid.store(gettid(), Release);
    for i in 0..THREADS {
        let stack = mmap_anon(64 * 1024, PROT_READ | PROT_WRITE);
        check(stack > 0, 22, "cannot map a stack");
        let tid = thread_create(worker, stack as u64 + 64 * 1024, i, core::ptr::null_mut());
        check(tid > 0, 23, "cannot start a thread");
    }
    while W.started.load(Acquire) < THREADS as u32 {
        yield_now();
    }
    link().ready.store(1, Release);
    // wait for the signals, being interrupted by them: the handler runs here, in the first thread
    let t0 = uptime_ms();
    while link().acks.load(Acquire) < SIGNALS_WANTED {
        check(uptime_ms() < t0 + 60_000, 24, "the signals never came");
        sleep_ms(10);
    }
    W.stop.store(1, Release);
    while W.done.load(Acquire) < THREADS as u32 {
        futex_wait(&W.done, W.done.load(Acquire), 1000);
    }
    let l = link();
    // SAFETY: all the threads are done.
    let counted = unsafe { *W.plain.get() };
    l.counted.store(counted, Release);
    l.rounds.store(W.rounds.load(Acquire), Release);
    check(
        W.bad.load(Acquire) == 0,
        25,
        "a thread's own memory was not intact",
    );
    check(
        mine.iter().all(|b| *b == CHILD_FILL),
        26,
        "the child's page changed under it",
    );
    l.verdict.store(1, Release);
    exit(0)
}
