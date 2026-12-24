#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::*};
use userland::*;

const STACK: u64 = 64 * 1024;

/// User threads and futexes. Roles:
///
/// - no argument: the parent. Starts 4 threads that share its memory, builds a mutex and a condition
///   variable out of futexes and uses them between those threads and between two processes
///   (a forked child, over shared memory), checks the futex edge cases and what threads may not do,
///   and has the kernel end a process whose threads are running.
/// - `spinners`: starts three threads that never end and spins; the parent kills it.
/// - `many`: starts threads until the kernel refuses one, and has all of them end.
/// - `exiter`: starts two threads that never end and exits: the whole process must end.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else { exit(100) };
    match a.get(0) {
        Some("spinners") => spinners(),
        Some("exiter") => exiter(),
        Some("many") => many(),
        _ => parent(),
    }
}

fn check(ok: bool, code: u64, what: &str) {
    if !ok {
        print("threadcheck: ");
        print(what);
        print("\n");
        exit(code);
    }
}

/// A mutex of three states (0 free, 1 held, 2 held and someone waits), after Drepper's "Futexes Are
/// Tricky". Works between threads and, in shared memory, between processes.
struct Mutex<'a>(&'a AtomicU32);

impl Mutex<'_> {
    fn lock(&self) {
        if self.0.compare_exchange(0, 1, Acquire, Relaxed).is_ok() {
            return;
        }
        while self.0.swap(2, Acquire) != 0 {
            futex_wait(self.0, 2, FOREVER);
        }
    }
    fn unlock(&self) {
        if self.0.swap(0, Release) == 2 {
            futex_wake(self.0, 1);
        }
    }
}

/// A condition variable: a counter that changes at every signal, which waiters sleep on.
struct Cond<'a>(&'a AtomicU32);

impl Cond<'_> {
    /// Releases the mutex, sleeps until signalled (or spuriously), takes the mutex again.
    fn wait(&self, m: &Mutex) {
        let seen = self.0.load(Acquire);
        m.unlock();
        futex_wait(self.0, seen, FOREVER);
        m.lock();
    }
    fn broadcast(&self) {
        self.0.fetch_add(1, Release);
        futex_wake(self.0, u32::MAX);
    }
}

/// Memory the threads of the parent share (the image, so every thread has it).
struct Shared {
    lock: AtomicU32,
    cond: AtomicU32,
    /// Changed only under the lock, and not an atomic: a lock that does not exclude shows here.
    plain: core::cell::UnsafeCell<u64>,
    atomic: AtomicU64,
    ids: [AtomicU64; 4],
    started: AtomicU32,
    /// The mailbox the producer and consumer use (0 = empty).
    slot: AtomicU64,
    sum: AtomicU64,
    gate: AtomicU32,
    woken: AtomicU32,
}

// SAFETY: the one non-atomic field is only touched with the lock held.
unsafe impl Sync for Shared {}

static S: Shared = Shared {
    lock: AtomicU32::new(0),
    cond: AtomicU32::new(0),
    plain: core::cell::UnsafeCell::new(0),
    atomic: AtomicU64::new(0),
    ids: [const { AtomicU64::new(0) }; 4],
    started: AtomicU32::new(0),
    slot: AtomicU64::new(0),
    sum: AtomicU64::new(0),
    gate: AtomicU32::new(0),
    woken: AtomicU32::new(0),
};

const ROUNDS: u64 = 5000;
const ITEMS: u64 = 200;

fn new_stack() -> u64 {
    let base = mmap_anon(STACK, PROT_READ | PROT_WRITE);
    check(base > 0, 1, "cannot map a stack");
    base as u64 + STACK
}

extern "C" fn counter(i: usize) -> ! {
    S.ids[i].store(gettid(), Release);
    S.started.fetch_add(1, AcqRel);
    // wait for the others, so that all four really run at once
    while S.started.load(Acquire) < 4 {
        yield_now();
    }
    let m = Mutex(&S.lock);
    for _ in 0..ROUNDS {
        m.lock();
        // SAFETY: the lock is held.
        unsafe { *S.plain.get() += 1 };
        m.unlock();
        S.atomic.fetch_add(1, Relaxed);
    }
    thread_exit()
}

extern "C" fn producer(_: usize) -> ! {
    let (m, c) = (Mutex(&S.lock), Cond(&S.cond));
    for v in 1..=ITEMS {
        m.lock();
        while S.slot.load(Relaxed) != 0 {
            c.wait(&m);
        }
        S.slot.store(v, Relaxed);
        c.broadcast();
        m.unlock();
    }
    thread_exit()
}

extern "C" fn consumer(_: usize) -> ! {
    let (m, c) = (Mutex(&S.lock), Cond(&S.cond));
    for _ in 1..=ITEMS {
        m.lock();
        while S.slot.load(Relaxed) == 0 {
            c.wait(&m);
        }
        S.sum.fetch_add(S.slot.swap(0, Relaxed), Relaxed);
        c.broadcast();
        m.unlock();
    }
    thread_exit()
}

extern "C" fn sleeper(_: usize) -> ! {
    while S.gate.load(Acquire) == 0 {
        futex_wait(&S.gate, 0, FOREVER);
    }
    S.woken.fetch_add(1, AcqRel);
    thread_exit()
}

extern "C" fn spin(_: usize) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

fn start(entry: extern "C" fn(usize) -> !, arg: usize, tid: &AtomicU32) -> u32 {
    tid.store(0xffff_ffff, Release);
    let r = thread_create(entry, new_stack(), arg, tid.as_ptr());
    check(r > 0, 2, "cannot start a thread");
    // the word the kernel clears is set to the id after the call: the thread may be gone already
    let _ = tid.compare_exchange(0xffff_ffff, r as u32, AcqRel, Acquire);
    r as u32
}

fn parent() -> ! {
    // 1. four threads at once, one memory, a mutex that excludes
    let ids = [const { AtomicU32::new(0) }; 4];
    let tids: [u32; 4] = core::array::from_fn(|i| start(counter, i, &ids[i]));
    for i in 0..4 {
        thread_join(&ids[i], tids[i]);
    }
    // SAFETY: all the threads have ended.
    let plain = unsafe { *S.plain.get() };
    check(plain == 4 * ROUNDS, 3, "the mutex does not exclude");
    check(
        S.atomic.load(Acquire) == 4 * ROUNDS,
        4,
        "threads do not share memory",
    );
    let mut seen = [0u64; 4];
    for i in 0..4 {
        seen[i] = S.ids[i].load(Acquire);
        check(
            seen[i] == 500 + u64::from(tids[i]) - 500 || seen[i] > 500,
            5,
            "thread without an id",
        );
        for j in 0..i {
            check(seen[i] != seen[j], 6, "two threads with one id");
        }
    }
    check(
        seen.iter().all(|&t| t != gettid()),
        7,
        "a thread has the id of the first one",
    );

    // 2. a condition variable: producer and consumer through one slot
    let (p, c) = (AtomicU32::new(0), AtomicU32::new(0));
    let (pt, ct) = (start(producer, 0, &p), start(consumer, 0, &c));
    thread_join(&p, pt);
    thread_join(&c, ct);
    check(
        S.sum.load(Acquire) == ITEMS * (ITEMS + 1) / 2,
        8,
        "the condition variable lost or repeated an item",
    );

    // 3. wake counts: three sleepers, woken two at a time
    let w = [const { AtomicU32::new(0) }; 3];
    let wt: [u32; 3] = core::array::from_fn(|i| start(sleeper, 0, &w[i]));
    sleep_ms(100);
    check(S.woken.load(Acquire) == 0, 9, "a sleeper did not wait");
    S.gate.store(1, Release);
    let first = futex_wake(&S.gate, 2);
    check(
        (0..=2).contains(&first),
        10,
        "futex_wake woke more than asked",
    );
    let mut total = first;
    for _ in 0..200 {
        if S.woken.load(Acquire) == 3 {
            break;
        }
        total += futex_wake(&S.gate, 3);
        sleep_ms(10);
    }
    for i in 0..3 {
        thread_join(&w[i], wt[i]);
    }
    check(
        S.woken.load(Acquire) == 3 && total <= 3 + 200 * 3,
        11,
        "not every sleeper was woken",
    );

    // 4. the edge cases of the futex calls
    let word = AtomicU32::new(5);
    check(
        futex_wait(&word, 4, FOREVER) == -11,
        12,
        "a wait on a changed word did not return EAGAIN",
    );
    let t0 = uptime_ms();
    check(
        futex_wait(&word, 5, 60) == -110,
        13,
        "a wait did not time out",
    );
    check(uptime_ms() >= t0 + 50, 14, "a wait timed out early");
    check(
        futex_wake(&word, 10) == 0,
        15,
        "a wake with no waiter woke someone",
    );
    check(
        syscall5(SYS_FUTEX, [0, 0, 0, 0, 0]).0 == -14,
        16,
        "a wait on the null page was not EFAULT",
    );
    check(
        syscall5(SYS_FUTEX, [0, &word as *const _ as u64 + 1, 0, 0, 0]).0 == -14,
        17,
        "an unaligned wait was not EFAULT",
    );
    check(
        syscall5(SYS_FUTEX, [9, 0, 0, 0, 0]).0 == -22,
        18,
        "an unknown futex operation was not EINVAL",
    );
    check(
        syscall5(SYS_THREAD, [0, 1, 2, 3, 0]).0 == -22,
        19,
        "a thread with a bad entry point was started",
    );

    // 5. between processes: the same futex words in shared memory, a forked child
    let shm = shm_create(1);
    check(shm >= 0, 20, "shm_create failed");
    let m = mmap(
        0,
        PAGE_SIZE,
        PROT_READ | PROT_WRITE | MAP_SHARED,
        shm as u64,
        0,
    );
    check(m > 0, 21, "mapping shared memory failed");
    // SAFETY: m is a fresh page of shared memory; the layout below is only used through atomics.
    let x = unsafe { &*(m as *const Cross) };
    let pid = fork();
    check(pid >= 0, 22, "fork failed");
    let me = u32::from(pid != 0);
    let mx = Mutex(&x.lock);
    let cv = Cond(&x.cond);
    for _ in 0..1000 {
        mx.lock();
        x.count.fetch_add(1, Relaxed);
        mx.unlock();
    }
    // ping-pong: the turn passes 50 times each way; each waits on the condition variable
    for _ in 0..50 {
        mx.lock();
        while x.turn.load(Relaxed) != me {
            cv.wait(&mx);
        }
        x.turn.store(1 - me, Relaxed);
        cv.broadcast();
        mx.unlock();
    }
    if pid == 0 {
        x.done.store(1, Release);
        futex_wake(&x.done, 1);
        exit(0);
    }
    while x.done.load(Acquire) == 0 {
        futex_wait(&x.done, 0, 20_000);
    }
    let (got, code) = wait();
    check(got == pid && code == 0, 23, "the child failed");
    check(
        x.count.load(Acquire) == 2000,
        24,
        "a lock in shared memory does not exclude between processes",
    );
    check(x.turn.load(Acquire) == 0, 25, "the turns did not alternate");

    // 6. the end of a process ends its threads
    let pid = spawn_args("threadcheck", &["spinners"], NO_CAP, 0);
    check(pid > 0, 30, "cannot start the spinners");
    sleep_ms(200);
    check(kill(pid) == 0, 31, "cannot kill the spinners");
    let (got, code) = wait();
    check(got == pid && code != 0, 32, "the spinners were not ended");
    let pid = spawn_args("threadcheck", &["exiter"], NO_CAP, 0);
    check(pid > 0, 33, "cannot start the exiter");
    let (got, code) = wait();
    check(got == pid && code == 0, 34, "the exiter did not end");

    // 7. hundreds of threads in one process
    let pid = spawn_args("threadcheck", &["many"], NO_CAP, 0);
    check(pid > 0, 35, "cannot start the process with many threads");
    let (got, code) = wait();
    check(
        got == pid && code == 0,
        36,
        "many threads (see the line above)",
    );

    print("threadcheck: threads, mutexes and condition variables OK\n");
    exit(0)
}

/// The words two processes share.
#[repr(C)]
struct Cross {
    lock: AtomicU32,
    cond: AtomicU32,
    turn: AtomicU32,
    done: AtomicU32,
    count: AtomicU64,
}

/// More threads than the job may hold (sandbox::MAX_JOB_THREADS); this process and its parent count too.
const TOO_MANY: usize = 600;
const MANY_AT_LEAST: usize = 500;
/// Each of the many threads needs little stack, and the whole lot is one mapping.
const SMALL_STACK: u64 = 8 * 1024;

extern "C" fn one_of_many(_: usize) -> ! {
    S.started.fetch_add(1, AcqRel);
    while S.gate.load(Acquire) == 0 {
        futex_wait(&S.gate, 0, FOREVER);
    }
    S.woken.fetch_add(1, AcqRel);
    thread_exit()
}

fn many() -> ! {
    let stacks = mmap_anon(TOO_MANY as u64 * SMALL_STACK, PROT_READ | PROT_WRITE);
    check(stacks > 0, 50, "cannot map the stacks");
    let mut n = 0;
    let refused = loop {
        let top = stacks as u64 + (n as u64 + 1) * SMALL_STACK;
        let r = thread_create(one_of_many, top, 0, core::ptr::null_mut());
        if r < 0 {
            break r;
        }
        n += 1;
        check(n < TOO_MANY, 51, "the number of threads is not limited");
    };
    check(refused == -11, 52, "one thread too many was not EAGAIN");
    check(n >= MANY_AT_LEAST, 53, "too few threads could be started");
    let t0 = uptime_ms();
    while S.started.load(Acquire) < n as u32 {
        check(uptime_ms() < t0 + 60_000, 54, "not every thread ran");
        sleep_ms(10);
    }
    S.gate.store(1, Release);
    futex_wake(&S.gate, u32::MAX);
    while S.woken.load(Acquire) < n as u32 {
        check(uptime_ms() < t0 + 60_000, 55, "not every thread was woken");
        sleep_ms(10);
    }
    uprintln!("threadcheck: {n} threads ran at once in one process");
    exit(0)
}

fn spinners() -> ! {
    for _ in 0..3 {
        let r = thread_create(spin, new_stack(), 0, core::ptr::null_mut());
        check(r > 0, 40, "cannot start a thread");
    }
    loop {
        core::hint::spin_loop();
    }
}

fn exiter() -> ! {
    for _ in 0..2 {
        let r = thread_create(spin, new_stack(), 0, core::ptr::null_mut());
        check(r > 0, 41, "cannot start a thread");
    }
    sleep_ms(50);
    exit(0)
}
