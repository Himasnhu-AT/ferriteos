#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::*};
use userland::*;

/// What a process is, whichever of its threads asks, and what signals do to it. Every scenario runs
/// in a forked child, which ends with [OK] when everything held; only the first process ends with 0.
///
/// - any thread spawns, waits, kills and shares the capabilities; its filter is the process's, and
///   fork and exec keep it, calls from 64 up included
/// - an exit or a fault in any thread ends the process; exec from any thread ends the others
/// - signals: SIGCHLD, EINTR and SA_RESTART from blocking calls, a thread other than the first,
///   SIGSEGV on an alternate stack
/// - munmap gives back the page tables too
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else { exit(100) };
    if a.get(0) == Some("after-exec") {
        after_exec(a.get(1).and_then(|s| s.parse().ok()), a.get(2));
    }
    if a.get(0) == Some("still-filtered") {
        still_filtered();
        exit(OK)
    }
    parent()
}

const OK: u64 = 50;
const EINTR: i64 = -4;
const ESRCH: i64 = -3;
const EINVAL: i64 = -22;
const EPERM: i64 = -1;
const SIGUSR: u64 = 10;
const MIB: u64 = 1 << 20;

fn check(ok: bool, what: &str) {
    if !ok {
        print("proccheck: ");
        print(what);
        print("\n");
        exit(1);
    }
}

/// Runs `f` in a forked process and checks how it ends.
fn scenario(what: &str, status: u64, f: fn() -> !) {
    let pid = fork();
    check(pid >= 0, "fork failed");
    if pid == 0 {
        f();
    }
    let (p, code) = wait();
    check(p == pid && code as u64 == status, what);
}

fn parent() -> ! {
    scenario("threads could not act for their process", OK, from_a_thread);
    scenario(
        "exit from a thread did not end the process",
        33,
        thread_exits,
    );
    scenario(
        "a fault in a thread did not end the process",
        139,
        thread_faults,
    );
    exec_from_a_thread();
    scenario("a thread's filter did not bind the process", OK, filtered);
    scenario("SIGCHLD was not delivered", OK, child_signal);
    scenario(
        "a signal did not interrupt a wait, or restart it",
        OK,
        interrupted,
    );
    scenario("another thread did not run the signal", OK, other_thread);
    scenario("a signal did not reach one thread", OK, directed);
    scenario("a futex wait was not restarted", OK, futex_restarts);
    scenario("SIGSEGV could not be handled", OK, segv);
    scenario(
        "a fault inside the SIGSEGV handler did not end the process",
        139,
        segv_twice,
    );
    scenario("munmap kept page tables", OK, tables);
    print("proccheck: threads act for their process, signals interrupt and reach them OK\n");
    exit(0)
}

fn new_stack() -> u64 {
    let len = 64 * 1024;
    let a = mmap_anon(len, PROT_READ | PROT_WRITE);
    check(a > 0, "cannot map a stack");
    a as u64 + len
}

fn start(entry: extern "C" fn(usize) -> !, arg: usize, tid: &AtomicU32) -> u32 {
    tid.store(u32::MAX, SeqCst);
    let r = thread_create(entry, new_stack(), arg, tid.as_ptr());
    check(r > 0, "cannot start a thread");
    // the thread may already be over, and the word cleared
    let _ = tid.compare_exchange(u32::MAX, r as u32, SeqCst, SeqCst);
    r as u32
}

static WORD: AtomicU64 = AtomicU64::new(0);
static OTHER: AtomicU64 = AtomicU64::new(0);

fn spawn_sleeper() -> i64 {
    let pid = fork();
    if pid == 0 {
        sleep_ms(30_000);
        exit(1);
    }
    pid
}

extern "C" fn manager(_: usize) -> ! {
    // a capability made here is one the other threads hold too
    let Ok((r, w)) = pipe() else { exit(1) };
    WORD.store(r, SeqCst);
    check(stream_write(w, b"t", FOREVER) == 1, "cannot write the pipe");
    let pid = fork();
    check(pid >= 0, "a thread cannot fork");
    if pid == 0 {
        exit(21);
    }
    let (p, code) = wait();
    check(p == pid && code == 21, "a thread cannot wait");
    let sleeper = spawn_sleeper();
    check(kill(sleeper) == 0, "a thread cannot kill");
    check(wait().0 == sleeper, "the killed child is not there");
    thread_exit()
}

fn from_a_thread() -> ! {
    let tid = AtomicU32::new(0);
    let id = start(manager, 0, &tid);
    thread_join(&tid, id);
    let mut b = [0u8; 1];
    check(
        stream_read(WORD.load(SeqCst), &mut b, 1000) == 1 && b[0] == b't',
        "a capability made by a thread is not the process's",
    );
    exit(OK)
}

extern "C" fn exits(code: usize) -> ! {
    sleep_ms(50);
    exit(code as u64)
}

fn thread_exits() -> ! {
    let tid = AtomicU32::new(0);
    start(exits, 33, &tid);
    sleep_ms(30_000);
    exit(1)
}

extern "C" fn faults(_: usize) -> ! {
    // SAFETY: nothing is mapped there: the point is that the kernel ends the process for it.
    unsafe { (0x2000_0000 as *mut u8).write_volatile(1) };
    exit(1)
}

fn thread_faults() -> ! {
    let tid = AtomicU32::new(0);
    start(faults, 0, &tid);
    sleep_ms(30_000);
    exit(1)
}

extern "C" fn spins(_: usize) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

fn digits(mut v: u64, out: &mut [u8; 20]) -> &str {
    let mut i = out.len();
    loop {
        i -= 1;
        out[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    core::str::from_utf8(&out[i..]).unwrap_or("")
}

extern "C" fn execs(write_end: usize) -> ! {
    let (mut w, mut p) = ([0; 20], [0; 20]);
    let w = digits(write_end as u64, &mut w);
    let p = digits(getpid(), &mut p);
    exec_embedded("proccheck", &["after-exec", w, p]);
    exit(1)
}

fn exec_from_a_thread() {
    let Ok((r, w)) = pipe() else { exit(1) };
    let pid = fork();
    check(pid >= 0, "fork failed");
    if pid == 0 {
        let (a, b, c) = (AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0));
        start(spins, 0, &a);
        start(spins, 0, &b);
        start(execs, w as usize, &c);
        sleep_ms(30_000);
        exit(1);
    }
    let (p, code) = wait();
    check(p == pid && code as u64 == OK, "exec from a thread failed");
    let mut b = [0u8; 1];
    check(
        stream_read(r, &mut b, 1000) == 1 && b[0] == b'x',
        "the capabilities did not survive exec",
    );
    cap_close(r);
    cap_close(w);
}

fn after_exec(write_end: Option<u64>, pid: Option<&str>) -> ! {
    let mut d = [0; 20];
    check(
        pid == Some(digits(getpid(), &mut d)),
        "exec changed the pid",
    );
    check(
        write_end.is_some_and(|w| stream_write(w, b"x", FOREVER) == 1),
        "a capability is gone after exec",
    );
    exit(OK)
}

/// A call number in the upper half of a filter. Filtered it is EPERM, whether it names a call or not.
const UPPER: u64 = 127;

/// Takes one call away from the process, in the thread that runs this.
extern "C" fn narrows(call: usize) -> ! {
    check(filter(!(1 << call), FILTER_SELF).0 == 0, "cannot filter");
    thread_exit()
}

/// [UPPER] is refused, to this process and to what it starts, and cannot be had back.
fn still_filtered() {
    check(syscall(UPPER, 0, 0, 0) == EPERM, "the upper half was lost");
    for scope in [FILTER_SELF, FILTER_CHILDREN] {
        check(
            filter(sandbox::filter::ALL, scope) == (0, !(1 << UPPER)),
            "a filter is not the one that was set",
        );
    }
}

fn filtered() -> ! {
    let tid = AtomicU32::new(0);
    let id = start(narrows, UPPER as usize, &tid);
    thread_join(&tid, id);
    still_filtered();
    let pid = fork();
    check(pid >= 0, "fork failed");
    if pid == 0 {
        still_filtered();
        exec_embedded("proccheck", &["still-filtered"]);
        exit(1)
    }
    let (p, code) = wait();
    check(
        p == pid && code as u64 == OK,
        "a filter did not survive fork and exec",
    );
    let tid = AtomicU32::new(0);
    let id = start(narrows, SYS_FORK as usize, &tid);
    thread_join(&tid, id);
    check(fork() == EPERM, "fork was not filtered");
    exit(OK)
}

static HITS: AtomicU32 = AtomicU32::new(0);
static HIT_TID: AtomicU64 = AtomicU64::new(0);

extern "C" fn handler(_: u64, _: u64) {
    HIT_TID.store(gettid(), SeqCst);
    HITS.fetch_add(1, SeqCst);
}

fn catch(sig: u64, flags: u64) {
    check(
        sigaction_flags(sig, handler as *const () as usize, 0, flags) >= 0,
        "sigaction failed",
    );
}

fn child_signal() -> ! {
    catch(SIGCHLD, 0);
    let pid = fork();
    if pid == 0 {
        exit(3);
    }
    let t0 = uptime_ms();
    while HITS.load(SeqCst) == 0 {
        check(uptime_ms() < t0 + 10_000, "no SIGCHLD");
        sleep_ms(10);
    }
    let (p, code) = wait();
    check(p == pid && code == 3, "the child's status");
    exit(OK)
}

/// Set by the first thread once the call it expects to be interrupted has returned.
static DONE: AtomicU32 = AtomicU32::new(0);

/// Signals its own process again and again until [DONE]: a signal that lands before the first thread
/// is inside its call interrupts nothing, so one alone would prove nothing on a busy machine.
extern "C" fn poke(_: usize) -> ! {
    while DONE.load(SeqCst) == 0 {
        sleep_ms(50);
        kill_signal(getpid() as i64, SIGUSR);
    }
    thread_exit()
}

/// Signals its own process a few times, then sends on the endpoint given.
extern "C" fn poke_then_send(ep: usize) -> ! {
    for _ in 0..5 {
        sleep_ms(50);
        kill_signal(getpid() as i64, SIGUSR);
    }
    sleep_ms(50);
    send(ep as u64, b"m", NO_CAP);
    thread_exit()
}

/// Runs `call` while another thread keeps signalling; true if it ended with EINTR.
fn cut_short(call: impl FnOnce() -> i64) -> bool {
    let tid = AtomicU32::new(0);
    DONE.store(0, SeqCst);
    let id = start(poke, 0, &tid);
    let r = call();
    DONE.store(1, SeqCst);
    thread_join(&tid, id);
    r == EINTR
}

fn interrupted() -> ! {
    let ep = ep_create() as u64;
    // room for the largest message: a smaller buffer is refused
    let mut b = [0u8; 256];

    catch(SIGUSR, 0);
    check(
        cut_short(|| recv_timeout(ep, &mut b, 10_000).0),
        "receive: no EINTR",
    );

    let Ok((r, _w)) = pipe() else { exit(1) };
    check(
        cut_short(|| stream_read(r, &mut b, 10_000)),
        "pipe: no EINTR",
    );

    let sleeper = spawn_sleeper();
    check(cut_short(|| wait().0), "wait: no EINTR");
    check(kill(sleeper) == 0 && wait().0 == sleeper, "the sleeper");

    catch(SIGUSR, SA_RESTART);
    let before = HITS.load(SeqCst);
    let tid = AtomicU32::new(0);
    let id = start(poke_then_send, ep as usize, &tid);
    check(
        recv_timeout(ep, &mut b, 10_000).0 == 1 && b[0] == b'm',
        "receive was not restarted",
    );
    check(HITS.load(SeqCst) > before, "the handler did not run");
    thread_join(&tid, id);
    exit(OK)
}

extern "C" fn waits_for_signal(_: usize) -> ! {
    OTHER.store(gettid(), SeqCst);
    while HITS.load(SeqCst) == 0 {
        sleep_ms(10);
    }
    thread_exit()
}

fn other_thread() -> ! {
    catch(SIGUSR, 0);
    let tid = AtomicU32::new(0);
    let id = start(waits_for_signal, 0, &tid);
    check(sigprocmask(0, 1 << SIGUSR) >= 0, "cannot block the signal");
    check(kill_signal(getpid() as i64, SIGUSR) == 0, "cannot signal");
    thread_join(&tid, id);
    check(
        HIT_TID.load(SeqCst) == OTHER.load(SeqCst),
        "the wrong thread ran the signal",
    );
    exit(OK)
}

/// A signal to one thread is that thread's, also when it blocks the signal and another does not.
fn directed() -> ! {
    catch(SIGUSR, 0);
    let me = gettid();
    let tid = AtomicU32::new(0);
    let id = start(waits_for_signal, 0, &tid);
    check(sigprocmask(0, 1 << SIGUSR) >= 0, "cannot block the signal");
    check(thread_kill(me, SIGUSR) == 0, "cannot signal this thread");
    sleep_ms(200);
    check(
        HITS.load(SeqCst) == 0,
        "another thread ran a signal sent to a thread that blocks it",
    );
    check(
        sigprocmask(1, 1 << SIGUSR) >= 0,
        "cannot unblock the signal",
    );
    check(
        HITS.load(SeqCst) == 1 && HIT_TID.load(SeqCst) == me,
        "the thread did not run its own signal",
    );
    thread_join(&tid, id);
    // the first thread could run it as well, but it was sent to the other one
    HITS.store(0, SeqCst);
    let id = start(waits_for_signal, 0, &tid);
    check(thread_kill(u64::from(id), SIGUSR) == 0, "cannot signal");
    thread_join(&tid, id);
    check(
        HIT_TID.load(SeqCst) == u64::from(id),
        "the wrong thread ran the signal",
    );
    // whoever joins a thread is told a moment before it is gone: until then the signal is lost with it
    let t0 = uptime_ms();
    while thread_kill(u64::from(id), SIGUSR) != ESRCH {
        check(
            uptime_ms() < t0 + 60_000,
            "a thread that has ended can still be signalled",
        );
        sleep_ms(1);
    }
    check(thread_kill(1, SIGUSR) == ESRCH, "no thread, no ESRCH");
    check(thread_kill(me, 9) == EINVAL, "SIGKILL for one thread");
    exit(OK)
}

static GATE: AtomicU32 = AtomicU32::new(0);

extern "C" fn poke_then_wake(_: usize) -> ! {
    for _ in 0..5 {
        sleep_ms(50);
        kill_signal(getpid() as i64, SIGUSR);
    }
    sleep_ms(50);
    GATE.store(1, SeqCst);
    futex_wake(&GATE, 1);
    thread_exit()
}

/// With SA_RESTART a futex wait without a timeout goes on after the handler; one with a timeout ends.
fn futex_restarts() -> ! {
    catch(SIGUSR, SA_RESTART);
    let tid = AtomicU32::new(0);
    let id = start(poke_then_wake, 0, &tid);
    let r = futex_wait(&GATE, 0, FOREVER);
    check(
        r != EINTR && GATE.load(SeqCst) == 1,
        "a futex wait was not restarted",
    );
    check(HITS.load(SeqCst) > 0, "the handler did not run");
    thread_join(&tid, id);
    let word = AtomicU32::new(0);
    check(
        cut_short(|| futex_wait(&word, 0, 10_000)),
        "a futex wait with a timeout: no EINTR",
    );
    exit(OK)
}

const ALT: u64 = 16 * 1024;

extern "C" fn repair(_: u64, _: u64, addr: u64) {
    let local = 0u8;
    let here = core::ptr::addr_of!(local) as u64;
    let base = WORD.load(SeqCst);
    check(
        here > base && here < base + ALT,
        "not on the alternate stack",
    );
    OTHER.store(addr, SeqCst);
    HITS.fetch_add(1, SeqCst);
    check(
        mprotect(addr & !(PAGE_SIZE - 1), PAGE_SIZE, PROT_READ | PROT_WRITE) == 0,
        "cannot repair the page",
    );
}

fn segv() -> ! {
    let alt = mmap_anon(ALT, PROT_READ | PROT_WRITE) as u64;
    WORD.store(alt, SeqCst);
    check(sigaltstack(alt, ALT) == 0, "sigaltstack failed");
    check(
        sigaction_flags(SIGSEGV, repair as *const () as usize, 0, SA_ONSTACK) >= 0,
        "sigaction failed",
    );
    let page = mmap_anon(PAGE_SIZE, 0) as u64;
    let at = (page + 17) as *mut u8;
    // SAFETY: the page is mapped; the first access faults and the handler makes it writable.
    unsafe {
        at.write_volatile(9);
        check(at.read_volatile() == 9, "the access was not made again");
    }
    check(
        HITS.load(SeqCst) == 1 && OTHER.load(SeqCst) == page + 17,
        "the handler did not get the address",
    );
    exit(OK)
}

extern "C" fn faults_again(_: u64, _: u64, _: u64) {
    // SAFETY: as in [faults]: the second fault must end the process.
    unsafe { (0x2000_0000 as *mut u8).write_volatile(1) };
}

fn segv_twice() -> ! {
    sigaction(SIGSEGV, faults_again as *const () as usize, 0);
    faults(0)
}

fn tables() -> ! {
    let before = job_pages().0;
    let len = 256 * MIB;
    let a = mmap_anon(len, PROT_READ | PROT_WRITE);
    check(a > 0, "cannot map");
    let mut at = a as u64;
    while at < a as u64 + len {
        // SAFETY: inside the mapping just made.
        unsafe { (at as *mut u8).write_volatile(1) };
        at += 2 * MIB;
    }
    check(job_pages().0 >= before + 128, "pages were not charged");
    check(munmap(a as u64, len) == 0, "cannot unmap");
    check(job_pages().0 == before, "page tables are still charged");
    exit(OK)
}
