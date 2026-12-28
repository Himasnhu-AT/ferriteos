//! What the test programs for job control and terminals share: scenarios that run in processes of their
//! own, and a page of counters they have in common.
#![allow(dead_code)] // each program uses a part of it

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::*};
use userland::*;

pub const OK: u64 = 50;
pub const EPERM: i64 = -1;
pub const ESRCH: i64 = -3;
pub const EINTR: i64 = -4;
pub const EAGAIN: i64 = -11;
pub const EACCES: i64 = -13;
pub const EINVAL: i64 = -22;
/// Long enough for anything that is going to happen, on a slow machine too.
pub const SOON: u64 = 20_000;
pub const TOLD: u64 = WUNTRACED | WCONTINUED;

static PAGE: AtomicU64 = AtomicU64::new(0);

/// Maps the page of [word]. Before the first scenario.
pub fn share_a_page() {
    let shm = shm_create(1);
    check(shm >= 0, "shm_create failed");
    let flags = PROT_READ | PROT_WRITE | MAP_SHARED;
    let page = mmap(0, PAGE_SIZE, flags, shm as u64, 0);
    check(page > 0, "cannot map the shared page");
    PAGE.store(page as u64, SeqCst);
}

/// Word `i` of the page that the processes share.
pub fn word(i: usize) -> &'static AtomicU64 {
    assert!(i < 512);
    // SAFETY: the page was mapped before the first use and stays mapped; the index is inside it, the
    // address is aligned, and every access to the page is through these atomics.
    unsafe { AtomicU64::from_ptr((PAGE.load(SeqCst) as *mut u64).add(i)) }
}

pub fn check(ok: bool, what: &str) {
    if !ok {
        uprintln!("check: {what}");
        exit(1);
    }
}

pub fn scenario(what: &str, f: fn() -> !) {
    for i in 0..512 {
        word(i).store(0, SeqCst);
    }
    let pid = child(f);
    let (p, code) = wait();
    if p != pid || code as u64 != OK {
        uprintln!("check: failed: {what} (status {code})");
        exit(1);
    }
    end_job(pid);
}

/// Ends what is left of the job that `head` started, and waits until it is gone.
pub fn end_job(head: i64) {
    let t0 = uptime_ms();
    while kill_job(head) != ESRCH {
        check(uptime_ms() < t0 + SOON, "a process of a job does not end");
        sleep_ms(5);
    }
}

pub fn start(entry: extern "C" fn(usize) -> !, arg: usize) {
    const STACK: u64 = 64 * 1024;
    static ENDED: AtomicU32 = AtomicU32::new(0);
    let at = mmap_anon(STACK, PROT_READ | PROT_WRITE);
    check(at > 0, "cannot map a stack");
    let r = thread_create(entry, at as u64 + STACK, arg, ENDED.as_ptr());
    check(r > 0, "cannot start a thread");
}

pub fn child(f: fn() -> !) -> i64 {
    let pid = fork();
    check(pid >= 0, "fork failed");
    if pid == 0 {
        f();
    }
    pid
}

/// A child in a group of its own, for both when this returns and when `f` starts.
pub fn job(f: fn() -> !) -> i64 {
    let pid = fork();
    check(pid >= 0, "fork failed");
    if pid == 0 {
        check(setpgid(0, 0) == 0, "cannot start a group");
        f();
    }
    // ESRCH: it is done already
    let r = setpgid(pid, 0);
    check(r == 0 || r == ESRCH, "cannot give a forked child a group");
    pid
}

/// Waits until `w` is more than `old`.
pub fn passes(w: &AtomicU64, old: u64, what: &str) {
    let t0 = uptime_ms();
    while w.load(SeqCst) <= old {
        check(uptime_ms() < t0 + SOON, what);
        sleep_ms(5);
    }
}

/// Checks that `w` stands still, after a moment for another CPU to stop.
pub fn stands_still(w: &AtomicU64, what: &str) {
    sleep_ms(50);
    let at = w.load(SeqCst);
    sleep_ms(150);
    check(w.load(SeqCst) == at, what);
}

pub fn expect(pid: i64, flags: u64, event: ChildEvent, what: &str) {
    let got = wait_for(pid, flags, SOON);
    if got != Ok((pid, event)) {
        uprintln!("check: {what}: {got:?}, not {event:?} of {pid}");
        exit(1);
    }
}

pub fn send_to(pid: i64, sig: u64) {
    check(kill_signal(pid, sig) == 0, "cannot signal a child");
}

/// `v` as an argument for a program.
pub fn decimal(mut v: u64, line: &mut [u8; 20]) -> &str {
    let mut i = line.len();
    loop {
        i -= 1;
        line[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    core::str::from_utf8(&line[i..]).unwrap_or("")
}

pub fn counts() -> ! {
    loop {
        word(0).fetch_add(1, SeqCst);
    }
}

pub fn naps() -> ! {
    word(0).store(1, SeqCst);
    loop {
        sleep_ms(1000);
    }
}

pub fn state_of(pid: i64) -> char {
    let mut buf = [0u8; 64 * psinfo::RECORD_SIZE];
    let n = ps(&mut buf);
    check(n > 0, "cannot list the processes");
    buf.chunks_exact(psinfo::RECORD_SIZE)
        .take(n as usize)
        .filter_map(|r| psinfo::PsEntry::decode(r).ok())
        .find(|e| e.pid == pid as u64)
        .map_or('?', |e| e.state_char())
}

pub extern "C" fn note(sig: u64, _: u64) {
    word(100 + sig as usize).fetch_add(1, SeqCst);
}

pub fn on(sig: u64, handler: extern "C" fn(u64, u64), flags: u64) {
    let r = sigaction_flags(sig, handler as *const () as usize, 0, flags);
    check(r >= 0, "sigaction failed");
}

/// The pid that a process of the scenario left in word `i`.
pub fn pid_in(i: usize) -> i64 {
    passes(word(i), 0, "a process did not start");
    word(i).load(SeqCst) as i64
}

pub fn is_stopped(pid: i64) {
    let t0 = uptime_ms();
    while state_of(pid) != 'T' {
        check(uptime_ms() < t0 + SOON, "a process did not stop");
        sleep_ms(5);
    }
}
