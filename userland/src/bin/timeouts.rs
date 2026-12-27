#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use userland::*;

/// The endpoint the client gets its answers on, and the one it is told on that it has been missed.
static ANSWERS: AtomicU64 = AtomicU64::new(0);
static MISSED: AtomicU64 = AtomicU64::new(0);
static CLIENT: AtomicU32 = AtomicU32::new(u32::MAX);
const ROUNDS: u32 = 100;

/// A client that comes to receive only after its answer could not be delivered.
extern "C" fn late_client(_: usize) -> ! {
    let mut buf = [0u8; 256];
    for _ in 0..ROUNDS {
        for ep in [&MISSED, &ANSWERS] {
            if recv_timeout(ep.load(Ordering::Acquire), &mut buf, 5000).0 != 1 {
                exit(20);
            }
        }
    }
    thread_exit()
}

/// A receive with a timeout of 0 lasts until the next clock tick, but ends when a client that the caller
/// has missed comes to receive: a service need not wait for it, nor the client for the tick.
fn missed_clients() {
    const STACK: u64 = 4 * PAGE_SIZE;
    let (answers, missed, idle) = (ep_create(), ep_create(), ep_create());
    let stack = mmap(0, STACK, PROT_READ | PROT_WRITE, NO_CAP, 0);
    if answers < 0 || missed < 0 || idle < 0 || stack < 0 {
        exit(21);
    }
    ANSWERS.store(answers as u64, Ordering::Release);
    MISSED.store(missed as u64, Ordering::Release);
    let tid = thread_create(late_client, stack as u64 + STACK, 0, CLIENT.as_ptr());
    if tid <= 0 {
        exit(22);
    }
    let _ = CLIENT.compare_exchange(u32::MAX, tid as u32, Ordering::AcqRel, Ordering::Acquire);
    let mut buf = [0u8; 256];
    let mut soon = 0;
    for _ in 0..ROUNDS {
        if send_timeout(answers as u64, b"a", NO_CAP, 0) != ETIMEDOUT {
            exit(23); // it is not receiving there yet
        }
        if send_timeout(missed as u64, b"m", NO_CAP, 5000) != 0 {
            exit(24);
        }
        let t0 = uptime_ms();
        loop {
            if recv_timeout(idle as u64, &mut buf, 0).0 != ETIMEDOUT {
                exit(25);
            }
            match send_timeout(answers as u64, b"a", NO_CAP, 0) {
                0 => break,
                ETIMEDOUT => {}
                _ => exit(26),
            }
        }
        // a tick is 10 ms, and the last round ended just after one if that was what ended it
        soon += u32::from(uptime_ms() - t0 < 5);
    }
    thread_join(&CLIENT, tid as u32);
    if soon < ROUNDS / 2 {
        uprintln!(
            "timeouts: only {soon} of {ROUNDS} late clients got their answer before the tick"
        );
        exit(27);
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    let ep = ep_create() as u64;
    let mut buf = [0u8; 256];
    let t0 = uptime_ms();
    if recv_timeout(ep, &mut buf, 30).0 != ETIMEDOUT {
        exit(1);
    }
    if uptime_ms() < t0 + 30 {
        exit(2); // returned early
    }
    if send_timeout(ep, b"nobody listens", NO_CAP, 30) != ETIMEDOUT {
        exit(3);
    }
    // the timed-out message must not linger: a receiver now finds nothing
    if recv_timeout(ep, &mut buf, 10).0 != ETIMEDOUT {
        exit(4);
    }
    if wait_timeout(10).0 != ECHILD {
        exit(5); // no children
    }
    if kill(getpid() as i64 - 1) != -3 || kill(0) != -3 {
        exit(6); // may only kill own children
    }
    if recv_timeout(ep, &mut buf, 600_000).0 != -22 {
        exit(7); // absurd timeout rejected
    }
    missed_clients();
    print("timeouts: recv/send/wait timeouts and kill rules OK\n");
    exit(0)
}
