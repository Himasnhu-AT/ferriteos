#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use fsproto::wire::{MAX_MSG, OK, Reply, Request};
use userland::fs::{Fs, FsError};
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

/// The endpoints of the file service that [late_service] stands in for, and of the bell for it.
static FILES: AtomicU64 = AtomicU64::new(0);
static BELL: AtomicU64 = AtomicU64::new(0);
/// How long all requests of a program that is about to end have together, and how late the service is.
const TOGETHER_MS: u64 = 300;
const LATE_MS: u64 = 100;

/// Takes the next request; the answer goes to `reply`, which AttachReply brings, except for a
/// Whoami if it is `silent`. Returns whether it was one.
fn serve(reply: &mut u64, silent: bool) -> bool {
    let mut b = [0u8; 256];
    let (n, cap) = recv_timeout(FILES.load(Ordering::Acquire), &mut b, 10_000);
    let Ok(request) = Request::decode(&b[..n.max(0) as usize]) else {
        exit(30)
    };
    match request {
        Request::AttachReply if cap >= 0 => *reply = cap as u64,
        Request::AttachShm { .. } if cap >= 0 => {
            cap_close(cap as u64);
        }
        Request::Whoami if silent => return true,
        Request::Whoami => {}
        _ => exit(31),
    }
    let mut m = [0u8; MAX_MSG];
    let Ok(n) = Reply::new(OK, 1, 0).encode(&mut m) else {
        exit(32)
    };
    if send_timeout(*reply, &m[..n], NO_CAP, 5000) != 0 {
        exit(33);
    }
    request == Request::Whoami
}

/// A file service that comes late for one request of each session and does not answer it.
fn late_service() -> ! {
    let mut b = [0u8; 256];
    let mut reply = NO_CAP;
    loop {
        for _ in 0..2 {
            if serve(&mut reply, false) {
                exit(34); // a session begins with its two attachments
            }
        }
        let old = reply;
        if recv_timeout(BELL.load(Ordering::Acquire), &mut b, 10_000).0 != 1 {
            exit(35);
        }
        sleep_ms(LATE_MS);
        // on a slow machine the client has given up by now, and this is the next request already
        if serve(&mut reply, true) {
            serve(&mut reply, false);
        }
        // the client cannot know whether the service has the request, so it starts over
        if reply == old || serve(&mut reply, false) || !serve(&mut reply, false) {
            exit(36);
        }
        cap_close(old);
        // and a request for which there was no time left is not sent: the next one is another client's
    }
}

/// A program that is about to end waits [TOGETHER_MS] for the file service and no longer, also when the
/// service takes the request late and then does not answer. The kernel counts a wait in clock ticks, which a
/// machine can take longer over than 10 ms, so the limit is what a sleep of the same length takes here.
fn hurried_client() {
    let (files, bell) = (ep_create(), ep_create());
    if files < 0 || bell < 0 {
        exit(40);
    }
    FILES.store(files as u64, Ordering::Release);
    BELL.store(bell as u64, Ordering::Release);
    // a process of its own: nobody waits for an answer that only its own process could send
    let service = fork();
    match service {
        0 => late_service(),
        ..0 => exit(41),
        _ => {}
    }
    let late = Err(FsError(ETIMEDOUT as i32));
    let (mut best, mut limit) = (u64::MAX, u64::MAX);
    // a busy machine can hold up one attempt, not all of them
    for _ in 0..10 {
        let Ok(fs) = Fs::connect(files as u64) else {
            exit(42)
        };
        let t0 = uptime_ms();
        fs.hurry(TOGETHER_MS);
        if send(bell as u64, b"b", NO_CAP) != 0 {
            exit(43);
        }
        if fs.request(Request::Whoami, NO_CAP) != late {
            exit(44);
        }
        best = best.min(uptime_ms() - t0);
        fs.hurry(10_000);
        if fs.request(Request::Whoami, NO_CAP).is_err() {
            exit(45);
        }
        fs.hurry(0);
        if fs.request(Request::Whoami, NO_CAP) != late {
            exit(46);
        }
        fs.close();
        let t0 = uptime_ms();
        sleep_ms(TOGETHER_MS);
        limit = limit.min(uptime_ms() - t0);
        if best <= limit {
            if kill(service) != 0 || wait_timeout(5000) != (service, 137) {
                exit(48);
            }
            return;
        }
    }
    uprintln!(
        "timeouts: the last requests took {best} ms, a sleep of {TOGETHER_MS} ms takes {limit}"
    );
    exit(47)
}

/// Ends the program with the number of the check that failed.
fn exit(code: u64) -> ! {
    if code != 0 {
        uprintln!("timeouts: check {code} failed");
    }
    userland::exit(code)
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
    hurried_client();
    print("timeouts: recv/send/wait timeouts and kill rules OK\n");
    exit(0)
}
