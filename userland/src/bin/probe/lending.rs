//! Checks of what can be taken back (SYS_LEND), of the limits on kernel objects and of those a job gives
//! itself (SYS_JOB_LOWER), run as part of sandbox-probe's `kernel` mode.

use super::authority::HELD;
use super::{EPERM, fail, reap};
use userland::*;

const UID: u32 = 1000;
/// The service registry, which the kernel gives the `kernel` mode of this program.
const REGISTRY: u64 = 0;
const EBADF: i64 = -9;
const EINVAL: i64 = -22;
const ENOMEM: i64 = -12;
/// How many loans can be under each other (loans::MAX_DEPTH).
const DEPTH: usize = 4;
/// Longer than any wait here may last; the kernel ends them.
const LONG_MS: u64 = 30_000;

pub fn run() {
    taking_back();
    what_cannot_be_lent();
    made_from_a_loan();
    waits_end();
    idle_copies_are_dropped();
    passed_on();
    handed_over_once();
    objects_are_limited();
    jobs_are_held_to_what_they_kept();
}

fn endpoint() -> u64 {
    let ep = ep_create();
    if ep < 0 {
        fail(320, "no endpoint");
    }
    ep as u64
}

fn lend(h: u64, mask: u64) -> (u64, u64) {
    cap_lend(h, mask).unwrap_or_else(|_| fail(321, "a capability could not be lent"))
}

/// Whether the handle names nothing.
fn dead(h: u64) -> bool {
    cap_derive(h, 0) == EBADF && cap_close(h) == EBADF
}

/// Ending a loan ends what was lent, every copy of it and every loan under it, and nothing else.
fn taking_back() {
    let ep = endpoint();
    let (first, end_first) = lend(ep, R_SEND | R_GRANT);
    let copy = cap_derive(first, R_SEND) as u64;
    let (second, end_second) = lend(first, R_SEND);
    let (beside, end_beside) = lend(ep, R_SEND);
    let live = |h: u64| peer_dead(h) == 0;
    if ![first, copy, second, beside].into_iter().all(live) {
        fail(322, "a lent capability does not work");
    }
    if recv_timeout(first, &mut [0u8; 256], 0).0 != EPERM {
        fail(323, "a lent capability has a right it was not lent with");
    }
    // neither the copy nor the thing itself is what takes back
    if loan_end(first) != EBADF || loan_end(ep) != EBADF {
        fail(324, "a loan was ended by who holds no right to it");
    }
    if loan_end(end_second) != 0 || !dead(second) || !live(first) || !live(copy) {
        fail(325, "ending the inner of two loans did not end it alone");
    }
    if loan_end(end_first) != 0 || !dead(first) || !dead(copy) {
        fail(326, "a copy of what was taken back still works");
    }
    if !live(beside) || cap_derive(ep, R_SEND) < 0 || loan_end(end_first) != 0 {
        fail(327, "taking back one loan broke something else");
    }
    // without the handle to end it a loan is a gift
    if cap_close(end_beside) != 0 || !live(beside) {
        fail(328, "closing the right to take back took back");
    }
    // a loan leaves nothing behind: far more of them than the process may have at once
    for _ in 0..10_000 {
        let (h, end) = lend(ep, R_SEND);
        if loan_end(end) != 0 || cap_close(end) != 0 || !dead(h) {
            fail(329, "lending and taking back again and again failed");
        }
    }
    for h in [ep, end_first, end_second, beside] {
        cap_close(h);
    }
}

fn what_cannot_be_lent() {
    let ep = endpoint();
    let shm = shm_create(1);
    let send_only = cap_derive(ep, R_SEND) as u64;
    if shm < 0
        || cap_lend(shm as u64, R_MAP) != Err(EINVAL)
        || cap_lend(send_only, R_SEND | R_RECV) != Err(EPERM)
        || cap_lend(63, R_SEND) != Err(EBADF)
        || syscall(SYS_LEND, 2, ep, 0) != EINVAL
    {
        fail(330, "a bad loan was not refused as it should be");
    }
    let mut ends = [0; DEPTH];
    let mut last = cap_derive(ep, R_SEND) as u64;
    for end in &mut ends {
        let (h, e) = lend(last, R_SEND);
        cap_close(last);
        (last, *end) = (h, e);
    }
    if cap_lend(last, R_SEND) != Err(EINVAL) {
        fail(331, "loans under each other are not limited");
    }
    if loan_end(ends[0]) != 0 || !dead(last) {
        fail(332, "the last of a chain of loans outlived the first");
    }
    for h in ends.into_iter().chain([ep, shm as u64, send_only]) {
        cap_close(h);
    }
}

/// What the kernel makes from a lent capability goes back with it.
fn made_from_a_loan() {
    let ep = endpoint();
    let (registry, end) = lend(REGISTRY, R_SEND | R_RECV | R_GRANT);
    let narrow = service_narrow(registry, "probe-lent") as u64;
    if service_register(narrow, "probe-lent", ep) != 0 {
        fail(333, "a lent registry does not work");
    }
    let client = service_connect(narrow, "probe-lent") as u64;
    if peer_dead(client) != 0 {
        fail(334, "no service through a lent registry");
    }
    let caps = [(REGISTRY, R_SEND)];
    let pid = spawn_caps_user("sandbox-probe", &["finds-manager"], &caps, UID);
    if pid < 0 || reap() != HELD as i64 {
        fail(393, "a user's process looked for the service manager's way");
    }
    // with every right a provider needs, so that nothing but the loan speaks against it
    let (lent, end_lent) = lend(ep, R_SEND | R_RECV | R_GRANT);
    if service_register(REGISTRY, "probe-lent-2", lent) != EINVAL {
        fail(335, "what was lent was offered as a service");
    }
    if loan_end(end) != 0 || !dead(registry) || !dead(narrow) || !dead(client) {
        fail(336, "something made from a lent registry outlived the loan");
    }
    let Ok((out, end_out)) = cap_lend(console_cap(true) as u64, R_SEND) else {
        fail(337, "console output cannot be lent");
    };
    let before = stream_write(out, b"\n", 0);
    if before != 1 || loan_end(end_out) != 0 || stream_write(out, b"x", 0) != EBADF {
        fail(338, "console output that was taken back still prints");
    }
    for h in [ep, end, lent, end_lent, end_out] {
        cap_close(h);
    }
}

/// Whoever waits with a capability that is taken back is told at once. Every borrower is two processes:
/// it forks before it waits.
fn waits_end() {
    let ep = endpoint();
    let Ok((r, w)) = pipe() else {
        fail(339, "no pipe")
    };
    let (master, slave, _) = syscall_ret3(SYS_TTY_OPEN, [80, 24, 0, 0]);
    if master < 0 {
        fail(387, "no terminal")
    }
    let master = master as u64;
    for (what, over, rights) in [
        ("send", ep, R_SEND),
        ("ask", ep, R_SEND),
        ("recv", ep, R_RECV),
        ("read", r, R_RECV),
        ("write", w, R_SEND),
        ("read", master, R_RECV),
        ("read", slave, R_RECV),
        ("print", console_cap(true) as u64, R_SEND),
    ] {
        let (h, end) = lend(over, rights | R_GRANT);
        let pid = spawn_user("sandbox-probe", &["borrower", what], h, rights, UID);
        sleep_ms(150); // for both to wait; if they are late, they find the handle closed
        if pid < 0 || loan_end(end) != 0 || reap() != HELD as i64 {
            fail(
                340,
                "a wait did not end when what it waits with was taken back",
            );
        }
        cap_close(end);
    }
    // a message that nobody has taken yet, with a lent capability in it; the endpoint is a new one,
    // because the other one's server has ended
    let nobody = endpoint();
    let (h, end) = lend(w, R_SEND | R_GRANT);
    let caps = [(nobody, R_SEND), (h, R_SEND | R_GRANT)];
    let pid = spawn_caps_user("sandbox-probe", &["borrower", "hand-over"], &caps, UID);
    sleep_ms(150);
    if pid < 0 || loan_end(end) != 0 || reap() != HELD as i64 {
        fail(
            341,
            "a message with something that was taken back went on waiting",
        );
    }
    cap_close(end);
    // the endpoint for the answer to a request that has been taken
    let (service, answers) = (endpoint(), endpoint());
    let (h, end) = lend(answers, R_RECV | R_GRANT);
    let caps = [(service, R_SEND), (h, R_RECV)];
    let pid = spawn_caps_user("sandbox-probe", &["borrower", "answer"], &caps, UID);
    let asked = (0..2).all(|_| recv_timeout(service, &mut [0u8; 256], 10_000).0 == 1);
    sleep_ms(50);
    if pid < 0 || !asked || loan_end(end) != 0 || reap() != HELD as i64 {
        fail(
            388,
            "the wait for an answer did not end when its endpoint was taken back",
        );
    }
    for h in [end, ep, nobody, r, w, master, slave, service, answers] {
        cap_close(h);
    }
}

/// Mode `borrower`: handle 0 was lent and is taken back while this waits with it.
pub fn borrower(what: &str) -> ! {
    let answers = ep_create();
    if loan_end(0) != EBADF || answers < 0 {
        exit(1)
    }
    let child = fork();
    let copy = cap_derive(0, 0);
    let mut buf = [0u8; 256];
    let got = match what {
        "send" => send_timeout(0, b"x", NO_CAP, LONG_MS),
        "recv" => recv_timeout(0, &mut buf, LONG_MS).0,
        "read" => stream_read(0, &mut buf, LONG_MS),
        "write" => loop {
            let n = stream_write(0, &[0; 4096], LONG_MS);
            if n <= 0 {
                break n;
            }
        },
        "ask" => call(0, b"x", NO_CAP, answers as u64, &mut buf, LONG_MS).0,
        // handle 0 is an endpoint that stays, handle 1 is what was lent
        "hand-over" => send_timeout(0, b"x", 1, LONG_MS),
        "answer" => call(0, b"x", NO_CAP, 1, &mut buf, LONG_MS).0,
        "print" => {
            let t0 = uptime_ms();
            while write(1, b"") == 0 && uptime_ms() - t0 < LONG_MS {
                sleep_ms(1);
            }
            // SYS_WRITE has no handle to be closed
            if write(1, b"x") == EPERM { EBADF } else { 0 }
        }
        _ => 0,
    };
    let lent = u64::from(matches!(what, "hand-over" | "answer"));
    let gone = dead(lent) && (lent == 1 || dead(copy as u64));
    if got != EBADF || !gone || child < 0 {
        exit(2)
    }
    if child > 0 && wait().1 != HELD as i64 {
        exit(3)
    }
    exit(HELD)
}

/// A copy nobody is using keeps nothing open: the reader of a pipe sees its end.
fn idle_copies_are_dropped() {
    let Ok((r, w)) = pipe() else {
        fail(342, "no pipe")
    };
    let (h, end) = lend(w, R_SEND | R_GRANT);
    let pid = spawn_user("sandbox-probe", &["nap"], h, R_SEND, UID);
    cap_close(h);
    cap_close(w);
    let mut b = [0u8; 8];
    if pid < 0 || stream_read(r, &mut b, 0) != ETIMEDOUT {
        fail(343, "the end of a pipe was closed although it was lent");
    }
    if loan_end(end) != 0 || stream_read(r, &mut b, 5000) != 0 {
        fail(344, "a copy that was taken back keeps a pipe open");
    }
    if kill(pid) != 0 || reap() != 137 {
        fail(345, "cannot end the process that held the copy");
    }
    cap_close(end);
    cap_close(r);
}

/// What the borrower sends on in a message is on the same loan.
fn passed_on() {
    let ep = endpoint();
    let Ok((r, w)) = pipe() else {
        fail(346, "no pipe")
    };
    let (h, end) = lend(w, R_SEND | R_GRANT);
    let caps = [(ep, R_SEND), (h, R_SEND | R_GRANT)];
    let pid = spawn_caps_user("sandbox-probe", &["passer"], &caps, UID);
    let (n, got) = recv_timeout(ep, &mut [0u8; 256], 10_000);
    if pid < 0 || n != 1 || got < 0 || reap() != HELD as i64 {
        fail(347, "a lent capability could not be passed on");
    }
    let got = got as u64;
    if stream_write(got, b"x", 0) != 1
        || loan_end(end) != 0
        || stream_write(got, b"x", 0) != EBADF
        || stream_write(w, b"x", 0) != 1
    {
        fail(
            348,
            "what the borrower passed on was not taken back with the rest",
        );
    }
    for h in [ep, r, w, end] {
        cap_close(h);
    }
}

/// What may be handed over once arrives without the right to do that again.
fn handed_over_once() {
    let ep = endpoint();
    let Ok((r, w)) = pipe() else {
        fail(389, "no pipe")
    };
    let kept = cap_derive(w, R_SEND) as u64;
    if cap_derive(kept, R_SEND | R_HAND) != EPERM {
        fail(390, "a right to hand something over was made from nothing");
    }
    let caps = [(ep, R_SEND), (w, R_SEND | R_HAND)];
    let pid = spawn_caps_user("sandbox-probe", &["hander"], &caps, UID);
    let (n, got) = recv_timeout(ep, &mut [0u8; 256], 10_000);
    if pid < 0 || n != 1 || got < 0 || reap() != HELD as i64 {
        fail(391, "a capability could not be handed over in a message");
    }
    let got = got as u64;
    if stream_write(got, b"x", 0) != 1
        || cap_derive(got, R_SEND | R_HAND) != EPERM
        || cap_derive(got, R_SEND | R_GRANT) != EPERM
        || send_timeout(ep, b"x", got, 0) != EPERM
    {
        fail(392, "what was handed over once can be handed over again");
    }
    for h in [ep, r, w, kept, got] {
        cap_close(h);
    }
}

/// Mode `hander`: handle 1 may be handed over in a message, but to no program that this one starts.
pub fn hander() -> ! {
    if spawn_args("sandbox-probe", &["nap"], 1, R_SEND) != EPERM {
        exit(1)
    }
    passer()
}

/// Mode `finds-manager`: the service manager's way to the login service is for no user's process,
/// whatever that was handed.
pub fn finds_manager() -> ! {
    let found = service_connect(0, "svcd");
    exit(if found == EPERM { HELD } else { 1 })
}

/// Mode `passer`: sends handle 1 to the endpoint at handle 0.
pub fn passer() -> ! {
    exit(if send_timeout(0, b"x", 1, 10_000) == 0 {
        HELD
    } else {
        1
    })
}

fn objects_are_limited() {
    for mode in ["hoarder", "hoarders"] {
        if spawn_user_printing("sandbox-probe", &[mode], UID) < 0 || reap() != HELD as i64 {
            fail(349, "the limits on kernel objects do not hold");
        }
    }
}

fn jobs_are_held_to_what_they_kept() {
    if spawn_user_printing("sandbox-probe", &["gives-up"], UID) < 0 || reap() != HELD as i64 {
        fail(380, "a job is not held to the limits it gave itself");
    }
}

/// Mode `gives-up`: the head of a job lowers its limits, once and for all.
pub fn gives_up() -> ! {
    if job_lower(0, SAME) != EINVAL || job_lower(SAME, 0) != EINVAL {
        fail(381, "a job was left with nothing");
    }
    let (_, most) = job_pages();
    if job_lower(most - 1, 3) != 0 || job_lower(SAME, 9) != 0 || job_lower(most, SAME) != 0 {
        fail(382, "a job cannot lower its limits");
    }
    if job_pages().1 != most - 1 {
        fail(383, "a job has raised its limit again");
    }
    let start = |mode| spawn_args("sandbox-probe", &[mode], NO_CAP, 0);
    if start("gives-up-child") < 0 || reap() != HELD as i64 {
        fail(384, "a program changed the limits of the job it is in");
    }
    // three processes, this one included
    let (first, second, third) = (start("nap"), start("nap"), start("nap"));
    if first < 0 || second < 0 || third >= 0 {
        fail(385, "a job has more processes than it kept, or fewer");
    }
    kill(first);
    kill(second);
    if job_lower(job_pages().0 + 10, SAME) != 0 || shm_create(4) < 0 || shm_create(20) != ENOMEM {
        fail(386, "a job has more memory than it kept, or less");
    }
    exit(HELD)
}

/// Mode `gives-up-child`: a process that does not head its job.
pub fn gives_up_child() -> ! {
    exit(if job_lower(1, 1) == EPERM { HELD } else { 1 })
}

/// In place of a process id.
const NO_PROCESS: i64 = i64::MIN;
/// Endpoints a process makes at a time below: they must fit into its table.
const BATCH: usize = 40;

/// Mode `hoarder`: what a process made counts against it until it is gone, also when others hold it.
pub fn hoarder() -> ! {
    let mut keepers = [0i64; 8];
    let mut made = 0;
    let mut full = false;
    for keeper in &mut keepers {
        let mut held = [NO_CAP; BATCH];
        for h in &mut held {
            match ep_create() {
                ENOMEM => {
                    full = true;
                    break;
                }
                got if got < 0 => fail(360, "an endpoint was refused with another error"),
                got => *h = got as u64,
            }
            made += 1;
        }
        // whoever keeps them has the same handles
        *keeper = fork();
        if *keeper == 0 {
            loop {
                sleep_ms(1000);
            }
        }
        for h in held {
            cap_close(h);
        }
        if full || *keeper < 0 {
            break;
        }
    }
    if !full || made != sandbox::quota::PROCESS_OBJECTS {
        fail(361, "a process made more objects than it may, or fewer");
    }
    if pipe().err() != Some(ENOMEM) {
        fail(362, "a pipe was made over the limit");
    }
    for pid in keepers.into_iter().filter(|p| *p > 0) {
        if kill(pid) != 0 || reap() != 137 {
            fail(363, "cannot end a process that keeps endpoints");
        }
    }
    let ep = ep_create();
    if ep < 0 {
        fail(364, "there is no room after the objects are gone");
    }
    // Who lends on what it was lent, and keeps its own right to take back, does not keep the place of the
    // loan above it: 2 x 58 loans fit, and twice as many would not.
    let mut other = NO_PROCESS;
    for _ in 0..2 {
        let mut kept = [NO_CAP; 58];
        for k in &mut kept {
            let Ok((lent, end)) = cap_lend(ep as u64, R_SEND) else {
                fail(370, "a loan that is over still counts against the lender");
            };
            let Ok((_, inner)) = cap_lend(lent, R_SEND) else {
                fail(371, "there is no room to lend on");
            };
            if loan_end(end) != 0 || cap_close(end) != 0 {
                fail(372, "cannot take back what was lent on");
            }
            *k = inner;
        }
        if other == NO_PROCESS {
            other = fork(); // it keeps the first 58
            if other == 0 {
                loop {
                    sleep_ms(1000);
                }
            }
        }
        for h in kept {
            cap_close(h);
        }
    }
    if other < 0 || kill(other) != 0 || reap() != 137 {
        fail(373, "cannot end the process that keeps loans");
    }
    exit(HELD)
}

/// Mode `hoarders`: the processes of a job have a limit together.
pub fn hoarders() -> ! {
    let Ok((r, w)) = pipe() else {
        fail(365, "no pipe")
    };
    const N: usize = 12;
    let mut pids = [0i64; N];
    for pid in &mut pids {
        *pid = fork();
        if *pid == 0 {
            // the table has two handles already
            let made = (0..60).take_while(|_| ep_create() >= 0).count();
            if stream_write(w, &[made as u8], 10_000) != 1 {
                exit(1)
            }
            loop {
                sleep_ms(1000);
            }
        }
        if *pid < 0 {
            fail(366, "cannot fork");
        }
    }
    let mut total = 1; // the pipe
    for _ in 0..N {
        let mut made = [0u8; 1];
        if stream_read(r, &mut made, 20_000) != 1 {
            fail(367, "a process of the job did not report");
        }
        total += made[0] as usize;
    }
    if total != sandbox::quota::JOB_OBJECTS || ep_create() != ENOMEM {
        fail(368, "a job made more objects than it may, or fewer");
    }
    for pid in pids {
        if kill(pid) != 0 || reap() != 137 {
            fail(369, "cannot end a process of the job");
        }
    }
    exit(if ep_create() >= 0 { HELD } else { 1 })
}
