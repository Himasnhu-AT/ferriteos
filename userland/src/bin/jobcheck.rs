#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::*};
use userland::*;

/// Job control: process groups, sessions, stopping and continuing. Every scenario runs in a forked
/// child of the first process, which makes it the first process of a sandbox job and of a session,
/// as a login shell is; it ends with [OK] when everything held. Only the first process ends with 0.
///
/// The processes of a scenario share a page of counters ([word]): what a stopped process did, or did
/// not do, is seen there and does not depend on how fast the machine is.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else { exit(100) };
    if a.get(0) == Some("after-exec") {
        let kept = a.get(1).and_then(|s| s.parse().ok()) == Some(getpgid(0));
        check(kept, "exec changed the group");
        // stopped here until the parent has looked
        check(kill_signal(getpid() as i64, SIGSTOP) == 0, "cannot stop");
        exit(OK)
    }
    let shm = shm_create(1);
    check(shm >= 0, "shm_create failed");
    let flags = PROT_READ | PROT_WRITE | MAP_SHARED;
    let page = mmap(0, PAGE_SIZE, flags, shm as u64, 0);
    check(page > 0, "cannot map the shared page");
    PAGE.store(page as u64, SeqCst);
    scenario("the names of groups and sessions", names);
    scenario("stop and continue", stop_and_continue);
    scenario("a stop signal that is handled or blocked", handled);
    scenario("a stop signal in an orphaned group", orphaned_group);
    scenario("a sleep across a stop", sleeper);
    scenario("input for whoever is not stopped", shared_input);
    scenario("a stopped process with threads", threads);
    scenario("SIGCHLD for a stop", child_signal);
    scenario("signals to a group", group_signals);
    scenario("the groups of spawned children", spawned);
    scenario("exec from a thread", exec_from_a_thread);
    scenario("a stopped job whose shell ends", abandoned);
    scenario("a client stopped during a request", stopped_client);
    scenario("a signal during a request", signals_during_a_request);
    scenario("a signal before a request", signals_before_a_request);
    scenario("a request whose answer has no place", no_place);
    scenario("a request that was not sent", unsent);
    scenario("SIGCONT for a grandchild", grandchildren);
    scenario("a job full of stopped processes", stopped_processes_count);
    stopped_job_is_ended();
    other_job_is_not_continued();
    print("jobcheck: groups, sessions, stop, continue and wait OK\n");
    exit(0)
}

const OK: u64 = 50;
const EPERM: i64 = -1;
const ESRCH: i64 = -3;
const EINTR: i64 = -4;
const EAGAIN: i64 = -11;
const EACCES: i64 = -13;
const EINVAL: i64 = -22;
/// Long enough for anything that is going to happen, on a slow machine too.
const SOON: u64 = 20_000;
const TOLD: u64 = WUNTRACED | WCONTINUED;

static PAGE: AtomicU64 = AtomicU64::new(0);

/// Word `i` of the page that the processes share.
fn word(i: usize) -> &'static AtomicU64 {
    assert!(i < 512);
    // SAFETY: the page was mapped before the first use and stays mapped; the index is inside it, the
    // address is aligned, and every access to the page is through these atomics.
    unsafe { AtomicU64::from_ptr((PAGE.load(SeqCst) as *mut u64).add(i)) }
}

fn check(ok: bool, what: &str) {
    if !ok {
        uprintln!("jobcheck: {what}");
        exit(1);
    }
}

fn scenario(what: &str, f: fn() -> !) {
    for i in 0..512 {
        word(i).store(0, SeqCst);
    }
    let pid = child(f);
    let (p, code) = wait();
    if p != pid || code as u64 != OK {
        uprintln!("jobcheck: failed: {what} (status {code})");
        exit(1);
    }
    end_job(pid);
}

/// Ends what is left of the job that `head` started, and waits until it is gone.
fn end_job(head: i64) {
    let t0 = uptime_ms();
    while kill_job(head) != ESRCH {
        check(uptime_ms() < t0 + SOON, "a process of a job does not end");
        sleep_ms(5);
    }
}

fn child(f: fn() -> !) -> i64 {
    let pid = fork();
    check(pid >= 0, "fork failed");
    if pid == 0 {
        f();
    }
    pid
}

/// A child in a group of its own, for both when this returns and when `f` starts.
fn job(f: fn() -> !) -> i64 {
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
fn passes(w: &AtomicU64, old: u64, what: &str) {
    let t0 = uptime_ms();
    while w.load(SeqCst) <= old {
        check(uptime_ms() < t0 + SOON, what);
        sleep_ms(5);
    }
}

/// Checks that `w` stands still, after a moment for another CPU to stop.
fn stands_still(w: &AtomicU64, what: &str) {
    sleep_ms(50);
    let at = w.load(SeqCst);
    sleep_ms(150);
    check(w.load(SeqCst) == at, what);
}

fn expect(pid: i64, flags: u64, event: ChildEvent, what: &str) {
    let got = wait_for(pid, flags, SOON);
    if got != Ok((pid, event)) {
        uprintln!("jobcheck: {what}: {got:?}, not {event:?} of {pid}");
        exit(1);
    }
}

fn send_to(pid: i64, sig: u64) {
    check(kill_signal(pid, sig) == 0, "cannot signal a child");
}

fn counts() -> ! {
    loop {
        word(0).fetch_add(1, SeqCst);
    }
}

fn naps() -> ! {
    word(0).store(1, SeqCst);
    loop {
        sleep_ms(1000);
    }
}

fn state_of(pid: i64) -> char {
    let mut buf = [0u8; 64 * psinfo::RECORD_SIZE];
    let n = ps(&mut buf);
    check(n > 0, "cannot list the processes");
    buf.chunks_exact(psinfo::RECORD_SIZE)
        .take(n as usize)
        .filter_map(|r| psinfo::PsEntry::decode(r).ok())
        .find(|e| e.pid == pid as u64)
        .map_or('?', |e| e.state_char())
}

fn names() -> ! {
    let me = getpid() as i64;
    check(
        getsid(0) == me && getpgid(0) == me,
        "the first process of a job does not start a session",
    );
    check(setsid() == EPERM, "the first of a group started a session");
    check(
        setpgid(0, 0) == EPERM,
        "the first of a session changed group",
    );
    // forked children: in the group of the parent until somebody moves them
    let a = child(naps);
    check(getpgid(a) == me && getsid(a) == me, "a child is elsewhere");
    check(setpgid(a, a + 1000) == EPERM, "joined a group that is not");
    check(
        setpgid(a, 0) == 0 && getpgid(a) == a,
        "no group for a child",
    );
    let b = child(naps);
    check(setpgid(b, a) == 0 && getpgid(b) == a, "cannot join a group");
    check(getsid(b) == me, "a group left the session");
    // what is not ours
    check(setpgid(1, 0) == ESRCH, "moved a stranger");
    check(getpgid(1) == ESRCH, "looked at a process that is not");
    check(
        wait_for(0, 1, 0) == Err(EINVAL),
        "an unknown flag was taken",
    );
    check(wait_for(-me, 0, 0) == Err(ECHILD), "a child in our group?");
    check(
        wait_for(-a, 0, 0) == Err(ETIMEDOUT),
        "no child in its group?",
    );
    check(kill_group(a, SIGKILL) == 0, "cannot end the group");
    for _ in 0..2 {
        check(
            wait_for(-a, 0, SOON).is_ok_and(|(_, e)| e == ChildEvent::Ended(137)),
            "the group did not end",
        );
    }
    // a child that starts a session is out of reach for the group calls
    let c = child(|| {
        let me = getpid() as i64;
        let ok = setsid() == me && getsid(0) == me && getpgid(0) == me;
        check(ok, "setsid did not start a session");
        naps()
    });
    passes(word(0), 0, "the child did not start");
    let t0 = uptime_ms();
    while getsid(c) != c {
        check(uptime_ms() < t0 + SOON, "the child has no session");
        sleep_ms(5);
    }
    check(setpgid(c, me) == EPERM, "moved a child of another session");
    check(spawn_into(c) == EPERM, "joined a group of another session");
    // a group is there until its last process was waited for, and no session starts under its name
    let d = job(|| {
        passes(word(1), 0, "the parent does not go on");
        let c = child(|| exit(OK));
        check(setpgid(0, getsid(0)) == 0, "cannot leave the group");
        let t0 = uptime_ms();
        while state_of(c) != '?' {
            check(uptime_ms() < t0 + SOON, "the child does not end");
            sleep_ms(5);
        }
        check(setsid() == EPERM, "a group is in two sessions");
        expect(c, 0, ChildEvent::Ended(OK as i64), "the child");
        check(setsid() == getpid() as i64, "the group is still there");
        exit(OK)
    });
    word(1).store(1, SeqCst);
    expect(d, 0, ChildEvent::Ended(OK as i64), "a new session");
    exit(OK)
}

fn stop_and_continue() -> ! {
    let pid = job(counts);
    passes(word(0), 0, "the child does not run");
    send_to(pid, SIGSTOP);
    expect(pid, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "SIGSTOP");
    stands_still(word(0), "a stopped process runs");
    check(state_of(pid) == 'T', "ps does not show the stop");
    // told once, and not to a wait that did not ask
    check(wait_for(pid, TOLD, 0) == Err(ETIMEDOUT), "told twice");
    check(wait_timeout(0).0 == ETIMEDOUT, "a stopped child has ended?");
    // other signals wait, a second stop is no news
    send_to(pid, SIGTSTP);
    send_to(pid, SIGCONT);
    expect(pid, TOLD, ChildEvent::Continued, "SIGCONT");
    let at = word(0).load(SeqCst);
    passes(word(0), at, "a continued process does not run");
    check(state_of(pid) != 'T', "ps still shows the stop");
    for sig in [SIGTSTP, SIGTTIN, SIGTTOU] {
        send_to(pid, sig);
        expect(pid, TOLD, ChildEvent::Stopped(sig), "a stop signal");
        stands_still(word(0), "a stopped process runs");
        send_to(pid, SIGCONT);
        expect(pid, TOLD, ChildEvent::Continued, "SIGCONT");
    }
    send_to(pid, SIGSTOP);
    expect(pid, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "SIGSTOP");
    send_to(pid, SIGTERM);
    check(wait_timeout(200).0 == ETIMEDOUT, "SIGTERM ended it stopped");
    send_to(pid, SIGCONT);
    expect(pid, 0, ChildEvent::Ended(128 + SIGTERM as i64), "SIGTERM");
    // SIGKILL does not wait for SIGCONT
    let pid = job(counts);
    send_to(pid, SIGSTOP);
    expect(pid, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "SIGSTOP");
    send_to(pid, SIGKILL);
    expect(pid, TOLD, ChildEvent::Ended(137), "SIGKILL");
    exit(OK)
}

extern "C" fn note(sig: u64, _: u64) {
    word(100 + sig as usize).fetch_add(1, SeqCst);
}

fn on(sig: u64, handler: extern "C" fn(u64, u64), flags: u64) {
    let r = sigaction_flags(sig, handler as *const () as usize, 0, flags);
    check(r >= 0, "sigaction failed");
}

fn handled() -> ! {
    let pid = job(|| {
        let me = getpid() as i64;
        let ran = word(100 + SIGTSTP as usize);
        on(SIGTSTP, note, 0);
        send_to(me, SIGTSTP);
        check(ran.load(SeqCst) == 1, "the handler of SIGTSTP did not run");
        check(sigaction(SIGTSTP, SIG_DFL, 0) >= 0, "sigaction failed");
        // blocked, and taken back by SIGCONT before it is let in
        check(sigprocmask(0, 1 << SIGTSTP) == 0, "sigprocmask failed");
        send_to(me, SIGTSTP);
        send_to(me, SIGCONT);
        check(sigprocmask(1, 1 << SIGTSTP) > 0, "sigprocmask failed");
        word(1).store(1, SeqCst);
        // blocked, and let in: the process stops before the call returns
        check(sigprocmask(0, 1 << SIGTSTP) == 0, "sigprocmask failed");
        send_to(me, SIGTSTP);
        word(2).store(1, SeqCst);
        sigprocmask(1, 1 << SIGTSTP);
        word(3).store(1, SeqCst);
        // the handler of SIGCONT runs, and the process continues without one
        on(SIGCONT, note, 0);
        send_to(me, SIGSTOP);
        let ran = word(100 + SIGCONT as usize).load(SeqCst);
        check(ran == 1, "the handler of SIGCONT did not run first");
        exit(OK)
    });
    expect(pid, WUNTRACED, ChildEvent::Stopped(SIGTSTP), "let in");
    check(
        word(1).load(SeqCst) == 1,
        "SIGCONT did not take SIGTSTP back",
    );
    check(word(2).load(SeqCst) == 1, "stopped while it was blocked");
    stands_still(word(3), "a stopped process runs");
    check(word(3).load(SeqCst) == 0, "the stop came late");
    send_to(pid, SIGCONT);
    expect(pid, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "SIGSTOP");
    send_to(pid, SIGCONT);
    expect(pid, WUNTRACED, ChildEvent::Ended(OK as i64), "the end");
    exit(OK)
}

fn orphaned_group() -> ! {
    let pid = child(|| {
        let me = getpid() as i64;
        check(setsid() == me, "setsid failed");
        for sig in [SIGTSTP, SIGTTIN, SIGTTOU] {
            send_to(me, sig);
            word(0).fetch_add(1, SeqCst);
        }
        // sent to a thread, such a signal does nothing either: its read goes on
        let Ok((r, w)) = pipe() else {
            check(false, "no pipe");
            exit(1)
        };
        word(1).store(gettid(), SeqCst);
        word(2).store(w, SeqCst);
        start(signals_a_reader, 0);
        let mut b = [0u8; 1];
        check(
            stream_read(r, &mut b, SOON) == 1,
            "a signal without a handler ended a read",
        );
        send_to(me, SIGSTOP);
        exit(OK)
    });
    expect(pid, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "SIGSTOP");
    check(
        word(0).load(SeqCst) == 3,
        "stopped with nobody to continue it",
    );
    send_to(pid, SIGCONT);
    expect(pid, 0, ChildEvent::Ended(OK as i64), "the end");
    exit(OK)
}

extern "C" fn signals_a_reader(_: usize) -> ! {
    for _ in 0..3 {
        sleep_ms(30);
        let sent = thread_kill(word(1).load(SeqCst), SIGTSTP);
        check(sent == 0, "cannot signal a thread");
    }
    sleep_ms(30);
    let n = stream_write(word(2).load(SeqCst), b"x", SOON);
    check(n == 1, "cannot write");
    loop {
        sleep_ms(1000);
    }
}

/// Two readers of one pipe, as the shell and its utilities on a terminal: a stopped one takes nothing,
/// whether the other one comes for the input later or waits for it already.
fn shared_input() -> ! {
    let Ok((r, w)) = pipe() else {
        check(false, "no pipe");
        exit(1)
    };
    word(1).store(r, SeqCst);
    word(2).store(w, SeqCst);
    for waits in [false, true] {
        word(0).store(0, SeqCst);
        let pid = job(|| {
            let mut b = [0u8; 8];
            word(0).store(1, SeqCst);
            let n = stream_read(word(1).load(SeqCst), &mut b, FOREVER);
            check(n == 1 && b[0] == b'2', "not what came afterwards");
            exit(OK)
        });
        passes(word(0), 0, "the reader does not run");
        sleep_ms(50); // now it waits
        send_to(pid, SIGSTOP);
        expect(pid, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "SIGSTOP");
        if waits {
            start(writes_later, 0);
        } else {
            check(stream_write(w, b"1", SOON) == 1, "cannot write");
            sleep_ms(50); // time for the stopped one to take it
        }
        let mut b = [0u8; 8];
        check(
            stream_read(r, &mut b, 1000) == 1 && b[0] == b'1',
            "a stopped process took the input",
        );
        send_to(pid, SIGCONT);
        check(stream_write(w, b"2", SOON) == 1, "cannot write");
        expect(pid, 0, ChildEvent::Ended(OK as i64), "the reader");
    }
    exit(OK)
}

extern "C" fn writes_later(_: usize) -> ! {
    sleep_ms(100);
    let n = stream_write(word(2).load(SeqCst), b"1", SOON);
    check(n == 1, "cannot write");
    loop {
        sleep_ms(1000);
    }
}

fn sleeper() -> ! {
    let pid = job(|| {
        let t0 = uptime_ms();
        word(0).store(1, SeqCst);
        let r = syscall(SYS_SLEEP, 600, 0, 0);
        check(r == 0, "the stop interrupted a sleep");
        check(uptime_ms() >= t0 + 600, "the sleep was cut short");
        exit(OK)
    });
    passes(word(0), 0, "the child does not run");
    send_to(pid, SIGSTOP);
    expect(pid, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "SIGSTOP");
    sleep_ms(100);
    send_to(pid, SIGCONT);
    expect(pid, 0, ChildEvent::Ended(OK as i64), "the sleeper");
    // a signal that comes while it is stopped cuts the sleep short once it continues, not before
    let pid = job(|| {
        on(SIGUSR1, note, 0);
        word(1).store(1, SeqCst);
        let r = syscall(SYS_SLEEP, 60_000, 0, 0);
        word(2).store(1, SeqCst);
        check(r == EINTR, "the signal did not interrupt the sleep");
        exit(OK)
    });
    passes(word(1), 0, "the child does not run");
    sleep_ms(50);
    send_to(pid, SIGSTOP);
    expect(pid, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "SIGSTOP");
    send_to(pid, SIGUSR1);
    sleep_ms(50);
    check(word(100 + SIGUSR1 as usize).load(SeqCst) == 0, "handled");
    check(word(2).load(SeqCst) == 0, "a stopped process runs");
    send_to(pid, SIGCONT);
    expect(pid, 0, ChildEvent::Ended(OK as i64), "the sleeper");
    // the same with the signal first. On another CPU the process can be done before it is stopped
    for _ in 0..8 {
        word(1).store(0, SeqCst);
        let pid = job(|| {
            on(SIGUSR1, note, 0);
            word(1).store(1, SeqCst);
            let r = syscall(SYS_SLEEP, 60_000, 0, 0);
            check(r == EINTR, "a sleep ended early without a word");
            exit(OK)
        });
        passes(word(1), 0, "the child does not run");
        sleep_ms(20);
        send_to(pid, SIGUSR1);
        kill_signal(pid, SIGSTOP);
        let ended = ChildEvent::Ended(OK as i64);
        match wait_for(pid, WUNTRACED, SOON) {
            Ok((_, e)) if e == ended => {}
            Ok((_, ChildEvent::Stopped(SIGSTOP))) => {
                sleep_ms(20);
                send_to(pid, SIGCONT);
                expect(pid, 0, ended, "the sleeper");
            }
            r => {
                uprintln!("jobcheck: the sleeper: {r:?}");
                exit(1);
            }
        }
    }
    exit(OK)
}

fn start(entry: extern "C" fn(usize) -> !, arg: usize) {
    const STACK: u64 = 64 * 1024;
    static ENDED: AtomicU32 = AtomicU32::new(0);
    let at = mmap_anon(STACK, PROT_READ | PROT_WRITE);
    check(at > 0, "cannot map a stack");
    let r = thread_create(entry, at as u64 + STACK, arg, ENDED.as_ptr());
    check(r > 0, "cannot start a thread");
}

extern "C" fn counts_at(i: usize) -> ! {
    loop {
        word(i).fetch_add(1, SeqCst);
    }
}

fn threads() -> ! {
    let pid = job(|| {
        for i in 1..4 {
            start(counts_at, i);
        }
        counts()
    });
    for round in 0..3 {
        for i in 0..4 {
            let at = word(i).load(SeqCst);
            passes(word(i), at, "a thread does not run");
        }
        send_to(pid, SIGSTOP);
        expect(pid, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "SIGSTOP");
        sleep_ms(50);
        let at = [0, 1, 2, 3].map(|i| word(i).load(SeqCst));
        sleep_ms(150);
        let later = [0, 1, 2, 3].map(|i| word(i).load(SeqCst));
        check(later == at, "a thread of a stopped process runs");
        if round < 2 {
            send_to(pid, SIGCONT);
            expect(pid, WCONTINUED, ChildEvent::Continued, "SIGCONT");
        }
    }
    send_to(pid, SIGKILL);
    expect(pid, 0, ChildEvent::Ended(137), "SIGKILL");
    exit(OK)
}

fn child_signal() -> ! {
    let told = word(100 + SIGCHLD as usize);
    on(SIGCHLD, note, SA_RESTART);
    let pid = job(naps);
    passes(word(0), 0, "the child does not run");
    send_to(pid, SIGSTOP);
    passes(told, 0, "no SIGCHLD for a stop");
    send_to(pid, SIGCONT);
    passes(told, 1, "no SIGCHLD for a continue");
    on(SIGCHLD, note, SA_RESTART | SA_NOCLDSTOP);
    send_to(pid, SIGSTOP);
    expect(pid, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "SIGSTOP");
    sleep_ms(50);
    check(told.load(SeqCst) == 2, "SIGCHLD in spite of SA_NOCLDSTOP");
    send_to(pid, SIGKILL);
    passes(told, 2, "no SIGCHLD for the end");
    exit(OK)
}

fn group_signals() -> ! {
    let a = job(naps);
    let b = child(naps);
    check(setpgid(b, a) == 0, "cannot join a group");
    let other = job(naps);
    check(kill_group(a, 0) == 0, "the group is not there");
    check(kill_group(a, 32) == EINVAL, "signal 32 was taken");
    check(kill_group(0, SIGKILL) == ESRCH, "group 0 is somebody");
    check(
        kill_group(other + 1000, SIGKILL) == ESRCH,
        "a group from nowhere",
    );
    check(kill_group(a, SIGSTOP) == 0, "cannot stop the group");
    for _ in 0..2 {
        let got = wait_for(-a, WUNTRACED, SOON);
        let stopped = got.is_ok_and(|(_, e)| e == ChildEvent::Stopped(SIGSTOP));
        check(stopped, "a process of the group did not stop");
    }
    check(state_of(other) != 'T', "another group was stopped");
    check(kill_group(a, SIGCONT) == 0, "cannot continue the group");
    check(kill_group(a, SIGTERM) == 0, "cannot end the group");
    for _ in 0..2 {
        let got = wait_for(-a, 0, SOON);
        let ended = got.is_ok_and(|(p, e)| (p == a || p == b) && e == ChildEvent::Ended(143));
        check(ended, "a process of the group did not end");
    }
    check(
        kill_group(a, 0) == ESRCH,
        "the group outlives its processes",
    );
    check(kill_signal(other, 9) == 0, "the other group is gone");
    expect(other, 0, ChildEvent::Ended(137), "the other group");
    // the caller is in its own group, and gets the signal too
    let own = job(|| {
        kill_group(getpgid(0), SIGKILL);
        exit(1)
    });
    expect(own, 0, ChildEvent::Ended(137), "a signal to its own group");
    exit(OK)
}

fn spawned() -> ! {
    let me = getpid() as i64;
    let spin = || {
        let pid = spawn("spin", NO_CAP, 0);
        check(pid > 0, "cannot spawn");
        pid
    };
    let a = spin();
    check(getpgid(a) == me, "a spawned child is not in our group");
    check(
        setpgid(a, 0) == EACCES,
        "moved a child that runs its program",
    );
    check(spawn_into(GROUP_NEW) == 0, "cannot choose new groups");
    let (b, c) = (spin(), spin());
    check(getpgid(b) == b && getpgid(c) == c, "no group of its own");
    check(spawn_into(b) == 0, "cannot choose a group");
    let d = spin();
    check(
        getpgid(d) == b && getsid(d) == me,
        "not in the chosen group",
    );
    // a group whose processes have ended can be joined until they are waited for
    check(kill_group(b, SIGKILL) == 0, "cannot end the group");
    expect(b, 0, ChildEvent::Ended(137), "the first of the group");
    let t0 = uptime_ms();
    while getpgid(d) > 0 {
        check(uptime_ms() < t0 + SOON, "the second one does not end");
        sleep_ms(5);
    }
    check(
        spawn_into(b) == 0,
        "the group went before it was waited for",
    );
    let e = spin();
    check(getpgid(e) == b, "not in the chosen group");
    check(kill_group(b, SIGKILL) == 0, "cannot end the group");
    for _ in 0..2 {
        check(wait_for(-b, 0, SOON).is_ok(), "the group does not end");
    }
    let r = spawn("spin", NO_CAP, 0);
    check(r == EPERM, "spawned into a group that is gone");
    check(spawn_into(b) == EPERM, "joined a group that is gone");
    check(spawn_into(2) == EINVAL, "a group from nowhere");
    // fork does not follow the choice: the child can choose for itself
    check(spawn_into(GROUP_NEW) == 0, "cannot choose new groups");
    let f = child(naps);
    check(getpgid(f) == me, "a forked child is not in our group");
    check(spawn_into(GROUP_OWN) == 0, "cannot choose our group");
    check(getpgid(spin()) == me, "not in our group");
    // the end of the job ends them all
    exit(OK)
}

extern "C" fn execs(_: usize) -> ! {
    let mut line = [0u8; 20];
    let (mut v, mut i) = (getpgid(0) as u64, line.len());
    while v > 0 {
        i -= 1;
        line[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    let group = core::str::from_utf8(&line[i..]).unwrap_or("");
    exec_embedded("jobcheck", &["after-exec", group]);
    exit(1)
}

fn exec_from_a_thread() -> ! {
    let pid = child(|| {
        check(setpgid(0, 0) == 0, "cannot start a group");
        start(execs, 0);
        loop {
            sleep_ms(1000);
        }
    });
    expect(pid, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "after exec");
    check(getpgid(pid) == pid, "exec lost the group");
    check(getsid(pid) == getsid(0), "exec lost the session");
    check(setpgid(pid, getpgid(0)) == EACCES, "moved it after exec");
    send_to(pid, SIGCONT);
    expect(pid, 0, ChildEvent::Ended(OK as i64), "after exec");
    exit(OK)
}

fn abandoned() -> ! {
    // a shell that ends with a stopped job, in the session of this process
    let shell = job(|| {
        let pid = job(|| {
            on(SIGHUP, note, 0);
            word(0).store(1, SeqCst);
            loop {
                sleep_ms(10);
                if word(100 + SIGHUP as usize).load(SeqCst) > 0 {
                    word(1).store(1, SeqCst);
                    exit(OK)
                }
            }
        });
        passes(word(0), 0, "the job does not run");
        send_to(pid, SIGTSTP);
        expect(pid, WUNTRACED, ChildEvent::Stopped(SIGTSTP), "SIGTSTP");
        exit(OK)
    });
    expect(shell, 0, ChildEvent::Ended(OK as i64), "the shell");
    passes(word(1), 0, "the stopped job was not told and continued");
    exit(OK)
}

/// Handles that a process made before it forked are the same in the child.
fn endpoints() -> (u64, u64) {
    let (ep, reply) = (ep_create(), ep_create());
    check(ep >= 0 && reply >= 0, "cannot create endpoints");
    (ep as u64, reply as u64)
}

static EPS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

fn asks() -> ! {
    let mut b = [0u8; 256];
    let (ep, reply) = (EPS[0].load(SeqCst), EPS[1].load(SeqCst));
    word(0).store(1, SeqCst);
    let (n, cap) = call(ep, b"question", NO_CAP, reply, &mut b, FOREVER);
    if (n, cap) != (6, -1) || &b[..6] != b"answer" {
        uprintln!("jobcheck: the client got {n}, {cap}");
        exit(1);
    }
    exit(OK)
}

fn server() -> (u64, u64) {
    let (ep, reply) = endpoints();
    EPS[0].store(ep, SeqCst);
    EPS[1].store(reply, SeqCst);
    (ep, reply)
}

fn question(ep: u64, timeout_ms: u64) -> i64 {
    let mut b = [0u8; 256];
    let (n, _) = recv_timeout(ep, &mut b, timeout_ms);
    check(n < 0 || &b[..n as usize] == b"question", "a wrong message");
    n
}

/// The client is stopped while it waits for the server to take the request. The server must be able
/// to take it and to answer without waiting for the client to continue.
fn stopped_client() -> ! {
    let (ep, reply) = server();
    // a request whose answer could not be received is not sent
    let mut b = [0u8; 256];
    let r = call(ep, b"question", NO_CAP, 60, &mut b, 0).0;
    check(r == -9, "a bad reply endpoint was not refused");
    check(
        question(ep, 0) == ETIMEDOUT,
        "the request was sent all the same",
    );
    let pid = job(|| {
        on(SIGUSR1, note, 0);
        asks()
    });
    passes(word(0), 0, "the client does not run");
    sleep_ms(50); // now it waits in the call: nobody has taken the request
    send_to(pid, SIGSTOP);
    expect(pid, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "SIGSTOP");
    check(question(ep, SOON) == 8, "no request from a stopped client");
    // nor does a signal, which has to wait, take the client away from its answer
    send_to(pid, SIGUSR1);
    sleep_ms(50);
    let sent = send_timeout(reply, b"answer", NO_CAP, 2000);
    check(sent == 0, "a stopped client does not take its answer");
    check(
        wait_timeout(100).0 == ETIMEDOUT,
        "the client is not stopped",
    );
    let ran = word(100 + SIGUSR1 as usize);
    check(ran.load(SeqCst) == 0, "a handler ran in a stopped process");
    send_to(pid, SIGCONT);
    expect(pid, 0, ChildEvent::Ended(OK as i64), "the client");
    check(ran.load(SeqCst) == 1, "the signal was lost");
    exit(OK)
}

/// A signal between the request and its answer: a handler runs when the client has the answer, and what
/// ends the process ends it at once.
fn signals_during_a_request() -> ! {
    let (ep, reply) = server();
    let ran = word(100 + SIGUSR1 as usize);
    let pid = job(|| {
        on(SIGUSR1, note, SA_RESTART);
        asks()
    });
    check(question(ep, SOON) == 8, "no request");
    send_to(pid, SIGUSR1);
    sleep_ms(100);
    check(ran.load(SeqCst) == 0, "a handler ran in between");
    let sent = send_timeout(reply, b"answer", NO_CAP, SOON);
    check(sent == 0, "the client does not wait for the answer");
    expect(pid, 0, ChildEvent::Ended(OK as i64), "the client");
    check(ran.load(SeqCst) == 1, "the handler did not run");
    check(question(ep, 0) == ETIMEDOUT, "the request was sent twice");
    // no handler runs on the way to the end either, though its signal has the lower number
    for (sig, status) in [(SIGTERM, 128 + SIGTERM as i64), (SIGKILL, 137)] {
        let pid = job(|| {
            on(SIGHUP, note, 0);
            asks()
        });
        check(question(ep, SOON) == 8, "no request");
        send_to(pid, SIGHUP);
        send_to(pid, sig);
        expect(pid, 0, ChildEvent::Ended(status), "a client that is ended");
        let ran = word(100 + SIGHUP as usize);
        check(ran.load(SeqCst) == 0, "a handler ran at the end");
    }
    exit(OK)
}

/// A thread that receives on as many endpoints as it may learns that before its request is out.
fn no_place() -> ! {
    const ENOMEM: i64 = -12;
    let mut b = [0u8; 256];
    let mut full = false;
    // more endpoints than handles: a child keeps each lot
    for _ in 0..8 {
        let lot = [(); 50].map(|_| ep_create());
        check(lot.iter().all(|&h| h >= 0), "no endpoint");
        full = lot
            .iter()
            .any(|&h| recv_timeout(h as u64, &mut b, 0).0 == ENOMEM);
        child(naps);
        for h in lot {
            cap_close(h as u64);
        }
        if full {
            break;
        }
    }
    check(full, "there is no limit");
    let (ep, reply) = server();
    child(|| {
        word(1).store(1, SeqCst);
        check(question(EPS[0].load(SeqCst), SOON) > 0, "no request");
        word(2).store(1, SeqCst);
        naps()
    });
    passes(word(1), 0, "the server does not run");
    let r = call(ep, b"question", NO_CAP, reply, &mut b, 1000).0;
    check(r == ENOMEM, "a request without a place for its answer");
    sleep_ms(50);
    check(word(2).load(SeqCst) == 0, "the request was sent");
    exit(OK)
}

/// A request that nobody took leaves nothing behind at the endpoint for the answer, where another thread
/// waits for its own. And a request takes its turn like any message.
fn unsent() -> ! {
    let (ep, reply) = server();
    start(asks_nobody, 0);
    passes(word(1), 0, "the thread does not end");
    sleep_ms(50); // it has said so just before
    child(|| {
        // before anybody has come for it
        let r = send_timeout(EPS[1].load(SeqCst), b"answer", NO_CAP, SOON);
        word(2).store(if r == 0 { 1 } else { 2 }, SeqCst);
        naps()
    });
    sleep_ms(50);
    check(word(2).load(SeqCst) == 0, "the answer did not wait");
    let mut b = [0u8; 256];
    let n = recv_reply(reply, &mut b, SOON).0;
    check(n == 6 && &b[..6] == b"answer", "no answer");
    passes(word(2), 0, "the answer was not taken");
    check(word(2).load(SeqCst) == 1, "the answer was refused");
    // the bare call, which does not wait for its turn
    let (msg, buf) = (b"question", b.as_mut_ptr() as u64);
    let (at, len) = (msg.as_ptr() as u64, msg.len() as u64);
    let t0 = uptime_ms();
    loop {
        match syscall8(SYS_CALL, [ep, at, len, NO_CAP, 0, reply, buf, 0]).0 {
            EAGAIN => break,
            ETIMEDOUT => check(uptime_ms() < t0 + SOON, "requests are not counted"),
            _ => check(false, "a request to nobody"),
        }
    }
    exit(OK)
}

extern "C" fn asks_nobody(_: usize) -> ! {
    let mut b = [0u8; 256];
    let (ep, reply) = (EPS[0].load(SeqCst), EPS[1].load(SeqCst));
    let r = call(ep, b"question", NO_CAP, reply, &mut b, 20).0;
    check(r == ETIMEDOUT, "somebody took the request");
    word(1).store(1, SeqCst);
    thread_exit()
}

/// A handler that runs before the server has taken the request takes the request back: the call is made
/// again, or says so.
fn signals_before_a_request() -> ! {
    let (ep, reply) = server();
    let ran = word(100 + SIGUSR1 as usize);
    let pid = job(|| {
        on(SIGUSR1, note, SA_RESTART);
        asks()
    });
    passes(word(0), 0, "the client does not run");
    sleep_ms(50); // now it waits in the call
    send_to(pid, SIGUSR1);
    passes(ran, 0, "the handler did not run");
    check(question(ep, SOON) == 8, "the request was not made again");
    check(question(ep, 200) == ETIMEDOUT, "the request was sent twice");
    let sent = send_timeout(reply, b"answer", NO_CAP, SOON);
    check(sent == 0, "the client does not wait for the answer");
    expect(pid, 0, ChildEvent::Ended(OK as i64), "the client");
    let pid = job(|| {
        on(SIGUSR2, note, 0);
        let mut b = [0u8; 256];
        let (ep, reply) = (EPS[0].load(SeqCst), EPS[1].load(SeqCst));
        word(1).store(1, SeqCst);
        let r = call(ep, b"question", NO_CAP, reply, &mut b, FOREVER).0;
        check(r == EINTR, "the call was not interrupted");
        exit(OK)
    });
    passes(word(1), 0, "the client does not run");
    sleep_ms(50);
    send_to(pid, SIGUSR2);
    expect(pid, 0, ChildEvent::Ended(OK as i64), "the client");
    check(
        question(ep, 0) == ETIMEDOUT,
        "the request was not taken back",
    );
    exit(OK)
}

/// The pid that a process of the scenario left in word `i`.
fn pid_in(i: usize) -> i64 {
    passes(word(i), 0, "a process did not start");
    word(i).load(SeqCst) as i64
}

fn is_stopped(pid: i64) {
    let t0 = uptime_ms();
    while state_of(pid) != 'T' {
        check(uptime_ms() < t0 + SOON, "a process did not stop");
        sleep_ms(5);
    }
}

/// Stops, and counts when it is continued.
fn stops_and_counts(name: usize) -> ! {
    word(name).store(getpid(), SeqCst);
    send_to(getpid() as i64, SIGSTOP);
    counts()
}

/// SIGCONT, and nothing else, reaches every process of the session: what a job started itself, when the
/// shell continues it.
fn grandchildren() -> ! {
    let pid = job(|| {
        child(|| stops_and_counts(1));
        child(|| {
            check(setsid() > 0, "setsid failed");
            stops_and_counts(2)
        });
        child(|| {
            on(SIGCONT, note, 0);
            word(3).store(getpid(), SeqCst);
            naps()
        });
        loop {
            sleep_ms(1000);
        }
    });
    let (ours, foreign, _) = (pid_in(1), pid_in(2), pid_in(3));
    is_stopped(ours);
    is_stopped(foreign);
    for sig in (0..32).filter(|&s| s != SIGCONT) {
        check(
            kill_signal(ours, sig) == ESRCH,
            "a signal but SIGCONT reached a grandchild",
        );
    }
    check(
        kill_signal(foreign, SIGCONT) == ESRCH,
        "continued a process of another session",
    );
    check(word(0).load(SeqCst) <= 1, "a stopped process ran");
    send_to(ours, SIGCONT);
    let at = word(0).load(SeqCst);
    passes(word(0), at + 1, "the grandchild was not continued");
    check(state_of(foreign) == 'T', "the other session was continued");
    // as part of the group, too, and one that is not stopped runs its handler, as POSIX has it
    let handled = word(100 + SIGCONT as usize);
    check(handled.load(SeqCst) == 0, "a handler for SIGCONT ran");
    check(kill_group(pid, SIGCONT) == 0, "cannot continue the group");
    passes(handled, 0, "the group did not get SIGCONT");
    exit(OK)
}

/// A stopped process of one job is out of reach for another job.
fn other_job_is_not_continued() {
    word(2).store(0, SeqCst);
    let stopped = child(|| stops_and_counts(2));
    expect(stopped, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "a job");
    let other = child(|| {
        let r = kill_signal(pid_in(2), SIGCONT);
        exit(if r == ESRCH { OK } else { 1 })
    });
    expect(other, 0, ChildEvent::Ended(OK as i64), "another job");
    check(state_of(stopped) == 'T', "another job continued it");
    end_job(stopped);
    expect(stopped, 0, ChildEvent::Ended(137), "the stopped job");
}

/// Stopped processes are processes of the job like any others: they count for its limit, and can be
/// ended to make room.
fn stopped_processes_count() -> ! {
    // 32 is the limit (sandbox::MAX_JOB_PROCS): with this process the job is full
    let mut pids = [0; 31];
    for pid in &mut pids {
        *pid = child(naps);
        send_to(*pid, SIGSTOP);
    }
    let one_more = || {
        let pid = fork();
        if pid == 0 {
            naps();
        }
        pid
    };
    check(one_more() == EAGAIN, "stopped processes do not count");
    send_to(pids[7], SIGKILL);
    expect(pids[7], 0, ChildEvent::Ended(137), "a stopped process");
    check(one_more() > 0, "no room after a stopped process has ended");
    exit(OK)
}

/// What the login program does with a session that ends while something in it is stopped.
fn stopped_job_is_ended() {
    let head = child(|| {
        let pid = job(counts);
        send_to(pid, SIGSTOP);
        expect(pid, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "SIGSTOP");
        send_to(getpid() as i64, SIGSTOP);
        exit(1)
    });
    expect(head, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "the shell");
    check(kill_job(head) == 2, "the job does not have two processes");
    expect(head, 0, ChildEvent::Ended(137), "the stopped shell");
    end_job(head);
}
