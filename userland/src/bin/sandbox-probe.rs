#![no_std]
#![no_main]

//! Adversarial test of the spawn policy (libs/sandbox). Started by the kernel it is a system process
//! and starts an unprivileged copy of itself ("unpriv"), which then tries to start every system
//! program, to exhaust its job with a spawn bomb and to dig too deep with a chain of spawns. Every
//! attempt must fail with the exact error; the exit status names the failing check.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use sandbox::{Class, MAX_JOB_PROCS, MAX_SPAWN_DEPTH, SYSTEM_PROGRAMS};
use userland::*;

#[path = "probe/authority.rs"]
mod authority;
#[path = "probe/lending.rs"]
mod lending;
#[path = "probe/session.rs"]
mod session;

const EPERM: i64 = -1;
const ESRCH: i64 = -3;
const EFAULT: i64 = -14;
const ENOENT: i64 = -2;
const EAGAIN: i64 = -11;

fn fail(code: u64, what: &str) -> ! {
    uprintln!("sandbox-probe: FAILED check {code}: {what}");
    exit(code)
}

/// Waits for one child and returns its exit status; fails the probe if there is none.
fn reap() -> i64 {
    let (pid, code) = wait();
    if pid < 0 {
        fail(90, "wait found no child");
    }
    code
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else {
        fail(1, "undecodable arguments")
    };
    match (a.get(0), a.get(1)) {
        (None, _) => system(),
        (Some("unpriv"), _) => unpriv(),
        (Some("asuser"), _) => asuser(),
        (Some("inherit"), _) => inherit(),
        (Some("nonet"), _) => nonet(),
        (Some("deep"), _) => nonet_child(),
        (Some("nap"), _) => loop {
            sleep_ms(1000);
        },
        (Some("dive"), Some(k)) => dive(k.as_bytes()[0] - b'0'),
        (Some("kernel"), slow) => kernel(slow == Some("slow")),
        (Some("no-console"), quiet) => authority::no_console(quiet.is_some()),
        (Some("no-console-child"), _) => authority::no_console_child(),
        (Some("terminal"), _) => session::terminal(),
        (Some("flood"), _) => session::flood(),
        (Some("deaf"), _) => session::deaf(),
        (Some("gives-away"), _) => session::gives_away(),
        (Some("audit-flood"), _) => authority::audit_flood(),
        (Some("audit-memory"), _) => authority::audit_memory(),
        (Some("audit-frame"), _) => authority::audit_frame(),
        (Some("audit-signal"), _) => authority::audit_signal(),
        (Some("audit-break"), _) => authority::audit_break(),
        (Some("audit-quiet"), _) => authority::audit_quiet(),
        (Some("no-login-service"), _) => authority::no_login_service(),
        (Some("no-output"), _) => authority::no_output(),
        (Some("no-output-child"), _) => authority::no_output_child(),
        (Some("output-holder"), _) => authority::output_holder(),
        (Some("output-child"), _) => authority::output_child(),
        (Some("no-registry"), _) => authority::no_registry(),
        (Some("provider"), _) => authority::provider(),
        (Some("provider-stays"), _) => authority::provider_stays(),
        (Some("client"), _) => authority::client(),
        (Some("provider-parent"), _) => authority::provider_parent(),
        (Some("provider-forks"), _) => authority::provider_forks(),
        (Some("provider-execs"), _) => authority::provider_execs(),
        (Some("provider-after-exec"), _) => authority::provider_after_exec(),
        (Some("provider-threads"), _) => authority::provider_threads(),
        (Some("provider-refused"), _) => authority::provider_refused(),
        (Some("impostor"), _) => authority::impostor(),
        (Some("borrower"), what) => lending::borrower(what.unwrap_or("")),
        (Some("passer"), _) => lending::passer(),
        (Some("hoarder"), _) => lending::hoarder(),
        (Some("hoarders"), _) => lending::hoarders(),
        (Some("panic"), _) => authority::panics(),
        (Some("console-holder"), _) => authority::console_holder(),
        (Some("ps-own"), _) => authority::ps_own(),
        (Some("filter-self"), _) => authority::filter_self(),
        (Some("filter-children"), _) => authority::filter_children(),
        (Some("filter-image"), _) => authority::filter_image(),
        (Some("filter-child"), _) => authority::filter_child(),
        (Some("filter-grandchild"), _) => authority::filter_grandchild(),
        (Some("fuzz"), _) => authority::fuzz(),
        (Some("serve-once"), _) => serve_once(),
        (Some("poll-once"), _) => poll_once(),
        (Some("poll-and-die"), _) => poll_and_die(),
        (Some("poll-then-serve"), _) => poll_then_serve(),
        (Some("poll-until-told"), _) => poll_until_told(),
        (Some("file-reader"), _) => file_reader(),
        (Some("mute-client"), _) => mute_client(),
        (Some("relay"), _) => relay(),
        (Some("reply-server"), _) => reply_server(),
        (Some("confined-killer"), Some(sibling)) => killer(sibling, true),
        (Some("free-killer"), Some(sibling)) => killer(sibling, false),
        (Some("linger"), _) => {
            sleep_ms(1500);
            exit(0)
        }
        (Some("orphaner"), _) => orphaner(),
        (Some("caps-user"), _) => caps_user(),
        (Some("confined"), _) => confined(),
        (Some("confined-child"), _) => confined_child(),
        (Some("thread-pointer"), _) => thread_pointer_child(),
        (Some("read-counter"), _) => read_counter(),
        (Some("mask-irqs"), _) => mask_irqs(),
        _ => fail(2, "unknown mode"),
    }
}

fn identity() -> (u64, u64, u64) {
    let (class, rest) = syscall2(SYS_SANDBOX_INFO, 0, 0, 0);
    (class as u64, rest as u64 & 0xffff_ffff, rest as u64 >> 32)
}

const ENOMEM: i64 = -12;
const SPAWN_NO_NET: u64 = 1 << 32;
const EBADF: i64 = -9;
const EINVAL: i64 = -22;
/// The account the system probe starts a child as.
const USER_UID: u32 = 1000;

/// The system process chooses uids through the checked path: what it may and may not ask for.
fn system_choose_uid() {
    // the kernel refuses a uid that is no account, system programs, and a mask word with stray bits
    if spawn_user("sandbox-probe", &["asuser"], NO_CAP, 0, u32::MAX) != EINVAL {
        fail(50, "uid u32::MAX was accepted");
    }
    if spawn_user("login", &[], NO_CAP, 0, USER_UID) != EPERM {
        fail(51, "a system program was started as a user");
    }
    if spawn_user_raw(
        "sandbox-probe",
        NO_CAP,
        1 << 9 | (USER_UID as u64) << 32,
        0,
        0,
    ) != EINVAL
    {
        fail(52, "stray bits in the mask word were accepted");
    }
    if spawn_user("no-such-program", &[], NO_CAP, 0, USER_UID) != ENOENT {
        fail(53, "an unknown program was not reported");
    }
    // a child as the user: it checks its own identity and what it cannot do
    if spawn_user_printing("sandbox-probe", &["asuser"], USER_UID) < 0 {
        fail(54, "cannot start a child as a user");
    }
    if reap() != 0 {
        fail(55, "the user probe failed");
    }
    // a child without network access: neither it nor what it starts can use sockets
    if spawn_args("sandbox-probe", &["nonet"], NO_CAP, SPAWN_NO_NET) < 0 {
        fail(56, "cannot start the no-network probe");
    }
    if reap() != 0 {
        fail(57, "the no-network probe failed");
    }
    // the job memory quota ended the user's memory bomb, and the system still has memory
    let (used, limit) = job_pages();
    if used == 0 || used >= limit {
        fail(58, "the system probe's own meter is not sane");
    }
}

/// A process the system started as uid 1000: it is an unprivileged session process and it cannot
/// change that.
fn asuser() -> ! {
    if identity() != (Class::Session.as_u64(), USER_UID as u64, 1) {
        fail(60, "child is not (session, uid 1000, depth 1)");
    }
    // 1. it cannot choose a uid, not even its own, nor start a system program as a user
    for uid in [0u32, USER_UID, 1001, 10000] {
        if spawn_user("sandbox-probe", &["inherit"], NO_CAP, 0, uid) != EPERM {
            fail(61, "an unprivileged process chose a uid");
        }
    }
    // 2. its children keep its uid
    if spawn_args("sandbox-probe", &["inherit"], NO_CAP, 0) < 0 {
        fail(62, "cannot start a child");
    }
    if reap() != 0 {
        fail(63, "the child did not keep the uid");
    }
    // 3. nothing it holds reaches a service: the console output it was handed, to print with, is all
    // there is, and no other handle number names anything (a handle of any kind could be closed)
    if stream_write(0, b"", 0) != 0 || cap_close(0) != 0 {
        fail(64, "handle 0 is not the console output it was given");
    }
    for h in 0..64u64 {
        if cap_close(h) != EBADF {
            fail(59, "a handle exists that it was not given");
        }
    }
    // 4. a memory bomb (create, map and close the handle, so only the mapping keeps the pages) ends
    // in ENOMEM at the job limit, the pages come back when they are unmapped, and the meter never
    // exceeds the limit
    let (base, limit) = job_pages();
    let mut n = 0u64;
    let mut map_refused = false;
    loop {
        if n == 600 {
            fail(65, "the memory bomb was never stopped");
        }
        let h = shm_create(16);
        if h == ENOMEM {
            break;
        }
        if h < 0 {
            fail(66, "the memory bomb failed with another error");
        }
        match shm_map(h as u64, SHM_BASE + n * 0x1_0000) {
            0 => {}
            // the page table for the mapping did not fit any more: with the object still held, the
            // next object cannot fit either
            ENOMEM => {
                if shm_create(16) != ENOMEM || cap_close(h as u64) != 0 {
                    fail(74, "the quota refused a mapping but not the next object");
                }
                map_refused = true;
                break;
            }
            _ => fail(72, "cannot map the shared memory"),
        }
        if cap_close(h as u64) != 0 {
            fail(69, "cannot close a handle");
        }
        n += 1;
        if job_pages().0 > limit {
            fail(67, "the job holds more than its limit");
        }
    }
    let (full, _) = job_pages();
    // (an object the quota refused to map has been closed again, which leaves exactly its pages free)
    let short = limit - full < 16 || (map_refused && limit - full == 16);
    if !short || n == 0 {
        fail(68, "the bomb stopped before the limit");
    }
    for i in 0..n {
        if shm_unmap(SHM_BASE + i * 0x1_0000) != 0 {
            fail(73, "cannot unmap shared memory");
        }
    }
    // not above the starting level: every page the bomb took is credited back. It may be below it,
    // because on several CPUs a process of this job that exited just before `base` was read can be
    // reaped (and its pages credited) afterwards.
    if job_pages().0 > base {
        fail(70, "released memory was not credited back to the job");
    }
    if shm_create(1) < 0 {
        fail(71, "no shared memory after the bomb was released");
    }
    uprintln!("sandbox-probe: user process confined (no uid change, memory quota enforced)");
    exit(0)
}

/// A grandchild: the identity of a session process's child.
fn inherit() -> ! {
    let (class, uid, depth) = identity();
    if class != Class::Session.as_u64() || depth < 1 {
        fail(80, "not a session process");
    }
    if uid == 0 {
        // started by the unprivileged probe (uid 0, via spawn): nothing to check about uid 1000
        exit(0)
    }
    if uid != USER_UID as u64 || depth != 2 {
        fail(81, "child of the user did not inherit uid 1000 at depth 2");
    }
    exit(0)
}

/// Started without network access: every socket call is refused, also in what it starts.
fn nonet() -> ! {
    if syscall(SYS_SOCKET, 0, 0, 0) != EPERM {
        fail(90, "a process without network access opened a socket");
    }
    // the right does not come back through a child
    if spawn_args("sandbox-probe", &["deep"], NO_CAP, 0) < 0 {
        fail(92, "cannot start the child");
    }
    if reap() != 0 {
        fail(
            93,
            "the child of a process without network access has network access",
        );
    }
    exit(0)
}

fn nonet_child() -> ! {
    if syscall(SYS_SOCKET, 0, 0, 0) != EPERM {
        fail(94, "inherited network access");
    }
    exit(0)
}

/// Checks of the kernel's process and IPC primitives, run by the kernel as a system process. The
/// exit status names the failing check. With `slow` also those that have to wait out timeouts.
fn kernel(slow: bool) -> ! {
    poller_is_not_a_server();
    poller_that_dies_with_a_client_waiting();
    poller_that_dies_after_the_server_looked();
    poller_that_outlives_the_last_one();
    file_session_after_an_abandoned_answer(slow);
    dead_server();
    dead_reply_server();
    map_exact();
    kill_orphaned_job();
    spawn_caps_as_user();
    el0_state();
    long_write();
    authority::run();
    lending::run();
    uprintln!("sandbox-probe: kernel primitives OK");
    exit(0)
}

/// shm_map_exact maps only an object of exactly the stated size, and writable only with R_WRITE.
fn map_exact() {
    let h = shm_create(2);
    if h < 0 {
        fail(130, "no shared memory");
    }
    let h = h as u64;
    let va = SHM_BASE;
    for pages in [0, 1, 3, u64::MAX] {
        if shm_map_exact(h, va, pages, false) != EINVAL {
            fail(131, "an object of another size was mapped");
        }
    }
    if syscall5(SYS_SHM_MAP_EXACT, [h, va, 2, 2, 0]).0 != EINVAL {
        fail(132, "a writable flag that is neither 0 nor 1 was accepted");
    }
    let ro = cap_derive(h, R_MAP);
    let nomap = cap_derive(h, R_WRITE);
    if ro < 0 || nomap < 0 {
        fail(133, "cannot derive");
    }
    if shm_map_exact(ro as u64, va, 2, true) != EPERM {
        fail(134, "a writable mapping without R_WRITE");
    }
    if shm_map_exact(nomap as u64, va, 2, false) != EPERM {
        fail(135, "a mapping without R_MAP");
    }
    if shm_map_exact(63, va, 2, false) != EBADF {
        fail(136, "a handle that does not exist was mapped");
    }
    // none of the refused calls mapped anything
    if shm_unmap(va) != EINVAL {
        fail(137, "a refused call left a mapping");
    }
    // whether the kernel may write into the mapping on our behalf tells how it was mapped
    let writes = || syscall(SYS_PS, va, 2 * 4096, 0);
    if shm_map_exact(h, va, 2, false) != 0 {
        fail(138, "cannot map read-only");
    }
    if writes() != EFAULT {
        fail(139, "a read-only mapping is writable");
    }
    if shm_unmap(va) != 0 || shm_map_exact(h, va, 2, true) != 0 {
        fail(140, "cannot map writable");
    }
    if writes() < 0 {
        fail(141, "a writable mapping is not writable");
    }
    if shm_unmap(va) != 0 {
        fail(142, "cannot unmap");
    }
    for c in [h, ro as u64, nomap as u64] {
        cap_close(c);
    }
}

/// kill_job reaches a grandchild whose parent, the head of the job, has already exited.
fn kill_orphaned_job() {
    let Ok((r, w)) = pipe() else {
        fail(150, "no pipe")
    };
    if kill_job(getpid() as i64) != ESRCH {
        fail(151, "a process could end a job it did not start");
    }
    let head = spawn_args("sandbox-probe", &["orphaner"], w, R_SEND | R_GRANT);
    if head < 0 {
        fail(152, "cannot start the head of the job");
    }
    cap_close(w);
    if reap() != 0 {
        fail(153, "the head of the job failed");
    }
    // the grandchild holds the only write end left, so end of file means it is gone
    let mut b = [0u8; 1];
    if stream_read(r, &mut b, 100) != ETIMEDOUT {
        fail(154, "the grandchild is not running");
    }
    if kill_job(head) != 1 {
        fail(155, "the orphaned grandchild was not reached");
    }
    if stream_read(r, &mut b, 5000) != 0 {
        fail(156, "the orphaned grandchild did not die");
    }
    let t0 = uptime_ms();
    while kill_job(head) != ESRCH {
        if uptime_ms() > t0 + 3000 {
            fail(157, "a job with no live process still exists");
        }
        sleep_ms(10);
    }
    cap_close(r);
}

/// Head of a job: starts a process that stays, hands it the pipe and exits.
fn orphaner() -> ! {
    if kill_job(getpid() as i64) != ESRCH {
        fail(160, "an unprivileged process could end its own job");
    }
    if spawn_args("sandbox-probe", &["nap"], 0, R_SEND) < 0 {
        fail(161, "cannot start the grandchild");
    }
    exit(0)
}

/// spawn_caps_user: the child runs as the uid and holds the capabilities it was given.
fn spawn_caps_as_user() {
    let Ok((r, w)) = pipe() else {
        fail(170, "no pipe")
    };
    // the pipe it is to use, and the console to say on what went wrong
    let out = console_cap(true);
    if out < 0 {
        fail(177, "a process the kernel started has no console output");
    }
    let caps = [(w, R_SEND), (out as u64, R_SEND)];
    if spawn_caps_user("sandbox-probe", &["caps-user"], &caps, u32::MAX) != EINVAL {
        fail(171, "uid u32::MAX was accepted");
    }
    if spawn_caps_user("login", &[], &caps, USER_UID) != EPERM {
        fail(172, "a system program was started as a user");
    }
    let name = "sandbox-probe";
    for (a5, want) in [
        (1u64 << 9 | (USER_UID as u64) << 32, EINVAL),
        (9 | (USER_UID as u64) << 32, -7),
    ] {
        let got: u64;
        // SAFETY: svc into the kernel, which validates all six arguments; only registers come back.
        unsafe {
            core::arch::asm!("svc #0", in("x8") SYS_SPAWN_CAPS_USER, inlateout("x0") name.as_ptr() as u64 => got,
                 in("x1") name.len() as u64, in("x2") 0u64, in("x3") 0u64, in("x4") 0u64,
                 in("x5") a5, options(nostack));
        }
        if got as i64 != want {
            fail(173, "stray bits or too many capabilities were accepted");
        }
    }
    if spawn_caps_user(name, &["caps-user"], &caps, USER_UID) < 0 {
        fail(174, "cannot start a child as a user with capabilities");
    }
    cap_close(w);
    cap_close(out as u64);
    let mut b = [0u8; 1];
    if stream_read(r, &mut b, 5000) != 1 || b[0] != b'u' {
        fail(175, "the child did not use the capability it was given");
    }
    if reap() != 0 {
        fail(176, "the user child failed");
    }
    cap_close(r);
}

fn caps_user() -> ! {
    if identity() != (Class::Session.as_u64(), USER_UID as u64, 1) {
        fail(180, "child is not (session, uid 1000, depth 1)");
    }
    // not for its own uid, not for root and not for anybody else
    for uid in [USER_UID, 0, 1001] {
        if spawn_caps_user("sandbox-probe", &["inherit"], &[], uid) != EPERM
            || spawn_caps_user_nonet("sandbox-probe", &["inherit"], &[], uid) != EPERM
        {
            fail(181, "an unprivileged process used spawn_caps_user");
        }
    }
    if stream_write(0, b"u", 1000) != 1 {
        fail(182, "cannot write to the given pipe");
    }
    if kill_scope("free-killer") != b'y' {
        fail(
            183,
            "a process does not reach its sibling with SIGCONT, or with more than that",
        );
    }
    exit(0)
}

/// Started by the kernel under a utility's name, so it is confined. It starts a program that is no
/// utility and reports over the pipe in handle 0 whether that child is confined too (a confined
/// process cannot print), and then whether a confined child can kill what it should: its own
/// child, and not its sibling.
fn confined() -> ! {
    let verdict = if !is_confined() {
        b'p' // not confined itself: the test is not testing anything
    } else if spawn_args("sandbox-probe", &["confined-child"], NO_CAP, 0) < 0 {
        b's'
    } else {
        match reap() {
            0 => b'y',
            1 => b'n',
            v => u8::try_from(v).unwrap_or(b'?'),
        }
    };
    stream_write(0, &[verdict], 1000);
    exit(0)
}

/// Starts a sibling that ends by itself and a [killer] that is told the sibling's pid.
fn kill_scope(mode: &str) -> u8 {
    let sibling = spawn_args("sandbox-probe", &["linger"], NO_CAP, 0);
    if sibling < 0 {
        return b's';
    }
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    let mut n = sibling as u64;
    while n != 0 {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    let pid = core::str::from_utf8(&digits[at..]).unwrap_or("0");
    let killer = spawn_args("sandbox-probe", &[mode, pid], NO_CAP, 0);
    if killer < 0 {
        return b's';
    }
    let mut verdict = b'?';
    let mut sibling_status = -1;
    for _ in 0..2 {
        let (p, code) = wait();
        if p == killer {
            verdict = match code {
                0 => b'y',
                1 => b'o',
                2 => b'k',
                4 => b'd',
                _ => b'?',
            };
        } else if p == sibling {
            sibling_status = code;
        }
    }
    match (verdict, sibling_status) {
        (b'y', 0) => b'y',
        (b'y', _) => b'k',
        (v, _) => v,
    }
}

/// It may kill the child it starts (exit 1 if it cannot) and must not be able to kill its sibling
/// (exit 2 if it can). SIGCONT reaches a whole session (exit 4 if the sibling is in another one: then
/// this tests nothing), but not for a confined process.
fn killer(sibling: &str, confined: bool) -> ! {
    let Ok(sibling) = sibling.parse::<i64>() else {
        exit(3)
    };
    if getsid(0) <= 0 || getsid(sibling) != getsid(0) {
        exit(4)
    }
    let continued = if confined { ESRCH } else { 0 };
    if kill(sibling) != ESRCH || kill_signal(sibling, SIGCONT) != continued {
        exit(2)
    }
    let own = spawn_args("sandbox-probe", &["linger"], NO_CAP, 0);
    if own < 0 {
        exit(3)
    }
    if kill(own) != 0 || reap() != 137 {
        exit(1)
    }
    exit(0)
}

fn confined_child() -> ! {
    let mut b = [0u8; 1];
    // the last four are refused to any process that was not given the console, confined or not
    let free = !is_confined()
        || write(1, b"") != EPERM
        || console_cap(false) != EPERM
        || console_cap(true) != EPERM
        || userland::tty::open(80, 24) != Err(EPERM)
        || console_read(&mut b, 0) != EPERM;
    if free {
        exit(1)
    }
    // from here and not from the first process: that one is a system process, and each child of such
    // a process has a job and a session of its own
    match kill_scope("confined-killer") {
        b'y' => exit(0),
        v => exit(v.into()),
    }
}

fn thread_pointer() -> u64 {
    let v: u64;
    // SAFETY: TPIDR_EL0 is readable at EL0 and reading it has no side effects.
    unsafe { core::arch::asm!("mrs {}, tpidr_el0", out(reg) v, options(nomem, nostack)) };
    v
}

fn set_thread_pointer(v: u64) {
    // SAFETY: TPIDR_EL0 is writable at EL0 and nothing in these programs uses it.
    unsafe { core::arch::asm!("msr tpidr_el0, {}", in(reg) v, options(nomem, nostack)) };
}

/// TPIDR_EL0 belongs to one process, and EL0 can neither read the counters nor mask interrupts.
fn el0_state() {
    const MINE: u64 = 0x5ec2_e75e_c2e7_0001;
    set_thread_pointer(MINE);
    if spawn_args("sandbox-probe", &["thread-pointer"], NO_CAP, 0) < 0 {
        fail(190, "cannot start the thread-pointer probe");
    }
    if reap() != 0 {
        fail(191, "a process saw another process's TPIDR_EL0");
    }
    if thread_pointer() != MINE {
        fail(192, "TPIDR_EL0 was not preserved across a context switch");
    }
    set_thread_pointer(0);
    for (mode, what) in [
        ("read-counter", "EL0 read the virtual counter"),
        ("mask-irqs", "EL0 masked interrupts"),
    ] {
        if spawn_args("sandbox-probe", &[mode], NO_CAP, 0) < 0 {
            fail(193, "cannot start a trap probe");
        }
        if reap() != 139 {
            fail(194, what);
        }
    }
}

fn thread_pointer_child() -> ! {
    let seen = thread_pointer();
    set_thread_pointer(0xbad);
    sleep_ms(30);
    exit(u64::from(seen != 0 || thread_pointer() != 0xbad))
}

fn read_counter() -> ! {
    // SAFETY: expected to trap (the kernel ends the process); it only writes a register if not.
    unsafe { core::arch::asm!("mrs {}, cntvct_el0", out(reg) _, options(nomem, nostack)) };
    exit(0)
}

fn mask_irqs() -> ! {
    // SAFETY: expected to trap (the kernel ends the process); if not, the mask is cleared again.
    unsafe {
        core::arch::asm!(
            "msr daifset, #2",
            "msr daifclr, #2",
            options(nomem, nostack)
        )
    };
    exit(0)
}

/// One console write of several chunks: it comes back whole, and the kernel's test script checks
/// that every line of it arrived intact.
fn long_write() {
    const LINE: &[u8] = b"sandbox-probe: long write line\n";
    let mut text = [0u8; 64 * LINE.len()];
    for l in text.chunks_exact_mut(LINE.len()) {
        l.copy_from_slice(LINE);
    }
    if write(1, &text) != text.len() as i64 {
        fail(200, "a long console write did not complete");
    }
}

/// Receives one message, stays alive for a while without receiving again, then exits.
fn serve_once() -> ! {
    let mut buf = [0u8; 256];
    if recv(0, &mut buf).0 < 0 {
        fail(110, "the server could not receive");
    }
    sleep_ms(300);
    exit(0)
}

/// Looks once for a message on the endpoint in handle 0 and exits.
fn poll_once() -> ! {
    let mut buf = [0u8; 256];
    if recv_timeout(0, &mut buf, 0).0 != ETIMEDOUT {
        fail(100, "the poller received something");
    }
    exit(0)
}

/// A process that only looked for a message and went away was never the endpoint's server: senders
/// keep waiting for the real one.
fn poller_is_not_a_server() {
    let ep = ep_create();
    if ep < 0 {
        fail(101, "no endpoint");
    }
    let ep = ep as u64;
    if spawn_args("sandbox-probe", &["poll-once"], ep, R_RECV) < 0 {
        fail(102, "cannot start the poller");
    }
    if reap() != 0 {
        fail(103, "the poller failed");
    }
    if send_timeout(ep, b"early", NO_CAP, 50) != ETIMEDOUT {
        fail(104, "a poller that exited made the endpoint look dead");
    }
    if spawn_args("sandbox-probe", &["serve-once"], ep, R_RECV) < 0 {
        fail(105, "cannot start the server");
    }
    if send(ep, b"one", NO_CAP) != 0 {
        fail(106, "the real server was not reached");
    }
    if reap() != 0 {
        fail(107, "the server failed");
    }
    if send(ep, b"two", NO_CAP) != EPIPE {
        fail(108, "a sender was not told that the real server died");
    }
    cap_close(ep);
}

/// Is handed an endpoint over the one in handle 0, looks there once for a message, says that it has
/// looked by receiving again, and exits a while later without ever receiving on it again.
fn poll_and_die() -> ! {
    let mut buf = [0u8; 256];
    let (n, ep) = recv(0, &mut buf);
    if n < 0 || ep < 0 || recv_timeout(ep as u64, &mut buf, 0).0 != ETIMEDOUT {
        fail(122, "the poller could not look for a message");
    }
    if recv(0, &mut buf).0 < 0 {
        fail(123, "the poller was not asked whether it has looked");
    }
    sleep_ms(600);
    exit(0)
}

/// A server that only ever looked (its receive timed out) and dies with a client queued behind it
/// will not take that message: the client is told, instead of waiting for ever.
fn poller_that_dies_with_a_client_waiting() {
    let (ep, sync) = (ep_create(), ep_create());
    if ep < 0 || sync < 0 {
        fail(124, "no endpoint");
    }
    let (ep, sync) = (ep as u64, sync as u64);
    if spawn_args("sandbox-probe", &["poll-and-die"], sync, R_RECV) < 0 {
        fail(125, "cannot start the poller");
    }
    let theirs = cap_derive(ep, R_RECV | R_GRANT);
    if theirs < 0 || send(sync, b"here", theirs as u64) != 0 || send(sync, b"looked?", NO_CAP) != 0
    {
        fail(126, "the poller did not look");
    }
    cap_close(theirs as u64);
    if send_timeout(ep, b"anybody?", NO_CAP, 5000) != EPIPE {
        fail(
            127,
            "a sender was not told that the poller it waited for died",
        );
    }
    if reap() != 0 {
        fail(128, "the poller failed");
    }
    cap_close(ep);
    cap_close(sync);
}

/// Serves requests that come with a capability to answer on: "echo" is answered and the capability
/// closed; "die" is taken, sat on for a while and never answered.
fn reply_server() -> ! {
    let mut buf = [0u8; 256];
    loop {
        let (n, reply) = recv(0, &mut buf);
        if n < 0 || reply < 0 {
            fail(210, "the reply server got no request");
        }
        if &buf[..n as usize] == b"die" {
            sleep_ms(400);
            exit(0)
        }
        if send(reply as u64, b"ok", NO_CAP) != 0 {
            fail(211, "the reply was not taken");
        }
        cap_close(reply as u64);
    }
}

/// A client waiting for the answer of a server that died gets EPIPE: it waits with recv_reply, which
/// ends when nobody else holds a capability to send the answer with.
fn dead_reply_server() {
    let (ep, reply) = (ep_create(), ep_create());
    if ep < 0 || reply < 0 {
        fail(212, "no endpoint");
    }
    let (ep, reply) = (ep as u64, reply as u64);
    let mut buf = [0u8; 256];
    // nobody was ever given a way to answer: there is nothing to wait for
    if recv_reply(reply, &mut buf, FOREVER).0 != EPIPE {
        fail(213, "waited for an answer nobody can send");
    }
    // a plain receive is what a server does and keeps waiting for capabilities yet to be handed out
    if recv_timeout(reply, &mut buf, 30).0 != ETIMEDOUT {
        fail(214, "a plain receive was ended");
    }
    let send_only = cap_derive(reply, R_SEND);
    if send_only < 0 || recv_reply(send_only as u64, &mut buf, 30).0 != EPERM {
        fail(215, "waited for an answer without the receive right");
    }
    cap_close(send_only as u64);
    if spawn_args("sandbox-probe", &["reply-server"], ep, R_RECV) < 0 {
        fail(216, "cannot start the reply server");
    }
    let ask = |what: &[u8]| {
        let tx = cap_derive(reply, R_SEND | R_GRANT);
        if tx < 0 || send(ep, what, tx as u64) != 0 {
            fail(217, "the reply server did not take the request");
        }
        cap_close(tx as u64);
    };
    // answered, several times over: the server closes its capability right after each answer
    for _ in 0..20 {
        ask(b"echo");
        if recv_reply(reply, &mut buf, FOREVER).0 != 2 || &buf[..2] != b"ok" {
            fail(218, "the answer of a live server was lost");
        }
    }
    // not answered: a deadline still works while the server lives, and without one the wait ends
    // when the server is gone
    ask(b"die");
    if recv_reply(reply, &mut buf, 50).0 != ETIMEDOUT {
        fail(219, "a live server that has not answered yet looks dead");
    }
    if recv_reply(reply, &mut buf, FOREVER).0 != EPIPE {
        fail(
            220,
            "a client was not told that the server died before answering",
        );
    }
    if reap() != 0 {
        fail(221, "the reply server failed");
    }
    cap_close(ep);
    cap_close(reply);
}

/// A client of a server that died gets EPIPE; a server that has not started yet does not look dead.
fn dead_server() {
    let ep = ep_create();
    if ep < 0 {
        fail(111, "no endpoint");
    }
    let ep = ep as u64;
    if send_timeout(ep, b"early", NO_CAP, 50) != ETIMEDOUT {
        fail(112, "an endpoint nobody has received on yet looks dead");
    }
    if spawn_args("sandbox-probe", &["serve-once"], ep, R_RECV) < 0 {
        fail(113, "cannot start the server");
    }
    if send(ep, b"one", NO_CAP) != 0 {
        fail(114, "the server did not take the first message");
    }
    // the server is alive but not receiving: this waits until it exits, with no timeout
    if send(ep, b"two", NO_CAP) != EPIPE {
        fail(115, "a sender was not told that the server died");
    }
    if reap() != 0 {
        fail(116, "the server failed");
    }
    if send(ep, b"three", NO_CAP) != EPIPE {
        fail(117, "a new sender was not told that the server is dead");
    }
    // a restarted server brings the endpoint back
    if spawn_args("sandbox-probe", &["serve-once"], ep, R_RECV) < 0 {
        fail(118, "cannot restart the server");
    }
    let t0 = uptime_ms();
    loop {
        match send_timeout(ep, b"four", NO_CAP, 1000) {
            0 => break,
            EPIPE if uptime_ms() < t0 + 5000 => sleep_ms(10),
            _ => fail(119, "the restarted server was not reached"),
        }
    }
    if reap() != 0 {
        fail(120, "the restarted server failed");
    }
    cap_close(ep);
}

/// The system process: starts the unprivileged probe, then shows system spawns still work.
fn system() -> ! {
    if identity() != (Class::System.as_u64(), 0, 0) {
        fail(3, "kernel-started process is not (system, uid 0, depth 0)");
    }
    if spawn_args("sandbox-probe", &["unpriv"], NO_CAP, 0) < 0 {
        fail(4, "cannot start the unprivileged probe");
    }
    if reap() != 0 {
        fail(5, "the unprivileged probe failed");
    }
    system_choose_uid();
    // after the bomb, a system process can still start programs and a job slot is free again
    if spawn("hello", NO_CAP, 0) < 0 {
        fail(6, "system process cannot start a program after the bomb");
    }
    if reap() != 0 {
        fail(7, "hello failed");
    }
    uprintln!("sandbox-probe: spawn policy OK");
    exit(0)
}

/// The attacker: a session process one spawn below the system probe.
/// Like [poll_and_die], but it is the server: it comes back for the message after a while.
fn poll_then_serve() -> ! {
    let mut buf = [0u8; 256];
    let (n, ep) = recv(0, &mut buf);
    if n < 0 || ep < 0 || recv_timeout(ep as u64, &mut buf, 0).0 != ETIMEDOUT {
        fail(143, "the server could not look for a message");
    }
    if recv(0, &mut buf).0 < 0 {
        fail(144, "the server was not asked whether it has looked");
    }
    // long enough for the other poller to have exited
    sleep_ms(2000);
    if recv_timeout(ep as u64, &mut buf, 5000).0 < 0 {
        fail(145, "the server did not get the message that waited for it");
    }
    exit(0)
}

/// Another process's poll is over and done with once the real server has looked at the endpoint:
/// its exit does not fail the clients that wait for that server.
fn poller_that_dies_after_the_server_looked() {
    let ep = ep_create();
    if ep < 0 {
        fail(146, "no endpoint");
    }
    let ep = ep as u64;
    let mut syncs = [0u64; 2];
    // one after the other: each has looked before the next one is started
    for (sync, mode) in syncs.iter_mut().zip(["poll-and-die", "poll-then-serve"]) {
        let s = ep_create();
        if s < 0 {
            fail(146, "no endpoint");
        }
        *sync = s as u64;
        if spawn_args("sandbox-probe", &[mode], *sync, R_RECV) < 0 {
            fail(147, "cannot start a poller");
        }
        let theirs = cap_derive(ep, R_RECV | R_GRANT);
        if theirs < 0
            || send(*sync, b"here", theirs as u64) != 0
            || send(*sync, b"looked?", NO_CAP) != 0
        {
            fail(147, "a poller did not look");
        }
        cap_close(theirs as u64);
    }
    if send_timeout(ep, b"for the server", NO_CAP, 8000) != 0 {
        fail(
            148,
            "an unrelated poller's exit failed a send to the server",
        );
    }
    if reap() != 0 || reap() != 0 {
        fail(149, "a poller or the server failed");
    }
    for c in syncs {
        cap_close(c);
    }
    cap_close(ep);
}

/// Like [poll_and_die], but it exits only some time after it has been told to.
fn poll_until_told() -> ! {
    let mut buf = [0u8; 256];
    let (n, ep) = recv(0, &mut buf);
    if n < 0 || ep < 0 || recv_timeout(ep as u64, &mut buf, 0).0 != ETIMEDOUT {
        fail(230, "the poller could not look for a message");
    }
    if recv(0, &mut buf).0 < 0 || recv(0, &mut buf).0 < 0 {
        fail(
            231,
            "the poller was not asked whether it has looked, or never told to go",
        );
    }
    sleep_ms(600);
    exit(0)
}

/// Two processes look at an endpoint and the later one dies before any client has come. A client
/// that queues then waits for the earlier one, which is still alive, and is told when that one is
/// gone too.
fn poller_that_outlives_the_last_one() {
    let ep = ep_create();
    if ep < 0 {
        fail(232, "no endpoint");
    }
    let ep = ep as u64;
    let mut syncs = [0u64; 2];
    for sync in syncs.iter_mut() {
        let s = ep_create();
        if s < 0 {
            fail(232, "no endpoint");
        }
        *sync = s as u64;
        if spawn_args("sandbox-probe", &["poll-until-told"], *sync, R_RECV) < 0 {
            fail(233, "cannot start a poller");
        }
        let theirs = cap_derive(ep, R_RECV | R_GRANT);
        if theirs < 0
            || send(*sync, b"here", theirs as u64) != 0
            || send(*sync, b"looked?", NO_CAP) != 0
        {
            fail(234, "a poller did not look");
        }
        cap_close(theirs as u64);
    }
    let [first, last] = syncs;
    if send(last, b"go", NO_CAP) != 0 || reap() != 0 {
        fail(235, "the last poller did not go");
    }
    if send(first, b"go", NO_CAP) != 0 {
        fail(236, "the first poller did not take its order");
    }
    // the first poller exits while this waits
    if send_timeout(ep, b"anybody?", NO_CAP, 8000) != EPIPE {
        fail(
            237,
            "a sender was not told that everybody it could wait for died",
        );
    }
    if reap() != 0 {
        fail(238, "the first poller failed");
    }
    for c in [ep, first, last] {
        cap_close(c);
    }
}

/// How long [relay] keeps a request back: longer than a client waits for the answer, and shorter than
/// that and what it waits to be heard again.
const LATE_MS: u64 = 3000;

/// Stands between a client and the file service, whose capability the first message brings, and
/// passes the requests on. A message without a badge delays the next one: until its answer comes too
/// late, or, if the message brings an endpoint, until two messages were taken there, the first of
/// which says that the request has left its client.
fn relay() -> ! {
    let mut buf = [0u8; 256];
    let (n, service) = recv(0, &mut buf);
    if n < 0 || service < 0 {
        fail(251, "the relay was not given the file service");
    }
    let mut late = None;
    loop {
        let (n, cap, badge) = recv_full(0, &mut buf, FOREVER);
        if n < 0 {
            exit(0)
        }
        if badge == 0 {
            late = Some(cap);
            continue;
        }
        match late.take() {
            None => {}
            Some(-1) => sleep_ms(LATE_MS),
            Some(bell) => {
                let bell = bell as u64;
                if send(bell, b"sent", NO_CAP) != 0 || send(bell, b"go on", NO_CAP) != 0 {
                    fail(252, "nobody hears the relay");
                }
                cap_close(bell);
            }
        }
        let xfer = if cap < 0 { NO_CAP } else { cap as u64 };
        if send(service as u64, &buf[..n as usize], xfer) != 0 {
            fail(252, "the relay cannot pass a request on");
        }
        if cap >= 0 {
            cap_close(xfer);
        }
    }
}

/// A request ends in time also when a signal the client handles comes again and again before the service
/// has taken it.
fn signals_do_not_lengthen_a_request() {
    use fsproto::wire::CALL_TIMEOUT_MS;
    use userland::fs::{Fs, FsError};
    // nobody ever receives here
    let ep = ep_create();
    if ep < 0 || sigaction(SIGUSR1, on_signal as *const () as usize, 0) < 0 {
        fail(394, "no endpoint or no signal handler");
    }
    let client = fork();
    if client == 0 {
        let late = Err(FsError(ETIMEDOUT as i32));
        exit(u64::from(Fs::connect(ep as u64).map(|_| ()) != late))
    }
    if client < 0 || sigaction(SIGUSR1, SIG_DFL, 0) < 0 {
        fail(394, "cannot start a client");
    }
    // a request has twice [CALL_TIMEOUT_MS] at most; the rest is for a machine that is slow
    let end = uptime_ms() + 6 * CALL_TIMEOUT_MS;
    loop {
        match wait_for(client, 0, 50) {
            Ok((_, ChildEvent::Ended(0))) => break,
            Err(ETIMEDOUT) if uptime_ms() < end => {
                kill_signal(client, SIGUSR1);
            }
            Err(ETIMEDOUT) => fail(394, "signals keep a request going"),
            _ => fail(394, "a request that got signals did not time out"),
        }
    }
    cap_close(ep as u64);
}

/// What a client sees of a file service that answers too late: the one request fails and the next
/// ones work, with the files that are open, unless the service gave the session up in between. Then
/// a file of the old session is not taken for one of the new.
fn file_service_that_answers_late(session: u64) {
    use fsproto::wire::{O_CREATE, O_READ, O_WRITE};
    use userland::fs::{Fs, FsError};
    const TIMED_OUT: i32 = ETIMEDOUT as i32;
    const STALE: i32 = EBADF as i32;
    let ep = ep_create();
    if ep < 0 {
        fail(253, "no endpoint");
    }
    let ep = ep as u64;
    let relay = spawn_args("sandbox-probe", &["relay"], ep, R_RECV);
    if relay < 0 || send(ep, b"the service", session) != 0 {
        fail(253, "cannot start the relay");
    }
    let cap = cap_derive_badged(ep, R_SEND | R_GRANT, 1);
    if cap < 0 {
        fail(253, "cannot derive a capability for the relay");
    }
    let Ok(fs) = Fs::connect(cap as u64) else {
        fail(254, "cannot open a session through the relay")
    };
    let delay_next = || {
        if send(ep, b"late", NO_CAP) != 0 {
            fail(255, "the relay did not take its order");
        }
    };
    let text = b"written, though nobody waited for the answer";
    let is_text = |f: &userland::fs::File| {
        let mut buf = [0u8; 64];
        matches!(f.read(0, &mut buf), Ok(n) if &buf[..n] == text)
    };

    let Ok(f) = fs.open("/late", O_READ | O_WRITE | O_CREATE) else {
        fail(256, "cannot make a file through the relay")
    };
    delay_next();
    if f.write(0, text) != Err(FsError(TIMED_OUT)) {
        fail(257, "the late answer was not late");
    }
    // the Close of a file is what comes next when a write fails
    if !is_text(&f) || f.close().is_err() {
        fail(258, "a late answer cost the client its open file");
    }

    // a signal does not end the wait for an answer: its handler runs when the time is up
    let Ok(f) = fs.open("/late", O_READ) else {
        fail(258, "a late answer cost the client its session")
    };
    let bell = ep_create();
    if bell < 0 || send(ep, b"late", bell as u64) != 0 {
        fail(255, "the relay did not take its order");
    }
    if interrupted(bell as u64, || fs.stat("/late").err()) != Some(FsError(TIMED_OUT)) {
        fail(263, "a signal ended the wait for an answer");
    }
    if SIGNALS.load(SeqCst) == 0 {
        fail(263, "the signal is lost");
    }
    if !is_text(&f) || f.close().is_err() {
        fail(264, "a signal cost the client its open file");
    }
    cap_close(bell as u64);

    let Ok(old) = fs.open("/late", O_READ) else {
        fail(259, "a late answer cost the client its session")
    };
    delay_next();
    if fs.stat("/late").err() != Some(FsError(TIMED_OUT)) {
        fail(257, "the late answer was not late");
    }
    sleep_ms(LATE_MS + 1000); // the service waits as long as a client does for its answer to be taken
    let Ok(new) = fs.open("/late", O_READ) else {
        fail(
            260,
            "the service gave the session up and there is no new one",
        )
    };
    if old.read(0, &mut [0u8; 8]) != Err(FsError(STALE)) || old.close() != Err(FsError(STALE)) {
        fail(
            261,
            "a file of the session before is taken for one of this session",
        );
    }
    if !is_text(&new) {
        fail(262, "the new session does not read");
    }
    drop(new);
    fs.close();
    kill(relay);
    reap();
    cap_close(cap as u64);
    cap_close(ep);
}

extern "C" fn on_signal(_: u64, _: u64) {
    SIGNALS.fetch_add(1, SeqCst);
}

static SIGNALS: AtomicU32 = AtomicU32::new(0);

static ANSWERED: AtomicU32 = AtomicU32::new(0);
static WAITER: AtomicU64 = AtomicU64::new(0);

/// Waits for word on the endpoint, then signals the thread [WAITER] until [ANSWERED]: a signal that
/// comes before that thread is inside its call ends nothing.
extern "C" fn signal_the_waiter(bell: usize) -> ! {
    let mut buf = [0u8; 256];
    recv(bell as u64, &mut buf);
    while ANSWERED.load(SeqCst) == 0 {
        thread_kill(WAITER.load(SeqCst), SIGUSR1);
        sleep_ms(20);
    }
    recv(bell as u64, &mut buf);
    thread_exit()
}

/// Runs `request`, which the relay was told to announce at `bell`, and sends signals while it waits for
/// the answer.
fn interrupted<T>(bell: u64, request: impl FnOnce() -> T) -> T {
    const STACK: u64 = 16 * 1024;
    WAITER.store(gettid(), SeqCst);
    ANSWERED.store(0, SeqCst);
    let stack = mmap_anon(STACK, PROT_READ | PROT_WRITE);
    if stack <= 0 || sigaction(SIGUSR1, on_signal as *const () as usize, 0) < 0 {
        fail(265, "no stack or no signal handler");
    }
    let tid = AtomicU32::new(u32::MAX);
    let top = stack as u64 + STACK;
    let id = thread_create(signal_the_waiter, top, bell as usize, tid.as_ptr());
    if id <= 0 {
        fail(265, "cannot start a thread");
    }
    // the thread may already be over, and the word cleared
    let _ = tid.compare_exchange(u32::MAX, id as u32, SeqCst, SeqCst);
    let r = request();
    ANSWERED.store(1, SeqCst);
    thread_join(&tid, id as u32);
    if munmap(stack as u64, STACK) != 0 || sigaction(SIGUSR1, SIG_DFL, 0) < 0 {
        fail(265, "cannot give the stack or the handler back");
    }
    r
}

/// The file service drops a session that sends a request while an answer is owed to it. After a
/// reattach the session serves requests again, data included (the login service reads /etc/shadow
/// back so).
fn file_session_after_an_abandoned_answer(slow: bool) {
    use fsproto::wire::{MAX_MSG, O_CREATE, O_READ, O_WRITE, Request};
    use userland::fs::{Control, Fs};
    const BADGE: u64 = 7;
    let ep = ep_create();
    if ep < 0 {
        fail(240, "no endpoint");
    }
    let ep = ep as u64;
    let service = spawn_args("vfsd", &[], ep, R_RECV | R_SEND | R_GRANT);
    let root = cap_derive(ep, R_SEND | R_GRANT);
    if service < 0 || root < 0 {
        fail(241, "cannot start a file service");
    }
    let t0 = uptime_ms();
    let control = loop {
        match Control::connect(root as u64) {
            Ok(c) => break c,
            Err(_) if uptime_ms() < t0 + 30_000 => {}
            Err(_) => fail(242, "the file service does not answer"),
        }
    };
    if control.bind(BADGE, 0, 0, &[]).is_err() {
        fail(243, "cannot bind a session");
    }
    let cap = cap_derive_badged(ep, R_SEND | R_GRANT, BADGE);
    if cap < 0 {
        fail(243, "cannot derive the session capability");
    }
    let cap = cap as u64;
    let Ok(fs) = Fs::connect(cap) else {
        fail(244, "cannot open the session")
    };
    let text = b"stored before the answer was given up on";
    let stored = fs
        .open("/f", O_WRITE | O_CREATE)
        .and_then(|f| f.write(0, text).and_then(|_| f.close()));
    if stored.is_err() {
        fail(245, "cannot write a file");
    }
    let read_back = |fs: &Fs, code: u64, what: &str| {
        let mut buf = [0u8; 64];
        match fs.open("/f", O_READ).and_then(|f| f.read(0, &mut buf)) {
            Ok(n) if &buf[..n] == text => {}
            _ => fail(code, what),
        }
    };
    // with the session intact a reattach changes nothing
    if fs.reattach().is_err() {
        fail(246, "cannot reattach to a live session");
    }
    read_back(&fs, 247, "a reattached session does not read");
    // a request whose answer is never waited for
    let send_only = |r: Request| {
        let mut m = [0u8; MAX_MSG];
        let Ok(n) = r.encode(&mut m) else {
            fail(248, "cannot encode a request")
        };
        if send_timeout(cap, &m[..n], NO_CAP, 5000) != 0 {
            fail(248, "the file service did not take a request");
        }
    };
    // what only that answer tells of is undone: more files than a session can have open, and more
    // sessions than the service has
    let Ok(kept) = fs.open("/f", O_READ) else {
        fail(266, "cannot open a file")
    };
    let open = Request::Open {
        flags: O_READ,
        path: "/f",
    };
    for (r, code) in [(open, 267), (Request::Delegate, 268)] {
        for _ in 0..17 {
            send_only(r);
            if fs.reattach().is_err() {
                fail(code, "cannot reattach after an abandoned answer");
            }
        }
    }
    read_back(&fs, 267, "files nobody knows of are still open");
    match fs.delegate() {
        Ok((session, badge)) => {
            cap_close(session);
            if fs.revoke(badge).is_err() {
                fail(268, "cannot revoke a session");
            }
        }
        Err(_) => fail(268, "sessions nobody knows of are still there"),
    }
    if !matches!(kept.read(0, &mut [0u8; 64]), Ok(n) if n == text.len()) || kept.close().is_err() {
        fail(269, "the session was replaced");
    }
    // the same with a Close behind it: that ends the session
    send_only(Request::Stat { path: "/f" });
    send_only(Request::Close { handle: 15 });
    if fs.reattach().is_err() {
        fail(249, "cannot reattach after the session was dropped");
    }
    read_back(
        &fs,
        250,
        "a session that was dropped does not read after a reattach",
    );
    if slow {
        stopped_clients(&fs, &control, ep);
        for sig in [SIGSTOP, SIGTSTP] {
            let sent = kill_signal(service, sig) == 0;
            if !sent || wait_for(service, WUNTRACED, 100) != Err(ETIMEDOUT) {
                fail(419, "a system process was stopped");
            }
        }
        if fs.stat("/f").is_err() {
            fail(419, "a stop signal keeps the file service from answering");
        }
    }
    fs.close();
    if control.bind(BADGE + 1, 0, 0, &[]).is_err() {
        fail(243, "cannot bind a session");
    }
    let through = cap_derive_badged(ep, R_SEND | R_GRANT, BADGE + 1);
    if through < 0 {
        fail(243, "cannot derive the session capability");
    }
    if slow {
        file_service_that_answers_late(through as u64);
        signals_do_not_lengthen_a_request();
        print("sandbox-probe: late answers of the file service OK\n");
    }
    drop(control);
    kill(service);
    reap();
    for c in [cap, through as u64, root as u64, ep] {
        cap_close(c);
    }
}

/// Starts clients of the file service behind `ep` and stops them.
fn stopped_clients(fs: &userland::fs::Fs, control: &userland::fs::Control, ep: u64) {
    use fsproto::wire::{O_CREATE, O_WRITE};
    const BADGE: u64 = 20;
    let mut part = [0u8; 4000];
    let big = fs.open(BIG, O_WRITE | O_CREATE);
    for at in (0..BIG_LEN).step_by(part.len()) {
        for (i, b) in part.iter_mut().enumerate() {
            *b = big_byte(at + i);
        }
        if !matches!(&big, Ok(f) if f.write(at as u64, &part) == Ok(part.len())) {
            fail(400, "cannot write the long file");
        }
    }
    drop(big);
    let client = |badge: u64, mode: &str| {
        if control.bind(badge, 0, 0, &[]).is_err() {
            fail(400, "cannot bind a session");
        }
        let cap = cap_derive_badged(ep, R_SEND | R_GRANT, badge);
        let pid = spawn_args("sandbox-probe", &[mode], cap as u64, R_SEND | R_GRANT);
        if cap < 0 || pid < 0 {
            fail(400, "cannot start a client");
        }
        cap_close(cap as u64);
        pid
    };
    client_that_is_stopped_often(fs, client(BADGE, "file-reader"));
    client_that_stops_without_its_answer(fs, client(BADGE + 1, "mute-client"));
}

const BIG: &str = "/big";
const BIG_LEN: usize = 300_000;
const ENOUGH: &str = "/enough";

/// The byte at `at` in [BIG].
fn big_byte(at: usize) -> u8 {
    (at / 251 + at) as u8
}

/// Reads [BIG] over and over until there is a file [ENOUGH], and checks every byte.
fn file_reader() -> ! {
    use fsproto::wire::{ENOENT, O_READ};
    use userland::fs::{Fs, FsError};
    let Ok(fs) = Fs::connect(0) else {
        fail(401, "the reader cannot open a session")
    };
    let Ok(f) = fs.open(BIG, O_READ) else {
        fail(402, "the reader cannot open the file")
    };
    let mut buf = [0u8; 5000];
    loop {
        let mut at = 0;
        loop {
            match f.read(at as u64, &mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if (0..n).any(|i| buf[i] != big_byte(at + i)) {
                        fail(403, "the reader got a wrong byte");
                    }
                    at += n;
                }
                Err(_) => fail(404, "a stop cost the reader a request"),
            }
        }
        if at != BIG_LEN {
            fail(405, "the reader missed something");
        }
        match fs.stat(ENOUGH) {
            Ok(_) => exit(0),
            Err(FsError(ENOENT)) => {}
            Err(_) => fail(406, "a stop cost the reader its session"),
        }
    }
}

fn stop_client(pid: i64) {
    if kill_signal(pid, SIGSTOP) != 0
        || wait_for(pid, WUNTRACED, 20_000) != Ok((pid, ChildEvent::Stopped(SIGSTOP)))
    {
        fail(407, "cannot stop a client");
    }
}

/// A client of the file service that is stopped at any moment, and for longer than the service waits
/// for an answer to be taken, loses neither a byte nor its session.
fn client_that_is_stopped_often(fs: &userland::fs::Fs, pid: i64) {
    use fsproto::wire::{O_CREATE, O_WRITE};
    let t0 = uptime_ms();
    for round in 0..60 {
        stop_client(pid);
        if round == 30 {
            sleep_ms(2500);
        }
        if kill_signal(pid, SIGCONT) != 0 {
            fail(408, "cannot continue the reader");
        }
        // on one CPU the reader runs only now; a sleep ends at a tick, wherever the reader is then
        sleep_ms(1);
    }
    if fs.open(ENOUGH, O_WRITE | O_CREATE).is_err() {
        fail(409, "cannot tell the reader to end");
    }
    if reap() != 0 {
        fail(410, "the reader failed");
    }
    let ms = uptime_ms() - t0;
    uprintln!("sandbox-probe: a client of the file service was stopped 60 times in {ms} ms");
}

/// Sends a request on its own, not with [call], and stops before it takes the answer. When it goes on,
/// its session is over.
fn mute_client() -> ! {
    use fsproto::wire::{MAX_MSG, Request};
    let reply = ep_create();
    if reply < 0 {
        fail(411, "no endpoint");
    }
    let reply = reply as u64;
    let tx = cap_derive(reply, R_SEND | R_GRANT);
    let mut buf = [0u8; 256];
    let ask = |r: Request, xfer: u64| {
        let mut m = [0u8; MAX_MSG];
        let sent = r.encode(&mut m).map(|n| send(0, &m[..n], xfer));
        if sent != Ok(0) {
            fail(412, "the file service did not take a request");
        }
    };
    ask(Request::AttachReply, tx as u64);
    if recv_reply(reply, &mut buf, 20_000).0 < 0 {
        fail(413, "no session");
    }
    cap_close(tx as u64);
    ask(Request::Stat { path: "/f" }, NO_CAP);
    kill_signal(getpid() as i64, SIGSTOP);
    ask(Request::Stat { path: "/f" }, NO_CAP);
    if recv_reply(reply, &mut buf, 500).0 >= 0 {
        fail(414, "a session outlived an answer nobody took");
    }
    exit(0)
}

/// The file service does not wait for a client that does not take its answer: others are served.
fn client_that_stops_without_its_answer(fs: &userland::fs::Fs, pid: i64) {
    if wait_for(pid, WUNTRACED, 20_000) != Ok((pid, ChildEvent::Stopped(SIGSTOP))) {
        fail(415, "the mute client did not stop");
    }
    // less than the service would wait for one answer
    let t0 = uptime_ms();
    for _ in 0..5 {
        if fs.stat("/f").is_err() {
            fail(416, "a stopped client keeps others from being served");
        }
    }
    if uptime_ms() - t0 >= 1500 {
        fail(417, "a stopped client holds up others");
    }
    sleep_ms(3000);
    if kill_signal(pid, SIGCONT) != 0 || reap() != 0 {
        fail(418, "the mute client failed");
    }
    let ms = uptime_ms() - t0;
    uprintln!("sandbox-probe: a client that took no answer was over after {ms} ms");
}

fn unpriv() -> ! {
    if identity() != (Class::Session.as_u64(), 0, 1) {
        fail(
            10,
            "child of a system process is not (session, inherited uid 0, depth 1)",
        );
    }
    // 1. no system program, with or without arguments or a capability argument
    for name in SYSTEM_PROGRAMS {
        if spawn(name, NO_CAP, 0) != EPERM {
            fail(11, name);
        }
        if spawn_args(name, &["-x", "y"], NO_CAP, 0) != EPERM {
            fail(12, name);
        }
    }
    // names are matched exactly: near misses are just programs that do not exist
    for name in ["authd2", "Authd", "login ", "/init"] {
        if spawn(name, NO_CAP, 0) != ENOENT {
            fail(13, name);
        }
    }
    // 2. a spawn bomb ends in EAGAIN at exactly the job limit (this process counts as one)
    let mut kids = [0i64; MAX_JOB_PROCS + 8];
    let mut n = 0;
    loop {
        if n == kids.len() {
            fail(20, "the bomb was never stopped");
        }
        let pid = spawn_args("sandbox-probe", &["nap"], NO_CAP, 0);
        if pid == EAGAIN {
            break;
        }
        if pid < 0 {
            fail(21, "bomb spawn failed with another error");
        }
        kids[n] = pid;
        n += 1;
    }
    if n != MAX_JOB_PROCS - 1 {
        fail(22, "the bomb stopped at the wrong count");
    }
    refused_before_it_is_built();
    for &pid in &kids[..n] {
        if kill(pid) != 0 {
            fail(23, "cannot kill a bomb child");
        }
    }
    for _ in 0..n {
        if reap() != 137 {
            fail(24, "a bomb child did not end as killed");
        }
    }
    // the slots are free again once the children are gone
    let pid = spawn_args("sandbox-probe", &["nap"], NO_CAP, 0);
    if pid < 0 || kill(pid) != 0 || reap() != 137 {
        fail(25, "no spawn slot after the bomb was cleaned up");
    }
    // 3. a chain of spawns stops at the depth limit: this process is depth 1, so the deepest process
    // that is allowed is MAX_SPAWN_DEPTH and it reports its own depth
    if spawn_args("sandbox-probe", &["dive", "1"], NO_CAP, 0) < 0 {
        fail(30, "cannot start the dive chain");
    }
    let r = reap();
    if r != 100 + MAX_SPAWN_DEPTH as i64 {
        fail(31, "the spawn chain was not stopped at the depth limit");
    }
    uprintln!("sandbox-probe: unprivileged process confined");
    exit(0)
}

/// In a full job, a program from memory that asks for more pages than the job has left is refused
/// for the job being full: the policy answers first, before anything is allocated for the image.
fn refused_before_it_is_built() {
    const PAGES: u64 = 2000;
    let mut image = [0u8; 120];
    let mut put = |at: usize, v: &[u8]| image[at..at + v.len()].copy_from_slice(v);
    let base = 0x1_0000_0000u64;
    put(0, &[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    put(16, &2u16.to_le_bytes()); // ET_EXEC
    put(18, &183u16.to_le_bytes()); // EM_AARCH64
    put(24, &base.to_le_bytes()); // entry
    put(32, &64u64.to_le_bytes()); // program headers at 64
    put(54, &56u16.to_le_bytes());
    put(56, &1u16.to_le_bytes());
    put(64, &1u32.to_le_bytes()); // PT_LOAD
    put(68, &5u32.to_le_bytes()); // read and execute
    put(80, &base.to_le_bytes());
    put(96, &120u64.to_le_bytes()); // file size
    put(104, &(PAGES * 4096).to_le_bytes()); // memory size
    // mapped, with the handles closed again: the capability table is far too small for them
    let mut n = 0u64;
    loop {
        let (used, limit) = job_pages();
        if limit - used < PAGES {
            break;
        }
        let h = shm_create(16);
        if h < 0 || shm_map(h as u64, SHM_BASE + n * 0x1_0000) != 0 || cap_close(h as u64) != 0 {
            fail(26, "cannot fill the job's memory quota");
        }
        n += 1;
    }
    let pid = spawn_image(&image, &["/t/big"], NO_CAP, 0);
    if pid != EAGAIN {
        uprintln!("sandbox-probe: the spawn returned {pid}");
        fail(27, "an image was charged for before the policy refused it");
    }
    for i in 0..n {
        if shm_unmap(SHM_BASE + i * 0x1_0000) != 0 {
            fail(28, "cannot unmap");
        }
    }
}

/// Starts the next link of the chain until the kernel refuses; the last link exits with 100 + its depth.
fn dive(k: u8) -> ! {
    let (_, _, depth) = identity();
    if depth != k as u64 + 1 {
        fail(40, "chain link has the wrong depth");
    }
    let next = [b'0' + k + 1];
    let next = core::str::from_utf8(&next).unwrap_or("9");
    let pid = spawn_args("sandbox-probe", &["dive", next], NO_CAP, 0);
    if pid == EAGAIN {
        exit(100 + depth)
    }
    if pid < 0 {
        fail(41, "chain spawn failed with another error");
    }
    exit(reap() as u64)
}
