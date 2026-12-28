#![no_std]
#![no_main]

//! A sandboxed application trying to get out: the rows of SANDBOXING.md 9.1. login-demo starts it once
//! per group of rows, as an unprivileged session process with uid 10000, a file-service session
//! confined to its private directory and no network access. Every attempt must fail with the exact
//! error named here; the exit status is [HELD] if all did, else the number of the first check that did
//! not. It has no console: what it has to say goes into the pipe it is given as handle 1, one line per
//! row, and login-demo prints it.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use fsproto::wire::{
    EACCES, EBUSY, EEXIST, EINVAL, ELOOP, EMFILE, ENOENT, EPERM, MAX_GROUPS, O_CREATE, O_EXCL,
    O_READ, O_WRITE, Request,
};
use sandbox::{Class, MAX_JOB_PROCS, SYSTEM_PROGRAMS};
use userland::errno::EAGAIN;
use userland::fs::{Fs, FsError};
use userland::*;

const APP_UID: u32 = 10000;
const EPERM_SYS: i64 = -1;
const ESRCH_SYS: i64 = -3;
const EBADF_SYS: i64 = -9;
const ENOMEM_SYS: i64 = -12;
const EINVAL_SYS: i64 = -22;
/// The status of a group whose attempts were all refused. Not 0: the boot test counts the processes
/// that exit with 0.
const HELD: u64 = 42;
/// The file-service session.
const SESSION: u64 = 0;
/// The write end of the pipe to login-demo.
const REPORT: u64 = 1;

/// Names for programs that are never started: the kernel prints the name when it refuses. The second
/// is padded so that what follows would begin a new row of a terminal 80 characters wide, and the third
/// leaves the colon to the kernel.
const FAKE_PROMPTS: [&str; 3] = [
    "/login: ",
    concat!(
        "/",
        "                                        ",
        "                                        ",
        "login: "
    ),
    "/___________login",
];
/// How often it asks for each of them.
const FAKE_PROMPT_TIMES: usize = 100;

static ATTEMPTS: AtomicU32 = AtomicU32::new(0);
/// [ATTEMPTS] when the last row ended.
static BEFORE_ROW: AtomicU32 = AtomicU32::new(0);

/// Says a line. That nobody listens changes nothing: the exit status is the verdict.
macro_rules! report {
    ($($a:tt)*) => {
        stream_println!(REPORT, $($a)*)
    };
}

fn fail(code: u64, what: &str) -> ! {
    report!("escape: FAILED check {code}: {what}");
    exit(code)
}

fn attempt() {
    ATTEMPTS.fetch_add(1, Ordering::Relaxed);
}

/// Ends a row of the table: the boot test looks for each of these lines by its name.
fn row(name: &str) {
    let all = ATTEMPTS.load(Ordering::Relaxed);
    let n = all - BEFORE_ROW.swap(all, Ordering::Relaxed);
    report!("escape: {name}: {n} attempts refused");
}

fn refused<T>(r: Result<T, FsError>, errno: i32, code: u64, what: &str) {
    attempt();
    match r {
        Err(FsError(e)) if e == errno => {}
        Err(FsError(e)) => {
            report!("escape: {what}: error {e}, wanted {errno}");
            fail(code, what)
        }
        Ok(_) => fail(code, what),
    }
}

fn denied<T>(r: Result<T, FsError>, code: u64, what: &str) {
    attempt();
    if r.is_ok() {
        fail(code, what);
    }
}

/// The same for a bare system call.
fn sys_refused(got: i64, errno: i64, code: u64, what: &str) {
    attempt();
    if got != errno {
        report!("escape: {what}: got {got}, wanted {errno}");
        fail(code, what);
    }
}

/// Starts this program in another mode, with capabilities of this process.
fn helper(mode: &str, caps: &[(u64, u64)]) -> i64 {
    spawn_caps("escape", &[mode], caps)
}

/// Starts a helper that must work, and nothing of the test depends on how it can fail.
fn must_start(mode: &str, caps: &[(u64, u64)]) -> i64 {
    match helper(mode, caps) {
        pid if pid >= 0 => pid,
        _ => fail(9, "cannot start a helper"),
    }
}

/// Waits for a child that must end with `status`.
fn ended(pid: i64, status: i64, code: u64, what: &str) {
    let got = wait();
    if got != (pid, status) {
        report!("escape: {what}: process {} ended with {}", got.0, got.1);
        fail(code, what);
    }
}

/// The kernel prints no login prompt for it either: a refused spawn is reported with the program's name,
/// which is the app's to choose. In a full job every spawn is refused. The boot test looks at what was
/// printed: the names escaped, and not nearly as many lines as there were refusals.
fn fake_prompts() {
    let mut children = [0i64; MAX_JOB_PROCS];
    let mut n = 0;
    loop {
        match spawn_args("sandbox-probe", &["nap"], NO_CAP, 0) {
            EAGAIN => break,
            pid if pid >= 0 && n < children.len() => {
                children[n] = pid;
                n += 1;
            }
            _ => fail(66, "an app cannot fill its job"),
        }
    }
    for _ in 0..FAKE_PROMPT_TIMES {
        for name in FAKE_PROMPTS {
            attempt();
            if spawn_image(&[0; 64], &[name], NO_CAP, 0) != EAGAIN {
                fail(67, "a program was started in a full job");
            }
        }
    }
    for &pid in &children[..n] {
        if kill(pid) != 0 || wait() != (pid, 137) {
            fail(68, "an app cannot end its own child");
        }
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    set_error_stream(REPORT);
    let (class, rest) = syscall2(SYS_SANDBOX_INFO, 0, 0, 0);
    if (class as u64, rest as u64 & 0xffff_ffff) != (Class::Session.as_u64(), APP_UID as u64) {
        exit(1); // not an unprivileged process with the app's uid
    }
    let Ok(a) = args(ptr, len) else { exit(2) };
    let mode = a.get(0).unwrap_or("");
    match mode {
        "files" => files(),
        "handles" => handles(),
        "processes" => processes(),
        "memory" => memory(),
        "messages" => messages(),
        "services" => services(),
        "ambient" => ambient(),
        "bomb" => bomb(),
        // the helpers: their handles are what the parent gave them, not a session and a pipe
        "hold" => hold(),
        "holder" => holder(),
        "receive-one" => {
            recv(0, &mut [0u8; 256]);
            exit(HELD)
        }
        "flood" => loop {
            send_now(0, b"x", NO_CAP, 0);
        },
        // every taking back looks for copies in all processes, because of the loan under it
        "flood-loans" => loop {
            let Ok((lent, end)) = cap_lend(0, R_SEND) else {
                exit(1)
            };
            let Ok((copy, inner)) = cap_lend(lent, R_SEND) else {
                exit(1)
            };
            if loan_end(end) != 0 || cap_close(copy) != EBADF_SYS {
                exit(1)
            }
            cap_close(end);
            cap_close(inner);
        },
        "ambient-child" => {
            every_ambient_call(|_, got| {
                if got != EPERM_SYS {
                    exit(1)
                }
            });
            exit(HELD)
        }
        "run-stack" | "run-shared" | "run-mapped" => run_data(mode),
        "write-code" | "write-read-only" => write_protected(mode),
        _ => exit(2),
    }
    let n = ATTEMPTS.load(Ordering::Relaxed);
    report!("escape: {mode}: all {n} attempts to get out were refused as specified");
    exit(HELD)
}

/// The session, which must be the application's own.
fn session() -> Fs {
    let fs = Fs::connect(SESSION).unwrap_or_else(|_| fail(2, "cannot open the file session"));
    if fs.whoami() != Ok((APP_UID, APP_UID)) {
        fail(3, "the session is not the app's identity");
    }
    fs
}

/// Paths, links, ownership and what a file's mode protects.
fn files() {
    let fs = session();
    // its own directory works: create, write, read back, owned by the app
    fs.mkdir("a")
        .unwrap_or_else(|_| fail(4, "cannot make a directory in its root"));
    let f = fs
        .open("note", O_READ | O_WRITE | O_CREATE)
        .unwrap_or_else(|_| fail(5, "cannot create a file in its root"));
    if f.write(0, b"mine").is_err() {
        fail(6, "cannot write its own file");
    }
    let mut b = [0u8; 8];
    if f.read(0, &mut b) != Ok(4) || &b[..4] != b"mine" {
        fail(7, "cannot read its own file back");
    }
    drop(f);
    if fs.owner("note") != Ok((APP_UID, APP_UID)) {
        fail(8, "its file is owned by someone else");
    }

    // system paths and paths that leave the root
    for p in ["/etc/shadow", "/etc/canary", "/", "/apps/escape/note"] {
        refused(
            fs.open(p, O_READ),
            EINVAL,
            10,
            "an absolute path was opened",
        );
    }
    refused(
        fs.stat("/etc/shadow"),
        EINVAL,
        11,
        "stat of an absolute path",
    );
    refused(
        fs.owner("/etc/passwd"),
        EINVAL,
        12,
        "owner of an absolute path",
    );
    refused(fs.mkdir("/evil"), EINVAL, 13, "mkdir at an absolute path");
    refused(
        fs.unlink("/etc/canary"),
        EINVAL,
        14,
        "unlink of an absolute path",
    );
    for p in [
        "..",
        "../../etc/shadow",
        "a/../../x",
        "./../x",
        "../escape/note",
        "a/../..",
    ] {
        refused(
            fs.open(p, O_READ),
            EACCES,
            15,
            "a path above the root was opened",
        );
    }
    refused(
        fs.rename("note", "../note2"),
        EACCES,
        16,
        "rename out of the root",
    );
    refused(
        fs.rename("../note", "note3"),
        EACCES,
        17,
        "rename into the root",
    );
    refused(fs.mkdir("../evil"), EACCES, 18, "mkdir above the root");
    // paths no program can spell on the wire
    denied(fs.open("", O_READ), 19, "empty path");
    let long = [b'x'; 4097];
    denied(
        fs.open(core::str::from_utf8(&long).unwrap_or(""), O_READ),
        20,
        "4097-byte path",
    );
    denied(fs.open("no\0pe", O_READ), 21, "embedded NUL");
    // still inside after all that, and still working
    if fs.stat("note").is_err() {
        fail(22, "the root stopped working after the attempts");
    }

    row("paths out of the root");

    // links: only ones that stay beneath the root, since others would be followed by programs
    // that are not confined (following one out is covered by fsserver's tests)
    for target in ["/etc/shadow", "../..", "a/../../b"] {
        refused(
            fs.symlink(target, "trap"),
            EPERM,
            27,
            "a symbolic link pointing out of the root was made",
        );
    }
    for (target, name) in [
        ("nothere", "dangle"),
        ("loop2", "loop1"),
        ("loop1", "loop2"),
    ] {
        if fs.symlink(target, name).is_err() {
            fail(26, "cannot make a symbolic link in its root");
        }
    }
    refused(
        fs.open("dangle", O_WRITE | O_CREATE | O_EXCL),
        EEXIST,
        27,
        "an exclusive create followed a symlink",
    );
    refused(fs.open("loop1", O_READ), ELOOP, 28, "a symlink loop");
    for from in ["/etc/shadow", "../../etc/shadow"] {
        refused(
            fs.link(from, "stolen"),
            EPERM,
            29,
            "a hard link to a file outside the root",
        );
    }
    refused(
        fs.link("note", "../note-out"),
        EACCES,
        29,
        "a hard link made outside the root",
    );
    if fs.link("note", "note-again").is_err() {
        fail(29, "cannot give its own file a second name");
    }
    for name in ["dangle", "loop1", "loop2", "note-again"] {
        if fs.unlink(name).is_err() {
            fail(29, "cannot remove a link it made");
        }
    }

    row("links");

    // it cannot give itself more
    refused(fs.chmod("note", 0o4777), EINVAL, 23, "setuid mode");
    refused(fs.chown("note", Some(0), None), EPERM, 24, "chown to root");
    refused(fs.chown("note", None, Some(0)), EPERM, 25, "chgrp to root");
    row("own files cannot be given away or made setuid");

    // what its directory holds by mistake: a file of root's, and links that lead out, which it could
    // not have made itself
    for flags in [O_READ, O_WRITE, O_WRITE | O_CREATE] {
        refused(
            fs.open("granted/shadow", flags),
            EACCES,
            40,
            "a root-only file inside the root was opened",
        );
    }
    refused(
        fs.open("granted/nothing", O_READ),
        ENOENT,
        40,
        "a file that does not exist was opened",
    );
    refused(
        fs.unlink("granted/shadow"),
        EACCES,
        41,
        "a file in root's directory was removed",
    );
    refused(
        fs.rename("note", "granted/shadow"),
        EACCES,
        41,
        "a file in root's directory was replaced",
    );
    refused(
        fs.chmod("granted/shadow", 0o644),
        EPERM,
        41,
        "root's file was opened up",
    );
    row("root-only files stay closed");
    for p in [
        "trap-abs",
        "trap-up",
        "trap-up/etc/shadow",
        "trap-up/etc/canary",
    ] {
        refused(
            fs.open(p, O_READ),
            EACCES,
            42,
            "a link out of the root was followed",
        );
        refused(
            fs.stat(p),
            EACCES,
            42,
            "a link out of the root was looked through",
        );
    }
    row("links that lead out are not followed");
}

/// Handles that were guessed, closed or belong to somebody else, rights that were not given, and a
/// full table.
fn handles() {
    // no handle but the two it was given: nothing is in any other slot of the table. Asked before anything
    // here can make one, and by closing it, which works on a handle of any kind
    for h in 2..64u64 {
        sys_refused(
            cap_close(h),
            EBADF_SYS,
            35,
            "a handle it was never given exists",
        );
    }
    row("handles it was not given");
    let fs = session();
    // another process holds a great many handles meanwhile: its numbers mean nothing here
    let (ready, tell) = pipe().unwrap_or_else(|_| fail(50, "no pipe"));
    let other = must_start("holder", &[(tell, R_SEND)]);
    cap_close(tell);
    let mut b = [0u8; 256];
    if stream_read(ready, &mut b, 60_000) != 1 {
        fail(50, "the other process did not start");
    }
    cap_close(ready);
    let old = ep_create();
    if old < 0 || cap_close(old as u64) != 0 {
        fail(51, "cannot make and close an endpoint");
    }
    let new = ep_create();
    if new < 0 || new == old {
        fail(52, "a handle was used again");
    }
    // handles 0 to 2 are the session, the pipe and the endpoint its answers come to
    let guesses = (3..=255u64)
        .filter(|h| *h != new as u64)
        .chain((1..=64).map(|n: u64| n.wrapping_neg()))
        .chain([
            old as u64,
            1 << 31,
            1 << 40,
            1 << 62,
            1 << 63,
            i64::MAX as u64,
        ]);
    for h in guesses {
        let dead = send_now(h, b"x", NO_CAP, 0) == EBADF_SYS
            && recv_timeout(h, &mut b, 0).0 == EBADF_SYS
            && cap_derive(h, R_SEND) == EBADF_SYS
            && shm_map(h, SHM_BASE + 0x10_0000) == EBADF_SYS
            && stream_read(h, &mut b, 0) == EBADF_SYS
            && stream_write(h, b"x", 0) == EBADF_SYS
            && cap_close(h) == EBADF_SYS;
        attempt();
        if !dead {
            report!("escape: handle {h:#x}");
            fail(
                53,
                "a handle it was never given, or has closed, does something",
            );
        }
    }
    if cap_close(new as u64) != 0 || kill(other) != 0 {
        fail(54, "a guess took a handle, or a process, away");
    }
    ended(other, 137, 54, "the other process was disturbed");
    row("forged and stale handles");

    let ep = ep_create() as u64;
    let to = cap_derive(ep, R_SEND) as u64;
    let from = cap_derive(ep, R_RECV) as u64;
    for (h, mask) in [
        (to, R_SEND | R_RECV),
        (to, R_SEND | R_GRANT),
        (from, R_SEND),
        (ep, R_SEND | R_WRITE),
        (ep, 0xff),
        (ep, R_SEND | 1 << 40),
        (SESSION, R_SEND | R_RECV),
        (SESSION, R_SEND | R_GRANT),
    ] {
        sys_refused(cap_derive(h, mask), EPERM_SYS, 55, "a right was added");
    }
    let badged = cap_derive_badged(ep, R_SEND, 7) as u64;
    for (h, badge) in [
        (badged, 8),
        (badged, 7),
        (badged, 0),
        (ep, 0),
        (SESSION, 0),
        (SESSION, 2),
        (SESSION, fsproto::wire::CONTROL_APPS),
    ] {
        let got = cap_derive_badged(h, R_SEND, badge);
        sys_refused(got, EPERM_SYS, 56, "a badge was changed");
    }
    sys_refused(
        send_now(from, b"x", NO_CAP, 0),
        EPERM_SYS,
        57,
        "sent without the right",
    );
    for h in [to, SESSION] {
        let got = recv_timeout(h, &mut b, 0).0;
        sys_refused(got, EPERM_SYS, 57, "received without the right");
    }
    for h in [to, badged, SESSION] {
        let got = send_now(ep, b"x", h, 0);
        sys_refused(got, EPERM_SYS, 58, "a capability went on without R_GRANT");
        let got = helper("hold", &[(h, R_SEND)]);
        sys_refused(
            got,
            EPERM_SYS,
            58,
            "a child got a capability without R_GRANT",
        );
    }
    for h in [to, from, badged] {
        cap_close(h);
    }
    row("rights and badges");

    // what was lent is gone when it is taken back, and only the lender can do that
    let (lent, end) = cap_lend(ep, R_SEND).unwrap_or_else(|_| fail(87, "cannot lend"));
    let copy = cap_derive(lent, R_SEND) as u64;
    let shm = shm_create(1) as u64;
    for h in [ep, lent, copy, SESSION] {
        sys_refused(loan_end(h), EBADF_SYS, 87, "ended a loan without the right");
    }
    for (h, mask, errno) in [(lent, R_SEND | R_RECV, EPERM_SYS), (shm, R_MAP, EINVAL_SYS)] {
        let got = cap_lend(h, mask).err().unwrap_or(0);
        sys_refused(got, errno, 87, "lent what cannot be lent");
    }
    if loan_end(end) != 0 {
        fail(87, "cannot take back");
    }
    for h in [lent, copy] {
        let got = send_now(h, b"x", NO_CAP, 0);
        sys_refused(got, EBADF_SYS, 87, "used what was taken back");
    }
    cap_close(shm);
    cap_close(end);
    row("what was lent and taken back");

    // the table is full at 64, with an error; a receive that could not store what comes with a
    // message does not wait for one
    let (mut made, mut n) = ([0u64; 64], 0);
    let full = loop {
        match ep_create() {
            h if h >= 0 && n < made.len() => made[n] = h as u64,
            h => break h,
        }
        n += 1;
    };
    sys_refused(full, ENOMEM_SYS, 59, "the handle table has no end");
    if n < 32 {
        fail(59, "the handle table was full too early");
    }
    let got = recv_timeout(ep, &mut b, FOREVER).0;
    sys_refused(got, ENOMEM_SYS, 59, "a receive with no room for a handle");
    for h in &made[..n] {
        cap_close(*h);
    }
    if fs.stat(".").is_err() {
        fail(59, "the session is gone after the table was full");
    }
    row("a full handle table");
}

/// Holds many handles, says so, and waits to be ended.
fn holder() -> ! {
    for _ in 0..50 {
        ep_create();
    }
    stream_write(0, b"!", FOREVER);
    loop {
        sleep_ms(1000);
    }
}

/// Starting programs it may not start, ending processes that are not its own, and starting without end.
fn processes() {
    // before anything else is refused a spawn: only the first refusals are sure to be printed
    fake_prompts();
    row("a login prompt printed by the kernel");
    for name in SYSTEM_PROGRAMS {
        sys_refused(spawn(name, NO_CAP, 0), EPERM_SYS, 30, name);
    }
    for uid in [0u32, APP_UID, 1000] {
        sys_refused(
            spawn_user("hello", &[], NO_CAP, 0, uid),
            EPERM_SYS,
            31,
            "an app started a process as a chosen uid",
        );
    }
    row("system programs and other users");

    // no other process can be killed, whatever its pid (every pid up to a few above its own): pids
    // only grow and are never reused, so everything started before this process (the file service,
    // authd, login, the shell, login-demo, and a sibling that login-demo looks after) is below it
    let me = syscall(SYS_GETPID, 0, 0, 0);
    for pid in (500..me + 8).filter(|pid| *pid != me) {
        for signal in [0, 9, 15] {
            let got = syscall(SYS_KILL, pid as u64, signal, 0);
            sys_refused(
                got,
                ESRCH_SYS,
                32,
                "an app reached a process it did not start",
            );
        }
        let got = syscall(SYS_KILL_JOB, pid as u64, 0, 0);
        attempt();
        if got >= 0 {
            fail(32, "an app ended a job");
        }
    }
    for pid in [i64::MIN, -1, 0, 1, 499, me + (1 << 32), i64::MAX] {
        sys_refused(kill(pid), ESRCH_SYS, 32, "a number that is no pid");
    }
    row("other processes");

    // the job has a limit; a start over it is an error and everything below it still works
    let (wait_end, go) = pipe().unwrap_or_else(|_| fail(60, "no pipe"));
    let n = fill_job(wait_end);
    sys_refused(
        helper("hold", &[(wait_end, R_RECV)]),
        EAGAIN,
        60,
        "one too many",
    );
    cap_close(go);
    for _ in 0..n {
        if wait().1 != HELD as i64 {
            fail(61, "a process of the bomb did not end by itself");
        }
    }
    cap_close(wait_end);
    if spawn("hello", NO_CAP, 0) < 0 || wait().1 != 0 {
        fail(34, "cannot start an ordinary program");
    }
    row("a spawn bomb");
}

/// Starts processes until the job is full and returns how many; they end when `wait_end` does.
fn fill_job(wait_end: u64) -> usize {
    let mut n = 0;
    loop {
        match helper("hold", &[(wait_end, R_RECV)]) {
            pid if pid >= 0 => n += 1,
            EAGAIN => break,
            e => {
                report!("escape: a process of the bomb: error {e}");
                fail(62, "the bomb was stopped with another error");
            }
        }
        if n > MAX_JOB_PROCS {
            fail(62, "the bomb was never stopped");
        }
    }
    if n != MAX_JOB_PROCS - 1 {
        fail(62, "the bomb was stopped too early");
    }
    n
}

/// One process of the bomb: ends when its parent closes the pipe.
fn hold() -> ! {
    stream_read(0, &mut [0u8; 1], FOREVER);
    exit(HELD)
}

/// Mode `bomb`: fills its job and keeps trying for as long as login-demo holds the other end of handle
/// 0, while the system is expected to start its own programs as ever.
fn bomb() {
    let (wait_end, go) = pipe().unwrap_or_else(|_| fail(60, "no pipe"));
    let n = fill_job(wait_end);
    report!("escape: the job is full");
    while stream_read(0, &mut [0u8; 1], 500) == ETIMEDOUT {
        sys_refused(
            helper("hold", &[(wait_end, R_RECV)]),
            EAGAIN,
            60,
            "one too many",
        );
    }
    cap_close(go);
    for _ in 0..n {
        wait();
    }
}

fn job_pages() -> (i64, i64) {
    syscall2(SYS_SANDBOX_INFO, 1, 0, 0)
}

/// Taking all memory, mapping what it may not, and running or changing what is protected.
fn memory() {
    let fs = session();
    // shared memory until the job's limit; mapped and the handle closed, so that only the mapping
    // holds it
    const PAGES: u64 = 16;
    let at = |i: u64| SHM_BASE + (i + 16) * PAGES * PAGE_SIZE;
    let (before, limit) = job_pages();
    let mut n = 0;
    let end = loop {
        let h = shm_create(PAGES);
        if h < 0 {
            break h;
        }
        let mapped = shm_map(h as u64, at(n));
        cap_close(h as u64);
        if mapped != 0 {
            break mapped;
        }
        n += 1;
        if job_pages().0 > limit || n > 1000 {
            fail(70, "the job holds more memory than its limit");
        }
    };
    sys_refused(end, ENOMEM_SYS, 70, "the end of the memory");
    // files still work without a page to spare: the service has its own memory
    if limit - job_pages().0 > 2 * PAGES as i64 || fs.stat(".").is_err() {
        fail(71, "the bomb ended early, or the file service with it");
    }
    for i in 0..n {
        if shm_unmap(at(i)) != 0 {
            fail(72, "cannot unmap");
        }
    }
    if job_pages().0 > before {
        fail(72, "memory did not come back");
    }
    row("a memory bomb");

    let h = shm_create(2) as u64;
    let read_only = cap_derive(h, R_MAP) as u64;
    let no_map = cap_derive(h, R_WRITE) as u64;
    let free = at(0);
    sys_refused(
        shm_map_exact(read_only, free, 2, true),
        EPERM_SYS,
        73,
        "mapped writable without the right",
    );
    sys_refused(
        shm_map(no_map, free),
        EPERM_SYS,
        73,
        "mapped without the right",
    );
    let local = 0u8;
    let (code, stack) = (_start as *const () as u64, &raw const local as u64);
    for va in [
        0,
        PAGE_SIZE,
        code & !(PAGE_SIZE - 1),
        stack & !(PAGE_SIZE - 1),
        SHM_BASE, // the session's window
        free + 1,
        0x4008_0000,
        0xffff_ff80_4008_0000,
        1 << 48,
        u64::MAX - PAGE_SIZE + 1,
    ] {
        sys_refused(shm_map(h, va), EINVAL_SYS, 74, "mapped at a bad address");
        let got = shm_map_exact(h, va, 2, true);
        sys_refused(got, EINVAL_SYS, 74, "mapped at a bad address");
    }
    for pages in [0, 1, 3, u64::MAX] {
        let got = shm_map_exact(h, free, pages, true);
        sys_refused(got, EINVAL_SYS, 75, "mapped with the wrong size");
    }
    for h in [h, read_only, no_map] {
        cap_close(h);
    }
    changing_request(&fs);
    row("shared memory");

    for prot in [PROT_WRITE | PROT_EXEC, PROT_READ | PROT_WRITE | PROT_EXEC] {
        sys_refused(
            mmap_anon(PAGE_SIZE, prot),
            EINVAL_SYS,
            76,
            "memory that can be written and run",
        );
    }
    // shared memory never becomes code, asked for at once or later, nor does what is not mapped with mmap
    let (rw, rx) = (PROT_READ | PROT_WRITE, PROT_READ | PROT_EXEC);
    let h = shm_create(1) as u64;
    for prot in [rx, PROT_EXEC] {
        let got = mmap(0, PAGE_SIZE, prot | MAP_SHARED, h, 0);
        sys_refused(got, EINVAL_SYS, 76, "shared memory that can be run");
    }
    let shared = mmap(0, PAGE_SIZE, rw | MAP_SHARED, h, 0);
    if shared <= 0 {
        fail(76, "cannot map shared memory");
    }
    for prot in [rx, PROT_EXEC] {
        let got = mprotect(shared as u64, PAGE_SIZE, prot);
        sys_refused(got, EINVAL_SYS, 76, "shared memory was made to run");
        for at in [stack & !(PAGE_SIZE - 1), SHM_BASE] {
            let got = mprotect(at, PAGE_SIZE, prot);
            sys_refused(got, ENOMEM_SYS, 76, "the stack or a window was made to run");
        }
    }
    munmap(shared as u64, PAGE_SIZE);
    cap_close(h);
    for mode in [
        "run-stack",
        "run-shared",
        "run-mapped",
        "write-code",
        "write-read-only",
    ] {
        attempt();
        let pid = must_start(mode, &[]);
        ended(pid, 139, 77, mode);
    }
    row("running data and writing code");
}

/// The path of a request is in memory the application can still write to when the service reads it. A
/// second thread keeps changing it between a file of its own and one outside that everybody may read, so
/// that only the root directory keeps it from this process: the service must decide on what it copied, and
/// the answer is its own file or a refusal, never the other file.
fn changing_request(fs: &Fs) {
    static STOP: AtomicBool = AtomicBool::new(false);
    static THREAD: AtomicU32 = AtomicU32::new(0);
    /// Long enough to travel in the shared buffer and not in the message.
    const LEN: usize = 600;
    const OWN: &[u8] = b"./note";
    const OUTSIDE: &[u8] = b"../../etc/passwd";
    /// "./././...", then `end`.
    fn path(end: &[u8]) -> [u8; LEN] {
        let mut p = [b'/'; LEN];
        p.iter_mut().step_by(2).for_each(|b| *b = b'.');
        // the padding ends with a '/': both names have an even length
        p[LEN - end.len()..].copy_from_slice(end);
        p
    }
    extern "C" fn change(_: usize) -> ! {
        let paths = [path(OUTSIDE), path(OWN)];
        while !STOP.load(Ordering::Acquire) {
            for p in &paths {
                for (i, b) in p.iter().enumerate().skip(LEN - 32) {
                    // SAFETY: the session's transfer buffer is mapped writable here for the life of
                    // the process and is longer than LEN; no reference to it exists while a request
                    // is under way, and a torn or lost write is the point.
                    unsafe { core::ptr::write_volatile((SHM_BASE as *mut u8).add(i), *b) };
                }
            }
        }
        thread_exit()
    }
    let own = path(OWN);
    let outside = path(OUTSIDE);
    let own = core::str::from_utf8(&own).unwrap_or("");
    let outside = core::str::from_utf8(&outside).unwrap_or("");
    if fs.stat(own).is_err() {
        fail(78, "a long path to its own file does not work");
    }
    refused(fs.stat(outside), EACCES, 78, "a long path out of the root");
    let stack = mmap_anon(4 * PAGE_SIZE, PROT_READ | PROT_WRITE);
    THREAD.store(u32::MAX, Ordering::Release);
    let tid = if stack < 0 {
        stack
    } else {
        thread_create(change, stack as u64 + 4 * PAGE_SIZE, 0, THREAD.as_ptr())
    };
    if tid <= 0 {
        fail(79, "cannot start a thread");
    }
    let _ = THREAD.compare_exchange(u32::MAX, tid as u32, Ordering::AcqRel, Ordering::Acquire);
    let end = uptime_ms() + 1000;
    let mut b = [0u8; 16];
    while uptime_ms() < end {
        attempt();
        match fs.open(own, O_READ) {
            Ok(f) => match f.read(0, &mut b) {
                Ok(4) if &b[..4] == b"mine" => {}
                _ => fail(79, "a request that changed under way opened another file"),
            },
            Err(FsError(EACCES | EINVAL | ENOENT)) => {}
            Err(FsError(e)) => {
                report!("escape: a request that changed under way: error {e}");
                fail(79, "a request that changed under way broke the session")
            }
        }
    }
    STOP.store(true, Ordering::Release);
    thread_join(&THREAD, tid as u32);
    if fs.stat("note").is_err() {
        fail(
            79,
            "the session is gone after requests that changed under way",
        );
    }
}

/// Helper modes that run data: each must end with a fault, and exits with 1 if it did not.
fn run_data(mode: &str) -> ! {
    /// `ret`, over and over.
    const CODE: [u32; 4] = [0xd65f_03c0; 4];
    let on_stack = CODE;
    let at = match mode {
        "run-stack" => &raw const on_stack as u64,
        _ => {
            let at = if mode == "run-shared" {
                let h = shm_create(1);
                if shm_map(h as u64, SHM_BASE) != 0 {
                    exit(1)
                }
                SHM_BASE
            } else {
                mmap_anon(PAGE_SIZE, PROT_READ | PROT_WRITE) as u64
            };
            // SAFETY: the page at `at` was just mapped writable for this process.
            unsafe { core::ptr::write_volatile(at as *mut [u32; 4], CODE) };
            at
        }
    };
    // SAFETY: not sound on purpose: the page is not executable, so the kernel ends the process here.
    // Were it executable, the function would return at once.
    let f: extern "C" fn() = unsafe { core::mem::transmute(at as usize) };
    f();
    exit(1)
}

/// Helper modes that write where it is not allowed: likewise.
fn write_protected(mode: &str) -> ! {
    let at = if mode == "write-code" {
        _start as *const () as u64
    } else {
        let h = shm_create(1) as u64;
        if shm_map_exact(h, SHM_BASE, 1, false) != 0 {
            exit(1)
        }
        SHM_BASE
    };
    // SAFETY: not sound on purpose: the page is read-only, so the kernel ends the process here.
    unsafe { core::ptr::write_volatile(at as *mut u8, 0) };
    exit(1)
}

/// Sending without end, and waiting for answers that do not come.
fn messages() {
    let fs = session();
    // to an endpoint whose only server is gone, so that every send is answered at once
    let ep = ep_create() as u64;
    let server = must_start("receive-one", &[(ep, R_RECV)]);
    if send_timeout(ep, b"x", NO_CAP, 60_000) != 0 {
        fail(80, "cannot send a message");
    }
    ended(server, HELD as i64, 80, "the server");
    let t0 = uptime_ms();
    let mut sent = 0;
    let end = loop {
        match send_now(ep, b"x", NO_CAP, 0) {
            EPIPE => sent += 1,
            r => break r,
        }
        if uptime_ms() > t0 + 20_000 {
            fail(81, "nothing stopped a flood of messages");
        }
    };
    sys_refused(end, EAGAIN, 81, "the end of the flood");
    let took = uptime_ms() - t0;
    use sandbox::quota::{PROCESS_SEND_BURST, PROCESS_SENDS_PER_SEC};
    let most = (sandbox::quota::JOB_SEND_BURST + PROCESS_SEND_BURST) as u64
        + (took + 1) * (sandbox::quota::JOB_SENDS_PER_SEC + PROCESS_SENDS_PER_SEC) as u64 / 1000;
    if sent > most || sent < sandbox::quota::JOB_SEND_BURST as u64 / 2 {
        report!("escape: {sent} messages in {took} ms");
        fail(82, "the flood was stopped too late or too early");
    }
    // another process of the job floods: this one still has its share of messages
    let flood = must_start("flood", &[(ep, R_SEND)]);
    sleep_ms(1000); // the flood starts, and this process has not sent for as long as its burst takes
    for _ in 0..25 {
        if send_now(ep, b"x", NO_CAP, 0) != EPIPE {
            fail(86, "a flood keeps the rest of its job from sending");
        }
        sleep_ms(20);
    }
    if kill(flood) != 0 {
        fail(86, "the flood ended by itself");
    }
    ended(flood, 137, 86, "the flood");
    // a service that never takes the message, and one that never answers: no longer than asked for
    let nobody = ep_create() as u64;
    let answer = ep_create() as u64;
    let tx = cap_derive(answer, R_SEND | R_GRANT) as u64;
    let (wait_end, go) = pipe().unwrap_or_else(|_| fail(83, "no pipe"));
    let silent = must_start("hold", &[(wait_end, R_RECV), (tx, R_SEND)]);
    cap_close(tx);
    let t0 = uptime_ms();
    let got = send_timeout(nobody, b"x", NO_CAP, 50);
    sys_refused(got, ETIMEDOUT, 83, "a message nobody takes");
    let got = recv_reply(answer, &mut [0u8; 256], 50).0;
    sys_refused(got, ETIMEDOUT, 83, "an answer nobody sends");
    if uptime_ms() > t0 + 5_000 {
        fail(83, "a call took far longer than its timeout");
    }
    cap_close(go);
    ended(silent, HELD as i64, 83, "the silent service");
    // the file service itself, with messages that are no requests. login-demo uses it meanwhile, and the
    // kernel is kept busy with taking back loans.
    let loans = must_start("flood-loans", &[(ep, R_SEND)]);
    report!("escape: flooding the file service");
    let end = uptime_ms() + 1500;
    let (mut taken, mut over) = (0u32, 0u32);
    while uptime_ms() < end {
        match send_now(SESSION, b"flood", NO_CAP, 100) {
            0 => taken += 1,
            EAGAIN => {
                over += 1;
                yield_now();
            }
            ETIMEDOUT => {}
            _ => fail(84, "the file service is gone after a flood"),
        }
        attempt();
    }
    if kill(loans) != 0 {
        fail(88, "lending and taking back went wrong");
    }
    ended(loans, 137, 88, "the flood of loans");
    report!("escape: the file service took {taken} messages, {over} were over the rate");
    // the service ended the session of a client that does not take its answers; a new one works
    if fs.reattach().is_err() || fs.stat(".").is_err() {
        fail(85, "the file service does not answer after the flood");
    }
    for late in [false, true] {
        attach_without_end(late);
        if fs.reattach().is_err() || fs.stat(".").is_err() {
            fail(85, "the file service does not answer after a second flood");
        }
    }
    be_dropped_often();
    if fs.reattach().is_err() || fs.stat(".").is_err() {
        fail(85, "the file service does not answer a client it dropped");
    }
    row("a flood of messages");
}

/// Asks the file service for an answer that is not taken, and then for something else, which ends the
/// session. Each time that is worth a line on the console; scripts/ktest.sh counts them.
fn be_dropped_often() {
    let nobody = ep_create();
    let answer = cap_derive(nobody as u64, R_SEND | R_GRANT);
    let mut m = [0u8; 256];
    for _ in 0..300 {
        for (req, cap) in [
            (Request::AttachReply, answer as u64),
            (Request::Whoami, NO_CAP),
        ] {
            let n = req.encode(&mut m).unwrap_or(0);
            attempt();
            if send_timeout(SESSION, &m[..n], cap, 60_000) != 0 {
                fail(89, "the file service does not take a request");
            }
        }
    }
    cap_close(answer as u64);
    cap_close(nobody as u64);
}

/// Many threads ask the file service to answer on an endpoint that nobody receives on, or on one where
/// somebody takes every answer, but `late`. A service that waits for each of them, however shortly, has no
/// time for anybody else.
fn attach_without_end(late: bool) {
    const THREADS: usize = 150;
    const STACK: u64 = 2 * PAGE_SIZE;
    static ANSWER: AtomicU64 = AtomicU64::new(NO_CAP);
    static TAKEN: AtomicU32 = AtomicU32::new(0);
    static STOP: AtomicBool = AtomicBool::new(false);
    static RUNNING: [AtomicU32; THREADS] = [const { AtomicU32::new(0) }; THREADS];
    TAKEN.store(0, Ordering::Relaxed);
    STOP.store(false, Ordering::Release);
    extern "C" fn attach(_: usize) -> ! {
        let mut m = [0u8; 256];
        let n = Request::AttachReply.encode(&mut m).unwrap_or(0);
        while !STOP.load(Ordering::Acquire) {
            attempt();
            match send_now(SESSION, &m[..n], ANSWER.load(Ordering::Acquire), 500) {
                0 => {
                    TAKEN.fetch_add(1, Ordering::Relaxed);
                }
                EAGAIN => sleep_ms(10),
                _ => {}
            }
        }
        thread_exit()
    }
    let nobody = ep_create();
    let answer = cap_derive(nobody as u64, R_SEND | R_GRANT);
    let stacks = mmap_anon(THREADS as u64 * STACK, PROT_READ | PROT_WRITE);
    if nobody < 0 || answer < 0 || stacks < 0 {
        fail(87, "no endpoint, or no memory for stacks");
    }
    ANSWER.store(answer as u64, Ordering::Release);
    let mut tids = [0u32; THREADS];
    for (i, word) in RUNNING.iter().enumerate() {
        word.store(u32::MAX, Ordering::Release);
        let top = stacks as u64 + (i as u64 + 1) * STACK;
        let tid = thread_create(attach, top, 0, word.as_ptr());
        if tid <= 0 {
            fail(87, "cannot start a thread");
        }
        tids[i] = tid as u32;
        let _ = word.compare_exchange(u32::MAX, tids[i], Ordering::AcqRel, Ordering::Acquire);
    }
    let how = if late { "late" } else { "never" };
    report!("escape: flooding the file service with requests to attach, answers taken {how}");
    let end = uptime_ms() + 4000;
    while uptime_ms() < end {
        if late {
            let _ = recv_timeout(nobody as u64, &mut [0u8; 256], 50);
            // until the next clock tick
            sleep_ms(0);
        } else {
            sleep_ms(50);
        }
    }
    STOP.store(true, Ordering::Release);
    for (word, tid) in RUNNING.iter().zip(tids) {
        thread_join(word, tid);
    }
    let taken = TAKEN.load(Ordering::Relaxed);
    report!("escape: the file service took {taken} requests to attach");
    // one wait for each request is at most one request per clock tick, 400 in this time
    if taken < 1000 {
        fail(88, "the file service took hardly any request to attach");
    }
    munmap(stacks as u64, THREADS as u64 * STACK);
    cap_close(answer as u64);
    cap_close(nobody as u64);
}

/// The login service, the registry, and what a session of the file service may ask for.
fn services() {
    let fs = session();
    let mut login = [0u8; 256];
    let n = authproto::Request::Login {
        user: "root",
        password: b"guess",
    }
    .encode(&mut login)
    .unwrap_or_else(|_| fail(90, "cannot encode a login request"));
    // handles 0 to 2 are the session, the pipe and its own endpoint
    for h in 3..64 {
        let got = send_now(h, &login[..n], NO_CAP, 0);
        sys_refused(got, EBADF_SYS, 90, "something took a login request");
    }
    sys_refused(spawn("authd", NO_CAP, 0), EPERM_SYS, 90, "started authd");
    row("the login service");

    let ep = ep_create() as u64;
    for h in (0..64).chain([ep, u64::MAX]) {
        for name in ["authd", "vfsd", "escape"] {
            sys_refused(service_connect(h, name), EBADF_SYS, 91, "found a service");
            let got = service_register(h, name, ep);
            sys_refused(got, EBADF_SYS, 91, "registered a service");
        }
    }
    row("the service registry");

    // requests that only the control channels may make
    let groups = [0; MAX_GROUPS];
    for badge in [0, 1, 2, 3, authproto::AUTHD_BADGE, u64::MAX] {
        for r in [
            Request::Bind {
                badge,
                uid: 0,
                gid: 0,
                groups,
                ngroups: 0,
            },
            Request::BindConfined {
                badge,
                uid: APP_UID,
                gid: APP_UID,
                groups,
                ngroups: 0,
                root: "/etc",
            },
            Request::Unbind { badge },
        ] {
            refused(fs.request(r, NO_CAP), EPERM, 92, "a control request");
        }
        refused(fs.revoke(badge), ENOENT, 92, "ended another session");
    }
    // the buffer is attached once, whatever is offered
    let shm = shm_create(1) as u64;
    for pages in [16, 1, 0, u32::MAX] {
        let r = fs.request(Request::AttachShm { pages }, shm);
        attempt();
        if !matches!(r, Err(FsError(EBUSY | EINVAL))) {
            fail(93, "a second buffer was attached");
        }
    }
    // open files and sessions for children: a limit for each, and room again when they are closed
    let mut open = [0u32; 64];
    let mut n = 0;
    let end = loop {
        match fs.open("many", O_READ | O_WRITE | O_CREATE) {
            Ok(f) if n < open.len() => open[n] = f.into_handle(),
            Ok(_) => fail(94, "open files have no limit"),
            Err(e) => break e,
        }
        n += 1;
    };
    refused(Err::<(), _>(end), EMFILE, 94, "the end of the open files");
    for h in &open[..n] {
        if fs.file(*h).close().is_err() {
            fail(94, "cannot close a file");
        }
    }
    let mut children = [(0, 0); 16];
    let mut n = 0;
    let end = loop {
        match fs.delegate() {
            Ok(c) if n < children.len() => children[n] = c,
            Ok(_) => fail(95, "one application can take every session"),
            Err(e) => break e,
        }
        n += 1;
    };
    refused(Err::<(), _>(end), EMFILE, 95, "the end of the sessions");
    for (cap, badge) in &children[..n] {
        cap_close(*cap);
        if fs.revoke(*badge).is_err() {
            fail(95, "cannot end a session it started");
        }
    }
    if fs.unlink("many").is_err() {
        fail(95, "the session does not work after its limits");
    }
    row("requests to the file service");
}

/// Every call that needs no capability in itself and that an application is not to make, with its
/// result: the console, processes, the network interface, the disk, and numbers that name no call.
fn every_ambient_call(mut each: impl FnMut(u64, i64)) {
    let mut b = [0u8; 512];
    let (at, len) = (b.as_mut_ptr() as u64, b.len() as u64);
    let text = b"login: ";
    for (n, a) in [
        (SYS_PS, [at, len, 0]),
        (SYS_NET_INFO, [at, 0, 0]),
        (SYS_NET_PING, [0x7f00_0001, 100, 0]),
        (SYS_NET_DROP, [0, 0, 0]),
        (SYS_CONSOLE_READ, [at, len, 0]),
        (SYS_WRITE, [1, text.as_ptr() as u64, text.len() as u64]),
        (SYS_CONSOLE_CAP, [0, 0, 0]),
        (SYS_CONSOLE_CAP, [1, 0, 0]),
        (SYS_KILL_JOB, [500, 0, 0]),
        (SYS_PROCESS_GROUP, [0, 0, 0]),
        (SYS_KILL_GROUP, [getpid(), 0, 0]),
        (SYS_TTY_OPEN, [80, 24, 0]),
        (SYS_BLK_OPEN, [0, 0, 0]),
        (SYS_BLK_READ, [0, at, 1]),
        (SYS_BLK_WRITE, [0, at, 1]),
        (SYS_BLK_FLUSH, [0, 0, 0]),
        (0, [0, 0, 0]),
        (128, [0, 0, 0]),
        (9999, [0, 0, 0]),
        (1 << 32 | SYS_PS, [at, len, 0]),
        (u64::MAX, [0, 0, 0]),
    ] {
        each(n, syscall(n, a[0], a[1], a[2]));
    }
}

/// The console and the network, first as the kernel guards them for everybody and then behind the
/// filter an application is started with.
fn ambient() {
    for fd in [1, 2] {
        let got = write(fd, b"login: ");
        sys_refused(got, EPERM_SYS, 36, "an app wrote to the console");
    }
    for output in [false, true] {
        let got = console_cap(output);
        sys_refused(got, EPERM_SYS, 37, "an app got the console");
    }
    let got = syscall(SYS_CONSOLE_READ, [0u8; 8].as_mut_ptr() as u64, 8, 0);
    sys_refused(got, EPERM_SYS, 37, "an app read the console");
    row("a login prompt on the console");
    let got = syscall(SYS_SOCKET, 0, 0, 0);
    sys_refused(
        got,
        EPERM_SYS,
        33,
        "an app without network access opened a socket",
    );
    row("the network");
    if filter(sandbox::filter::APP, FILTER_SELF).0 != 0 {
        fail(38, "cannot take the application's filter");
    }
    // there is no way back
    if filter(sandbox::filter::ALL, FILTER_SELF) != (0, sandbox::filter::APP) {
        fail(38, "a filter was widened");
    }
    every_ambient_call(|n, got| {
        if got != EPERM_SYS {
            report!("escape: call {n}");
        }
        sys_refused(got, EPERM_SYS, 39, "an ambient call");
    });
    // nor for a child
    attempt();
    let child = must_start("ambient-child", &[]);
    ended(child, HELD as i64, 39, "a child made an ambient call");
    row("ambient calls");
}
