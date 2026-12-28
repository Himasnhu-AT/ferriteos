//! Starts Linux programs (userland/linuxprog) from EL0 and checks what they are and are not, for the
//! boot test. The Linux program checks what it can see itself and says so with its exit status; this
//! one checks what its parent sees, and that the sandbox holds for it like for any other program.
//!
//! Without arguments it is a system process, which starts itself as an ordinary user for most of the
//! work (`user`) and, with a session at a file service of its own, for the work on files (`files`,
//! `job`). `confined` is for the kernel to start under a utility's name, with the write end of
//! a pipe as handle 0; it answers with `y` or `n`.
#![no_std]
#![no_main]

use fsproto::wire::{EBUSY, ENOENT, O_CREATE, O_WRITE};
use userland::errno::{EFAULT, EINVAL};
use userland::fs::{Control, Fs, FsError};
use userland::*;

/// The same program at a fixed address and position independent.
static FIXED: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/linuxprog.elf"));
static PIE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/linuxprog-pie.elf"));

const PATH: &str = "/t/linux";
const UID: u32 = 1000;
/// The Linux program's exit status when everything was right.
const OK: i64 = 42;
const KILLED: i64 = 137;
const FAULT: i64 = 139;

fn check(ok: bool, what: &str) {
    if !ok {
        uprintln!("linux-probe: FAILED: {what}");
        exit(1)
    }
}

fn blob(argv: &[&str], env: &[&str], out: &mut [u8; spawnargs::MAX_BYTES]) -> usize {
    spawnargs::encode_env(argv, env, out).unwrap_or_else(|_| {
        uprintln!("linux-probe: FAILED: test arguments");
        exit(1)
    })
}

/// Starts a Linux program; its first argument is its path.
fn start(image: &[u8], args: &[&str], env: &[&str]) -> i64 {
    start_with(image, args, env, NO_CAP)
}

/// [start] with a capability for files.
fn start_with(image: &[u8], args: &[&str], env: &[&str], cap: u64) -> i64 {
    let mut argv = [PATH; 8];
    argv[1..=args.len()].copy_from_slice(args);
    let mut buf = [0u8; spawnargs::MAX_BYTES];
    let n = blob(&argv[..=args.len()], env, &mut buf);
    let (at, len) = (image.as_ptr() as u64, image.len() as u64);
    spawn_image_raw(at, len, &buf[..n], cap, R_SEND)
}

/// Runs a Linux program to its end and returns its exit status, or the error of the start.
fn run(image: &[u8], args: &[&str]) -> i64 {
    let pid = start(image, args, &["TEST=yes"]);
    if pid < 0 {
        return pid;
    }
    let (p, status) = wait();
    check(p == pid, "wait returned another process");
    status
}

fn expect(image: &[u8], args: &[&str], status: i64) {
    let got = run(image, args);
    if got != status {
        uprintln!(
            "linux-probe: FAILED: {}: status {got}, not {status}",
            args[0]
        );
        exit(1)
    }
}

/// Runs `f` in a process of its own, whose limits go with it.
fn in_child(what: &str, f: fn()) {
    let pid = fork();
    if pid == 0 {
        f();
        exit(OK as u64)
    }
    check(pid > 0, "fork");
    check(wait() == (pid, OK), what);
}

/// An entropy source is part of the machine or not; the program is told what to expect.
fn calls(image: &[u8]) {
    let random = getrandom(&mut [0; 8]).is_ok();
    expect(
        image,
        &["calls", if random { "random" } else { "none" }],
        OK,
    );
}

/// The offset of the first program header of `image` for which `pick`(type, flags) holds.
fn header(image: &[u8], pick: fn(u8, u8) -> bool) -> usize {
    let count = image[56] as usize;
    let i = (0..count).find(|i| pick(image[64 + i * 56], image[64 + i * 56 + 4]));
    let i = i.unwrap_or_else(|| {
        uprintln!("linux-probe: FAILED: no such program header");
        exit(1)
    });
    64 + i * 56
}

const LOAD: u8 = 1;
const INTERP: u8 = 3;

/// Files that are no Linux program this system can run, made from one that is.
fn hostile() {
    let refused = |image: &[u8], what: &str| {
        let r = start(image, &["hello"], &[]);
        if r != EINVAL {
            uprintln!("linux-probe: FAILED: {what}: {r}, not EINVAL");
            exit(1)
        }
    };
    let data = |kind, flags| kind == LOAD && flags & 2 != 0;
    for image in [FIXED, PIE] {
        for n in [64, 100, 500, image.len() / 2] {
            refused(&image[..n], "a truncated program");
        }
        let mut copy = [0u8; 48 * 1024];
        check(image.len() <= copy.len(), "the test's buffer is too small");
        let copy = &mut copy[..image.len()];
        let seg = header(image, data);
        for (at, bytes, what) in [
            (24, u64::MAX, "an entry point of u64::MAX"),
            (32, u64::MAX, "program headers at u64::MAX"),
            (seg + 16, u64::MAX, "a segment at u64::MAX"),
            (seg + 16, 0xffff_ff80_4008_0000, "a segment in the kernel"),
            (seg + 40, u64::MAX, "a segment of u64::MAX bytes"),
            (seg + 40, 1 << 39, "a segment larger than memory"),
        ] {
            copy.copy_from_slice(image);
            copy[at..at + 8].copy_from_slice(&bytes.to_le_bytes());
            refused(copy, what);
        }
        copy.copy_from_slice(image);
        copy[seg + 4] = 7;
        refused(copy, "memory that is writable and executable");
        copy.copy_from_slice(image);
        copy[header(image, |kind, _| kind != LOAD)] = INTERP;
        refused(copy, "a program that needs an interpreter");
        copy.copy_from_slice(image);
        copy[18] = 62;
        refused(copy, "a program for another CPU");
    }
    // the first segment would lie where the Ferrite programs are, and the second beyond
    let mut head = [0u8; 4096];
    let n = head.len().min(FIXED.len());
    head[..n].copy_from_slice(&FIXED[..n]);
    let first = header(FIXED, |kind, _| kind == LOAD);
    head[first + 16..first + 24].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    refused(&head[..n], "a Linux program in Ferrite's window");
}

fn as_system() {
    hostile();
    expect(FIXED, &["hello", "fixed"], OK);
    expect(PIE, &["hello", "position", "independent code"], OK);
    // the programs a system process starts are ordinary ones
    calls(FIXED);
    let pid = spawn_user("linux-probe", &["user"], NO_CAP, 0, UID);
    check(pid >= 0, "cannot start the user half");
    check(wait() == (pid, 0), "the user half failed");
    with_files();
    print("linux-probe: Linux programs OK\n");
}

/// The badges at the probe's own file service: root, the user, an application confined to /lt, and
/// the user again.
const ROOT: u64 = 1;
const USER: u64 = 2;
const APP: u64 = 3;
const JOB: u64 = 4;

fn fs_ok<T>(r: Result<T, FsError>, what: &str) -> T {
    r.unwrap_or_else(|FsError(e)| {
        uprintln!("linux-probe: FAILED: {what}: error {e}");
        exit(1)
    })
}

/// Linux programs with files: a file service that keeps them in memory, with a directory of the user
/// and one of root.
fn with_files() {
    let ep = ep_create();
    check(ep >= 0, "no endpoint");
    let ep = ep as u64;
    let vfsd = spawn("vfsd", ep, R_RECV | R_SEND | R_GRANT);
    check(vfsd > 0, "cannot start vfsd");
    let badged = |badge| {
        let cap = cap_derive_badged(ep, R_SEND | R_GRANT, badge);
        check(cap >= 0, "cannot derive a capability");
        cap as u64
    };
    let control = fs_ok(Control::connect(cap_derive(ep, R_SEND) as u64), "control");
    for (badge, uid) in [(ROOT, 0), (USER, UID), (JOB, UID)] {
        fs_ok(control.bind(badge, uid, uid, &[]), "bind");
    }
    let root = fs_ok(Fs::connect(badged(ROOT)), "root's session");
    for (dir, uid) in [("/lt", UID), ("/lt-root", 0), ("/lt/app", 20_000)] {
        fs_ok(root.mkdir(dir), "mkdir");
        fs_ok(root.chown(dir, Some(uid), Some(uid)), "chown");
    }
    let secret = fs_ok(root.open("/lt-root/secret", O_WRITE | O_CREATE), "secret");
    fs_ok(secret.write(0, b"root's"), "secret");
    drop(secret);
    fs_ok(root.chmod("/lt-root/secret", 0o600), "chmod");

    // an application's session sees its own directory as all there is
    fs_ok(
        control.bind_confined(APP, 20_000, 20_000, &[], "/lt/app"),
        "bind_confined",
    );
    let cap = badged(APP);
    for image in [FIXED, PIE] {
        let pid = start_with(image, &["files", "confined"], &["PWD=/"], cap);
        check(pid > 0 && wait() == (pid, OK), "files in a confined session");
    }
    cap_close(cap);
    fs_ok(root.rmdir("/lt/app"), "rmdir");

    let cap = badged(USER);
    let mut other = [0u8; 20];
    let pid = spawn_user(
        "linux-probe",
        &["files", decimal(vfsd as u64, &mut other)],
        cap,
        R_SEND | R_GRANT,
        UID,
    );
    cap_close(cap);
    check(pid >= 0, "cannot start the half with files");
    check(wait() == (pid, 0), "the half with files failed");

    // a job that is ended as a whole: the session its processes share ends too
    let owner = fs_ok(Fs::connect(badged(JOB)), "the user's session");
    let (cap, badge) = fs_ok(owner.delegate(), "delegate");
    let pid = spawn_user("linux-probe", &["job"], cap, R_SEND | R_GRANT, UID);
    cap_close(cap);
    check(pid >= 0, "cannot start a job");
    let until = uptime_ms() + 20_000;
    while root.stat("/lt/endless").is_err() {
        check(uptime_ms() < until, "the job does not use its files");
        sleep_ms(10);
    }
    sleep_ms(50);
    check(
        owner.revoke_idle(badge) == Err(FsError(EBUSY)),
        "a session in use",
    );
    check(kill_job(pid) >= 5, "a job of five processes");
    check(wait() == (pid, KILLED), "the end of the job");
    ends(&owner, badge, "the session of a job that was ended");
    fs_ok(root.unlink("/lt/endless"), "unlink");

    owner.close();
    root.close();
    drop(control);
    check(kill(vfsd) == 0 && wait() == (vfsd, KILLED), "vfsd");
    cap_close(ep);
    print("linux-probe: Linux programs with files OK\n");
}

/// Waits until the service has forgotten the session with this badge.
fn ends(owner: &Fs, badge: u64, what: &str) {
    let until = uptime_ms() + 10_000;
    while owner.revoke_idle(badge) != Err(FsError(ENOENT)) {
        check(uptime_ms() < until, what);
        sleep_ms(10);
    }
}

fn decimal(mut n: u64, buf: &mut [u8; 20]) -> &str {
    let mut at = buf.len();
    loop {
        at -= 1;
        buf[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return core::str::from_utf8(&buf[at..]).unwrap_or("");
        }
    }
}

/// The user, who holds a capability for files as handle 0 and gives each program a session of its own.
/// `other` is the pid of a process of another user.
fn with_session(other: &str) {
    let fs = fs_ok(Fs::connect(0), "the user's session");
    let run = |image: &[u8], args: &[&str], env: &[&str]| {
        let (cap, badge) = fs_ok(fs.delegate(), "delegate");
        let pid = start_with(image, args, env, cap);
        cap_close(cap);
        check(pid > 0, "cannot start a program with files");
        let (p, status) = wait();
        if (p, status) != (pid, OK) {
            uprintln!("linux-probe: FAILED: {}: status {status}", args[0]);
            exit(1)
        }
        badge
    };
    let random = if getrandom(&mut [0; 8]).is_ok() {
        "random"
    } else {
        "none"
    };
    for image in [FIXED, PIE] {
        expect(image, &["no-files"], OK);
        for args in [
            ["files", "", ""].as_slice(),
            &["special", random, other],
            &["forks"],
        ] {
            let badge = run(image, args, &["PWD=/lt"]);
            ends(&fs, badge, "the session of a program that ended");
        }
    }
    let badge = run(FIXED, &["share"], &["PWD=/lt"]);
    ends(&fs, badge, "the session of programs that shared it");

    // a program that never asks for a file does not use its session, which is still there
    let badge = run(FIXED, &["hello", "with files"], &[]);
    check(fs.revoke_idle(badge) == Ok(()), "a session nobody used");

    // the session lasts as long as the last process that has it
    let badge = run(FIXED, &["leave"], &["PWD=/lt"]);
    check(
        fs.revoke_idle(badge) == Err(FsError(EBUSY)),
        "the session went with the first process",
    );
    ends(&fs, badge, "the session of a process left behind");
    check(fs.stat("/lt/late").is_ok_and(|s| s.size == 1), "its file");
    fs_ok(fs.unlink("/lt/late"), "unlink");

    // a directory to start in that is not there is an error for relative paths, not another one
    let badge = run(FIXED, &["nowhere"], &["PWD=/lt/none"]);
    ends(&fs, badge, "the session of a program in no directory");

    // the filter holds for the file service too: the program's requests are its own
    for (what, without) in [
        ("files", 1 << SYS_SEND),
        ("files", 1 << SYS_RECV),
        ("processes", 1 << SYS_FORK | 1 << SYS_KILL | 1 << SYS_PS),
        ("wait", 1 << SYS_WAIT),
    ] {
        let (cap, badge) = fs_ok(fs.delegate(), "delegate");
        let pid = fork();
        if pid == 0 {
            filter(!without, FILTER_CHILDREN);
            let pid = start_with(FIXED, &["refused", what], &["PWD=/lt"], cap);
            check(pid > 0 && wait() == (pid, OK), "a program with a filter");
            exit(OK as u64)
        }
        cap_close(cap);
        check(pid > 0 && wait() == (pid, OK), "a program with a filter");
        // it was not let near its session, or used it
        let _ = fs.revoke(badge);
    }
    let mut left = 0;
    while fs_ok(fs.read_dir("/lt", left), "read_dir").is_some() {
        left += 1;
    }
    check(left == 0, "the programs left files behind");
    fs.close();
}

/// The head of a job, which starts a Linux program that goes on until the job is ended.
fn as_job() {
    let pid = start_with(FIXED, &["endless"], &["PWD=/lt"], 0);
    check(pid > 0, "cannot start the job's program");
    cap_close(0);
    wait();
}

fn as_user() {
    let before = job_pages();
    hostile();
    for image in [FIXED, PIE] {
        expect(image, &["start", "", "last"], OK);
        expect(image, &["memory"], OK);
        calls(image);
        expect(image, &["unknown"], OK);
        for kind in [
            "below-break",
            "write-code",
            "write-headers",
            "run-data",
            "window",
            "kernel",
            "stack-end",
        ] {
            expect(image, &[kind], FAULT);
        }
    }

    // the program is a child like any other: it can be ended, asleep or busy
    for kind in ["sleep", "spin"] {
        let pid = start(FIXED, &[kind], &[]);
        check(pid > 0, "cannot start a program to kill");
        sleep_ms(50);
        check(kill(pid) == 0 && wait() == (pid, KILLED), "kill");
    }

    // the job's memory quota ends it when it touches too much, and its parent goes on
    expect(FIXED, &["hog"], FAULT);
    // what a program was charged is given back when the scheduler reaps it, which can be a moment
    // after its parent has collected it
    let until = uptime_ms() + 5000;
    while job_pages() != before && uptime_ms() < until {
        sleep_ms(10);
    }
    let now = job_pages();
    if now != before {
        uprintln!("linux-probe: FAILED: the job is charged {now:?} pages, before {before:?}");
        exit(1)
    }

    // a syscall filter speaks of Ferrite's calls and holds for the Linux calls that do the same
    in_child("a program without WRITE", || {
        filter(!(1 << SYS_WRITE), FILTER_CHILDREN);
        expect(FIXED, &["no-write"], OK);
    });
    in_child("a program without MMAP", || {
        filter(!(1 << SYS_MMAP), FILTER_CHILDREN);
        expect(FIXED, &["no-mmap"], OK);
    });
    in_child("a program without SHM_CREATE", || {
        filter(!(1 << SYS_SHM_CREATE), FILTER_CHILDREN);
        expect(PIE, &["no-shm"], OK);
    });

    in_child("a program without the other calls", || {
        let none = [
            SYS_YIELD,
            SYS_GETPID,
            SYS_UPTIME,
            SYS_SLEEP,
            SYS_SANDBOX_INFO,
            SYS_MUNMAP,
            SYS_MPROTECT,
            SYS_GETRANDOM,
            SYS_CLOCK,
        ];
        filter(!none.iter().fold(0, |all, n| all | 1 << n), FILTER_CHILDREN);
        expect(FIXED, &["no-rest"], OK);
    });

    // a Ferrite program can turn into a Linux one, and what it was is gone
    for image in [FIXED, PIE] {
        let pid = fork();
        if pid == 0 {
            let mut buf = [0u8; spawnargs::MAX_BYTES];
            let argv = [PATH, "start", "", "last"];
            let n = blob(&argv, &["TEST=yes"], &mut buf);
            let (at, len) = (image.as_ptr() as u64, image.len() as u64);
            let args = [at, len, buf.as_ptr() as u64, n as u64, 0, 0];
            syscall6(SYS_EXEC, args);
            exit(1)
        }
        check(pid > 0 && wait() == (pid, OK), "exec of a Linux program");
    }
    check(
        spawn_image_raw(0, 4096, b"/t/linux\0", NO_CAP, 0) == EFAULT,
        "an unmapped image",
    );
}

fn confined() {
    let ok = run(FIXED, &["no-write"]) == OK;
    let _ = stream_write_all(0, if ok { b"y" } else { b"n" });
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else { exit(2) };
    match a.get(0) {
        None => as_system(),
        Some("user") => as_user(),
        Some("files") => with_session(a.get(1).unwrap_or("")),
        Some("job") => as_job(),
        Some("confined") => confined(),
        Some(_) => exit(2),
    }
    exit(0)
}
