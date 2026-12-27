//! Starts Linux programs (userland/linuxprog) from EL0 and checks what they are and are not, for the
//! boot test. The Linux program checks what it can see itself and says so with its exit status; this
//! one checks what its parent sees, and that the sandbox holds for it like for any other program.
//!
//! Without arguments it is a system process, which starts itself as an ordinary user for most of the
//! work (`user`). `confined` is for the kernel to start under a utility's name, with the write end of
//! a pipe as handle 0; it answers with `y` or `n`.
#![no_std]
#![no_main]

use userland::errno::{EFAULT, EINVAL};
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
    let mut argv = [PATH; 8];
    argv[1..=args.len()].copy_from_slice(args);
    let mut buf = [0u8; spawnargs::MAX_BYTES];
    let n = blob(&argv[..=args.len()], env, &mut buf);
    let (at, len) = (image.as_ptr() as u64, image.len() as u64);
    spawn_image_raw(at, len, &buf[..n], NO_CAP, 0)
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
    print("linux-probe: Linux programs OK\n");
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
        Some("confined") => confined(),
        Some(_) => exit(2),
    }
    exit(0)
}
