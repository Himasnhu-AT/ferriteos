//! Checks SYS_SPAWN_IMAGE (starting a program from bytes in memory) from EL0, for the boot test.
//!
//! Without arguments it must be a system process: it checks what such a caller gets, then starts
//! itself as an ordinary user for the rest (`user`). `confined` is for the kernel to start under a
//! utility's name, with the write end of a pipe as handle 0; it answers with `y` or `n`.
//!
//! What is started is userland/diskprog in its `probe` mode, whose exit status says who it was.
#![no_std]
#![no_main]

use userland::errno::{EFAULT, EINVAL, EPERM};
use userland::*;

static DISKPROG: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/diskprog.elf"));

const E2BIG: i64 = -7;
const EAGAIN: i64 = -11;
const ENOMEM: i64 = -12;
const UID: u32 = 1000;
const SESSION: i64 = 2;
// bits of diskprog's probe status
const NO_DISK: i64 = 1 << 2;
const NO_NET: i64 = 1 << 3;
const CONFINED: i64 = 1 << 5;
/// What an ordinary program of this user looks like: it has the console and is not confined.
const PLAIN: i64 = SESSION | NO_DISK | (UID as i64) << 8;

fn check(ok: bool, what: &str) {
    if !ok {
        uprintln!("exec-probe: FAILED: {what}");
        exit(1)
    }
}

/// Starts diskprog in probe mode under `path` and returns its exit status, or the spawn's error.
fn probe(path: &str, mask: u64) -> Result<i64, i64> {
    let pid = spawn_image(DISKPROG, &[path, "probe"], NO_CAP, mask);
    if pid < 0 {
        return Err(pid);
    }
    let (p, code) = wait();
    check(p == pid, "wait returned another process");
    Ok(code)
}

fn refused(image: &[u8], argv: &[&str], cap: u64, mask: u64, with: i64, what: &str) {
    let r = spawn_image(image, argv, cap, mask);
    if r >= 0 {
        uprintln!("exec-probe: FAILED: {what}: it was started");
        kill(r);
        exit(1)
    }
    if r != with {
        uprintln!("exec-probe: FAILED: {what}: error {r}, expected {with}");
        exit(1)
    }
}

/// Fills the job's page quota with mapped shared memory until less than `leave` pages are free.
/// Returns how many objects it mapped, at SHM_BASE + i * 16 pages.
fn fill_job(leave: u64) -> u64 {
    let mut n = 0;
    loop {
        let (used, limit) = job_pages();
        let free = limit - used;
        if free < leave + 2 {
            return n;
        }
        // big objects first, then single pages (a mapping can need a page table as well)
        let h = shm_create(if free >= leave + 18 { 16 } else { 1 });
        check(h >= 0, "cannot create shared memory below the quota");
        check(
            shm_map(h as u64, SHM_BASE + n * 16 * 4096) == 0,
            "cannot map shared memory below the quota",
        );
        cap_close(h as u64);
        n += 1;
    }
}

fn hostile() {
    let argv: &[&str] = &["/t/prog"];
    refused(b"", argv, NO_CAP, 0, EINVAL, "an empty image");
    refused(b"#!/bin/sh\n", argv, NO_CAP, 0, EINVAL, "a script");
    for n in [4, 63, 64, 100, DISKPROG.len() / 2] {
        refused(&DISKPROG[..n], argv, NO_CAP, 0, EINVAL, "a truncated image");
    }
    let mut head = [0u8; 512];
    for (at, what) in [
        (32, "a program header offset of u64::MAX"),
        (24, "an entry point of u64::MAX"),
        (64 + 16, "a segment address of u64::MAX"),
        (64 + 40, "a segment size of u64::MAX"),
    ] {
        head.copy_from_slice(&DISKPROG[..512]);
        head[at..at + 8].fill(0xff);
        refused(&head, argv, NO_CAP, 0, EINVAL, what);
    }
    let blob = b"/t/prog\0";
    let raw = |ptr: u64, len: u64| spawn_image_raw(ptr, len, blob, NO_CAP, 0);
    check(raw(0, 4096) == EFAULT, "an unmapped image");
    check(
        raw(0xffff_ff80_4008_0000, 4096) == EFAULT,
        "an image in kernel memory",
    );
    check(
        raw(u64::MAX - 8, 4096) == EFAULT,
        "an image that wraps around",
    );
    let ptr = DISKPROG.as_ptr() as u64;
    check(
        raw(ptr, spawnargs::MAX_IMAGE as u64 + 1) == E2BIG,
        "an image over the size limit",
    );
    check(raw(ptr, u64::MAX) == E2BIG, "an image of u64::MAX bytes");
    let len = DISKPROG.len() as u64;
    check(
        spawn_image_raw(ptr, len, b"", NO_CAP, 0) == EINVAL,
        "no name",
    );
    check(
        spawn_image_raw(ptr, len, b"/t/prog", NO_CAP, 0) == EINVAL,
        "an unterminated name",
    );
    check(
        spawn_image_raw(ptr, len, blob, NO_CAP, 1 << 40) == EINVAL,
        "an unknown option bit",
    );
    // the names the kernel gives a meaning cannot be asked for
    for name in [
        "vfsd",
        "authd",
        "init",
        "login",
        "ls",
        "kill",
        "exec-probe",
        "t/prog",
    ] {
        refused(DISKPROG, &[name, "probe"], NO_CAP, 0, EINVAL, name);
    }
    refused(
        DISKPROG,
        &["/t/a\nb"],
        NO_CAP,
        0,
        EINVAL,
        "a name with a newline",
    );
}

fn as_system() {
    check(job_pages().1 > 0, "no job information");
    hostile();
    // a system process gets an ordinary process with its own uid, never a system one, also when
    // the file is called like a system program
    for path in ["/t/prog", "/bin/vfsd", "/bin/authd"] {
        check(
            probe(path, 0) == Ok(SESSION | NO_DISK),
            "a system caller's program is not an ordinary process",
        );
    }
    let pid = spawn_user_printing("exec-probe", &["user"], UID);
    check(pid >= 0, "cannot start the user half");
    let (p, code) = wait();
    check(p == pid && code == 0, "the user half failed");
    print("exec-probe: programs from memory OK\n");
}

fn as_user() {
    hostile();
    check(
        probe("/t/prog", 0) == Ok(PLAIN),
        "uid, class or rights of a program",
    );
    check(
        probe("/bin/ls", 0) == Ok(PLAIN),
        "a file called ls was treated as the utility",
    );
    check(
        probe("/t/prog", SPAWN_NO_NET) == Ok(PLAIN | NO_NET),
        "network was not withheld",
    );

    // a capability is passed on only if the caller may pass it on
    let ep = ep_create();
    check(ep >= 0, "no endpoint");
    let fixed = cap_derive(ep as u64, R_SEND);
    check(fixed >= 0, "cannot derive");
    refused(
        DISKPROG,
        &["/t/prog"],
        fixed as u64,
        R_SEND,
        EPERM,
        "a capability without the grant right",
    );
    cap_close(fixed as u64);
    cap_close(ep as u64);

    // the job's process limit
    let mut children = [0i64; 40];
    let mut n = 0;
    loop {
        let pid = spawn("spin", NO_CAP, 0);
        if pid < 0 {
            check(pid == EAGAIN, "filling the job ended with another error");
            break;
        }
        check(n < children.len(), "the job has no process limit");
        children[n] = pid;
        n += 1;
    }
    refused(
        DISKPROG,
        &["/t/prog", "probe"],
        NO_CAP,
        0,
        EAGAIN,
        "a program in a full job",
    );
    // that is said before the image is copied, so what is in it does not matter
    refused(
        b"#!/bin/sh\n",
        &["/t/prog"],
        NO_CAP,
        0,
        EAGAIN,
        "a script in a full job",
    );
    check(
        spawn_image_raw(0, 4096, b"/t/prog\0", NO_CAP, 0) == EFAULT,
        "an unmapped image in a full job",
    );
    for &pid in &children[..n] {
        check(kill(pid) == 0, "cannot kill a child");
    }
    for _ in 0..n {
        check(wait().1 == 137, "a child did not end by being killed");
    }

    // the job's memory quota: the child needs at least its stack (32 pages)
    let mapped = fill_job(24);
    refused(
        DISKPROG,
        &["/t/prog", "probe"],
        NO_CAP,
        0,
        ENOMEM,
        "a program over the job's memory quota",
    );
    for i in 0..mapped {
        check(shm_unmap(SHM_BASE + i * 16 * 4096) == 0, "cannot unmap");
    }
    check(
        probe("/t/prog", 0) == Ok(PLAIN),
        "a program after the quota was released",
    );

    // network access once dropped does not come back
    check(net_drop() == 0, "net_drop");
    check(
        probe("/t/prog", 0) == Ok(PLAIN | NO_NET),
        "a program got network access its parent had given up",
    );
}

fn confined() {
    let ok = probe("/t/prog", 0).is_ok_and(|code| code & CONFINED != 0);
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
