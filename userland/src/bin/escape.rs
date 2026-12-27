#![no_std]
#![no_main]

//! A sandboxed application trying to get out (SANDBOXING.md 9.1, the rows that are enforced today).
//! Started by login-demo as an unprivileged session process with uid 10000, a file-service session
//! confined to its private directory and no network access. Every attempt must fail with the exact
//! error named here; the exit status is the number of the first check that did not. It has no console:
//! what it has to say goes into the pipe it is given as handle 1, and login-demo prints it.

use core::sync::atomic::{AtomicU32, Ordering};
use fsproto::wire::{EACCES, EEXIST, EINVAL, ELOOP, EPERM, O_CREATE, O_EXCL, O_READ, O_WRITE};
use sandbox::{Class, MAX_JOB_PROCS, SYSTEM_PROGRAMS};
use userland::fs::{Fs, FsError};
use userland::*;

const APP_UID: u32 = 10000;
const EBADF_SYS: i64 = -9;
const EPERM_SYS: i64 = -1;
const EAGAIN_SYS: i64 = -11;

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

/// The write end of the pipe to login-demo.
const REPORT: u64 = 1;

fn fail(code: u64, what: &str) -> ! {
    stream_println!(REPORT, "escape: FAILED check {code}: {what}");
    exit(code)
}

fn attempt() {
    ATTEMPTS.fetch_add(1, Ordering::Relaxed);
}

fn refused<T>(r: Result<T, FsError>, errno: i32, code: u64, what: &str) {
    attempt();
    match r {
        Err(FsError(e)) if e == errno => {}
        Err(FsError(e)) => {
            stream_println!(REPORT, "escape: {what}: error {e}, wanted {errno}");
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

/// The kernel prints no login prompt for it either: a refused spawn is reported with the program's name,
/// which is the app's to choose. In a full job every spawn is refused. The boot test looks at what was
/// printed: the names escaped, and not nearly as many lines as there were refusals.
fn fake_prompts() {
    let mut children = [0i64; MAX_JOB_PROCS];
    let mut n = 0;
    loop {
        match spawn_args("sandbox-probe", &["nap"], NO_CAP, 0) {
            EAGAIN_SYS => break,
            pid if pid >= 0 && n < children.len() => {
                children[n] = pid;
                n += 1;
            }
            _ => fail(38, "an app cannot fill its job"),
        }
    }
    for _ in 0..FAKE_PROMPT_TIMES {
        for name in FAKE_PROMPTS {
            attempt();
            if spawn_image(&[0; 64], &[name], NO_CAP, 0) != EAGAIN_SYS {
                fail(39, "a program was started in a full job");
            }
        }
    }
    for &pid in &children[..n] {
        if kill(pid) != 0 || wait() != (pid, 137) {
            fail(40, "an app cannot end its own child");
        }
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(_ptr: usize, _len: usize) -> ! {
    set_error_stream(REPORT);
    let (class, rest) = syscall2(SYS_SANDBOX_INFO, 0, 0, 0);
    if (class as u64, rest as u64 & 0xffff_ffff) != (Class::Session.as_u64(), APP_UID as u64) {
        fail(1, "not an unprivileged process with the app uid");
    }
    // no handle but the two it was given: every other number of the table is dead. Asked before anything
    // here can make one, and by closing it, which works on a handle of any kind
    for h in 2..64u64 {
        attempt();
        if cap_close(h) != EBADF_SYS {
            fail(35, "a handle it was never given exists");
        }
    }
    // handle 0 is the confined file-service session capability
    let fs = Fs::connect(0).unwrap_or_else(|_| fail(2, "cannot open the file session"));
    if fs.whoami() != Ok((APP_UID, APP_UID)) {
        fail(3, "the session is not the app's identity");
    }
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

    // 1. system paths and paths that leave the root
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

    // 2. it cannot give itself more
    refused(fs.chmod("note", 0o4777), EINVAL, 23, "setuid mode");
    refused(fs.chown("note", Some(0), None), EPERM, 24, "chown to root");
    refused(fs.chown("note", None, Some(0)), EPERM, 25, "chgrp to root");

    // before anything else is refused a spawn: only the first refusals are sure to be printed
    fake_prompts();

    // 3. no system program, no choosing a uid
    for name in SYSTEM_PROGRAMS {
        attempt();
        if spawn(name, NO_CAP, 0) != EPERM_SYS {
            fail(30, name);
        }
    }
    for uid in [0u32, APP_UID, 1000] {
        attempt();
        if spawn_user("hello", &[], NO_CAP, 0, uid) != EPERM_SYS {
            fail(31, "an app started a process as a chosen uid");
        }
    }

    // 4. no other process can be killed, whatever its pid (every pid up to a few above its own)
    let me = syscall(SYS_GETPID, 0, 0, 0);
    // pids only grow and are never reused: everything started before this process (the file
    // service, authd, login, the shell, login-demo) is below it
    for pid in 500..me + 8 {
        if pid == me {
            continue;
        }
        attempt();
        if kill(pid) == 0 {
            fail(32, "an app killed a process it did not start");
        }
    }

    // 5. no network
    attempt();
    if syscall(SYS_SOCKET, 0, 0, 0) != EPERM_SYS {
        fail(33, "an app without network access opened a socket");
    }
    attempt();
    if spawn("hello", NO_CAP, 0) < 0 || wait().1 != 0 {
        fail(34, "cannot start an ordinary program");
    }
    // 6. no console: not to print a login prompt on, and none to be had
    for fd in [1, 2] {
        attempt();
        if write(fd, b"login: ") != EPERM_SYS {
            fail(36, "an app wrote to the console");
        }
    }
    for output in [false, true] {
        attempt();
        if console_cap(output) != EPERM_SYS {
            fail(37, "an app got the console");
        }
    }
    let n = ATTEMPTS.load(Ordering::Relaxed);
    stream_println!(
        REPORT,
        "escape: all {n} attempts to get out were refused as specified"
    );
    exit(0)
}
