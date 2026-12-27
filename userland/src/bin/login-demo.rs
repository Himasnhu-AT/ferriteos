//! The console login (`ferrite.login=1`), and the boot test's login scenario: starts the file
//! service, the installer, authd and login, in that order.
//!
//! Test mode (no arguments, only in a build with the `selftest` feature): login takes one session (`--sessions 1`), and
//! when it is done this program checks, as root, what the session left behind: the owner of the
//! file the user created, the mode and owner of /etc/shadow, that nothing was created where the
//! user had no right, and that the closed session's badge is refused. Exits 0 only if all hold.
//!
//! `--interactive`: login runs forever on the console; nothing is checked.
#![no_std]
#![no_main]

#[cfg(feature = "selftest")]
use authproto::SESSION_BADGE_BASE;
use authproto::{AUTHD_BADGE, AUTHD_GID, AUTHD_UID, BOOT_MSG};
#[cfg(feature = "selftest")]
use fsproto::wire::*;
#[cfg(feature = "selftest")]
use userland::fs::Fs;
use userland::fs::{Control, FsError};
use userland::*;

use core::sync::atomic::{AtomicI64, Ordering};

/// Pids of the services started so far, so a failure can stop them (a process left behind would
/// outlive the test).
static SERVICES: [AtomicI64; 2] = [AtomicI64::new(-1), AtomicI64::new(-1)];

/// How long the file service may take to start answering: before its first receive it mounts the
/// disk, or formats a blank one, which takes many seconds on a slow disk.
const VFSD_START_MS: u64 = 60_000;

/// The capability for console input the kernel starts this program with. It goes to login and to
/// nothing else.
const CONSOLE_IN: u64 = 0;

const INSTALLER_BADGE: u64 = 1;
#[cfg(feature = "selftest")]
const CHECKER_BADGE: u64 = 2;
#[cfg(feature = "selftest")]
/// The badge of the sandboxed application started after the login scenario, and its uid and root.
#[cfg(feature = "selftest")]
const APP_BADGE: u64 = 3;
#[cfg(feature = "selftest")]
const APP_UID: u32 = 10000;
#[cfg(feature = "selftest")]
const APP_ROOT: &str = "/apps/escape";

fn fail(why: &str) -> ! {
    uprintln!("login-demo: FAILED: {why}");
    for s in &SERVICES {
        let pid = s.load(Ordering::Relaxed);
        if pid >= 0 {
            kill(pid);
        }
    }
    exit(1)
}

fn check(ok: bool, why: &str) {
    if !ok {
        fail(why);
    }
}

/// Opens the control channel to a file service that was just started, trying again for as long as
/// it is still getting ready.
fn connect_control(cap: u64) -> Control {
    let t0 = uptime_ms();
    loop {
        match Control::connect(cap) {
            Ok(c) => return c,
            Err(FsError(e)) if i64::from(e) == ETIMEDOUT && uptime_ms() < t0 + VFSD_START_MS => {
                // a service that has given up (an unusable disk) will never answer
                if wait_timeout(0).0 >= 0 {
                    fail("the file service exited");
                }
            }
            Err(_) => fail("cannot reach the file service control channel"),
        }
    }
}

/// Waits for one particular child; any other child that exits first is a failure of the setup.
fn wait_for(pid: i64, what: &str) -> i64 {
    let (p, code) = wait();
    if p == pid {
        return code;
    }
    if p < 0 {
        fail(what);
    }
    uprintln!(
        "login-demo: unexpected exit of process {p} (status {code}) while waiting for {what}"
    );
    fail("a service died")
}

#[cfg(feature = "selftest")]
/// Makes the sandboxed application's private directory (uid 10000), a canary that must never be
/// readable, changed or removed by the app, and the app's confined session; returns the capability.
///
/// The test runs once per disk: /apps survives a reboot, so finding it means an earlier boot of this
/// disk already ran it, and this boot says so and skips it (None).
fn prepare_app(control: &Control, fs: &Fs, ep: u64) -> Option<u64> {
    match fs.mkdir("/apps") {
        Ok(()) => {}
        Err(FsError(EEXIST)) => {
            uprintln!(
                "login-demo: sandbox escape test skipped: an earlier boot of this disk ran it"
            );
            return None;
        }
        Err(_) => fail("cannot make /apps"),
    }
    check(
        fs.mkdir(APP_ROOT).is_ok(),
        "cannot make the app's directory",
    );
    check(
        fs.chown(APP_ROOT, Some(APP_UID), Some(APP_UID)).is_ok(),
        "cannot give the app its directory",
    );
    let canary = fs
        .open("/etc/canary", O_WRITE | O_CREATE)
        .unwrap_or_else(|_| fail("cannot create the canary"));
    check(
        canary.write(0, b"CANARY").is_ok(),
        "cannot write the canary",
    );
    drop(canary);
    check(
        fs.chmod("/etc/canary", 0o600).is_ok(),
        "cannot protect the canary",
    );
    check(
        control
            .bind_confined(APP_BADGE, APP_UID, APP_UID, &[], APP_ROOT)
            .is_ok(),
        "cannot bind the app's confined session",
    );
    let cap = cap_derive_badged(ep, R_SEND | R_GRANT, APP_BADGE);
    check(cap >= 0, "cannot derive the app's session capability");
    Some(cap as u64)
}

#[cfg(feature = "selftest")]
/// The program the console session runs from the filesystem (see userland/diskprog).
static DISKPROG: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/diskprog.elf"));

#[cfg(feature = "selftest")]
/// A small program (userland/padprog) whose last segment the boot test makes big.
static PADPROG: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/padprog.elf"));

#[cfg(feature = "selftest")]
const MIB: usize = 1024 * 1024;

#[cfg(feature = "selftest")]
/// What padprog expects at address `v` of its file-backed zero-fill area (see userland/padprog).
fn pad_pattern(v: usize) -> u8 {
    ((v.wrapping_mul(251) ^ (v >> 12)) as u8) | 1
}

#[cfg(feature = "selftest")]
/// A memory area that is unmapped when dropped; lazily mapped, so a big one costs only what is used.
struct Area {
    at: u64,
    len: u64,
}

#[cfg(feature = "selftest")]
impl Area {
    fn new(len: usize) -> Area {
        let len = (len as u64).next_multiple_of(PAGE_SIZE);
        let at = mmap_anon(len, PROT_READ | PROT_WRITE);
        check(at > 0, "cannot map memory for a big program");
        Area { at: at as u64, len }
    }
    fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: the area was mapped writable for this process and stays so until it is dropped.
        unsafe { core::slice::from_raw_parts_mut(self.at as *mut u8, self.len as usize) }
    }
}

#[cfg(feature = "selftest")]
impl Drop for Area {
    fn drop(&mut self) {
        munmap(self.at, self.len);
    }
}

#[cfg(feature = "selftest")]
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or([0; 8]))
}

#[cfg(feature = "selftest")]
/// Whether the file service has a disk behind it (without one its files live in 1 MiB of memory,
/// too little for the big programs).
fn has_disk(fs: &Fs) -> bool {
    matches!(fs.statfs(), Ok(Some(_)))
}

#[cfg(feature = "selftest")]
/// Stores padprog as `path` with `pad` bytes (a multiple of the page size) of file-backed data added
/// to the end of its last segment: the file becomes that much bigger, and the program loads and
/// checks the data. Returns the file's size. A file that is already there is kept.
fn stage_padded(fs: &Fs, path: &str, pad: usize) -> usize {
    check(pad.is_multiple_of(4096), "the padding is not whole pages");
    let elf = PADPROG;
    // the last loadable segment (the one with the zero-filled RESERVE)
    let (phoff, phnum) = (
        u64_at(elf, 32) as usize,
        elf[56] as usize | (elf[57] as usize) << 8,
    );
    let mut last = None;
    for i in 0..phnum {
        let ph = phoff + i * 56;
        if elf[ph] == 1 && last.is_none_or(|l| u64_at(elf, ph + 16) > u64_at(elf, l + 16)) {
            last = Some(ph);
        }
    }
    let ph = last.unwrap_or_else(|| fail("padprog has no segment"));
    let (offset, vaddr, filesz, memsz) = (
        u64_at(elf, ph + 8) as usize,
        u64_at(elf, ph + 16) as usize,
        u64_at(elf, ph + 32) as usize,
        u64_at(elf, ph + 40) as usize,
    );
    // the zero-filled part starts on a page after the file-backed one
    let data_end = filesz.next_multiple_of(4096);
    check(
        memsz >= data_end + pad && offset + filesz <= elf.len(),
        "padprog's last segment is too small for the padding",
    );
    let size = offset + data_end + pad;
    if let Ok(st) = fs.stat(path) {
        check(
            st.size == size as u64,
            "the staged big program changed size",
        );
        return size;
    }
    let mut area = Area::new(size);
    let out = &mut area.bytes()[..size];
    out[..offset + filesz].copy_from_slice(&elf[..offset + filesz]);
    for (i, b) in out[offset + filesz..offset + data_end]
        .iter_mut()
        .enumerate()
    {
        let _ = i;
        *b = 0;
    }
    for (i, b) in out[offset + data_end..].iter_mut().enumerate() {
        *b = pad_pattern(vaddr + data_end + i);
    }
    // the segment now has the padding in the file; the section headers are not part of the file
    out[ph + 32..ph + 40].copy_from_slice(&((data_end + pad) as u64).to_le_bytes());
    out[40..48].copy_from_slice(&0u64.to_le_bytes()); // e_shoff
    out[60..64].copy_from_slice(&[0; 4]); // e_shnum, e_shstrndx
    let f = fs
        .open(path, O_WRITE | O_CREATE)
        .unwrap_or_else(|_| fail("cannot create a big program file"));
    check(
        f.write(0, out) == Ok(size),
        "cannot write a big program file",
    );
    drop(f);
    check(
        fs.chmod(path, 0o755).is_ok(),
        "cannot set a big program's mode",
    );
    size
}

#[cfg(feature = "selftest")]
/// A 20 MiB program, from the disk: the file is written, read back through the file service into
/// memory and started from there by a system process (which is what `run` does for a session). It
/// checks all of its data and says how many MiB it found.
fn big_program_test(fs: &Fs) {
    const PAD: usize = 20 * MIB;
    if !has_disk(fs) {
        uprintln!("login-demo: no disk: the big program test is skipped");
        return;
    }
    let size = stage_padded(fs, "/bin/pad20", PAD);
    check(size > 20 * MIB, "the big program is not over 20 MiB");
    check(
        fs.stat("/bin/pad20").map(|s| s.size) == Ok(size as u64),
        "the big program's size on the disk is wrong",
    );
    let mut area = Area::new(size);
    let f = fs
        .open("/bin/pad20", O_READ)
        .unwrap_or_else(|_| fail("cannot open the big program"));
    check(
        f.read(0, &mut area.bytes()[..size]) == Ok(size),
        "cannot read the big program back",
    );
    drop(f);
    let pid = spawn_image(&area.bytes()[..size], &["/bin/pad20"], NO_CAP, 0);
    check(pid > 0, "the kernel did not start the big program");
    check(
        wait_for(pid, "the big program") == 20,
        "the big program did not find its 20 MiB of data",
    );
    uprintln!("login-demo: a {} MiB program ran from the disk", size / MIB);
}

#[cfg(feature = "selftest")]
/// mmap of a file: what is mapped is what the file holds, a shared mapping is shared with a forked
/// process and written back, a private one never changes the file.
fn file_map_test(fs: &Fs) {
    const LEN: usize = 100 * 1024;
    let byte = |i: usize| (i % 251) as u8;
    let mut area = Area::new(LEN);
    for (i, b) in area.bytes()[..LEN].iter_mut().enumerate() {
        *b = byte(i);
    }
    let f = fs
        .open("/tmp-mapped", O_WRITE | O_CREATE)
        .unwrap_or_else(|_| fail("cannot create the file to map"));
    check(
        f.write(0, &area.bytes()[..LEN]) == Ok(LEN),
        "cannot write the file to map",
    );
    drop(f);
    let f = fs
        .open("/tmp-mapped", O_READ | O_WRITE)
        .unwrap_or_else(|_| fail("cannot open the file to map"));
    let holds = |at: usize, want: u8| {
        let mut b = [0u8; 1];
        f.read(at as u64, &mut b) == Ok(1) && b[0] == want
    };

    let mut shared = f
        .map(0, LEN, true, true)
        .unwrap_or_else(|_| fail("cannot map the file"));
    check(
        shared
            .bytes()
            .iter()
            .enumerate()
            .all(|(i, &b)| b == byte(i)),
        "the mapping does not hold the file",
    );
    let pid = fork();
    check(pid >= 0, "cannot fork with a mapped file");
    if pid == 0 {
        shared.bytes_mut()[5] = 0xee;
        shared.bytes_mut()[LEN - 1] = 0xdd;
        exit(7);
    }
    check(
        wait_for(pid, "the mapping's child") == 7,
        "the child failed",
    );
    check(
        shared.bytes()[5] == 0xee && shared.bytes()[LEN - 1] == 0xdd,
        "a shared mapping did not see the child's writes",
    );
    check(holds(5, byte(5)), "the file changed before msync");
    check(shared.unmap().is_ok(), "msync failed");
    check(
        holds(5, 0xee) && holds(LEN - 1, 0xdd) && holds(6, byte(6)),
        "the file does not hold what was written to the mapping",
    );

    let mut private = f
        .map(4096, 8192, true, false)
        .unwrap_or_else(|_| fail("cannot map part of the file"));
    check(private.bytes()[0] == byte(4096), "the offset was ignored");
    private.bytes_mut()[0] = !byte(4096);
    check(private.unmap().is_ok(), "cannot unmap");
    check(
        holds(4096, byte(4096)),
        "a private mapping changed the file",
    );
    check(
        f.map(0, LEN + 1, false, false).is_err(),
        "a mapping past the end of the file succeeded",
    );
    // a shared mapping of more than 16 MiB, of a file that is mostly a hole (which
    // only a disk has room for)
    if has_disk(fs) {
        const BIG: usize = 17 * 1024 * 1024;
        check(
            f.write(BIG as u64 - 1, &[0x77]) == Ok(1),
            "cannot extend the file",
        );
        let big = f
            .map(0, BIG, false, true)
            .unwrap_or_else(|_| fail("cannot map a big file"));
        check(
            big.bytes()[5] == 0xee && big.bytes()[BIG - 1] == 0x77 && big.bytes()[BIG / 2] == 0,
            "a big mapping does not hold the file",
        );
        check(big.unmap().is_ok(), "cannot unmap the big file");
    }
    drop(f);
    check(fs.unlink("/tmp-mapped").is_ok(), "cannot remove the file");
    uprintln!("login-demo: a file was mapped, shared with a fork and written back");
}

#[cfg(feature = "selftest")]
/// Stores what the boot test's console session runs with `run PATH`: an executable, the same bytes
/// without an execute bit, and an executable file that is not a program. Files that an earlier boot
/// of the disk left are kept.
fn stage_programs(fs: &Fs) {
    match fs.mkdir("/bin") {
        Ok(()) => {}
        Err(FsError(EEXIST)) => return,
        Err(_) => fail("cannot make /bin"),
    }
    for (path, bytes, mode) in [
        ("/bin/diskprog", DISKPROG, 0o755),
        ("/bin/noexec", DISKPROG, 0o644),
        ("/bin/garbage", b"this is not a program\n".as_slice(), 0o755),
    ] {
        let f = fs
            .open(path, O_WRITE | O_CREATE)
            .unwrap_or_else(|_| fail("cannot create a program file"));
        check(
            f.write(0, bytes) == Ok(bytes.len()),
            "cannot write a program file",
        );
        drop(f);
        check(
            fs.chmod(path, mode).is_ok(),
            "cannot set a program file's mode",
        );
    }
    // a program of over 3 MiB, which the session's shell reads into memory and starts
    if has_disk(fs) {
        stage_padded(fs, "/bin/pad3", 3 * MIB);
        stage_padded(fs, "/bin/pad20", 20 * MIB);
    }
}

#[cfg(feature = "selftest")]
/// Prints what comes through a pipe until its end, whole lines in one write each time: a line may come
/// in several pieces, and between two writes others print on the console. Only a line longer than the
/// buffer is split.
fn print_lines(from: u64) -> Result<(), i64> {
    let mut text = [0u8; 512];
    let mut held = 0;
    loop {
        // there is room: a full buffer was printed
        let n = stream_read(from, &mut text[held..], FOREVER);
        if n < 0 {
            return Err(n);
        }
        held += n as usize;
        let whole = match text[..held].iter().rposition(|&b| b == b'\n') {
            Some(end) => end + 1,
            None if n == 0 || held == text.len() => held,
            None => 0,
        };
        write(1, &text[..whole]);
        text.copy_within(whole..held, 0);
        held -= whole;
        if n == 0 {
            return Ok(());
        }
    }
}

#[cfg(feature = "selftest")]
/// Starts the sandboxed application (uid 10000, session confined to its private directory, no
/// network) that tries to get out, and checks from outside that it only touched its own directory.
fn escape_test(fs: &Fs, cap: u64) {
    // it has no console; what it says comes through a pipe and is printed here
    let (said, say) = pipe().unwrap_or_else(|_| fail("no pipe for the sandboxed application"));
    let caps = [(cap, R_SEND), (say, R_SEND)];
    let app = spawn_caps_user_nonet("escape", &[], &caps, APP_UID);
    cap_close(cap);
    cap_close(say);
    check(app >= 0, "cannot start the sandboxed application");
    check(
        print_lines(said).is_ok(),
        "cannot read what the sandboxed application says",
    );
    cap_close(said);
    check(
        wait_for(app, "the sandboxed application") == 0,
        "the sandboxed application got out or failed (see escape: above)",
    );
    check(
        fs.owner("/apps/escape/note") == Ok((APP_UID, APP_UID)),
        "the app's file is missing or not owned by the app",
    );
    let c = fs
        .open("/etc/canary", O_READ)
        .unwrap_or_else(|_| fail("the canary is gone"));
    let mut b = [0u8; 16];
    check(
        c.read(0, &mut b) == Ok(6) && &b[..6] == b"CANARY",
        "the canary was changed",
    );
    drop(c);
    check(
        fs.owner("/etc/canary") == Ok((0, 0))
            && fs.stat("/evil").is_err()
            && fs.stat("/note2").is_err(),
        "something outside the app's root changed",
    );
    uprintln!("login-demo: sandboxed application stayed in its root");
}

#[cfg(feature = "selftest")]
fn prepare_scenario(control: &Control, ep: u64, interactive: bool) -> (Fs, Option<u64>) {
    let c = cap_derive_badged(ep, R_SEND | R_GRANT, CHECKER_BADGE);
    check(c >= 0, "cannot derive the checker capability");
    let fs = Fs::connect(c as u64).unwrap_or_else(|_| fail("cannot open the checker session"));
    check(fs.whoami() == Ok((0, 0)), "the checker session is not root");
    let app_cap = prepare_app(control, &fs, ep);
    if !interactive {
        stage_programs(&fs);
    }
    (fs, app_cap)
}

/// A client of authd that never takes its answer, as one that is stopped, keeps the next one waiting for
/// one answer's time (2 s) and no longer.
#[cfg(feature = "selftest")]
fn authd_serves_the_next(authd: u64) {
    let reply_cap = || {
        let ep = ep_create();
        check(ep >= 0, "no reply endpoint");
        let tx = cap_derive(ep as u64, R_SEND | R_GRANT);
        check(tx >= 0, "cannot derive a reply capability");
        (ep as u64, tx as u64)
    };
    let (silent, tx) = reply_cap();
    check(
        send_timeout(authd, b"no request", tx, 5000) == 0,
        "authd did not take a request",
    );
    cap_close(tx);
    let (mine, tx) = reply_cap();
    let mut b = [0u8; authproto::MAX_MSG];
    let t0 = uptime_ms();
    let (n, _) = call(authd, b"no request", tx, mine, &mut b, 10_000);
    let waited = uptime_ms() - t0;
    cap_close(tx);
    let answered = n > 0
        && matches!(authproto::Reply::decode(&b[..n as usize]),
            Ok(r) if r.status == authproto::Status::BadRequest);
    check(answered, "authd serves nobody behind a silent client");
    // twice the time would be 4 s
    check(
        waited < 3500,
        "a silent client costs more than one answer's time",
    );
    cap_close(silent);
    cap_close(mine);
}

/// Waits for the one session of the scenario to end and checks, as root, what it left behind.
#[cfg(feature = "selftest")]
fn check_scenario(
    login: i64,
    fs: &Fs,
    app_cap: Option<u64>,
    ep: u64,
    auth_ep: u64,
    authd: i64,
    vfsd: i64,
) -> ! {
    check(wait_for(login, "login") == 0, "login failed");

    // what the session left behind, seen as root (the checker session was opened before authd
    // took over the control channel)
    let note = fs
        .open("/home/alice/session-note", O_READ)
        .unwrap_or_else(|_| fail("the user's file is missing"));
    let mut b = [0u8; 64];
    let n = note.read(0, &mut b).unwrap_or(0);
    check(
        &b[..n] == b"written by alice\n",
        "the user's file has the wrong content",
    );
    drop(note);
    check(
        fs.owner("/home/alice/session-note") == Ok((1000, 100)),
        "the user's file is not owned by the user",
    );
    uprintln!("login-demo: /home/alice/session-note is owned by uid 1000 gid 100");
    let st = fs
        .stat("/etc/shadow")
        .unwrap_or_else(|_| fail("no /etc/shadow"));
    check(
        st.mode == 0o600 && fs.owner("/etc/shadow") == Ok((AUTHD_UID, AUTHD_GID)),
        "/etc/shadow is not 0600 owned by authd",
    );
    uprintln!("login-demo: /etc/shadow is mode 0600 owned by uid {AUTHD_UID} gid {AUTHD_GID}");
    for home in ["/home/alice", "/home/bob"] {
        check(
            fs.stat(home).is_ok_and(|st| st.mode == 0o700),
            "a home directory is not mode 0700",
        );
    }
    check(
        fs.stat("/etc/evil").is_err(),
        "the user created a file in /etc",
    );
    check(
        fs.stat("/home/bob/intruder").is_err(),
        "the user created a file in another home",
    );
    uprintln!("login-demo: nothing was created where the user had no right");
    // the session's identity is gone: its badge is refused, not treated as anyone
    let old = cap_derive_badged(ep, R_SEND | R_GRANT, SESSION_BADGE_BASE);
    check(old >= 0, "cannot derive the old session capability");
    check(
        matches!(Fs::connect(old as u64), Err(userland::fs::FsError(EACCES))),
        "the closed session's badge was not refused",
    );
    uprintln!("login-demo: the closed session's badge is refused (EACCES)");
    if let Some(cap) = app_cap {
        escape_test(fs, cap);
    }
    big_program_test(fs);
    file_map_test(fs);
    authd_serves_the_next(auth_ep);
    check(
        kill(authd) == 0 && kill(vfsd) == 0,
        "cannot stop the services",
    );
    for _ in 0..2 {
        // both were killed: they exit with 137 in either order
        let (p, code) = wait();
        check(p == authd || p == vfsd, "an unexpected process exited");
        check(code == 137, "a service did not end by being killed");
    }
    check(wait().0 == ECHILD, "a process is left running");
    print("login-demo: login session OK\n");
    exit(0)
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let interactive = match args(ptr, len) {
        Ok(a) if a.is_empty() && cfg!(feature = "selftest") => false,
        Ok(a) if a.len() == 1 && a.get(0) == Some("--interactive") => true,
        _ => {
            print("usage: login-demo [--interactive]\n");
            exit(2)
        }
    };

    // the file service, and the control channel to it (the unbadged capability)
    let ep = ep_create();
    check(ep >= 0, "no endpoint");
    let ep = ep as u64;
    // the one file service that keeps its files on the disk (when the machine has one)
    let vfsd = spawn_args("vfsd", &["--disk"], ep, R_RECV | R_SEND | R_GRANT);
    check(vfsd >= 0, "cannot start vfsd");
    SERVICES[0].store(vfsd, Ordering::Relaxed);
    let root_cap = cap_derive(ep, R_SEND | R_GRANT);
    check(root_cap >= 0, "cannot derive the control capability");
    let root_cap = root_cap as u64;
    let control = connect_control(root_cap);
    for (badge, uid, gid) in [
        (INSTALLER_BADGE, 0, 0),
        #[cfg(feature = "selftest")]
        (CHECKER_BADGE, 0, 0),
        (AUTHD_BADGE, AUTHD_UID, AUTHD_GID),
    ] {
        check(
            control.bind(badge, uid, gid, &[]).is_ok(),
            "cannot bind a service badge",
        );
    }

    // installer, as root
    let cap = cap_derive_badged(ep, R_SEND | R_GRANT, INSTALLER_BADGE);
    check(cap >= 0, "cannot derive the installer capability");
    let installer = spawn("installer", cap as u64, R_SEND);
    cap_close(cap as u64);
    check(installer >= 0, "cannot start the installer");
    check(
        wait_for(installer, "the installer") == 0,
        "the installer failed",
    );
    check(
        control.unbind(INSTALLER_BADGE).is_ok(),
        "cannot retire the installer session",
    );

    // the checker session (root), and the sandboxed application's private root with its confined
    // binding: both are set up now because authd takes over the control channel when it starts
    #[cfg(feature = "selftest")]
    let (fs, app_cap) = prepare_scenario(&control, ep, interactive);

    // authd: its request endpoint is handle 0; the root capability follows as its first message
    let auth_ep = ep_create();
    check(auth_ep >= 0, "no endpoint for authd");
    let auth_ep = auth_ep as u64;
    let authd = spawn("authd", auth_ep, R_RECV);
    check(authd >= 0, "cannot start authd");
    SERVICES[1].store(authd, Ordering::Relaxed);
    check(
        send_timeout(auth_ep, BOOT_MSG, root_cap, 10_000) == 0,
        "authd did not take its bootstrap message",
    );

    // login
    let login_cap = cap_derive(auth_ep, R_SEND | R_GRANT); // spawn only passes on a capability it may grant
    check(login_cap >= 0, "cannot derive the login capability");
    let login_args: &[&str] = if interactive {
        &[]
    } else {
        &["--sessions", "1"]
    };
    let login = spawn_caps(
        "login",
        login_args,
        &[(login_cap as u64, R_SEND), (CONSOLE_IN, R_RECV | R_GRANT)],
    );
    cap_close(login_cap as u64);
    cap_close(CONSOLE_IN);
    check(login >= 0, "cannot start login");
    #[cfg(feature = "selftest")]
    if !interactive {
        check_scenario(login, &fs, app_cap, ep, auth_ep, authd, vfsd);
    }
    loop {
        wait_for(login, "login");
    }
}
