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
use userland::fs::{AppControl, Fs};
use userland::fs::{Control, FsError};
use userland::*;

use core::sync::atomic::{AtomicI64, Ordering};

#[cfg(all(feature = "selftest", feature = "dev-accounts"))]
#[path = "demo/units.rs"]
mod services;

/// The library with the messages of the service manager can allocate, so there must be an allocator. What
/// is used of it here does not, and this one has no memory to give.
#[cfg(all(feature = "selftest", feature = "dev-accounts"))]
#[global_allocator]
static NO_HEAP: linked_list_allocator::LockedHeap = linked_list_allocator::LockedHeap::empty();

/// Pids of the services started so far, so a failure can stop them (a process left behind would
/// outlive the test).
static SERVICES: [AtomicI64; 2] = [const { AtomicI64::new(-1) }; 2];
static AUDITD: Auditd = Auditd::new();

/// How long the file service may take to start answering: before its first receive it mounts the
/// disk, or formats a blank one, which takes many seconds on a slow disk.
const VFSD_START_MS: u64 = 60_000;
/// How long a check waits for something that has to happen. Only a failing test waits this long.
#[cfg(feature = "selftest")]
const PATIENCE_MS: u64 = 60_000;

/// The capability for console input the kernel starts this program with. It goes to login and to
/// nothing else.
const CONSOLE_IN: u64 = 0;
/// The service registry, which the kernel gives this program too.
const REGISTRY: u64 = 1;

const INSTALLER_BADGE: u64 = 1;
#[cfg(feature = "selftest")]
const CHECKER_BADGE: u64 = 2;
#[cfg(feature = "selftest")]
/// The uid of the sandboxed application started after the login scenario, and its root.
const APP_UID: u32 = 10000;
#[cfg(feature = "selftest")]
const APP_ROOT: &str = "/apps/escape";
#[cfg(feature = "selftest")]
/// A file of root's that lies in the application's directory by mistake.
const GRANTED: &str = "/apps/escape/granted/shadow";

fn fail(why: &str) -> ! {
    uprintln!("login-demo: FAILED: {why}");
    AUDITD.stop();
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

#[cfg(feature = "selftest")]
/// Finds the login service by its name, as a client will, and asks it something.
fn ask_registered_authd() {
    let authd = service_connect(REGISTRY, "authd");
    check(authd >= 0, "the login service is not found by its name");
    // an answer that decodes is what counts
    let (_, _, cap) = ask_login_service(authd as u64, &authproto::Request::Setup);
    check(cap < 0, "the login service gave a capability away");
    cap_close(authd as u64);
}

/// Waits for one particular child; any other child that exits first is a failure of the setup, except the
/// audit service, which is started again.
fn wait_for(pid: i64, what: &str) -> i64 {
    let (p, code) = loop {
        let ended = wait();
        if !AUDITD.ended("login-demo", ended.0) {
            break ended;
        }
    };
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
/// Makes the sandboxed application's private directory (uid 10000) with things in it that it must not
/// get past, and a canary that must never be readable, changed or removed by it. Returns the file
/// service's control channel for applications.
///
/// The test runs once per disk: /apps survives a reboot, so finding it means an earlier boot of this
/// disk already ran it, and this boot says so and skips it (None).
fn prepare_app(fs: &Fs, ep: u64) -> Option<AppControl> {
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
    // root's own file by mistake inside the app's directory, and links out of it
    check(
        fs.mkdir("/apps/escape/granted").is_ok()
            && fs.symlink("/etc/shadow", "/apps/escape/trap-abs").is_ok()
            && fs.symlink("../..", "/apps/escape/trap-up").is_ok(),
        "cannot prepare the app's directory",
    );
    for path in ["/etc/canary", GRANTED] {
        let canary = fs
            .open(path, O_WRITE | O_CREATE)
            .unwrap_or_else(|_| fail("cannot create the canary"));
        check(
            canary.write(0, b"CANARY").is_ok(),
            "cannot write the canary",
        );
        drop(canary);
        check(fs.chmod(path, 0o600).is_ok(), "cannot protect the canary");
    }
    let cap = cap_derive_badged(ep, R_SEND | R_GRANT, CONTROL_APPS);
    check(cap >= 0, "cannot derive the applications' control channel");
    Some(channel_test(cap as u64, fs))
}

#[cfg(feature = "selftest")]
/// A client of the session behind `cap` that is written out by hand. Unlike [Fs] it maps no buffer here, so
/// there can be several beside the open [Fs], which has its own at the only address there is for one.
struct RawClient {
    cap: u64,
    reply: u64,
}

#[cfg(feature = "selftest")]
impl RawClient {
    fn new(cap: u64) -> RawClient {
        let reply = ep_create();
        check(reply >= 0, "no endpoint for a client");
        RawClient {
            cap,
            reply: reply as u64,
        }
    }

    /// The status of the answer, and the capability that came with it (or a negative number).
    fn ask(&self, r: Request, xfer: u64) -> (i32, i64) {
        let mut m = [0u8; MAX_MSG];
        let n = r
            .encode(&mut m)
            .unwrap_or_else(|_| fail("cannot encode a request"));
        check(
            send_timeout(self.cap, &m[..n], xfer, CALL_TIMEOUT_MS) == 0,
            "the file service takes no request of a client",
        );
        let (n, got) = recv_reply(self.reply, &mut m, CALL_TIMEOUT_MS);
        check(n > 0, "the file service does not answer a client");
        let r = Reply::decode(&m[..n as usize])
            .unwrap_or_else(|_| fail("the file service's answer is malformed"));
        (r.status, got)
    }

    /// OK, or EACCES if there is no such session.
    fn attach(&self) -> i32 {
        let tx = cap_derive(self.reply, R_SEND | R_GRANT) as u64;
        let status = self.ask(Request::AttachReply, tx).0;
        cap_close(tx);
        status
    }

    fn attach_buffer(&self) -> i32 {
        let shm = shm_create(BUF_PAGES as u64);
        check(shm >= 0, "no buffer for a client");
        let pages = BUF_PAGES as u32;
        let status = self.ask(Request::AttachShm { pages }, shm as u64).0;
        cap_close(shm as u64);
        status
    }
}

#[cfg(feature = "selftest")]
impl Drop for RawClient {
    fn drop(&mut self) {
        cap_close(self.reply);
    }
}

#[cfg(feature = "selftest")]
fn attach_status(cap: u64) -> i32 {
    RawClient::new(cap).attach()
}

#[cfg(feature = "selftest")]
/// When the holder of the applications' channel changes, the sessions it started end, and those they
/// started: the next sessions find their places empty.
fn places_are_empty_again(cap: u64) {
    let connect = || {
        AppControl::connect(cap)
            .unwrap_or_else(|_| fail("cannot reach the applications' control channel"))
    };
    let open = |apps: &AppControl| {
        apps.open(APP_UID, APP_UID, &[], APP_ROOT)
            .unwrap_or_else(|_| fail("cannot start a session for an application"))
    };
    let first = connect();
    let (parent_cap, _) = open(&first);
    let parent = RawClient::new(parent_cap);
    check(
        parent.attach() == OK && parent.attach_buffer() == OK,
        "an application's session cannot be attached to",
    );
    let (status, child_cap) = parent.ask(Request::Delegate, NO_CAP);
    check(
        status == OK && child_cap >= 0,
        "an application cannot start a session",
    );
    let child = RawClient::new(child_cap as u64);
    check(
        child.attach() == OK && child.attach_buffer() == OK,
        "a session that an application started cannot be attached to",
    );
    let second = connect();
    for c in [&parent, &child] {
        check(
            c.attach() == EACCES,
            "a session outlived the holder that started it",
        );
    }
    let next = [open(&second), open(&second)];
    for (cap, _) in next {
        let c = RawClient::new(cap);
        check(
            c.attach() == OK && c.attach_buffer() == OK,
            "a new session found something of an old one in its place",
        );
    }
    for (cap, badge) in next {
        check(second.end(badge).is_ok(), "cannot end a session");
        cap_close(cap);
    }
    cap_close(parent_cap);
    cap_close(child_cap as u64);
    uprintln!("login-demo: the sessions after a new holder of the channel start in empty places");
}

#[cfg(feature = "selftest")]
/// A holder of the applications' channel that does not take its answers: nobody waits for it, and what
/// was started over the channel ends when somebody attaches to it anew.
fn silent_holder(cap: u64, fs: &Fs) {
    let first = AppControl::connect(cap)
        .unwrap_or_else(|_| fail("cannot reach the applications' control channel"));
    let (session, _) = first
        .open(APP_UID, APP_UID, &[], APP_ROOT)
        .unwrap_or_else(|_| fail("cannot start a session for an application"));
    check(
        attach_status(session) == OK,
        "a session just started for an application does not answer",
    );
    let reply = ep_create() as u64;
    let tx = cap_derive(reply, R_SEND | R_GRANT) as u64;
    let mut m = [0u8; MAX_MSG];
    let ask = |r: Request, m: &mut [u8; MAX_MSG], xfer: u64| {
        let n = r
            .encode(m)
            .unwrap_or_else(|_| fail("cannot encode a request"));
        check(
            send_timeout(cap, &m[..n], xfer, CALL_TIMEOUT_MS) == 0,
            "the applications' control channel takes no request",
        );
    };
    ask(Request::AttachReply, &mut m, tx);
    let (n, _) = recv_reply(reply, &mut m, CALL_TIMEOUT_MS);
    check(
        n > 0 && Reply::decode(&m[..n as usize]).is_ok_and(|r| r.status == OK),
        "a second holder of the applications' channel is not answered",
    );
    check(
        attach_status(session) == EACCES,
        "a session outlived the holder that started it",
    );
    let bind = Request::BindConfined {
        badge: 0,
        uid: APP_UID,
        gid: APP_UID,
        groups: [0; MAX_GROUPS],
        ngroups: 0,
        root: APP_ROOT,
    };
    ask(bind, &mut m, NO_CAP);
    let t0 = uptime_ms();
    let answered = fs.stat("/etc/canary").is_ok();
    check(
        answered && uptime_ms() - t0 < CALL_TIMEOUT_MS / 2,
        "the file service waits for a holder that does not take its answer",
    );
    for c in [session, reply, tx] {
        cap_close(c);
    }
}

#[cfg(feature = "selftest")]
/// Whoever holds the applications' control channel can start applications and nothing else. Returns
/// the channel.
fn channel_test(cap: u64, fs: &Fs) -> AppControl {
    silent_holder(cap, fs);
    places_are_empty_again(cap);
    let mut refused = 0;
    let mut eperm = |r: Result<(), FsError>, what: &str| {
        check(r == Err(FsError(EPERM)), what);
        refused += 1;
    };
    // first the capability used as if it were the root channel (the service answers a channel on the
    // endpoint attached last, so one client at a time)
    let root = Control::connect(cap)
        .unwrap_or_else(|_| fail("cannot reach the applications' control channel"));
    eperm(
        root.bind(77, 0, 0, &[]),
        "the applications' channel bound root",
    );
    eperm(
        root.bind(77, APP_UID, APP_UID, &[]),
        "the applications' channel bound a session without a root directory",
    );
    let apps = AppControl::connect(cap)
        .unwrap_or_else(|_| fail("cannot reach the applications' control channel again"));
    for (uid, gid, groups) in [
        (0, 0, &[][..]),
        (0, APP_UID, &[]),
        (APP_UID, 0, &[]),
        (APP_UID, APP_UID, &[0]),
        (APP_UID, APP_UID, &[APP_UID, 100]),
        (AUTHD_UID, AUTHD_GID, &[]),
        (1000, 100, &[]),
        (9_999, 9_999, &[]),
    ] {
        let r = apps.open(uid, gid, groups, APP_ROOT).map(|_| ());
        eperm(r, "the applications' channel bound a system identity");
    }
    // root's directory, although everybody may read it
    let r = apps.open(APP_UID, APP_UID, &[], "/etc").map(|_| ());
    eperm(
        r,
        "an application was bound to a directory that is not its own",
    );
    for badge in [CHECKER_BADGE, AUTHD_BADGE] {
        eperm(
            apps.end(badge),
            "the applications' channel ended a system session",
        );
    }
    check(
        cap_derive(cap, R_SEND | R_RECV) < 0 && cap_derive_badged(cap, R_SEND, 77) < 0,
        "the applications' channel was turned into another capability",
    );
    uprintln!(
        "login-demo: the applications' control channel binds no system identity ({refused} refused)"
    );
    apps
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
/// The groups of rows of docs/SANDBOXING.md 9.1 that the sandboxed application runs, one process each.
const GROUPS: [&str; 7] = [
    "files",
    "handles",
    "processes",
    "memory",
    "messages",
    "services",
    "ambient",
];

#[cfg(feature = "selftest")]
/// What the application exits with when every attempt was refused.
const HELD: i64 = 42;

#[cfg(feature = "selftest")]
/// Free frames, live endpoints and live shared-memory objects of the whole machine.
fn machine() -> (u64, u64, u64) {
    let (frames, endpoints, shm) = syscall_ret3(SYS_SANDBOX_INFO, [3, 0, 0, 0]);
    check(frames >= 0, "cannot read the machine's counters");
    (frames as u64, endpoints, shm)
}

#[cfg(feature = "selftest")]
/// Prints what the application says (it has no console) until a line that contains `until`, or until
/// the application has closed its end. False when that came first.
fn relay(said: u64, until: Option<&str>) -> bool {
    let (mut line, mut n) = ([0u8; 256], 0);
    loop {
        match stream_read(said, &mut line[n..n + 1], FOREVER) {
            0 => return false,
            1 => n += 1,
            _ => fail("cannot read what the sandboxed application says"),
        }
        if line[n - 1] == b'\n' || n == line.len() {
            write(1, &line[..n]);
            let text = core::str::from_utf8(&line[..n]).unwrap_or("");
            if until.is_some_and(|u| text.contains(u)) {
                return true;
            }
            n = 0;
        }
    }
}

#[cfg(feature = "selftest")]
/// The sandboxed application filling its job and trying for more, while the system goes on.
struct Bomb {
    pid: i64,
    said: u64,
    go_on: u64,
}

#[cfg(feature = "selftest")]
impl Bomb {
    fn start() -> Bomb {
        let (stop, go_on) = pipe().unwrap_or_else(|_| fail("no pipe for the spawn bomb"));
        let (said, say) = pipe().unwrap_or_else(|_| fail("no pipe for the spawn bomb"));
        let caps = [(stop, R_RECV), (say, R_SEND)];
        let pid = spawn_caps_user_nonet("escape", &["bomb"], &caps, APP_UID);
        cap_close(stop);
        cap_close(say);
        check(pid >= 0, "cannot start the spawn bomb");
        check(
            relay(said, Some("the job is full")),
            "the spawn bomb did not fill its job",
        );
        Bomb { pid, said, go_on }
    }

    /// The login has come and gone meanwhile. `init`, with the services it starts, does too.
    fn stop(self) {
        let init = spawn("init", NO_CAP, 0);
        check(init >= 0, "init did not start next to a spawn bomb");
        check(
            wait_for(init, "init") == 0,
            "init failed next to a spawn bomb",
        );
        cap_close(self.go_on);
        relay(self.said, None);
        cap_close(self.said);
        check(
            wait_for(self.pid, "the spawn bomb") == HELD,
            "the spawn bomb got more than its job's limit",
        );
        uprintln!("login-demo: login and init started next to a spawn bomb");
    }
}

#[cfg(feature = "selftest")]
/// The file service answers this process while the application floods it with messages, and the login
/// service, which needs it, answers too.
fn answered_during_flood(fs: &Fs, auth_ep: u64) {
    let mut slowest = 0;
    for _ in 0..50 {
        let t0 = uptime_ms();
        check(
            fs.stat("/etc/canary").is_ok(),
            "the file service did not answer during a flood",
        );
        slowest = slowest.max(uptime_ms() - t0);
    }
    check(
        slowest < 2_000,
        "the file service was held up by a flood of messages",
    );
    let sign_in = authproto::Request::Login {
        user: "nobody-of-that-name",
        password: b"guess",
    };
    check(
        ask_login_service(auth_ep, &sign_in).0 == authproto::Status::Denied,
        "a sign-in during a flood was not judged",
    );
    uprintln!(
        "login-demo: the file service answered 50 requests during the flood, the slowest in {slowest} ms"
    );
}

#[cfg(feature = "selftest")]
/// Puts a request to the login service: the status and value of the reply, and the capability that
/// came with it.
fn ask_login_service(to: u64, req: &authproto::Request) -> (authproto::Status, u64, i64) {
    let reply = ep_create();
    let tx = cap_derive(reply as u64, R_SEND | R_GRANT);
    check(reply >= 0 && tx >= 0, "no endpoint for the login service");
    let mut m = [0u8; authproto::MAX_MSG];
    let n = req
        .encode(&mut m)
        .unwrap_or_else(|_| fail("cannot encode a request"));
    let sent = send_timeout(to, &m[..n], tx as u64, PATIENCE_MS);
    cap_close(tx as u64);
    let (n, cap) = recv_reply(reply as u64, &mut m, PATIENCE_MS);
    cap_close(reply as u64);
    check(sent == 0 && n > 0, "the login service does not answer");
    match authproto::Reply::decode(&m[..n as usize]) {
        Ok(r) => (r.status, r.value, cap),
        Err(_) => fail("the login service's answer does not decode"),
    }
}

#[cfg(all(feature = "selftest", feature = "dev-accounts"))]
/// Who can change whose password, over the sessions of alice (two of her own and one shared from the
/// first) and of root. Nothing is different afterwards.
fn passwords_test(
    expect: &impl Fn(u64, &authproto::Request, authproto::Status, &str),
    auth_ep: u64,
    [alices, others, shared]: [u64; 3],
    roots: u64,
) {
    use authproto::{Request, Status};
    const OLD: &[u8] = b"wonderland";
    const NEW: &[u8] = b"selftest only";
    let confirm = |user, password| Request::Confirm { user, password };
    let set = |user, password| Request::SetPassword { user, password };
    let sign_in = |password| Request::Login {
        user: "alice",
        password,
    };
    expect(
        auth_ep,
        &set("alice", NEW),
        Status::BadRequest,
        "no session",
    );
    expect(
        auth_ep,
        &confirm("alice", OLD),
        Status::BadRequest,
        "no session",
    );
    // somebody else's
    expect(
        alices,
        &confirm("root", b"ferrite"),
        Status::Denied,
        "root's password",
    );
    expect(
        alices,
        &confirm("", OLD),
        Status::Confirmed,
        "her own password",
    );
    expect(
        alices,
        &set("root", NEW),
        Status::Denied,
        "a new one for root",
    );
    // a session that was shared for a program is not the one she types in
    for req in [confirm("", OLD), Request::Withdraw, set("", NEW)] {
        expect(shared, &req, Status::Denied, "a shared session");
    }
    // her own, one attempt for each time she says the old one, and none if she gives that back
    let says_old = |way| {
        expect(
            way,
            &confirm("", OLD),
            Status::Confirmed,
            "the old password",
        )
    };
    let must_say_old = |way, what| expect(way, &set("", NEW), Status::ConfirmFirst, what);
    expect(
        alices,
        &set("", b"seven c"),
        Status::TooShort,
        "a short one",
    );
    must_say_old(alices, "after an attempt that failed");
    says_old(alices);
    expect(
        alices,
        &Request::Withdraw,
        Status::ConfirmFirst,
        "giving it back",
    );
    must_say_old(alices, "after giving it back");
    // the answer cannot be sent, as when nobody comes for it, but the login service sees that at once
    let deaf = ep_create();
    let tx = cap_derive(deaf as u64, R_GRANT);
    check(deaf >= 0 && tx >= 0, "no endpoint for the login service");
    let mut m = [0u8; authproto::MAX_MSG];
    let n = confirm("", OLD)
        .encode(&mut m)
        .unwrap_or_else(|_| fail("cannot encode a request"));
    check(
        send_timeout(alices, &m[..n], tx as u64, PATIENCE_MS) == 0,
        "the login service does not take a request",
    );
    cap_close(tx as u64);
    cap_close(deaf as u64);
    must_say_old(alices, "after an answer that did not arrive");
    says_old(alices);
    expect(
        alices,
        &confirm("", b"wrong"),
        Status::WrongPassword,
        "a guess",
    );
    must_say_old(alices, "after a wrong password");
    says_old(others);
    says_old(alices);
    let machine_cannot = ask_login_service(alices, &set("", NEW)).0 == Status::NoEntropy;
    if machine_cannot {
        return; // the caller says so
    }
    must_say_old(alices, "a second change");
    must_say_old(others, "the password was changed in another session");
    expect(auth_ep, &sign_in(OLD), Status::Denied, "the old password");
    // what is said here counts like a sign-in, and giving it back does not count
    for _ in 0..3 {
        expect(
            alices,
            &confirm("alice", OLD),
            Status::WrongPassword,
            "the old password",
        );
        for _ in 0..3 {
            expect(
                alices,
                &Request::Withdraw,
                Status::ConfirmFirst,
                "nothing to give back",
            );
        }
    }
    expect(
        alices,
        &confirm("alice", NEW),
        Status::Locked,
        "after four wrong ones",
    );
    expect(
        auth_ep,
        &sign_in(NEW),
        Status::Locked,
        "a sign-in after four wrong ones",
    );
    // root needs nothing but its session for another's, which also ends the lock, and more for its own
    expect(
        roots,
        &set("alice", OLD),
        Status::PasswordSet,
        "root for alice",
    );
    expect(
        alices,
        &confirm("", OLD),
        Status::Confirmed,
        "the password from root",
    );
    expect(roots, &set("alice", OLD), Status::PasswordSet, "root again");
    must_say_old(alices, "root changed the password meanwhile");
    expect(roots, &set("root", NEW), Status::ConfirmFirst, "root's own");
    expect(roots, &set("", NEW), Status::ConfirmFirst, "root's own");
    expect(
        roots,
        &confirm("", b"ferrite"),
        Status::Confirmed,
        "root's password",
    );
    expect(
        roots,
        &set("root", b"ferrite"),
        Status::TooShort,
        "the development password, which is shorter than a new one may be",
    );
    expect(
        roots,
        &set("root", NEW),
        Status::ConfirmFirst,
        "after that attempt",
    );
    expect(
        roots,
        &set("authd", NEW),
        Status::SystemAccount,
        "a service's",
    );
    expect(
        roots,
        &set("nobody-here", NEW),
        Status::NoSuchUser,
        "nobody's",
    );
    uprintln!(
        "login-demo: passwords are changed by their owners, who say the old one, and by root"
    );
}

#[cfg(all(feature = "selftest", feature = "dev-accounts"))]
/// Adding and deleting accounts, put to the login service as a session's shell does. Who asks is the
/// badge of the capability: only a live session of root's gets anywhere, and a session's capability is
/// good for nothing else.
fn accounts_test(fs: &Fs, auth_ep: u64) {
    use authproto::{Request, Status};
    const NAME: &str = "dana";
    const HOME: &str = "/home/dana";
    const PASSWORD: &[u8] = b"selftest only";
    let status = |to: u64, req: &Request| {
        let (status, _, cap) = ask_login_service(to, req);
        if cap >= 0 {
            cap_close(cap as u64);
        }
        status
    };
    let expect = |to: u64, req: &Request, want: Status, what: &str| {
        let got = status(to, req);
        if got != want {
            uprintln!("login-demo: {what}: {got:?} and not {want:?}");
            fail("the login service gave another answer to a request about accounts")
        }
    };
    let sign_in = |user: &str, password: &[u8]| {
        let (status, session, cap) = ask_login_service(auth_ep, &Request::Login { user, password });
        check(status == Status::Ok && cap >= 0, "cannot sign in");
        cap_close(cap as u64);
        session
    };
    let way_of = |session: u64| {
        let way = cap_derive_badged(auth_ep, R_SEND, session);
        check(way >= 0, "cannot derive a session's capability");
        way as u64
    };
    let add = Request::AddUser {
        user: NAME,
        password: PASSWORD,
    };
    let delete = Request::DeleteUser { user: NAME };
    let sign_in_dana = Request::Login {
        user: NAME,
        password: PASSWORD,
    };

    // the session that was on the console is over, and its badge with it
    let old = way_of(SESSION_BADGE_BASE);
    let alice = Request::DeleteUser { user: "alice" };
    expect(old, &alice, Status::Denied, "a session that is over");
    let user = sign_in("alice", b"wonderland");
    let session = sign_in("root", b"ferrite");
    let (users_way, way) = (way_of(user), way_of(session));
    expect(users_way, &add, Status::Denied, "another user's session");
    expect(users_way, &delete, Status::Denied, "another user's session");
    expect(auth_ep, &add, Status::BadRequest, "no session");
    let other = sign_in("alice", b"wonderland");
    let (status, shared, cap) = ask_login_service(auth_ep, &Request::Share { session: user });
    check(status == Status::Ok && cap >= 0, "cannot share a session");
    cap_close(cap as u64);
    let hers = [users_way, way_of(other), way_of(shared)];
    passwords_test(&expect, auth_ep, hers, way);
    cap_close(hers[1]);
    cap_close(hers[2]);
    expect(
        auth_ep,
        &Request::Logout { session: other },
        Status::LoggedOut,
        "her other session",
    );
    for req in [
        Request::Share { session },
        Request::Logout { session },
        Request::Setup,
        Request::Account { index: 0 },
        sign_in_dana,
    ] {
        expect(way, &req, Status::BadRequest, "a session's capability");
    }

    // a session that asks and does not come for the answers holds up nobody's sign-in
    let nobody = ep_create() as u64;
    let tx = cap_derive(nobody, R_SEND | R_GRANT) as u64;
    let mut m = [0u8; authproto::MAX_MSG];
    let n = Request::Account { index: 0 }
        .encode(&mut m)
        .unwrap_or_else(|_| fail("cannot encode a request"));
    let t0 = uptime_ms();
    for _ in 0..10 {
        check(
            send_timeout(users_way, &m[..n], tx, PATIENCE_MS) == 0,
            "the login service takes no request of a session",
        );
    }
    expect(auth_ep, &sign_in_dana, Status::Denied, "no such account");
    check(
        uptime_ms() - t0 < 30_000,
        "the login service waits for a session that does not take its answers",
    );
    cap_close(tx);
    cap_close(nobody);

    let too_short = Request::AddUser {
        user: NAME,
        password: b"seven c",
    };
    expect(way, &too_short, Status::TooShort, "a short password");
    let (done, uid, _) = ask_login_service(way, &add);
    let added = done != Status::NoEntropy;
    if added {
        check(done == Status::AccountDone, "root cannot add an account");
        let uid = uid as u32;
        check(
            fs.stat(HOME).is_ok_and(|st| st.mode == 0o700) && fs.owner(HOME) == Ok((uid, uid)),
            "the new account's home directory is not its own, or not private",
        );
        expect(way, &add, Status::NameTaken, "the same name again");
        // neither with a session nor with a program that was left running
        let theirs = sign_in(NAME, PASSWORD);
        expect(way, &delete, Status::SignedIn, "an account with a session");
        let logout = Request::Logout { session: theirs };
        expect(auth_ep, &logout, Status::LoggedOut, "its sign-out");
        let left = spawn_user("sandbox-probe", &["nap"], NO_CAP, 0, uid);
        check(left >= 0, "cannot start a program as the new user");
        expect(way, &delete, Status::SignedIn, "an account with a program");
        check(
            kill(left) == 0 && wait().0 == left,
            "cannot end the new user's program",
        );
        // locked when it is deleted: the next account of the name does not inherit that
        let wrong = Request::Login {
            user: NAME,
            password: b"not the password",
        };
        for _ in 0..4 {
            expect(auth_ep, &wrong, Status::Denied, "a wrong password");
        }
        expect(auth_ep, &sign_in_dana, Status::Locked, "a locked account");
        expect(way, &delete, Status::AccountDone, "deleting the account");
        expect(auth_ep, &sign_in_dana, Status::Denied, "its password");
        expect(way, &add, Status::HomeTaken, "a name with files left");
        check(fs.rmdir(HOME).is_ok(), "cannot remove the directory left");
        let (done, next, _) = ask_login_service(way, &add);
        check(
            done == Status::AccountDone && next as u32 > uid,
            "the name cannot be used again, or got the old uid",
        );
        let logout = Request::Logout {
            session: sign_in(NAME, PASSWORD),
        };
        expect(auth_ep, &logout, Status::LoggedOut, "its sign-out");
        expect(way, &delete, Status::AccountDone, "deleting it again");
        check(fs.rmdir(HOME).is_ok(), "cannot remove the directory left");
    }
    expect(way, &delete, Status::NoSuchUser, "an unknown name");
    for user in ["root", "authd"] {
        let system = Request::DeleteUser { user };
        expect(way, &system, Status::SystemAccount, "a system account");
    }
    check(
        fs.stat("/etc/shadow").is_ok_and(|st| st.mode == 0o600)
            && fs.owner("/etc/shadow") == Ok((AUTHD_UID, AUTHD_GID))
            && fs.owner("/etc/passwd") == Ok((0, 0)),
        "the account files have another owner or mode after a change",
    );
    for session in [user, session] {
        let logout = Request::Logout { session };
        expect(auth_ep, &logout, Status::LoggedOut, "signing out");
    }
    expect(
        way,
        &alice,
        Status::Denied,
        "root's session once it is over",
    );
    for c in [old, users_way, way] {
        cap_close(c);
    }
    services::test(fs, auth_ep, &sign_in, &way_of);
    if added {
        uprintln!(
            "login-demo: accounts are added and deleted by root's session and by nobody else"
        );
    } else {
        uprintln!("login-demo: adding an account SKIPPED: no random number source");
    }
}

#[cfg(feature = "selftest")]
/// The lines of the audit log that have all of these words: how many, and how many more refusals they
/// say were left out.
fn logged(fs: &Fs, words: &[&str]) -> (u64, u64) {
    let log = fs
        .open(audit::LOG, O_READ)
        .unwrap_or_else(|_| fail("cannot open the audit log"));
    let (mut b, mut have, mut at) = ([0u8; 4096], 0, 0);
    let mut found = (0, 0);
    loop {
        let n = log
            .read(at, &mut b[have..])
            .unwrap_or_else(|_| fail("cannot read the audit log"));
        at += n as u64;
        have += n;
        let mut start = 0;
        while let Some(len) = b[start..have].iter().position(|c| *c == b'\n') {
            let line = core::str::from_utf8(&b[start..start + len]).unwrap_or("");
            if words.iter().all(|w| line.split(' ').any(|l| l == *w)) {
                let skipped = line.split(' ').find_map(|w| w.strip_prefix("skipped="));
                found.0 += 1;
                found.1 += skipped.map_or(0, |n| n.parse().unwrap_or(0));
            }
            start += len + 1;
        }
        if n == 0 {
            // the service adds whole lines
            check(start == have, "the audit log ends within a line");
            return found;
        }
        check(start > 0, "a line of the audit log is too long");
        b.copy_within(start..have, 0);
        have -= start;
    }
}

#[cfg(feature = "selftest")]
/// Waits until the audit log has a line with all of these words.
fn arrives(fs: &Fs, words: &[&str]) {
    let t0 = uptime_ms();
    while logged(fs, words).0 == 0 {
        if uptime_ms() > t0 + PATIENCE_MS {
            uprintln!("login-demo: no line with {words:?}");
            fail("something that was refused is not in the audit log");
        }
        sleep_ms(50);
    }
}

#[cfg(feature = "selftest")]
/// Starts a mode of sandbox-probe that is refused something, as an application with this uid.
fn start_refused(mode: &str, uid: u32, caps: &[(u64, u64)]) -> i64 {
    let pid = spawn_caps_user_nonet("sandbox-probe", &[mode], caps, uid);
    check(pid >= 0, "cannot start a program that will be refused");
    pid
}

#[cfg(feature = "selftest")]
/// What the sandboxed application was refused is in the audit log, and so is what ends a program. Then a
/// program that is refused something without a pause leaves few lines, holds nobody up, and hides neither
/// what others are refused nor what it does itself behind that.
fn audit_test(fs: &Fs, auth_ep: u64) {
    /// How long an answer may take during the flood. It is quick; this is for a machine that is slow.
    const ANSWER_MS: u64 = 10_000;
    for kind in [
        "denied",
        "filtered",
        "spawn-denied",
        "memory-quota",
        "send-rate",
        "kill-denied",
        "fault",
    ] {
        arrives(fs, &[kind, "uid=10000", "program=escape"]);
    }

    // a program that has used up its memory, seen by the kernel writing for it and by itself
    let hog = start_refused("audit-memory", 10_003, &[]);
    let code = wait_for(hog, "a program that uses up its memory");
    check(
        code != 0 && code != 1 && code != HELD,
        "a program with too much memory",
    );
    arrives(fs, &["memory-quota", "uid=10003", "call=23"]); // SYS_STREAM_READ
    arrives(fs, &["memory-quota", "uid=10003", "call=0"]);

    // and by the kernel, for a signal
    let frame = start_refused("audit-frame", 10_006, &[]);
    check(
        wait_for(frame, "a program without room for a signal") == 139,
        "a program without room for a signal",
    );
    arrives(fs, &["memory-quota", "uid=10006", "call=0"]);
    arrives(fs, &["fault", "uid=10006", "detail=0x0"]);

    // the return from a signal handler has no result, whatever is in x0 then
    let signal = start_refused("audit-signal", 10_004, &[]);
    check(
        wait_for(signal, "a program with a signal handler") == HELD,
        "a program with a signal handler",
    );
    arrives(fs, &["denied", "uid=10004", "call=60"]);
    check(
        logged(fs, &["uid=10004", "call=56"]).0 == 0,
        "the return from a signal handler was logged as refused",
    );

    // the address of a fault is of that fault, not of one before
    let stopped = start_refused("audit-break", 10_005, &[]);
    check(
        wait_for(stopped, "a program that stops itself") != HELD,
        "a breakpoint instruction did not end its program",
    );
    arrives(fs, &["fault", "uid=10005", "detail=0x0"]);

    let t0 = uptime_ms();
    let (stop, go_on) = pipe().unwrap_or_else(|_| fail("no pipe for the flood"));
    let flood = start_refused("audit-flood", 10_001, &[(stop, R_RECV)]);
    cap_close(stop);
    arrives(fs, &["denied", "uid=10001", "call=25"]);
    for _ in 0..5 {
        let asked = uptime_ms();
        ask_login_service(auth_ep, &authproto::Request::Setup);
        check(fs.stat("/etc/shadow").is_ok(), "the file service is stuck");
        check(
            uptime_ms() - asked < ANSWER_MS,
            "a flood of the audit log holds the services up",
        );
    }
    let quiet = start_refused("audit-quiet", 10_002, &[]);
    check(wait_for(quiet, "a refused program") == HELD, "audit-quiet");
    arrives(fs, &["denied", "uid=10002", "call=60"]);
    arrives(fs, &["denied", "uid=10002", "call=105"]);
    arrives(fs, &["kill-denied", "uid=10002", "call=121"]); // SYS_KILL_GROUP
    // the one kind that the escape suite does not run into
    let hoarder = start_refused("hoarder", 10_007, &[]);
    check(wait_for(hoarder, "a hoarder") == HELD, "hoarder");
    arrives(fs, &["object-quota", "uid=10007", "program=sandbox-probe"]);
    check(
        wait_timeout(0).0 == ETIMEDOUT,
        "the flood of the audit log was over too early",
    );
    // it stops, does one other thing that is refused, goes on for a moment and ends at once
    cap_close(go_on);
    let refused = wait_for(flood, "the flood of the audit log");
    check(
        refused > AUDIT_FLOOD as i64,
        "a program that floods the audit log",
    );
    let most = audit::Gate::BURST + (uptime_ms() - t0) / audit::Gate::PAUSE_MS + 3;
    arrives(fs, &["denied", "uid=10001", "call=60"]);
    arrives(fs, &["not-shown", "uid=10001", "of=denied"]);
    // every refusal is a line, or in the count of one
    let (lines, left_out) = logged(fs, &["denied", "uid=10001"]);
    let rest = logged(fs, &["not-shown", "uid=10001"]);
    if lines + left_out + rest.1 != refused as u64
        || rest.0 != 1
        || !(audit::Gate::BURST..=most).contains(&lines)
    {
        uprintln!(
            "login-demo: {refused} refusals, {lines} lines (at most {most}), {left_out} left out, {rest:?} at the end"
        );
        fail("a flood is not in the audit log as it should be");
    }
    uprintln!(
        "login-demo: audit log OK (every kind of refusal is there, a flood is cut short and counted, and hides nothing)"
    );
}

#[cfg(feature = "selftest")]
/// The services are there and answer, and the login service holds nothing any more for having answered.
fn services_alive(fs: &Fs, auth_ep: u64) {
    check(
        wait_timeout(0).0 == ETIMEDOUT,
        "a service ended after the sandboxed application",
    );
    check(
        fs.stat("/etc/shadow").is_ok(),
        "the file service does not answer",
    );
    ask_login_service(auth_ep, &authproto::Request::Setup);
    // It closes the endpoint it answered on after its answer has been taken: until then the machine has one
    // endpoint more than before. It takes one message after the other. This one has no endpoint to answer
    // on, so it is dropped, and it is taken only when the one before it is done with.
    check(
        send_timeout(auth_ep, b"", NO_CAP, PATIENCE_MS) == 0,
        "the login service takes no further message",
    );
}

#[cfg(feature = "selftest")]
/// Starts the sandboxed application (uid 10000, a session confined to its private directory, no
/// network) that tries to get out, once per group of attempts. After each one the machine has as much
/// memory and as many objects as before and the services answer; at the end it is checked from outside
/// that the application only touched its own directory.
fn escape_test(fs: &Fs, apps: &AppControl, auth_ep: u64) {
    // Every count below follows a call of this, which returns when the login service holds nothing for the
    // question. The endpoint it answers on used to be in some of the counts, was given back during the
    // group and looked like one that the application had ended.
    services_alive(fs, auth_ep);
    for group in GROUPS {
        let before = machine();
        let (cap, badge) = apps
            .open(APP_UID, APP_UID, &[], APP_ROOT)
            .unwrap_or_else(|_| fail("cannot start a session for the sandboxed application"));
        let (said, say) = pipe().unwrap_or_else(|_| fail("no pipe for the sandboxed application"));
        // a second application with the same uid, which the first must not be able to end
        let (stop, go_on) = pipe().unwrap_or_else(|_| fail("no pipe for the sibling"));
        let sibling = spawn_caps_user_nonet("escape", &["hold"], &[(stop, R_RECV)], APP_UID);
        cap_close(stop);
        check(sibling >= 0, "cannot start the sibling");
        let caps = [(cap, R_SEND), (say, R_SEND)];
        let app = spawn_caps_user_nonet("escape", &[group], &caps, APP_UID);
        cap_close(cap);
        cap_close(say);
        check(app >= 0, "cannot start the sandboxed application");
        while relay(said, Some("flooding the file service")) {
            answered_during_flood(fs, auth_ep);
        }
        cap_close(said);
        check(
            wait_for(app, "the sandboxed application") == HELD,
            "the sandboxed application got out or failed (see escape: above)",
        );
        cap_close(go_on);
        check(
            wait_for(sibling, "the sibling") == HELD,
            "the sandboxed application reached its sibling",
        );
        check(
            apps.end(badge).is_ok(),
            "cannot end the sandboxed application's session",
        );
        // a process that has ended gives its memory back shortly after its parent hears of it
        let t0 = uptime_ms();
        let after = loop {
            let now = machine();
            let back = now.0 >= before.0 && (now.1, now.2) == (before.1, before.2);
            if back || uptime_ms() > t0 + PATIENCE_MS {
                break now;
            }
            sleep_ms(10);
        };
        if after.0 < before.0 || (after.1, after.2) != (before.1, before.2) {
            uprintln!("login-demo: before {before:?}, after {after:?} (frames, endpoints, shared)");
            fail("the sandboxed application left something behind");
        }
        services_alive(fs, auth_ep);
        uprintln!("login-demo: after {group}: nothing left behind, the services answer");
    }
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
        fs.stat(GRANTED)
            .is_ok_and(|st| st.mode == 0o600 && st.size == 6),
        "root's file in the app's directory was changed",
    );
    check(
        fs.owner("/etc/canary") == Ok((0, 0))
            && fs.stat("/evil").is_err()
            && fs.stat("/note2").is_err(),
        "something outside the app's root changed",
    );
    uprintln!("login-demo: sandboxed application stayed in its root");
}

#[cfg(feature = "selftest")]
fn prepare_scenario(ep: u64, interactive: bool) -> (Fs, Option<AppControl>) {
    let c = cap_derive_badged(ep, R_SEND | R_GRANT, CHECKER_BADGE);
    check(c >= 0, "cannot derive the checker capability");
    let fs = Fs::connect(c as u64).unwrap_or_else(|_| fail("cannot open the checker session"));
    check(fs.whoami() == Ok((0, 0)), "the checker session is not root");
    let apps = prepare_app(&fs, ep);
    if !interactive {
        stage_programs(&fs);
    }
    (fs, apps)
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
    app: Option<(AppControl, Bomb)>,
    (ep, auth_ep): (u64, u64),
    services: [i64; 2],
) -> ! {
    // the audit service stops while somebody signs in: that session goes on, and there is another one
    arrives(fs, &["boot", "pid=0"]);
    check(AUDITD.pid().is_some(), "the audit service does not run");
    AUDITD.stop();
    check(wait_for(login, "login") == 0, "login failed");
    let apps = app.map(|(apps, bomb)| {
        bomb.stop();
        apps
    });
    check(
        AUDITD.starts() == 2 && AUDITD.pid().is_some(),
        "the audit service was not started again",
    );
    let quiet = start_refused("audit-quiet", 10_006, &[]);
    check(wait_for(quiet, "a refused program") == HELD, "audit-quiet");
    arrives(fs, &["denied", "uid=10006", "call=105"]);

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
    if let Some(apps) = apps {
        escape_test(fs, &apps, auth_ep);
        audit_test(fs, auth_ep);
    }
    #[cfg(feature = "dev-accounts")]
    accounts_test(fs, auth_ep);
    big_program_test(fs);
    file_map_test(fs);
    authd_serves_the_next(auth_ep);
    let auditd = AUDITD.pid().unwrap_or(-1);
    let services = [services[0], services[1], auditd];
    for pid in services {
        check(kill(pid) == 0, "cannot stop the services");
    }
    for _ in services {
        // all were killed: they exit with 137 in any order
        let (p, code) = wait();
        check(services.contains(&p), "an unexpected process exited");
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

    // the checker session (root), and the sandboxed application's private root with the channel that
    // starts it: set up now because authd takes over the root control channel when it starts
    #[cfg(feature = "selftest")]
    let (fs, apps) = prepare_scenario(ep, interactive);

    // what is refused from here on, and was since the machine started, goes to the audit log
    AUDITD.start("login-demo", &control, ep);

    // authd: its request endpoint is handle 0; the root capability follows as its first message
    let auth_ep = ep_create();
    check(auth_ep >= 0, "no endpoint for authd");
    let auth_ep = auth_ep as u64;
    let authd = spawn("authd", auth_ep, R_RECV);
    check(authd >= 0, "cannot start authd");
    SERVICES[1].store(authd, Ordering::Relaxed);
    check(
        send_timeout(auth_ep, BOOT_MSG, root_cap, VFSD_START_MS) == 0,
        "authd did not take its bootstrap message",
    );

    check(
        service_register(REGISTRY, "authd", auth_ep) == 0,
        "cannot register the login service",
    );
    check(
        offer_to_manager(REGISTRY, auth_ep),
        "cannot offer the login service to the service manager",
    );
    #[cfg(feature = "selftest")]
    ask_registered_authd();

    // the login must work while an application has filled its job and keeps starting processes
    #[cfg(feature = "selftest")]
    let app = apps
        .filter(|_| !interactive)
        .map(|apps| (apps, Bomb::start()));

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
        &[
            (login_cap as u64, R_SEND | R_GRANT),
            (CONSOLE_IN, R_RECV | R_GRANT),
        ],
    );
    cap_close(login_cap as u64);
    cap_close(CONSOLE_IN);
    check(login >= 0, "cannot start login");
    #[cfg(feature = "selftest")]
    if !interactive {
        check_scenario(login, &fs, app, (ep, auth_ep), [authd, vfsd]);
    }
    loop {
        wait_for(login, "login");
    }
}
