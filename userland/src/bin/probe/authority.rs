//! Checks of the kernel's authority rules (console input, the process list, syscall filters) and a
//! bounded syscall fuzzer, run as part of sandbox-probe's `kernel` mode. A failing check ends the
//! probe with its number, as the other checks do.

use super::{EPERM, fail, reap};
use userland::*;

/// A uid the probes below run as.
const UID: u32 = 1000;
/// What a probe that was started from another boot test exits with when its checks hold: not 0,
/// because those tests count the processes that exit with 0. No [expect] may have this number.
pub const HELD: u64 = 42;

pub fn run() {
    console_input();
    no_devices();
    process_list();
    syscall_filters();
    utility_scope();
    syscall_fuzz();
}

/// A utility may end its siblings, but a system process's children are not all one user's.
fn utility_scope() {
    let other = spawn_user("sandbox-probe", &["nap"], NO_CAP, 0, UID + 1);
    if other < 0 {
        fail(236, "cannot start a process of another user");
    }
    let (mut digits, mut at, mut n) = ([0u8; 20], 20, other);
    while n > 0 {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    let Ok((r, w)) = pipe() else {
        fail(237, "no pipe")
    };
    let pid = core::str::from_utf8(&digits[at..]).unwrap_or("");
    let args = ["stage1", "/", "nofs", "in:null", "out:cap", "err:cap", pid];
    let utility = spawn_caps_user("kill", &args, &[(w, R_SEND), (w, R_SEND)], UID);
    if utility < 0 || wait().0 != utility {
        fail(238, "a utility was not the first of the two to end");
    }
    // it was still there to be ended from here
    if kill(other) != 0 || reap() != 137 {
        fail(239, "a utility ended a process of another user");
    }
    cap_close(r);
    cap_close(w);
}

/// How long the fuzzer may take before the probe gives up on it.
const FUZZ_MS: u64 = 20_000;

/// Runs [fuzz] as an unprivileged process. That the kernel is still here afterwards is half of the
/// test; the other half is the boot test's frame count around this whole probe.
fn syscall_fuzz() {
    let pid = spawn_user("sandbox-probe", &["fuzz"], NO_CAP, 0, UID);
    if pid < 0 {
        fail(260, "cannot start the syscall fuzzer");
    }
    let t0 = uptime_ms();
    let (p, code) = loop {
        let got = wait_timeout(FUZZ_MS.min(10_000));
        if got.0 != ETIMEDOUT || uptime_ms() > t0 + FUZZ_MS {
            break got;
        }
    };
    // end whatever it left behind, itself included if it is stuck
    let t1 = uptime_ms();
    while kill_job(pid) != ESRCH {
        if uptime_ms() > t1 + 5000 {
            fail(261, "the syscall fuzzer's processes cannot be ended");
        }
        sleep_ms(10);
    }
    if p != pid || code != 0 {
        uprintln!("sandbox-probe: fuzzer: wait returned {p}, status {code}");
        fail(262, "the syscall fuzzer did not finish cleanly");
    }
    uprintln!(
        "sandbox-probe: syscall fuzz OK ({FUZZ_CALLS} calls in {} ms)",
        t1 - t0
    );
}

/// Calls the fuzzer makes. The sequence is the same on every boot.
const FUZZ_CALLS: u64 = 16_000;
/// Where the fuzzer maps the one buffer it lets the kernel write to; nothing is mapped after it.
const SCRATCH: u64 = SHM_BASE + 0x800_0000;
const SCRATCH_PAGES: u64 = 8;
/// Addresses it maps shared memory at on purpose, so that they can be unmapped again.
const MAPS: u64 = SHM_BASE + 0xa00_0000;
const MAP_SLOTS: u64 = 16;
const MAP_STRIDE: u64 = 0x1_0000;

/// xorshift64*: deterministic, and good enough to pick arguments.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 16) % n
    }
    fn pick(&mut self, from: &[u64]) -> u64 {
        from[self.below(from.len() as u64) as usize]
    }
    /// A pointer the kernel must refuse to write through, whatever the length: unmapped, the
    /// kernel's, or a wrap of the address space. None of them is memory of this program's own.
    fn bad_ptr(&mut self) -> u64 {
        self.pick(&[
            0,
            8,
            0x0900_0000,
            0x4000_0000,
            0xffff_ffff,
            0x1_3000_0000,
            SCRATCH + SCRATCH_PAGES * 4096,
            0xffff_0000_0000_0000,
            0xffff_ff80_4008_0000,
            0xffff_ff80_0900_0000,
            0x0000_ffff_ffff_f000,
            0x7fff_ffff_ffff_ffff,
            u64::MAX - 4095,
            u64::MAX - 4,
        ])
    }
    /// An address to map or unmap something at.
    fn address(&mut self) -> u64 {
        match self.below(4) {
            0 => self.bad_ptr(),
            1 => MAPS + self.below(MAP_SLOTS) * MAP_STRIDE + self.pick(&[1, 8, 4095]),
            _ => MAPS + self.below(MAP_SLOTS) * MAP_STRIDE,
        }
    }
    /// Any argument: a handle, a length, a pointer or noise.
    fn arg(&mut self) -> u64 {
        match self.below(8) {
            0 | 1 => self.below(8),
            2 => self.below(70),
            3 => self.pick(&[
                15, 16, 17, 31, 32, 63, 64, 65, 255, 256, 257, 4095, 4096, 4097, 65535, 65536,
                65537, 60_000, 60_001,
            ]),
            4 => self.pick(&[
                1 << 31,
                u32::MAX as u64,
                1 << 40,
                1 << 52,
                i64::MAX as u64,
                1 << 63,
                u64::MAX - 1,
                u64::MAX,
            ]),
            5 => SCRATCH + self.below(SCRATCH_PAGES * 4096 + 1),
            6 => self.bad_ptr(),
            _ => self.next(),
        }
    }
    /// A timeout for a call that only looks when it is given 0: that, or out of range.
    fn timeout(&mut self) -> u64 {
        self.pick(&[0, 0, 0, 0, 60_001, 1 << 40, u64::MAX - 1])
    }
    /// A timeout for a call that waits until the next tick even when it is given 0: mostly out of
    /// range, so that the run stays short, and now and then a real (short) wait.
    fn short_wait(&mut self) -> u64 {
        match self.below(48) {
            0 => 0,
            1 => 1,
            _ => self.pick(&[60_001, 1 << 40, u64::MAX - 1]),
        }
    }
}

/// Empties the capability table and the mappings, then puts one object of each kind into the first
/// handles so that random small handles hit something.
fn fuzz_reset() {
    for h in 0..64 {
        cap_close(h);
    }
    for slot in 0..MAP_SLOTS {
        shm_unmap(MAPS + slot * MAP_STRIDE);
    }
    let _ = ep_create();
    let _ = pipe();
    let _ = shm_create(2);
    let _ = net_socket();
    cap_derive_badged(0, R_SEND | R_GRANT, 7);
    while wait_timeout(0).0 >= 0 {}
}

/// Mode `fuzz`: pseudo-random system call numbers and arguments, from an unprivileged process. The
/// arguments are shaped only so that the run stays bounded and quiet: no call waits, this process
/// does not end or narrow itself, nothing is printed, and the kernel is given no address of this
/// program's own data to write to.
pub fn fuzz() -> ! {
    let h = shm_create(SCRATCH_PAGES);
    if h < 0 || shm_map(h as u64, SCRATCH) != 0 {
        exit(1);
    }
    let mut rng = Rng(0x00fe_4417_e5ee_d001);
    let calls: &[u64] = &[
        SYS_WRITE,
        SYS_YIELD,
        SYS_GETPID,
        SYS_UPTIME,
        SYS_EP_CREATE,
        SYS_SEND,
        SYS_RECV,
        SYS_RECV_REPLY,
        SYS_SHM_CREATE,
        SYS_SHM_MAP,
        SYS_SHM_MAP_EXACT,
        SYS_SHM_UNMAP,
        SYS_CAP_CLOSE,
        SYS_CAP_DERIVE,
        SYS_WAIT,
        SYS_SLEEP,
        SYS_KILL,
        SYS_KILL_JOB,
        SYS_PS,
        SYS_CONSOLE_READ,
        SYS_CONSOLE_CAP,
        SYS_NET_INFO,
        SYS_NET_PING,
        SYS_SANDBOX_INFO,
        SYS_PIPE,
        SYS_STREAM_READ,
        SYS_STREAM_WRITE,
        SYS_FILTER,
        SYS_SOCKET,
        SYS_CONNECT,
        SYS_BIND,
        SYS_LISTEN,
        SYS_ACCEPT,
        SYS_SOCK_SEND,
        SYS_SOCK_RECV,
        SYS_SHUTDOWN,
        SYS_RESOLVE,
        SYS_GETRANDOM,
        SYS_BLK_OPEN,
        SYS_BLK_READ,
        SYS_BLK_WRITE,
        SYS_BLK_FLUSH,
        SYS_DEVICE,
    ];
    let spawns = [
        SYS_SPAWN,
        SYS_SPAWN_CAPS,
        SYS_SPAWN_USER,
        SYS_SPAWN_CAPS_USER,
        SYS_SPAWN_IMAGE,
    ];
    for i in 0..FUZZ_CALLS {
        if i % 256 == 0 {
            fuzz_reset();
        }
        let mut n = match rng.below(16) {
            0 => rng.below(136),
            1 => rng.next(),
            2 => rng.pick(&[
                0,
                63,
                64,
                127,
                128,
                129,
                9999,
                1 << 32,
                1 << 32 | 2,
                1 << 63,
                u64::MAX,
            ]),
            _ => calls[rng.below(calls.len() as u64) as usize],
        };
        // starting a process is slow and a refusal is logged, so it is tried now and then
        if i % 512 == 17 {
            n = rng.pick(&spawns);
        } else if spawns.contains(&n) || n == SYS_EXIT {
            n = SYS_GETPID;
        }
        let mut a = [
            rng.arg(),
            rng.arg(),
            rng.arg(),
            rng.arg(),
            rng.arg(),
            rng.arg(),
        ];
        match n {
            // nothing readable, so nothing reaches the console
            SYS_WRITE => a[1] = rng.bad_ptr(),
            SYS_SEND => a[4] = rng.short_wait(),
            SYS_RECV | SYS_RECV_REPLY => a[3] = rng.short_wait(),
            SYS_WAIT => a[0] = rng.timeout(),
            SYS_SLEEP => a[0] = rng.short_wait(),
            SYS_CONSOLE_READ => a[2] = rng.short_wait(),
            SYS_STREAM_READ | SYS_STREAM_WRITE | SYS_SOCK_SEND | SYS_SOCK_RECV => {
                a[3] = rng.timeout()
            }
            SYS_ACCEPT => a[1] = rng.timeout(),
            SYS_CONNECT => {
                // only ever towards this machine
                a[1] = rng.pick(&[0x7f00_0001, 1 << 32, u64::MAX]);
                a[3] = rng.timeout();
            }
            // no name to look up and no host to ping: those would leave the machine
            SYS_RESOLVE => a[0] = rng.bad_ptr(),
            SYS_NET_PING => a[1] = rng.pick(&[0, 10_001, u64::MAX]),
            // output capabilities for the console are not made: the noise would reach the log
            SYS_CONSOLE_CAP if a[0] == 1 => a[0] = 2,
            // everything, in both halves
            SYS_FILTER => (a[0], a[2]) = (u64::MAX, u64::MAX),
            SYS_SHM_MAP | SYS_SHM_MAP_EXACT => a[1] = rng.address(),
            SYS_SHM_UNMAP => a[0] = rng.address(),
            SYS_SPAWN | SYS_SPAWN_CAPS | SYS_SPAWN_USER | SYS_SPAWN_CAPS_USER => {
                // a name that exists: a utility started without its header exits at once, silently.
                // The kernel only reads it.
                a[0] = b"true".as_ptr() as u64;
                a[1] = rng.pick(&[4, 4, 4, 3, 65]);
                if rng.below(2) == 0 {
                    match n {
                        SYS_SPAWN | SYS_SPAWN_USER => (a[2], a[5]) = (NO_CAP, 0),
                        _ => (a[3], a[5]) = (0, 0),
                    }
                }
            }
            _ => {}
        }
        // the pointers in `a` that the kernel may write through are invalid or inside the scratch
        // mapping, which holds no Rust value
        syscall6(n, a);
    }
    fuzz_reset();
    // the process and the calls it lives on still work
    exit(u64::from(getpid() == 0 || ep_create() < 0))
}

/// Whatever a process has that is not a device capability is none, for every operation there is.
/// This one is a system process, and even that gives it nothing.
fn no_devices() {
    let (Ok((r, w)), ep, shm) = (pipe(), ep_create(), shm_create(1)) else {
        fail(270, "no pipe")
    };
    for h in [r, w, ep as u64, shm as u64, 63, NO_CAP] {
        for op in 0..8 {
            if device(h, op, [0; 4]) != EBADF {
                fail(
                    271,
                    "something that is no device capability was taken for one",
                );
            }
        }
    }
    for h in [r, w, ep as u64, shm as u64] {
        cap_close(h);
    }
}

const EBADF: i64 = -9;
const EFAULT: i64 = -14;
const EAGAIN: i64 = -11;

/// Mode `devices`: started by the kernel's test with the compositor's three capabilities, on a
/// screen that is only memory. Every request that is wrong is refused and shows nothing; the one
/// that is right shows what it says (which the kernel's test looks at).
pub fn devices() -> ! {
    use devproto::{Area, MAX_AREAS, MAX_EVENTS, Mode, op};
    const DISPLAY: u64 = 0;
    const INPUT: u64 = 1;
    const MACHINE: u64 = 2;
    // operations that belong to another device, and ones that do not exist
    for (cap, own) in [
        (DISPLAY, &[op::MODE, op::PRESENT][..]),
        (INPUT, &[op::EVENTS]),
        (MACHINE, &[op::STATS, op::POWER]),
    ] {
        for o in 0..5 {
            if !own.contains(&o) && device(cap, o, [0; 4]) != EPERM {
                fail(280, "a device capability did what is for another device");
            }
        }
        for o in [5, 64, u64::MAX] {
            if device(cap, o, [0; 4]) != EINVAL {
                fail(281, "an operation that does not exist was not refused");
            }
        }
        // the capability stays here
        if spawn_caps("sandbox-probe", &["nap"], &[(cap, R_SEND)]) != EPERM {
            fail(282, "a device capability was passed on to a child");
        }
        let more = cap_derive(cap, R_SEND | R_GRANT);
        if more >= 0 && spawn_caps("sandbox-probe", &["nap"], &[(more as u64, R_SEND)]) != EPERM {
            fail(283, "a device capability gained the right to be passed on");
        }
    }

    let packed = device(DISPLAY, op::MODE, [0; 4]);
    let Some(mode) = u64::try_from(packed).ok().and_then(Mode::unpack) else {
        fail(284, "there is no mode")
    };
    let pages = mode.pages() as u64;
    let picture = |pages: u64, colour: u32| {
        let h = shm_create(pages);
        let len = pages * PAGE_SIZE;
        let at = mmap(0, len, PROT_READ | PROT_WRITE | MAP_SHARED, h as u64, 0);
        if h < 0 || at < 0 {
            fail(285, "no memory for a picture");
        }
        for i in 0..len / 4 {
            // SAFETY: inside the mapping that was just made, which stays.
            unsafe { (at as *mut u32).add(i as usize).write_volatile(colour) };
        }
        h as u64
    };
    let whole = picture(pages, 0x0011_2233);
    let small = picture(pages - 1, 0x0044_5566);
    let area = |x, y, w, h| {
        let mut b = [0u8; Area::BYTES];
        // (raw: encode() refuses what this must try)
        for (to, v) in b.chunks_exact_mut(2).zip([x, y, w, h]) {
            to.copy_from_slice(&u16::to_le_bytes(v));
        }
        b
    };
    let good = area(100, 50, 8, 4);
    let at = good.as_ptr() as u64;
    let (w, h) = (mode.w as u16, mode.h as u16);
    let other = Mode::fit(mode.w + 8, mode.h).pack();
    let Ok((r, _w)) = pipe() else {
        fail(286, "no pipe")
    };
    let unmapped = cap_derive(whole, R_WRITE);
    let wrong = [
        (
            "a size that is not the screen's",
            [small, at, 1, mode.pack()],
            EINVAL,
        ),
        ("another mode", [whole, at, 1, other], EAGAIN),
        ("no mode at all", [whole, at, 1, u64::MAX], EINVAL),
        ("no areas", [whole, at, 0, mode.pack()], EINVAL),
        (
            "too many areas",
            [whole, at, MAX_AREAS as u64 + 1, mode.pack()],
            EINVAL,
        ),
        (
            "a pointer of the kernel's",
            [whole, 1 << 63, 1, mode.pack()],
            EFAULT,
        ),
        ("a pipe for a picture", [r, at, 1, mode.pack()], EBADF),
        ("no picture", [NO_CAP, at, 1, mode.pack()], EBADF),
        (
            "memory it may not map",
            [unmapped as u64, at, 1, mode.pack()],
            EPERM,
        ),
    ];
    for (what, args, want) in wrong {
        let got = device(DISPLAY, op::PRESENT, args);
        if got != want {
            uprintln!("sandbox-probe: present with {what}: {got}, not {want}");
            fail(287, "a wrong picture was taken");
        }
    }
    for outside in [
        area(w, 0, 1, 1),
        area(0, h, 1, 1),
        area(w - 4, 0, 5, 1),
        area(0, h - 4, 1, 5),
        area(u16::MAX, u16::MAX, u16::MAX, u16::MAX),
        area(0, 0, 0, 1),
        area(0, 0, 1, 0),
    ] {
        // the good one in front of it must not be shown either
        let both = [good, outside];
        let args = [whole, both.as_ptr() as u64, 2, mode.pack()];
        if device(DISPLAY, op::PRESENT, args) != EINVAL {
            fail(288, "an area that is not on the screen was taken");
        }
    }

    // the kernel's test has typed three keys: a request that fails does not lose them
    for (at, n, want) in [
        (1 << 63, 4, EFAULT),
        (at, 0, EINVAL),
        (at, MAX_EVENTS as u64 + 1, EINVAL),
    ] {
        if device(INPUT, op::EVENTS, [at, n, 0, 0]) != want {
            fail(289, "a wrong request for events was not refused");
        }
    }
    let mut events = [0u8; 8 * MAX_EVENTS];
    let to = events.as_mut_ptr() as u64;
    let counts = [2, 1, 0].map(|want| (device(INPUT, op::EVENTS, [to, 2, 0, 0]), want));
    if counts.iter().any(|(got, want)| got != want) {
        fail(290, "not every event arrived once");
    }

    if device(MACHINE, op::POWER, [7, 0, 0, 0]) != EINVAL {
        fail(291, "a power request that does not exist was taken");
    }
    if device(MACHINE, op::STATS, [1 << 63, 0, 0, 0]) != EFAULT {
        fail(292, "numbers were written to a bad pointer");
    }
    if stream_write(3, b"?", 10_000) != 1 || stream_read(4, &mut [0], 10_000) != 1 {
        fail(293, "the kernel's test does not answer");
    }
    if device(DISPLAY, op::PRESENT, [whole, at, 1, mode.pack()]) != 0 {
        fail(294, "a good picture was refused");
    }
    if stream_write(3, b".", 10_000) != 1 {
        fail(293, "the kernel's test does not answer");
    }
    uprintln!("sandbox-probe: devices OK");
    exit(HELD)
}

/// The pids the calling process is shown by SYS_PS.
fn visible(out: &mut [u64; 64]) -> &[u64] {
    let mut buf = [0u8; 64 * psinfo::RECORD_SIZE];
    let n = ps(&mut buf);
    if n < 0 {
        fail(240, "cannot list the processes");
    }
    for (pid, rec) in out.iter_mut().zip(buf.chunks_exact(psinfo::RECORD_SIZE)) {
        let Ok(e) = psinfo::PsEntry::decode(rec) else {
            fail(241, "a process record does not decode");
        };
        *pid = e.pid;
    }
    &out[..n as usize]
}

/// A system process sees every process; any other process sees the processes of its own uid.
fn process_list() {
    let other = spawn_user("sandbox-probe", &["nap"], NO_CAP, 0, UID + 1);
    if other < 0 {
        fail(242, "cannot start a process of another user");
    }
    let mut pids = [0u64; 64];
    let all = visible(&mut pids);
    if !all.contains(&getpid()) || !all.contains(&(other as u64)) {
        fail(243, "a system process was not shown every process");
    }
    if spawn_user("sandbox-probe", &["ps-own"], NO_CAP, 0, UID) < 0 || reap() != 0 {
        fail(
            244,
            "a user's process was not shown exactly the processes of its own uid",
        );
    }
    if kill(other) != 0 || reap() != 137 {
        fail(245, "cannot end the other user's process");
    }
}

/// Mode `ps-own`: runs as [UID] while the system probe and a process of another uid are alive.
pub fn ps_own() -> ! {
    let child = spawn_args("sandbox-probe", &["nap"], NO_CAP, 0);
    if child < 0 {
        exit(1);
    }
    let mut pids = [0u64; 64];
    let seen = visible(&mut pids);
    let ok = seen.len() == 2 && seen.contains(&getpid()) && seen.contains(&(child as u64));
    if !ok {
        uprintln!(
            "sandbox-probe: FAILED: uid {UID} was shown {} processes: {seen:?}",
            seen.len()
        );
    }
    if kill(child) != 0 || reap() != 137 {
        exit(2);
    }
    exit(if ok { 0 } else { 3 })
}

/// Console input is a capability. This process was started by the kernel without one.
fn console_input() {
    let mut b = [0u8; 8];
    if console_read(&mut b, 0) != EPERM {
        fail(
            230,
            "a process without the console capability read console input",
        );
    }
    if console_cap(false) != EPERM {
        fail(
            231,
            "a process without the console capability made itself one",
        );
    }
    if spawn_args("sandbox-probe", &["no-console", "quiet"], NO_CAP, 0) < 0 || reap() != HELD as i64
    {
        fail(
            232,
            "a child of a process without the console capability can read the console",
        );
    }
    if spawn_user("sandbox-probe", &["no-console", "quiet"], NO_CAP, 0, UID) < 0
        || reap() != HELD as i64
    {
        fail(
            233,
            "a user's program that was not given the console can read it",
        );
    }
}

const ESRCH: i64 = -3;
const EINVAL: i64 = -22;
const ENOSYS: i64 = -38;

const fn bit(n: u64) -> u128 {
    1 << n
}

/// Two numbers in the upper half of a filter that name no call, the first and the last there are. The
/// filter is looked at before the number, so such a call is EPERM when it is filtered and ENOSYS when
/// it is not, whatever calls are added.
const UPPER: u64 = undeclared(64, true);
const UPPER_OTHER: u64 = undeclared(127, false);
const _: () = assert!(64 <= UPPER && UPPER < UPPER_OTHER && UPPER_OTHER < 128);

const fn undeclared(from: u64, up: bool) -> u64 {
    let mut n = from;
    while sandbox::authority::lookup(n).is_some() {
        n = if up { n + 1 } else { n - 1 };
    }
    n
}

/// The filter the `filter-*` modes work under: one call of each half is taken away.
const NARROWED: u128 = !(bit(SYS_PS) | bit(UPPER));

/// Is exactly what [NARROWED] takes away refused, in both halves?
fn narrowed() -> bool {
    can_list() == EPERM
        && syscall(UPPER, 0, 0, 0) == EPERM
        && syscall(UPPER_OTHER, 0, 0, 0) == ENOSYS
        && getpid() as i64 > 0
}

/// Is nothing [NARROWED] takes away refused?
fn unfiltered() -> bool {
    can_list() > 0 && syscall(UPPER, 0, 0, 0) == ENOSYS && syscall(UPPER_OTHER, 0, 0, 0) == ENOSYS
}

fn can_list() -> i64 {
    let mut buf = [0u8; 64 * psinfo::RECORD_SIZE];
    ps(&mut buf)
}

/// A process's syscall filter narrows only, and what it starts inherits it.
fn syscall_filters() {
    if spawn_args("sandbox-probe", &["filter-self"], NO_CAP, 0) < 0 || reap() != 0 {
        fail(250, "a self-imposed syscall filter does not hold");
    }
    if spawn_args("sandbox-probe", &["filter-children"], NO_CAP, 0) < 0 || reap() != 0 {
        fail(251, "a syscall filter for children does not hold");
    }
    if spawn_user("sandbox-probe", &["filter-image"], NO_CAP, 0, UID) < 0 || reap() != 0 {
        fail(249, "a syscall filter does not cover programs from memory");
    }
    // a utility is filtered from its first instruction, a program that is no utility is not
    let Ok((r, w)) = pipe() else {
        fail(252, "no pipe")
    };
    let header = [
        "stage1", "/", "nofs", "in:null", "out:cap", "err:cap", "30000",
    ];
    let pid = spawn_caps("sleep", &header, &[(w, R_SEND), (w, R_SEND)]);
    if pid < 0 {
        fail(253, "cannot start a utility");
    }
    let (status, mask) = filter_of_child(pid as u64);
    let needed = bit(SYS_EXIT) | bit(SYS_SLEEP) | bit(SYS_STREAM_WRITE) | bit(SYS_CAP_CLOSE);
    let denied = [
        SYS_SPAWN,
        SYS_SPAWN_CAPS,
        SYS_SPAWN_USER,
        SYS_SPAWN_CAPS_USER,
        SYS_SPAWN_IMAGE,
        SYS_WRITE,
        SYS_CONSOLE_READ,
        SYS_CONSOLE_CAP,
        SYS_PS,
        SYS_KILL,
        SYS_KILL_JOB,
        SYS_PIPE,
        SYS_SOCKET,
        SYS_CONNECT,
        SYS_RESOLVE,
        SYS_NET_PING,
        SYS_BLK_OPEN,
    ];
    if status != 0
        || mask & needed != needed
        || denied.iter().any(|&n| mask & bit(n) != 0)
        || sandbox::filter::halves(mask).1 != 0
    {
        fail(254, "a utility was not started with its syscall filter");
    }
    if kill(pid) != 0 || reap() != 137 {
        fail(255, "cannot end the utility");
    }
    cap_close(r);
    cap_close(w);
    let pid = spawn_args("sandbox-probe", &["nap"], NO_CAP, 0);
    if filter_of_child(pid as u64) != (0, sandbox::filter::ALL) {
        fail(
            246,
            "a program that is no utility was started with a filter",
        );
    }
    if kill(pid) != 0 || reap() != 137 {
        fail(247, "cannot end the unfiltered child");
    }
    if filter_of_child(getpid()).0 != ESRCH {
        fail(
            248,
            "the filter of a process that is no child was disclosed",
        );
    }
}

/// Mode `filter-image`: a program started from memory inherits the filter like any other child,
/// and starting one is a call a filter can take away. The program reports through its exit status
/// whether the console write it tries was refused.
pub fn filter_image() -> ! {
    static PROGRAM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/diskprog.elf"));
    const WRITE_REFUSED: i64 = 1 << 4;
    let start = || spawn_image(PROGRAM, &["/probe", "probe"], NO_CAP, 0);
    expect(31, start() >= 0 && reap() & WRITE_REFUSED == 0);
    expect(32, filter(!bit(SYS_WRITE), FILTER_CHILDREN).0 == 0);
    expect(33, start() >= 0 && reap() & WRITE_REFUSED != 0);
    expect(34, filter(!bit(SYS_SPAWN_IMAGE), FILTER_SELF).0 == 0);
    expect(35, start() == EPERM);
    exit(0)
}

/// Exits with the number of the first check that does not hold, or 0.
fn expect(n: u64, holds: bool) {
    // a check with that number would report success when it fails
    let holds = holds && n != HELD;
    if !holds {
        uprintln!("sandbox-probe: FAILED: syscall filter check {n}");
        exit(if n == HELD { 1 } else { n })
    }
}

/// Mode `filter-self`: narrows its own filter step by step.
pub fn filter_self() -> ! {
    const ALL: u128 = sandbox::filter::ALL;
    expect(1, filter(ALL, FILTER_SELF) == (0, ALL));
    expect(2, unfiltered());
    expect(3, filter(NARROWED, FILTER_SELF) == (0, NARROWED));
    expect(4, narrowed());
    // asking for everything again gives nothing back
    expect(5, filter(ALL, FILTER_SELF) == (0, NARROWED));
    expect(6, narrowed());
    expect(7, filter(ALL, FILTER_CHILDREN) == (0, NARROWED));
    // a scope there is none of changes nothing
    expect(8, filter(0, 2).0 == EINVAL);
    expect(9, narrowed());
    // nor does a child get it back, or a child of the child
    expect(
        10,
        spawn_args("sandbox-probe", &["filter-child"], NO_CAP, 0) >= 0 && reap() == HELD as i64,
    );
    // a caller that gives only the lower half has given up the upper one
    let (low, _) = sandbox::filter::halves(NARROWED);
    expect(
        11,
        syscall_ret3(SYS_FILTER, [u64::MAX, FILTER_SELF, 0, 0]) == (0, low, 0),
    );
    expect(12, syscall(UPPER_OTHER, 0, 0, 0) == EPERM);
    expect(13, getpid() as i64 > 0);
    // down to nothing: every call is refused except narrowing further and exiting
    expect(14, filter(0, FILTER_SELF) == (0, 0));
    expect(15, getpid() as i64 == EPERM);
    expect(16, cap_close(0) == EPERM);
    expect(17, syscall(UPPER, 0, 0, 0) == EPERM);
    // the first number past the mask, and one far from it, name no call
    expect(18, syscall(sandbox::filter::LIMIT, 0, 0, 0) == ENOSYS);
    expect(19, syscall(9999, 0, 0, 0) == ENOSYS);
    expect(20, filter(ALL, FILTER_SELF) == (0, 0));
    exit(0)
}

/// Mode `filter-children`: narrows what it starts and keeps its own calls.
pub fn filter_children() -> ! {
    expect(21, filter(NARROWED, FILTER_CHILDREN) == (0, NARROWED));
    expect(22, unfiltered());
    expect(
        23,
        spawn_args("sandbox-probe", &["filter-grandchild"], NO_CAP, 0) >= 0
            && reap() == HELD as i64,
    );
    expect(
        24,
        filter(sandbox::filter::ALL, FILTER_CHILDREN) == (0, NARROWED),
    );
    expect(
        25,
        spawn_caps("sandbox-probe", &["filter-grandchild"], &[]) >= 0 && reap() == HELD as i64,
    );
    expect(26, unfiltered());
    exit(0)
}

/// Mode `filter-child`: started by a process that runs under [NARROWED].
pub fn filter_child() -> ! {
    expect(31, narrowed());
    expect(
        32,
        filter(sandbox::filter::ALL, FILTER_SELF) == (0, NARROWED),
    );
    expect(33, narrowed());
    expect(
        34,
        spawn_args("sandbox-probe", &["filter-grandchild"], NO_CAP, 0) >= 0
            && reap() == HELD as i64,
    );
    exit(HELD)
}

pub fn filter_grandchild() -> ! {
    expect(51, narrowed());
    expect(
        52,
        filter(sandbox::filter::ALL, FILTER_SELF) == (0, NARROWED),
    );
    expect(53, narrowed());
    exit(HELD)
}

/// True if this process has no way to console input: not by the read call, not by minting a
/// capability and not through anything in its capability table.
fn without_console() -> bool {
    let mut b = [0u8; 8];
    console_read(&mut b, 0) == EPERM
        && console_cap(false) == EPERM
        && (0..64).all(|h| matches!(stream_read(h, &mut b, 0), -9 | -1))
}

/// Mode `no-console`, also run from a session's shell (`run sandbox-probe no-console`): this process
/// and a program it starts must both be refused console input. Exits with [HELD] if they are, and
/// says so unless it was given a second argument.
pub fn no_console(quiet: bool) -> ! {
    let ok = without_console()
        && spawn_args("sandbox-probe", &["no-console-child"], NO_CAP, 0) >= 0
        && reap() == HELD as i64;
    if !ok {
        uprintln!("sandbox-probe: FAILED: console input was not refused");
        exit(1)
    }
    if !quiet {
        uprintln!("sandbox-probe: console input refused, also to what this program starts");
    }
    exit(HELD)
}

/// Mode `console-holder`: started with console input as handle 0, without the right to grant it.
pub fn console_holder() -> ! {
    let mut b = [0u8; 8];
    let ok = console_read(&mut b, 0) == ETIMEDOUT
        && stream_read(0, &mut b, 0) == ETIMEDOUT
        && console_cap(false) == EPERM
        && spawn_args("sandbox-probe", &["no-console-child"], 0, R_RECV) == EPERM
        && spawn_caps("sandbox-probe", &["no-console-child"], &[(0, R_RECV)]) == EPERM
        && spawn_args("sandbox-probe", &["no-console-child"], NO_CAP, 0) >= 0
        && reap() == HELD as i64;
    exit(if ok { HELD } else { 1 })
}

pub fn no_console_child() -> ! {
    exit(if without_console() { HELD } else { 1 })
}
