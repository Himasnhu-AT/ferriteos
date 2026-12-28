//! Checks of the kernel's authority rules (console input, the process list, syscall filters) and a
//! bounded syscall fuzzer, run as part of sandbox-probe's `kernel` mode. A failing check ends the
//! probe with its number, as the other checks do.

use super::{EPERM, fail, reap};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use userland::*;

/// A uid the probes below run as.
const UID: u32 = 1000;
/// What a probe that was started from another boot test exits with when its checks hold: not 0,
/// because those tests count the processes that exit with 0. No [expect] may have this number.
pub const HELD: u64 = 42;

pub fn run() {
    console_input();
    console_output();
    services();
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
    // with console output, or SYS_WRITE would be refused before it looks at the buffer
    let console = console_cap(true);
    let caps = [
        (REGISTRY, R_RECV | R_SEND | R_GRANT),
        (console as u64, R_SEND),
    ];
    let pid = spawn_caps_user("sandbox-probe", &["fuzz"], &caps, UID);
    cap_close(console as u64);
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

/// The last handle each slot of the capability table was seen to have (their numbers change with
/// every use), so that random calls hit something and everything can be closed again.
struct Held([u64; 64]);

impl Held {
    fn learn(&mut self, handle: u64) {
        if let Some(slot) = self.0.get_mut((handle & 0xff) as usize)
            && (handle as i64) >= 0
        {
            *slot = handle;
        }
    }
}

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
    fn arg(&mut self, held: &Held) -> u64 {
        match self.below(8) {
            0 | 1 => held.0[self.below(8) as usize],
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
/// slots so that random calls hit something. The service registry, handle 0, stays.
fn fuzz_reset(held: &mut Held) {
    for h in held.0 {
        if h != REGISTRY {
            cap_close(h);
        }
    }
    for slot in 0..MAP_SLOTS {
        shm_unmap(MAPS + slot * MAP_STRIDE);
    }
    let ep = ep_create();
    held.learn(ep as u64);
    if let Ok((r, w)) = pipe() {
        held.learn(r);
        held.learn(w);
    }
    held.learn(shm_create(2) as u64);
    if let Ok((master, slave)) = userland::tty::open(80, 24) {
        held.learn(master);
        held.learn(slave);
    }
    held.learn(net_socket() as u64);
    held.learn(cap_derive_badged(ep as u64, R_SEND | R_GRANT, 7) as u64);
    while wait_timeout(0).0 >= 0 {}
}

/// SYS_CALL with somebody at the other end, who answers with noise too: only then its second half runs.
fn fuzz_answered_calls(rng: &mut Rng) {
    let (ask, reply) = (ep_create() as u64, ep_create() as u64);
    let pid = fork();
    if pid < 0 {
        exit(3);
    }
    if pid == 0 {
        rng.next();
        fuzz_answers(rng, ask, reply)
    }
    let end = SCRATCH + SCRATCH_PAGES * 4096;
    let mut answers = 0;
    for _ in 0..600 {
        let len = [0, 1, 8, 255, 256, 257, 4096, u64::MAX];
        let mut a = [
            ask,
            SCRATCH,
            rng.pick(&len),
            rng.pick(&[NO_CAP, NO_CAP, ask, reply, 63, 64, NO_CAP - 1]),
            20,
            reply,
            rng.pick(&[SCRATCH, SCRATCH + 1, end - 257, end - 256, end - 255]),
            rng.pick(&[0, 1, 20, 20, 20, 60_001]),
        ];
        if rng.below(8) == 0 {
            a[rng.pick(&[1, 6]) as usize] = rng.bad_ptr();
        }
        // the kernel writes into the scratch mapping, which holds no Rust value, or nowhere
        let (n, cap, _) = syscall8(SYS_CALL, a);
        if n >= 0 {
            answers += 1;
            cap_close(cap);
        }
    }
    if kill(pid) != 0 || wait().0 != pid || answers < 50 {
        exit(4);
    }
    cap_close(ask);
    cap_close(reply);
}

fn fuzz_answers(rng: &mut Rng, ask: u64, reply: u64) -> ! {
    let mut buf = [0u8; 256];
    loop {
        let (n, cap) = recv(ask, &mut buf);
        if n < 0 {
            exit(0);
        }
        cap_close(cap as u64);
        let at = buf.as_ptr() as u64;
        for _ in 0..rng.below(3) {
            let ptr = rng.pick(&[at, at, 0, 0xffff_ff80_4008_0000]);
            let len = rng.pick(&[0, 1, 256, 257, u64::MAX]);
            let xfer = rng.pick(&[NO_CAP, ask, reply, 63, 64, NO_CAP - 1]);
            syscall5(SYS_SEND, [reply, ptr, len, xfer, 0]);
        }
        if rng.below(16) != 0 {
            let xfer = rng.pick(&[NO_CAP, NO_CAP, ask, reply]);
            send_timeout(reply, &buf[..rng.below(257) as usize], xfer, 20);
        }
    }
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
    if write(1, b"") != 0 || syscall(SYS_WRITE, 1, 0xffff_ff80_4008_0000, 16) != EFAULT {
        exit(2); // the console write calls below would not get as far as their buffer
    }
    let mut rng = Rng(0x00fe_4417_e5ee_d001);
    fuzz_answered_calls(&mut rng);
    let mut held = Held(core::array::from_fn(|i| i as u64));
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
        SYS_PROCESS_GROUP,
        SYS_KILL_GROUP,
        SYS_CALL,
        SYS_TTY_OPEN,
        SYS_TTY_CONTROL,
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
        SYS_SERVICE,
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
            fuzz_reset(&mut held);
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
            rng.arg(&held),
            rng.arg(&held),
            rng.arg(&held),
            rng.arg(&held),
            rng.arg(&held),
            rng.arg(&held),
        ];
        let mut last = [0; 2]; // the seventh and the eighth, for the one call that has them
        match n {
            // nothing readable, so nothing reaches the console
            SYS_WRITE => a[1] = rng.bad_ptr(),
            SYS_SEND => a[4] = rng.short_wait(),
            SYS_CALL => {
                // nothing that must be right for the request to go out is noise too often
                a[4] = rng.pick(&[0, 0, 0, 1, 60_001]);
                last = [SCRATCH, rng.pick(&[0, 0, 0, 1, 60_001])];
                if rng.below(8) == 0 {
                    last[0] = rng.bad_ptr();
                }
            }
            SYS_RECV | SYS_RECV_REPLY => a[3] = rng.short_wait(),
            SYS_WAIT => a[0] = rng.timeout(),
            SYS_SLEEP => a[0] = rng.short_wait(),
            SYS_CONSOLE_READ => a[2] = rng.short_wait(),
            SYS_STREAM_READ | SYS_STREAM_WRITE | SYS_SOCK_RECV => a[3] = rng.timeout(),
            SYS_SOCKET => a[0] = rng.below(3),
            SYS_SOCK_SEND => {
                a[3] = rng.timeout();
                // a datagram too: only ever towards this machine
                a[4] = rng.pick(&[0, 0x7f00_0001 << 16 | 9, 1 << 48, u64::MAX]);
            }
            // not TIOCSCTTY: ^C in the noise, or the end of the terminal, would end this process. Nor
            // those that wait for the master, which is this process as well. 0x5412 is TIOCSTI
            SYS_TTY_CONTROL => {
                a[1] = rng.pick(&[
                    0x5401, 0x5402, 0x540b, 0x540f, 0x5410, 0x5412, 0x5413, 0x5414, 0x5422, 0x5429,
                    a[1],
                ])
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
            // mostly a name, and mostly with the registry, which is not given away
            SYS_CAP_CLOSE if a[0] == REGISTRY => a[0] = 1,
            SYS_SERVICE => {
                let names = ["probe-fuzz", "probe-fuzz-2", "authd", "Not-a-name"];
                a[0] = rng.below(4);
                if rng.below(8) != 0 {
                    a[1] = REGISTRY;
                    let name = names[rng.below(names.len() as u64) as usize];
                    (a[2], a[3]) = (name.as_ptr() as u64, name.len() as u64);
                }
            }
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
        let args = [a[0], a[1], a[2], a[3], a[4], a[5], last[0], last[1]];
        let (r0, r1, _) = syscall8(n, args);
        match n {
            SYS_EP_CREATE | SYS_SHM_CREATE | SYS_CAP_DERIVE | SYS_CONSOLE_CAP | SYS_SOCKET
            | SYS_ACCEPT | SYS_SERVICE => held.learn(r0 as u64),
            SYS_PIPE | SYS_LEND | SYS_TTY_OPEN if r0 >= 0 => {
                held.learn(r0 as u64);
                held.learn(r1);
            }
            SYS_RECV | SYS_RECV_REPLY | SYS_CALL if r0 >= 0 => held.learn(r1),
            _ => {}
        }
    }
    fuzz_reset(&mut held);
    // the process and the calls it lives on still work
    exit(u64::from(getpid() == 0 || ep_create() < 0))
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
    if spawn_user_printing("sandbox-probe", &["ps-own"], UID) < 0 || reap() != 0 {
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
    // (it may print, or what it has to say when it fails would be lost)
    if spawn_user_printing("sandbox-probe", &["no-console", "quiet"], UID) < 0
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
const EFAULT: i64 = -14;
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
    if spawn_user_printing("sandbox-probe", &["filter-image"], UID) < 0 || reap() != 0 {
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
        SYS_TTY_OPEN,
        SYS_SOCKET,
        SYS_CONNECT,
        SYS_SOCK_SEND,
        SYS_RESOLVE,
        SYS_NET_PING,
        SYS_BLK_OPEN,
    ];
    if status != 0
        || mask & needed != needed
        || denied.iter().any(|&n| mask & bit(n) != 0)
        || sandbox::filter::halves(mask).1 != 1 << (SYS_CALL - 64) | 1 << (SYS_TTY_CONTROL - 64)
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
    // the first number past the mask, and one far from it, are not allowed either
    expect(18, syscall(sandbox::filter::LIMIT, 0, 0, 0) == EPERM);
    expect(19, syscall(9999, 0, 0, 0) == EPERM);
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
        && (0..64).all(|h| is_terminal(h) || matches!(stream_read(h, &mut b, 0), -9 | -1))
}

/// A terminal is not the console, whatever program shows it there.
fn is_terminal(h: u64) -> bool {
    tty::settings(h).is_ok()
}

/// The service registry, which the kernel gives the `kernel` mode of this program.
const REGISTRY: u64 = 0;
const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const EEXIST: i64 = -17;
const ENOMEM: i64 = -12;

/// Registering a service and finding one each need a capability, and a reserved name also a system
/// process.
fn services() {
    let ep = ep_create();
    if ep < 0 {
        fail(290, "no endpoint");
    }
    let ep = ep as u64;
    if service_connect(REGISTRY, "probe-echo") != ENOENT
        || service_register(REGISTRY, "probe-echo", ep) != 0
        || service_register(REGISTRY, "probe-echo", ep) != EEXIST
    {
        fail(
            291,
            "a name was not free, or not taken once it was registered",
        );
    }
    // what a client gets leads to the endpoint, carries nothing but the right to send, and may be
    // passed on because the registry capability may
    let client = service_connect(REGISTRY, "probe-echo");
    if client < 0
        || send_timeout(client as u64, b"x", NO_CAP, 0) != ETIMEDOUT
        || recv_timeout(client as u64, &mut [0u8; 256], 0).0 != EPERM
        // it has the send and the grant right, and serves nobody
        || service_register(REGISTRY, "probe-again", client as u64) != EPERM
        || cap_derive(client as u64, R_SEND | R_GRANT) < 0
    {
        fail(
            292,
            "a client did not get a capability to send to the service",
        );
    }
    let send_only = cap_derive(ep, R_SEND);
    for (name, offer, want) in [
        ("probe-other", send_only as u64, EPERM),
        ("probe-other", REGISTRY, EBADF),
        ("probe-other", 63, EBADF),
        ("", ep, EINVAL),
        ("Probe", ep, EINVAL),
        ("a-name-that-is-longer-than-32-bytes", ep, EINVAL),
    ] {
        if service_register(REGISTRY, name, offer) != want {
            fail(293, "a bad registration was not refused as it should be");
        }
    }
    // one that may only connect does not register, nor narrow what it has
    let connect_only = cap_derive(REGISTRY, R_SEND);
    let there = service_connect(connect_only as u64, "probe-echo");
    if connect_only < 0
        || there < 0
        || service_register(connect_only as u64, "probe-other", ep) != EPERM
        || service_narrow(connect_only as u64, "probe-echo") != EPERM
    {
        fail(
            300,
            "a capability to connect could do more, or less, than that",
        );
    }
    cap_close(there as u64);
    cap_close(connect_only as u64);
    // a program that was given nothing: a random program cannot register as a system service
    if spawn_user("sandbox-probe", &["no-registry"], NO_CAP, 0, UID) < 0 || reap() != HELD as i64 {
        fail(
            294,
            "a program without the capability used the service registry",
        );
    }
    // one that may provide a single service
    let one = service_narrow(REGISTRY, "probe-notes");
    if one < 0
        || spawn_user(
            "sandbox-probe",
            &["provider"],
            one as u64,
            R_SEND | R_RECV,
            UID,
        ) < 0
        || reap() != HELD as i64
    {
        fail(
            295,
            "a provider of one service could do more, or less, than that",
        );
    }
    if service_connect(REGISTRY, "probe-notes") != ENOENT {
        fail(296, "a service outlived its provider");
    }
    // the same when it is killed: its name is free, and the endpoint it offered is gone. It has never
    // received anything: whoever waits for it is told all the same, and whoever comes later
    let stays = spawn_user(
        "sandbox-probe",
        &["provider-stays"],
        one as u64,
        R_RECV,
        UID,
    );
    let give_up = uptime_ms() + 10_000;
    let offered = loop {
        match service_connect(REGISTRY, "probe-notes") {
            ENOENT if stays >= 0 && uptime_ms() < give_up => sleep_ms(1),
            got => break got,
        }
    };
    if offered < 0 || peer_dead(offered as u64) != 0 {
        fail(298, "a provider that stays was not found");
    }
    let client = spawn_user("sandbox-probe", &["client"], offered as u64, R_SEND, UID);
    sleep_ms(100); // for the client to send; if it is late, it is one that comes later
    if client < 0 || kill(stays) != 0 {
        fail(
            298,
            "a provider that stays has no client, or was not killed",
        );
    }
    for _ in 0..2 {
        let (pid, code) = wait();
        if (pid, code) != (stays, 137) && (pid, code) != (client, HELD as i64) {
            fail(301, "a client was not told that its provider is gone");
        }
    }
    if send_timeout(offered as u64, b"x", NO_CAP, 5000) != EPIPE || peer_dead(offered as u64) != 1 {
        fail(302, "a provider that is gone looks alive");
    }
    if service_connect(REGISTRY, "probe-notes") != ENOENT
        || service_register(REGISTRY, "probe-notes", ep) != 0
    {
        fail(299, "a service outlived its killed provider");
    }
    cap_close(offered as u64);
    // one whose child has come to receive when it ends: the child goes on serving
    let life = service_narrow(REGISTRY, "probe-life");
    let rights = R_SEND | R_RECV;
    let parent = spawn_user(
        "sandbox-probe",
        &["provider-parent"],
        life as u64,
        rights,
        UID,
    );
    cap_close(life as u64);
    let give_up = uptime_ms() + 10_000;
    let kept = loop {
        match service_connect(REGISTRY, "probe-life") {
            ENOENT if parent >= 0 && uptime_ms() < give_up => sleep_ms(1),
            got => break got,
        }
    };
    if kept < 0 || kill(parent) != 0 || reap() != 137 {
        fail(305, "a provider with a child was not found, or not killed");
    }
    if send_timeout(kept as u64, b"x", NO_CAP, 5000) != 0 {
        fail(306, "a service ended although another process serves it");
    }
    if send_timeout(kept as u64, b"x", NO_CAP, 5000) != EPIPE {
        fail(307, "a service whose last server has ended looks alive");
    }
    cap_close(kept as u64);
    for (mode, why) in [
        (
            "provider-forks",
            "a name did not stay with the process that registered it",
        ),
        ("provider-execs", "a provider lost its name by exec"),
        ("provider-threads", "a thread could not register a service"),
        (
            "provider-refused",
            "a name was not refused, or not each time",
        ),
    ] {
        let threads = matches!(mode, "provider-threads" | "provider-refused");
        for _ in 0..if threads { 20 } else { 1 } {
            let name = service_narrow(REGISTRY, "probe-life");
            let Ok((wait_end, go)) = pipe() else {
                fail(303, "no pipe")
            };
            let caps = [(name as u64, R_SEND | R_RECV), (wait_end, R_RECV)];
            let pid = spawn_caps_user("sandbox-probe", &[mode], &caps, UID);
            cap_close(name as u64);
            cap_close(wait_end);
            if pid < 0 {
                fail(303, why);
            }
            if threads {
                client_of_a_provider_that_ends(pid, go);
            } else if reap() != HELD as i64 {
                fail(303, why);
            }
            cap_close(go);
            // whatever else of it still runs, and however it raced with the end
            let give_up = uptime_ms() + 5000;
            loop {
                match service_connect(REGISTRY, "probe-life") {
                    ENOENT => break,
                    c if uptime_ms() < give_up => {
                        cap_close(c as u64);
                        sleep_ms(1);
                    }
                    _ => fail(304, "a name outlived the process that registered it"),
                }
            }
            kill_job(pid);
        }
    }
    // one that may register any name but is not a system process
    if spawn_user("sandbox-probe", &["impostor"], REGISTRY, R_RECV, UID) < 0
        || reap() != HELD as i64
    {
        fail(297, "a user's program registered as a system service");
    }
    for h in [client, send_only, one, ep as i64] {
        cap_close(h as u64);
    }
}

/// The provider `pid` offers its endpoint again and again, and is refused, until `go` is closed. A client
/// that waits for it then is told that it is gone, also when the last thing that happened to the endpoint
/// was a refusal.
fn client_of_a_provider_that_ends(pid: i64, go: u64) {
    let give_up = uptime_ms() + 10_000;
    let offered = loop {
        match service_connect(REGISTRY, "probe-life") {
            ENOENT if uptime_ms() < give_up => sleep_ms(1),
            got => break got,
        }
    };
    if offered < 0 {
        fail(308, "a provider with threads was not found");
    }
    let client = spawn_user("sandbox-probe", &["client"], offered as u64, R_SEND, UID);
    cap_close(offered as u64);
    sleep_ms(20); // for the client to send; if it is late, it is refused at once
    cap_close(go);
    if client < 0 {
        fail(308, "cannot start a client");
    }
    for _ in 0..2 {
        let (p, code) = wait();
        if (p != pid && p != client) || code != HELD as i64 {
            fail(
                308,
                "a client was left waiting for a provider that ended while it was refused a name",
            );
        }
    }
}

/// Mode `no-registry`: no handle this process has is the registry.
pub fn no_registry() -> ! {
    let ep = ep_create();
    let ok = ep >= 0
        && (0..64).chain([u64::MAX]).all(|h| {
            ["authd", "vfsd", "probe-echo", "probe-mine"]
                .iter()
                .all(|name| {
                    service_register(h, name, ep as u64) == EBADF
                        && service_connect(h, name) == EBADF
                        && service_narrow(h, name) == EBADF
                })
        });
    exit(if ok { HELD } else { 1 })
}

/// Mode `provider`: handle 0 is the registry for the name probe-notes, not to be passed on.
pub fn provider() -> ! {
    let ep = ep_create() as u64;
    let ok = service_register(0, "probe-notes", ep) == 0
        && service_connect(0, "probe-notes") >= 0
        && service_register(0, "probe-mail", ep) == EPERM
        && service_connect(0, "probe-echo") == EPERM
        && service_register(0, "authd", ep) == EPERM
        && service_narrow(0, "probe-notes") == EPERM;
    exit(if ok { HELD } else { 1 })
}

/// Mode `provider-stays`: registers probe-notes and waits to be killed.
pub fn provider_stays() -> ! {
    if service_register(0, "probe-notes", ep_create() as u64) != 0 {
        exit(1)
    }
    loop {
        sleep_ms(1000);
    }
}

/// Mode `client`: handle 0 leads to a service that will never answer; its end must end the wait.
pub fn client() -> ! {
    // a client that nobody tells finds out too, when its own time is up
    let t0 = uptime_ms();
    let got = send_timeout(0, b"x", NO_CAP, 20_000);
    exit(if got == EPIPE && uptime_ms() < t0 + 10_000 {
        HELD
    } else {
        1
    })
}

/// Is probe-life registered, and by a process that is alive?
fn life_is_taken() -> bool {
    let c = service_connect(0, "probe-life");
    cap_close(c as u64);
    c >= 0 && service_register(0, "probe-life", ep_create() as u64) == EEXIST
}

/// Mode `provider-forks`: a child that ends leaves the name alone, and one that lives does not keep it.
pub fn provider_forks() -> ! {
    if service_register(0, "probe-life", ep_create() as u64) != 0 {
        exit(1)
    }
    match fork() {
        0 => exit(if life_is_taken() { HELD } else { 1 }),
        pid if pid < 0 || reap() != HELD as i64 || !life_is_taken() => exit(2),
        _ => {}
    }
    match fork() {
        0 => loop {
            sleep_ms(1000);
        },
        pid => exit(if pid > 0 { HELD } else { 3 }),
    }
}

/// Mode `provider-parent`: a child is waiting for a message when the name appears.
pub fn provider_parent() -> ! {
    let ep = ep_create() as u64;
    let Ok((r, w)) = pipe() else { exit(1) };
    let child = fork();
    if child == 0 {
        // the first receive is what makes it a server, and it is over before the parent goes on
        let mut buf = [0u8; 256];
        if recv_timeout(ep, &mut buf, 1).0 != ETIMEDOUT || stream_write(w, b"r", 10_000) != 1 {
            exit(1)
        }
        let got = recv_timeout(ep, &mut buf, 30_000).0;
        exit(if got == 1 { HELD } else { 2 })
    }
    if child < 0
        || stream_read(r, &mut [0u8; 1], 10_000) != 1
        || service_register(0, "probe-life", ep) != 0
    {
        exit(1)
    }
    loop {
        sleep_ms(1000);
    }
}

/// Mode `provider-execs`: the name stays with the process when it runs another program.
pub fn provider_execs() -> ! {
    if service_register(0, "probe-life", ep_create() as u64) != 0 {
        exit(1)
    }
    exec_embedded("sandbox-probe", &["provider-after-exec"]);
    exit(2)
}

pub fn provider_after_exec() -> ! {
    exit(if life_is_taken() { HELD } else { 3 })
}

/// Mode `provider-threads`: a second thread registers the name again and again while the first ends the
/// process, so that one of its registrations can come after the kernel first freed the names. The end
/// comes when the pipe at handle 1 is closed.
pub fn provider_threads() -> ! {
    extern "C" fn registers(ep: usize) -> ! {
        loop {
            service_register(0, "probe-life", ep as u64);
        }
    }
    const STACK: u64 = 16 * 1024;
    let stack = mmap_anon(STACK, PROT_READ | PROT_WRITE);
    let ep = ep_create();
    if stack <= 0 || ep < 0 {
        exit(1)
    }
    let top = stack as u64 + STACK;
    if thread_create(registers, top, ep as usize, core::ptr::null_mut()) < 0 {
        exit(2)
    }
    let give_up = uptime_ms() + 5000;
    while !life_is_taken() {
        if uptime_ms() > give_up {
            exit(3)
        }
    }
    exit(if stream_read(1, &mut [0u8; 1], 30_000) == 0 {
        HELD
    } else {
        4
    })
}

/// Mode `provider-refused`: probe-life is registered once. Other threads offer the same endpoint under a
/// name that handle 0 is not good for, until the process ends (when the pipe at handle 1 is closed). The
/// kernel of the boot test takes long to refuse this one, so a refusal is under way when it frees the name.
/// Nothing registers that again, and only the end of the refusal can tell a waiting client.
pub fn provider_refused() -> ! {
    use core::sync::atomic::{AtomicU32, Ordering::Relaxed};
    /// More than one, so that some refusal is nearly always under way.
    const THREADS: u64 = 3;
    static REFUSED: [AtomicU32; THREADS as usize] = [const { AtomicU32::new(0) }; THREADS as usize];
    static OTHER: AtomicU32 = AtomicU32::new(0);
    static NEXT: AtomicU32 = AtomicU32::new(0);
    extern "C" fn offers(ep: usize) -> ! {
        let mine = &REFUSED[NEXT.fetch_add(1, Relaxed) as usize];
        loop {
            if service_register(0, "probe-slow", ep as u64) == EPERM {
                mine.fetch_add(1, Relaxed);
            } else {
                OTHER.fetch_add(1, Relaxed);
            }
        }
    }
    const STACK: u64 = 16 * 1024;
    let stacks = mmap_anon(THREADS * STACK, PROT_READ | PROT_WRITE);
    let ep = ep_create();
    if stacks <= 0 || ep < 0 || service_register(0, "probe-life", ep as u64) != 0 {
        exit(1)
    }
    for i in 1..=THREADS {
        let top = stacks as u64 + i * STACK;
        if thread_create(offers, top, ep as usize, core::ptr::null_mut()) < 0 {
            exit(2)
        }
    }
    let give_up = uptime_ms() + 5000;
    while REFUSED.iter().any(|n| n.load(Relaxed) == 0) {
        if uptime_ms() > give_up {
            exit(3)
        }
        sleep_ms(1);
    }
    let told = stream_read(1, &mut [0u8; 1], 30_000) == 0;
    exit(if told && OTHER.load(Relaxed) == 0 {
        HELD
    } else {
        4
    })
}

/// Mode `impostor`: handle 0 is the registry for every name, to register only.
pub fn impostor() -> ! {
    let ep = ep_create() as u64;
    let ok = sandbox::services::RESERVED_SERVICES
        .iter()
        .all(|name| service_register(0, name, ep) == EPERM)
        && service_connect(0, "probe-echo") == EPERM
        && (0..sandbox::services::MAX_PER_JOB).all(|i| {
            let name = ["probe-mine", "probe-mine-2", "probe-mine-3", "probe-mine-4"][i];
            service_register(0, name, ep) == 0
        })
        && service_register(0, "probe-mine-5", ep) == ENOMEM;
    // the limit is the job's: another process of it gets no more
    let child = if ok { fork() } else { -1 };
    if child == 0 {
        let more = service_register(0, "probe-mine-5", ep);
        exit(if more == ENOMEM { HELD } else { 1 })
    }
    exit(if child > 0 && reap() == HELD as i64 {
        HELD
    } else {
        1
    })
}

/// Printed by a process that must not be able to; the boot test looks for it.
const FAKE_PROMPT: &str = "sandbox-probe: a fake login prompt\n";

/// Is this process refused every way to write to the console? Whatever handles it has are tried too,
/// so it must not hold a stream for another purpose.
fn without_output() -> bool {
    let text = FAKE_PROMPT.as_bytes();
    write(1, text) == EPERM
        && write(2, text) == EPERM
        && console_cap(true) == EPERM
        && (0..64).all(|h| is_terminal(h) || matches!(stream_write(h, text, 0), -9 | -1))
}

/// What a forked child of this process finds: the child ends with [HELD] if `holds` does. With an exec
/// in `holds` it is the new program that has to.
fn in_a_fork(holds: impl FnOnce() -> bool) -> bool {
    match fork() {
        0 => exit(if holds() { HELD } else { 1 }),
        pid => pid > 0 && reap() == HELD as i64,
    }
}

/// Becomes this program in another mode. Returns only if that failed.
fn exec_mode(mode: &str) -> bool {
    exec_embedded("sandbox-probe", &[mode]);
    false
}

/// Can a second thread of this process write to the console (`output`), or is it refused every way to?
fn in_a_thread(output: bool) -> bool {
    const STACK: u64 = 64 * 1024;
    const RUNNING: u32 = u32::MAX;
    static THREAD: AtomicU32 = AtomicU32::new(0);
    static HOLDS: AtomicBool = AtomicBool::new(false);
    extern "C" fn run(output: usize) -> ! {
        let holds = if output != 0 {
            write(1, b"") == 0
        } else {
            without_output()
        };
        HOLDS.store(holds, Ordering::Release);
        thread_exit()
    }
    let stack = mmap_anon(STACK, PROT_READ | PROT_WRITE);
    if stack <= 0 {
        return false;
    }
    THREAD.store(RUNNING, Ordering::Release);
    let top = stack as u64 + STACK;
    let started = thread_create(run, top, usize::from(output), THREAD.as_ptr()) > 0;
    if started {
        // the kernel clears the word when the thread has ended
        thread_join(&THREAD, RUNNING);
    }
    munmap(stack as u64, STACK);
    started && HOLDS.load(Ordering::Acquire)
}

/// Console output is a capability. This process was started by the kernel, which gave it one.
fn console_output() {
    if write(1, b"") != 0 {
        fail(280, "a process the kernel started cannot print");
    }
    if spawn_user("sandbox-probe", &["no-output"], NO_CAP, 0, UID) < 0 || reap() != HELD as i64 {
        fail(
            281,
            "a user's program that was not given the console can write to it",
        );
    }
    // a child of the same identity has it from its parent
    if spawn_args("sandbox-probe", &["output-child"], NO_CAP, 0) < 0 || reap() != HELD as i64 {
        fail(282, "a child cannot print where its parent does");
    }
    // handed on with the right to pass it on, and without
    if spawn_user_printing("sandbox-probe", &["output-child"], UID) < 0 || reap() != HELD as i64 {
        fail(
            283,
            "a user's program that was given the console cannot write to it",
        );
    }
    let out = console_cap(true);
    if out < 0
        || spawn_user("sandbox-probe", &["output-holder"], out as u64, R_SEND, UID) < 0
        || reap() != HELD as i64
    {
        fail(
            284,
            "console output without the grant right could be passed on",
        );
    }
    cap_close(out as u64);
    // a utility has no console output of its own, also when it takes the place of a program that had.
    // This one ends with status 2 when it is started without its header; the test kernel checks at
    // every system call that nothing confined holds console output
    match fork() {
        0 => {
            exec_embedded("true", &[]);
            exit(1)
        }
        pid if pid > 0 && reap() == 2 => {}
        _ => fail(285, "cannot become a utility"),
    }
    console_messages();
}

/// What a program without the console has to say when it fails goes to the stream it was given.
fn console_messages() {
    let told = |name: &str, args: &[&str], status: i64, text: &[u8]| {
        let (Ok((none, unused)), Ok((r, w))) = (pipe(), pipe()) else {
            fail(286, "no pipe")
        };
        // handle 0 is no file service; a program has its messages in 2 and the shell its terminal in 1
        let out = R_SEND | R_GRANT;
        let caps = [(unused, R_SEND), (w, out), (w, out)];
        let pid = spawn_caps_user(name, args, &caps, UID);
        for c in [none, unused, w] {
            cap_close(c);
        }
        let mut said = [0u8; 128];
        let mut n = 0;
        while n < said.len() {
            match stream_read(r, &mut said[n..], 10_000) {
                more if more > 0 => n += more as usize,
                _ => break,
            }
        }
        cap_close(r);
        pid > 0 && reap() == status && said[..n].starts_with(text)
    };
    if !told("sandbox-probe", &["panic"], 101, b"user panic\n") {
        fail(287, "a panic without the console was not reported");
    }
    let text = b"sh: cannot connect to the file service: ";
    if !told("sh", &["-t", "/"], 10, text) {
        fail(288, "a terminal's shell did not say why it ended");
    }
}

/// Mode `panic`: with a stream for its messages in handle 2 and no console.
pub fn panics() -> ! {
    set_error_stream(2);
    panic!()
}

/// Mode `no-output`, also run from the desktop's shell: this process, a program it starts, a copy of it,
/// what the copy becomes and a second thread must all be refused console output, and not because they
/// are confined.
pub fn no_output() -> ! {
    let ok = without_output()
        && !is_confined()
        && spawn_args("sandbox-probe", &["no-output-child"], NO_CAP, 0) >= 0
        && reap() == HELD as i64
        && in_a_fork(without_output)
        && in_a_fork(|| exec_mode("no-output-child"))
        && in_a_thread(false);
    exit(if ok { HELD } else { 1 })
}

pub fn no_output_child() -> ! {
    exit(if without_output() { HELD } else { 1 })
}

/// Mode `output-holder`: started with console output as handle 0, without the right to grant it. It
/// cannot hand it to a program it starts; a copy of it, what it becomes and its threads keep it.
pub fn output_holder() -> ! {
    let ok = write(1, b"") == 0
        && stream_write(0, b"", 0) == 0
        && console_cap(true) == EPERM
        && spawn_args("sandbox-probe", &["no-output-child"], 0, R_SEND) == EPERM
        && spawn_caps("sandbox-probe", &["no-output-child"], &[(0, R_SEND)]) == EPERM
        && spawn_args("sandbox-probe", &["no-output-child"], NO_CAP, 0) >= 0
        && reap() == HELD as i64
        && in_a_fork(|| write(1, b"") == 0 && console_cap(true) == EPERM)
        && in_a_fork(|| exec_mode("output-child"))
        && in_a_thread(true);
    exit(if ok { HELD } else { 1 })
}

pub fn output_child() -> ! {
    exit(if write(1, b"") == 0 { HELD } else { 1 })
}

/// Mode `audit-flood`: is refused the same thing without a pause, [AUDIT_FLOOD] times and then until the
/// writer of the pipe it holds as handle 0 is gone. What it is refused once after that is what it would
/// like to hide, with some more of the same behind it. Exits with how often it was refused, or 1.
pub fn audit_flood() -> ! {
    let refused = |times| (0..times).all(|_| console_cap(true) == EPERM);
    let mut n = 0;
    while n < AUDIT_FLOOD || stream_read(0, &mut [0u8; 1], 0) == ETIMEDOUT {
        if !refused(1_000) {
            exit(1)
        }
        n += 1_000;
    }
    let hidden = syscall(SYS_BLK_OPEN, 0, 0, 0) == EPERM;
    exit(if hidden && refused(100) { n + 101 } else { 1 })
}

/// Uses up the memory of the job by letting the kernel write to one new page after the other, until that
/// is refused. Returns the page that was, and the end of the pages, none of which behind it was touched.
fn no_page_left() -> (u64, u64) {
    let Ok((r, w)) = pipe() else { exit(1) };
    // far more than a job of unprivileged processes may hold
    let len = 256 * 1024 * 1024;
    let a = mmap_anon(len, PROT_READ | PROT_WRITE);
    if a < 0 {
        exit(1)
    }
    for page in (a as u64..a as u64 + len - 4096).step_by(4096) {
        if stream_write(w, b"x", 0) != 1 {
            exit(1)
        }
        match syscall5(SYS_STREAM_READ, [r, page, 1, 0, 0]).0 {
            1 => {}
            -14 => return (page, a as u64 + len),
            _ => exit(1),
        }
    }
    exit(1)
}

/// Mode `audit-memory`: uses up its memory and then writes to one more page itself, which ends it.
pub fn audit_memory() -> ! {
    let (page, _) = no_page_left();
    // SAFETY: a page of the mapping that no_page_left has made, which nothing else in this program uses.
    unsafe { (page as *mut u8).write_volatile(1) };
    exit(1)
}

/// Mode `audit-frame`: a signal arrives when there is no page left for the stack its handler is to run
/// on, which ends it.
pub fn audit_frame() -> ! {
    const STACK: u64 = 64 * 1024;
    extern "C" fn handler(_: u64, _: u64) {}
    if sigaction_flags(SIGUSR1, handler as *const () as usize, 0, SA_ONSTACK) < 0 {
        exit(1)
    }
    let (page, end) = no_page_left();
    if end - STACK <= page || sigaltstack(end - STACK, STACK) != 0 {
        exit(1)
    }
    kill_signal(getpid() as i64, SIGUSR1);
    exit(1)
}

/// Mode `audit-signal`: a signal handler interrupts it while its x0 holds what a refused call returns.
/// Then it is refused something.
pub fn audit_signal() -> ! {
    extern "C" fn open_page(_: u64, _: u64, address: u64) {
        if mprotect(address & !4095, 4096, PROT_READ | PROT_WRITE) != 0 {
            exit(1)
        }
    }
    let page = mmap_anon(4096, PROT_READ);
    if page < 0 || sigaction(SIGSEGV, open_page as *const () as usize, 0) != 0 {
        exit(1)
    }
    let x0: i64;
    // SAFETY: the store is to the page mapped above, which nothing else uses. It is refused, the handler
    // allows it, and it is done again with the same registers.
    unsafe {
        core::arch::asm!("str x0, [{page}]", page = in(reg) page, inout("x0") EPERM => x0, options(nostack))
    };
    let held = x0 == EPERM && syscall(SYS_BLK_OPEN, 0, 0, 0) == EPERM;
    exit(if held { HELD } else { 1 })
}

/// Mode `audit-break`: touches a page that is there only from then on, and stops at a breakpoint.
pub fn audit_break() -> ! {
    let page = mmap_anon(4096, PROT_READ | PROT_WRITE);
    if page > 0 {
        // SAFETY: a store to the page mapped above, and an instruction that ends the process.
        unsafe {
            (page as *mut u8).write_volatile(1);
            core::arch::asm!("brk #0")
        }
    }
    exit(HELD)
}

/// Mode `audit-quiet`: is refused two things, once each. One of them is the audit records. It also tries
/// to signal every group there is.
pub fn audit_quiet() -> ! {
    let mut b = [0u8; audit::Event::SIZE];
    let own = getpgid(0);
    let held = syscall(SYS_BLK_OPEN, 0, 0, 0) == EPERM
        && audit_take(&mut b, 0).0 == EPERM
        && (500..=getpid() as i64).all(|g| g == own || kill_group(g, SIGUSR1) == ESRCH);
    exit(if held { HELD } else { 1 })
}

/// Mode `no-login-service`, run from a session's shell: what the shell starts has no way to the login
/// service, which the shell itself has. Nor can it ask the kernel about other users' processes.
pub fn no_login_service() -> ! {
    stdio::attach();
    let mut m = [0u8; authproto::MAX_MSG];
    let request = authproto::Request::DeleteUser { user: "root" };
    let n = request.encode(&mut m).unwrap_or(0);
    // EBADF: no such handle, or not an endpoint. A way there without the right to send does not count
    let none = n > 0
        && (0..256).all(|h| send_now(h, &m[..n], NO_CAP, 0) == -9)
        && processes_of(0) == EPERM;
    if none {
        uprintln!("sandbox-probe: no way to the login service");
    }
    exit(if none { HELD } else { 1 })
}

/// Mode `no-console`, also run from a session's shell (`run sandbox-probe no-console`): this process
/// and a program it starts must both be refused console input. Exits with [HELD] if they are, and
/// says so unless it was given a second argument.
pub fn no_console(quiet: bool) -> ! {
    stdio::attach();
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
