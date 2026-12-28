//! Tiny user-space runtime for Ferrite: raw syscalls and a panic handler.
#![no_std]

pub mod console;
pub mod fs;
pub mod tty;

use core::arch::asm;
use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};

pub const SYS_WRITE: u64 = 1;
pub const SYS_EXIT: u64 = 2;
pub const SYS_YIELD: u64 = 3;
pub const SYS_GETPID: u64 = 4;
pub const SYS_UPTIME: u64 = 5;
/// Wall-clock seconds since the Unix epoch.
pub const SYS_CLOCK: u64 = 51;
/// Whether everybody who received on an endpoint has exited.
pub const SYS_PEER_DEAD: u64 = 52;
pub const SYS_EP_CREATE: u64 = 6;
pub const SYS_SEND: u64 = 7;
pub const SYS_RECV: u64 = 8;
pub const SYS_SHM_CREATE: u64 = 9;
pub const SYS_SHM_MAP: u64 = 10;
pub const SYS_CAP_CLOSE: u64 = 11;
pub const SYS_CAP_DERIVE: u64 = 12;
pub const SYS_SPAWN: u64 = 13;
pub const SYS_WAIT: u64 = 14;
pub const SYS_SLEEP: u64 = 15;
pub const SYS_KILL: u64 = 16;
pub const SYS_PS: u64 = 17;
pub const SYS_CONSOLE_READ: u64 = 18;
pub const SYS_NET_INFO: u64 = 19;
pub const SYS_NET_PING: u64 = 20;
pub const SYS_SANDBOX_INFO: u64 = 21;
pub const SYS_PIPE: u64 = 22;
pub const SYS_STREAM_READ: u64 = 23;
pub const SYS_STREAM_WRITE: u64 = 24;
pub const SYS_CONSOLE_CAP: u64 = 25;
pub const SYS_SPAWN_CAPS: u64 = 26;
pub const SYS_SHM_UNMAP: u64 = 27;
/// Block device calls (file service only): claim the disk, read, write, flush one 4096-byte block.
pub const SYS_BLK_OPEN: u64 = 60;
pub const SYS_BLK_READ: u64 = 61;
pub const SYS_BLK_WRITE: u64 = 62;
pub const SYS_BLK_FLUSH: u64 = 63;
pub const SYS_SERVICE: u64 = 104;
pub const SYS_AUDIT: u64 = 105;
pub const SYS_LEND: u64 = 106;
pub const SYS_JOB_LOWER: u64 = 107;
pub const SYS_UNIT_RECORD: u64 = 108;
pub const SYS_SPAWN_USER: u64 = 28;
pub const SYS_SHM_MAP_EXACT: u64 = 29;
pub const SYS_KILL_JOB: u64 = 30;
pub const SYS_SPAWN_CAPS_USER: u64 = 31;
pub const SYS_RECV_REPLY: u64 = 32;
pub const SYS_FILTER: u64 = 33;
pub const SYS_SPAWN_IMAGE: u64 = 35;
pub const SYS_MMAP: u64 = 34;
pub const SYS_SIGACTION: u64 = 55;
pub const SYS_SIGRETURN: u64 = 56;
pub const SYS_SIGPROCMASK: u64 = 57;
pub const SYS_SIGALTSTACK: u64 = 58;
/// Flags of [sigaction_flags]: run on the alternate stack; make an interrupted system call again.
pub const SA_ONSTACK: u64 = 0x0800_0000;
pub const SA_RESTART: u64 = 0x1000_0000;
/// Flag of [sigaction_flags] for [SIGCHLD]: not when a child stops or continues.
pub const SA_NOCLDSTOP: u64 = 1;
pub const SIGSEGV: u64 = 11;
pub const SIGCHLD: u64 = 17;
pub const SYS_THREAD: u64 = 38;
pub const SYS_FUTEX: u64 = 39;
pub const SYS_FORK: u64 = 53;
pub const SYS_EXEC: u64 = 54;
pub const SYS_MUNMAP: u64 = 36;
pub const SYS_MPROTECT: u64 = 37;
pub const SYS_SOCKET: u64 = 40;
pub const SYS_CONNECT: u64 = 41;
pub const SYS_BIND: u64 = 42;
pub const SYS_LISTEN: u64 = 43;
pub const SYS_ACCEPT: u64 = 44;
pub const SYS_SOCK_SEND: u64 = 45;
pub const SYS_SOCK_RECV: u64 = 46;
pub const SYS_SHUTDOWN: u64 = 47;
pub const SYS_RESOLVE: u64 = 48;
pub const SYS_NET_DROP: u64 = 49;
pub const SYS_GETRANDOM: u64 = 50;
pub const SYS_PROCESS_GROUP: u64 = 120;
pub const SYS_KILL_GROUP: u64 = 121;
pub const SYS_CALL: u64 = 122;
pub const SYS_TTY_OPEN: u64 = 123;
pub const SYS_TTY_CONTROL: u64 = 124;

pub const R_SEND: u64 = 1;
pub const R_RECV: u64 = 2;
pub const R_GRANT: u64 = 4;
pub const R_MAP: u64 = 8;
pub const R_WRITE: u64 = 16;
/// Socket right: connect, bind and listen.
pub const R_CONNECT: u64 = 32;
/// Terminal right: change settings, size and foreground group, throw away input, take it for a session.
pub const R_CONTROL: u64 = 64;
/// May be handed over in a message, once: it arrives without this right and without [R_GRANT].
pub const R_HAND: u64 = 128;
/// Rights-mask bit of spawn: the child gets no network access (it cannot create sockets).
pub const SPAWN_NO_NET: u64 = 1 << 32;
/// Mask bit of spawn_image: give back the buffer's pages once the kernel has its copy.
pub const SPAWN_DISCARD: u64 = 1 << 33;
pub const NO_CAP: u64 = u64::MAX;
pub const SHM_BASE: u64 = 0x1_1000_0000;

/// Raw system call: number in x8, up to three arguments in x0..x2, result in x0. A call may set x1
/// and x2 too, so every wrapper declares them as changed.
pub fn syscall(n: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    let r: u64;
    // SAFETY: svc traps into the kernel, which validates every argument; no memory is touched here.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") a0 => r, inlateout("x1") a1 => _,
             inlateout("x2") a2 => _, options(nostack));
    }
    r as i64
}

pub fn write(fd: u64, buf: &[u8]) -> i64 {
    syscall(SYS_WRITE, fd, buf.as_ptr() as u64, buf.len() as u64)
}

/// Prints on the console, if this process holds console output: it was started by the kernel, was
/// handed it, or has it from a parent that did not choose its uid. Otherwise nothing is printed.
pub fn print(s: &str) {
    write(1, s.as_bytes());
}

/// Console output for core::fmt (no allocation): `uprint!("{} {}", a, b)`.
pub struct ConsoleWriter;

impl core::fmt::Write for ConsoleWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        print(s);
        Ok(())
    }
}

/// Output collected so that a line is one write: programs and the kernel share the console, and what is
/// written in pieces can have somebody else's line in the middle. Longer output than the buffer goes
/// out in pieces.
struct LineBuf {
    buf: [u8; 256],
    len: usize,
    /// The stream it goes to, or [NO_CAP] for the console.
    to: u64,
}

impl LineBuf {
    const fn new(to: u64) -> LineBuf {
        LineBuf {
            buf: [0; 256],
            len: 0,
            to,
        }
    }
    fn flush(&mut self) {
        let line = &self.buf[..self.len];
        if self.to != NO_CAP {
            // that nobody reads the stream any more is not the printing program's business
            let _ = stream_write_all(self.to, line);
        } else if !line.is_empty() {
            write(1, line);
        }
        self.len = 0;
    }
}

impl core::fmt::Write for LineBuf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for part in s.as_bytes().chunks(self.buf.len()) {
            if self.len + part.len() > self.buf.len() {
                self.flush();
            }
            self.buf[self.len..self.len + part.len()].copy_from_slice(part);
            self.len += part.len();
        }
        Ok(())
    }
}

/// What [uprint!] calls.
pub fn print_fmt(a: core::fmt::Arguments) {
    stream_print_fmt(NO_CAP, a);
}

/// What [stream_println!] calls.
pub fn stream_print_fmt(to: u64, a: core::fmt::Arguments) {
    let mut line = LineBuf::new(to);
    let _ = core::fmt::Write::write_fmt(&mut line, a);
    line.flush();
}

/// Prints the parts one after the other, in one write if they fit in 256 bytes.
pub fn print_parts(parts: &[&str]) {
    let mut line = LineBuf::new(NO_CAP);
    for p in parts {
        let _ = core::fmt::Write::write_str(&mut line, p);
    }
    line.flush();
}

#[macro_export]
macro_rules! uprint {
    ($($a:tt)*) => {
        $crate::print_fmt(format_args!($($a)*))
    };
}

#[macro_export]
macro_rules! uprintln {
    ($($a:tt)*) => {
        $crate::print_fmt(format_args!("{}\n", format_args!($($a)*)))
    };
}

/// [uprintln!] to the stream capability given first, for a program that was not given the console.
#[macro_export]
macro_rules! stream_println {
    ($to:expr, $($a:tt)*) => {
        $crate::stream_print_fmt($to, format_args!("{}\n", format_args!($($a)*)))
    };
}

pub fn exit(code: u64) -> ! {
    syscall(SYS_EXIT, code, 0, 0);
    // The kernel never returns from SYS_EXIT; this loop is unreachable by design. It is not empty only
    // so a kernel bug shows up as a spinning process (visible in ps/top) and not as undefined behaviour.
    loop {
        core::hint::spin_loop();
    }
}

pub fn getpid() -> u64 {
    syscall(SYS_GETPID, 0, 0, 0) as u64
}

pub fn yield_now() {
    syscall(SYS_YIELD, 0, 0, 0);
}

/// 1 if every process that received on the endpoint behind `h` (held with the send right) has
/// exited, or the provider that offered it as a service has and nobody else came to receive on it; 0 if
/// not, or a negative error.
pub fn peer_dead(h: u64) -> i64 {
    syscall(SYS_PEER_DEAD, h, 0, 0)
}

/// Wall-clock time: whole seconds since the Unix epoch (UTC), from the real-time clock.
pub fn clock_secs() -> u64 {
    syscall(SYS_CLOCK, 0, 0, 0) as u64
}

pub fn uptime_ms() -> u64 {
    syscall(SYS_UPTIME, 0, 0, 0) as u64
}

/// Raw syscall returning both x0 and x1.
pub fn syscall2(n: u64, a0: u64, a1: u64, a2: u64) -> (i64, i64) {
    let (r0, r1): (u64, u64);
    // SAFETY: as in syscall(); the kernel validates all arguments.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") a0 => r0, inlateout("x1") a1 => r1,
             inlateout("x2") a2 => _, options(nostack));
    }
    (r0 as i64, r1 as i64)
}

/// Creates an endpoint; returns its handle.
pub fn ep_create() -> i64 {
    syscall(SYS_EP_CREATE, 0, 0, 0)
}

/// Raw syscall with up to five arguments, returning x0 and x1.
pub fn syscall5(n: u64, a: [u64; 5]) -> (i64, i64) {
    let (r0, r1): (u64, u64);
    // SAFETY: as in syscall(); the kernel validates all arguments.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") a[0] => r0, inlateout("x1") a[1] => r1,
             inlateout("x2") a[2] => _, in("x3") a[3], in("x4") a[4], options(nostack));
    }
    (r0 as i64, r1 as i64)
}

/// Raw syscall with up to six arguments, returning x0.
pub fn syscall6(n: u64, a: [u64; 6]) -> i64 {
    syscall8(n, [a[0], a[1], a[2], a[3], a[4], a[5], 0, 0]).0
}

/// Raw syscall with all eight arguments, returning x0, x1 and x2.
pub fn syscall8(n: u64, a: [u64; 8]) -> (i64, u64, u64) {
    let (r0, r1, r2): (u64, u64, u64);
    // SAFETY: svc traps into the kernel, which validates every argument, buffers included. The
    // registers a call may set are declared as outputs: x0 to x2.
    unsafe {
        asm!("svc #0", in("x8") n, inlateout("x0") a[0] => r0, inlateout("x1") a[1] => r1,
             inlateout("x2") a[2] => r2, in("x3") a[3], in("x4") a[4], in("x5") a[5],
             in("x6") a[6], in("x7") a[7], options(nostack));
    }
    (r0 as i64, r1, r2)
}

pub const FOREVER: u64 = u64::MAX;
pub const ETIMEDOUT: i64 = -110;
pub const ECHILD: i64 = -10;
pub const EOVERFLOW: i64 = -75;
/// Writing to a pipe nobody reads, or sending to an endpoint whose every receiver has exited.
pub const EPIPE: i64 = -32;

/// Sends a message (and optionally transfers a capability); blocks until received. EPIPE: processes
/// have received on the endpoint and all of them have exited, or the provider that offered it as a
/// service has ended and nobody else came to receive on it (any other endpoint nobody has received on
/// yet is waited for).
pub fn send(ep: u64, msg: &[u8], xfer: u64) -> i64 {
    send_timeout(ep, msg, xfer, FOREVER)
}

/// Like send, but gives up with ETIMEDOUT after timeout_ms; with 0 it does not wait at all, and only a
/// receiver that is waiting already gets the message. A job that is over its rate waits for its
/// turn within that time, and gets EAGAIN if the time is over first.
pub fn send_timeout(ep: u64, msg: &[u8], xfer: u64, timeout_ms: u64) -> i64 {
    in_turn(timeout_ms, |left| (send_now(ep, msg, xfer, left), 0)).0
}

/// Makes the call that sends a message until the job is not over its rate any more, or the time is up.
/// The call is given the time that is left.
fn in_turn(timeout_ms: u64, mut call: impl FnMut(u64) -> (i64, u64)) -> (i64, u64) {
    let mut left = timeout_ms;
    loop {
        let t0 = uptime_ms();
        let r = call(left);
        if r.0 != errno::EAGAIN || left == 0 {
            return r;
        }
        // a process whose filter has no SYS_SLEEP asks again at once: the kernel refuses cheaply
        sleep_ms(1);
        yield_now();
        if left != FOREVER {
            left = left.saturating_sub((uptime_ms() - t0).max(1));
        }
    }
}

/// The bare call behind [send_timeout]: a job that is over its rate gets EAGAIN at once.
pub fn send_now(ep: u64, msg: &[u8], xfer: u64, timeout_ms: u64) -> i64 {
    syscall5(
        SYS_SEND,
        [ep, msg.as_ptr() as u64, msg.len() as u64, xfer, timeout_ms],
    )
    .0
}

/// Receives a message into buf (at least 256 bytes): returns (length or negative error, received
/// capability handle or -1).
pub fn recv(ep: u64, buf: &mut [u8]) -> (i64, i64) {
    recv_timeout(ep, buf, FOREVER)
}

/// Like recv, but gives up with ETIMEDOUT after timeout_ms. With 0 that is at the next clock tick, or when
/// somebody whom a send of the caller with a timeout of 0 has missed comes to receive.
pub fn recv_timeout(ep: u64, buf: &mut [u8], timeout_ms: u64) -> (i64, i64) {
    let (n, h, _) = recv_full(ep, buf, timeout_ms);
    (n, h)
}

/// Like recv_timeout, but also returns the badge of the capability the sender used (0 = unbadged).
pub fn recv_full(ep: u64, buf: &mut [u8], timeout_ms: u64) -> (i64, i64, u64) {
    recv_call(SYS_RECV, ep, buf, timeout_ms)
}

/// The two receive calls: same arguments, same three results.
fn recv_call(n: u64, ep: u64, buf: &mut [u8], timeout_ms: u64) -> (i64, i64, u64) {
    let (at, len) = (buf.as_mut_ptr() as u64, buf.len() as u64);
    let (r0, r1, r2) = syscall_ret3(n, [ep, at, len, timeout_ms]);
    (r0, r1 as i64, r2)
}

/// Raw syscall for the calls that set x2 besides x0 and x1: up to four arguments, returning all three.
pub fn syscall_ret3(n: u64, a: [u64; 4]) -> (i64, u64, u64) {
    syscall8(n, [a[0], a[1], a[2], a[3], 0, 0, 0, 0])
}

/// Waits for the answer to a request: like [recv_timeout], but ends with EPIPE as soon as no other
/// process holds a capability to send on `ep` (the server died, or dropped the capability without
/// answering). Give the server a derived send capability and close your copy of it first; the
/// capability for `ep` itself may keep its send right.
pub fn recv_reply(ep: u64, buf: &mut [u8], timeout_ms: u64) -> (i64, i64) {
    let (n, h, _) = recv_call(SYS_RECV_REPLY, ep, buf, timeout_ms);
    (n, h)
}

/// Sends a request and waits for its answer: [send_timeout] and then [recv_reply], each with
/// `timeout_ms`, in one system call. If this process is stopped meanwhile, it stops with the answer in
/// hand, and the server does not wait for it; signal handlers wait for the answer too.
pub fn call(
    ep: u64,
    msg: &[u8],
    xfer: u64,
    reply: u64,
    answer: &mut [u8; 256],
    timeout_ms: u64,
) -> (i64, i64) {
    let buf = answer.as_mut_ptr() as u64;
    let (n, cap) = in_turn(timeout_ms, |left| {
        let (n, cap, _) = syscall8(
            SYS_CALL,
            [
                ep,
                msg.as_ptr() as u64,
                msg.len() as u64,
                xfer,
                left,
                reply,
                buf,
                timeout_ms,
            ],
        );
        (n, cap)
    });
    (n, cap as i64)
}

/// Waits for any child to exit: returns (pid or negative error, exit status). ECHILD means no
/// children are left.
pub fn wait() -> (i64, i64) {
    wait_timeout(FOREVER)
}

/// Like wait, but returns ETIMEDOUT if no child exits within timeout_ms.
pub fn wait_timeout(timeout_ms: u64) -> (i64, i64) {
    syscall5(SYS_WAIT, [timeout_ms, 0, 0, 0, 0])
}

/// Flags of [wait_for]: tell about children that stopped, and that were continued, too.
pub const WUNTRACED: u64 = 2;
pub const WCONTINUED: u64 = 8;

/// What [wait_for] learned about a child.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChildEvent {
    /// It ended, with this exit status.
    Ended(i64),
    /// It was stopped by this signal.
    Stopped(u64),
    Continued,
}

/// Like [wait_timeout], for the children `which` (0 = all, a pid, or minus a group) and the events
/// `flags` name. Returns the child, or a negative error.
pub fn wait_for(which: i64, flags: u64, timeout_ms: u64) -> Result<(i64, ChildEvent), i64> {
    let (pid, value, kind) = syscall_ret3(SYS_WAIT, [timeout_ms, flags, which as u64, 0]);
    if pid < 0 {
        return Err(pid);
    }
    let event = match kind {
        1 if flags != 0 => ChildEvent::Stopped(value),
        2 if flags != 0 => ChildEvent::Continued,
        _ => ChildEvent::Ended(value as i64),
    };
    Ok((pid, event))
}

/// The process group of `pid` (0 = the caller), or a negative error.
pub fn getpgid(pid: i64) -> i64 {
    syscall(SYS_PROCESS_GROUP, 0, pid as u64, 0)
}

/// The session of `pid` (0 = the caller), or a negative error.
pub fn getsid(pid: i64) -> i64 {
    syscall(SYS_PROCESS_GROUP, 1, pid as u64, 0)
}

/// Puts `pid` (0 = the caller), or a child that fork made and that has not called exec, into `group`
/// (0 = one of its own).
pub fn setpgid(pid: i64, group: i64) -> i64 {
    syscall(SYS_PROCESS_GROUP, 2, pid as u64, group as u64)
}

/// Starts a session with the caller as its first process; returns its name.
pub fn setsid() -> i64 {
    syscall(SYS_PROCESS_GROUP, 3, 0, 0)
}

/// Where children spawned from now on go ([spawn_into]).
pub const GROUP_OWN: i64 = 0;
pub const GROUP_NEW: i64 = 1;

/// Chooses the group of the children this process spawns from now on: its own ([GROUP_OWN]), a new one
/// for each ([GROUP_NEW]), or an existing one. A spawned child runs its program at once, so its group
/// is set before it starts.
pub fn spawn_into(group: i64) -> i64 {
    syscall(SYS_PROCESS_GROUP, 4, group as u64, 0)
}

/// Sends `sig` (0 = none, only look) to the processes of `group` that [kill_signal] may reach.
pub fn kill_group(group: i64, sig: u64) -> i64 {
    syscall(SYS_KILL_GROUP, group as u64, sig, 0)
}

/// Size of the buffer `net_info` fills: ip, mask, gateway, dns (4 bytes each), mac (6), 2 zero.
/// A zero gateway or dns address means the lease did not name one.
pub const NET_INFO_LEN: usize = 24;
pub const ENODEV: i64 = -19;
pub const ENETDOWN: i64 = -100;
pub const EHOSTUNREACH: i64 = -113;

/// Fills buf (at least NET_INFO_LEN bytes) with the interface configuration. ENODEV: no network
/// device; ENETDOWN: no DHCP lease yet.
pub fn net_info(buf: &mut [u8]) -> i64 {
    syscall(SYS_NET_INFO, buf.as_mut_ptr() as u64, buf.len() as u64, 0)
}

/// Sends one ICMP echo request to `ip` and waits up to timeout_ms (1..=10000). Returns the
/// round-trip time in ms, or a negative errno (ETIMEDOUT, EHOSTUNREACH, ENETDOWN, EBUSY, ...).
pub fn net_ping(ip: [u8; 4], timeout_ms: u64) -> i64 {
    syscall(SYS_NET_PING, u32::from_be_bytes(ip) as u64, timeout_ms, 0)
}

/// Error numbers of the socket calls and of a refused send (negative results). A module of its own: the file-system
/// protocol has same-named constants of another type.
pub mod errno {
    pub const EPERM: i64 = -1;
    pub const ENOENT: i64 = -2;
    pub const EINTR: i64 = -4;
    pub const EBADF: i64 = -9;
    /// The job has sent more messages lately than it may (sandbox::rate): the message was not sent.
    pub const EAGAIN: i64 = -11;
    pub const EFAULT: i64 = -14;
    pub const EINVAL: i64 = -22;
    pub const EMFILE: i64 = -24;
    pub const EMSGSIZE: i64 = -90;
    pub const ENOTSUP: i64 = -95;
    pub const ECONNRESET: i64 = -104;
    pub const ENOBUFS: i64 = -105;
    pub const ECONNREFUSED: i64 = -111;
}

/// Fills buf (1..=256 bytes) with random bytes from the kernel's virtio-rng-seeded generator.
/// Err(-ENOTSUP) when the kernel has no entropy source: there is no fallback, do not invent one.
pub fn getrandom(buf: &mut [u8]) -> Result<(), i64> {
    let r = syscall(SYS_GETRANDOM, buf.as_mut_ptr() as u64, buf.len() as u64, 0);
    if r == buf.len() as i64 {
        Ok(())
    } else if r < 0 {
        Err(r)
    } else {
        Err(errno::EINVAL)
    }
}

/// Creates a TCP socket; returns its capability handle (rights send, recv, grant, connect), or
/// -EPERM when this process gave up network access, -ENOTSUP when the kernel has no entropy source
/// (TCP is then off), -EMFILE when this process or its job has as many sockets as it may, -ENOBUFS
/// when the socket table is full.
pub fn net_socket() -> i64 {
    syscall(SYS_SOCKET, 0, 0, 0)
}

/// Creates a UDP socket, with the same rights and errors. It is bound with sock_bind, or by its
/// first send to a random port; sock_connect gives it a peer.
pub fn net_udp() -> i64 {
    syscall(SYS_SOCKET, 1, 0, 0)
}

/// Sends one datagram from a UDP socket to ip:port (with sock_send: to its peer). Needs what
/// sock_connect needs: the connect right, network access and SYS_CONNECT in the syscall filter. Returns its length; -EMSGSIZE: longer than fits in one packet.
pub fn sock_send_to(h: u64, ip: [u8; 4], port: u16, data: &[u8], timeout_ms: u64) -> i64 {
    let to = u64::from(u32::from_be_bytes(ip)) << 16 | u64::from(port);
    syscall5(
        SYS_SOCK_SEND,
        [h, data.as_ptr() as u64, data.len() as u64, timeout_ms, to],
    )
    .0
}

/// What sock_recv_from received.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Datagram {
    /// Bytes in the buffer.
    pub copied: usize,
    /// Length of the datagram: more than `copied` if the buffer was too small for it.
    pub len: usize,
    pub ip: [u8; 4],
    pub port: u16,
}

/// Receives one datagram, or a negative error.
pub fn sock_recv_from(h: u64, buf: &mut [u8], timeout_ms: u64) -> Result<Datagram, i64> {
    let mut b = [0u8; 12];
    let r = syscall5(
        SYS_SOCK_RECV,
        [
            h,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            timeout_ms,
            b.as_mut_ptr() as u64,
        ],
    )
    .0;
    if r < 0 {
        return Err(r);
    }
    Ok(Datagram {
        copied: r as usize,
        len: u32::from_le_bytes([b[8], b[9], b[10], b[11]]) as usize,
        ip: [b[0], b[1], b[2], b[3]],
        port: u16::from_le_bytes([b[4], b[5]]),
    })
}

/// Connects to ip:port, waiting at most timeout_ms (0 only looks, FOREVER waits without limit). A UDP
/// socket notes its peer at once, and what others sent it before is dropped.
pub fn sock_connect(h: u64, ip: [u8; 4], port: u16, timeout_ms: u64) -> i64 {
    syscall5(
        SYS_CONNECT,
        [
            h,
            u64::from(u32::from_be_bytes(ip)),
            u64::from(port),
            timeout_ms,
            0,
        ],
    )
    .0
}

pub fn sock_bind(h: u64, ip: [u8; 4], port: u16) -> i64 {
    syscall(
        SYS_BIND,
        h,
        u64::from(u32::from_be_bytes(ip)),
        u64::from(port),
    )
}

pub fn sock_listen(h: u64, backlog: u64) -> i64 {
    syscall(SYS_LISTEN, h, backlog, 0)
}

/// Waits for a connection: (new socket handle or negative error, peer address, peer port). The new
/// socket counts for the calling process: -EMFILE when it or its job has as many as it may, -ENOBUFS
/// when only sockets reserved for system processes are left. The connection then goes on waiting.
pub fn sock_accept(h: u64, timeout_ms: u64) -> (i64, [u8; 4], u16) {
    let (r0, r1, r2): (u64, u64, u64);
    // SAFETY: as in syscall(); the kernel validates every argument and writes only registers.
    unsafe {
        asm!("svc #0", in("x8") SYS_ACCEPT, inlateout("x0") h => r0, inlateout("x1") timeout_ms => r1,
             lateout("x2") r2, options(nostack));
    }
    (r0 as i64, (r1 as u32).to_be_bytes(), r2 as u16)
}

/// Sends at least one byte (a partial write is normal): returns how many were taken, or an error.
pub fn sock_send(h: u64, data: &[u8], timeout_ms: u64) -> i64 {
    syscall5(
        SYS_SOCK_SEND,
        [h, data.as_ptr() as u64, data.len() as u64, timeout_ms, 0],
    )
    .0
}

/// Sends all of data; returns 0 or the first error.
pub fn sock_send_all(h: u64, mut data: &[u8], timeout_ms: u64) -> i64 {
    while !data.is_empty() {
        let chunk = &data[..data.len().min(32 * 1024)];
        let n = sock_send(h, chunk, timeout_ms);
        if n < 0 {
            return n;
        }
        data = &data[n as usize..];
    }
    0
}

/// Receives at least one byte; 0 means the peer finished sending.
pub fn sock_recv(h: u64, buf: &mut [u8], timeout_ms: u64) -> i64 {
    syscall5(
        SYS_SOCK_RECV,
        [h, buf.as_mut_ptr() as u64, buf.len() as u64, timeout_ms, 0],
    )
    .0
}

/// Closes the sending direction (the peer sees the end of the stream after the queued data).
pub fn sock_shutdown(h: u64) -> i64 {
    syscall(SYS_SHUTDOWN, h, 0, 0)
}

/// Resolves a host name: the IPv4 address, or a negative error.
pub fn net_resolve(name: &str, timeout_ms: u64) -> Result<[u8; 4], i64> {
    let r = syscall(
        SYS_RESOLVE,
        name.as_ptr() as u64,
        name.len() as u64,
        timeout_ms,
    );
    if r < 0 {
        Err(r)
    } else {
        Ok((r as u32).to_be_bytes())
    }
}

/// Gives up network access for this process and everything it spawns later. Irreversible; sockets
/// already held keep sending and receiving but can no longer connect, bind or listen.
pub fn net_drop() -> i64 {
    syscall(SYS_NET_DROP, 0, 0, 0)
}

/// Parses a dotted-quad IPv4 address (no leading zeros, exactly four parts).
pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut n = 0;
    for part in s.split('.') {
        if n == 4 || part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        out[n] = part.parse().ok()?;
        n += 1;
    }
    (n == 4).then_some(out)
}

/// Parses a port number 1..=65535.
pub fn parse_port(s: &str) -> Option<u16> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u16>().ok().filter(|&p| p != 0)
}

/// Claims the block device. Returns its size in 4096-byte blocks, or a negative error (ENODEV: no
/// device, EBUSY: another process holds it, EPERM: not the file service), and whether the device
/// is read-only.
pub fn blk_open() -> (i64, bool) {
    let (blocks, read_only) = syscall2(SYS_BLK_OPEN, 0, 0, 0);
    (blocks, blocks >= 0 && read_only == 1)
}

/// Most blocks one [blk_read] or [blk_write] moves.
pub const BLK_MAX_BLOCKS: usize = 16;

/// Reads the blocks of the claimed device from `block` on that fill `buf`: 1 to
/// [BLK_MAX_BLOCKS] blocks of 4096 bytes.
pub fn blk_read(block: u64, buf: &mut [u8]) -> i64 {
    if !buf.len().is_multiple_of(4096) {
        return errno::EINVAL;
    }
    let count = (buf.len() / 4096) as u64;
    syscall(SYS_BLK_READ, block, buf.as_mut_ptr() as u64, count)
}

/// Writes `buf`, 1 to [BLK_MAX_BLOCKS] blocks of 4096 bytes, to the claimed device from `block` on.
pub fn blk_write(block: u64, buf: &[u8]) -> i64 {
    if !buf.len().is_multiple_of(4096) {
        return errno::EINVAL;
    }
    let count = (buf.len() / 4096) as u64;
    syscall(SYS_BLK_WRITE, block, buf.as_ptr() as u64, count)
}

/// Makes the blocks written so far durable.
pub fn blk_flush() -> i64 {
    syscall(SYS_BLK_FLUSH, 0, 0, 0)
}

pub fn sleep_ms(ms: u64) {
    syscall(SYS_SLEEP, ms, 0, 0);
}

/// Kills a process this one spawned.
pub fn kill(pid: i64) -> i64 {
    syscall(SYS_KILL, pid as u64, 0, 0)
}

/// Fills buf with one psinfo record per user process the caller may see (those of its own uid; a
/// system process sees all); returns how many, or a negative error (ERANGE if buf cannot hold them
/// all: nothing is written then).
pub fn ps(buf: &mut [u8]) -> i64 {
    syscall(SYS_PS, buf.as_mut_ptr() as u64, buf.len() as u64, 0)
}

/// Tells the supervisor (handle 0, a send-only endpoint passed by init) that this service is ready.
/// The message is the sender's pid, so init can match it to the service it started.
pub fn signal_ready() {
    let pid = getpid().to_le_bytes();
    send(0, &pid, NO_CAP);
}

/// [filter] scope: this process and everything it starts from now on.
pub const FILTER_SELF: u64 = 0;
/// [filter] scope: only what this process starts from now on.
pub const FILTER_CHILDREN: u64 = 1;

/// Narrows the system calls this process or its future children may make: bit n of `mask` allows
/// call number n, and a call that is not allowed fails with EPERM. The mask is intersected with the
/// one in force, so nothing is ever given back; children inherit it. Exiting and this call itself
/// stay allowed. The mask covers every call there is, 0 to 127: a mask that names only low numbers
/// gives up all from 64 up. Returns (0 or a negative error, the mask now in force for the scope); the
/// mask means nothing after an error.
pub fn filter(mask: u128, scope: u64) -> (i64, u128) {
    let (low, high) = sandbox::filter::halves(mask);
    let (r, low, high) = syscall_ret3(SYS_FILTER, [low, scope, high, 0]);
    (r, sandbox::filter::from_halves(low, high))
}

/// The syscall filter of the child `pid` of this process: (0 or a negative error, the mask, which
/// means nothing after an error).
pub fn filter_of_child(pid: u64) -> (i64, u128) {
    let (r, low, high) = syscall_ret3(SYS_SANDBOX_INFO, [2, pid, 0, 0]);
    (r, sandbox::filter::from_halves(low, high))
}

pub fn cap_close(h: u64) -> i64 {
    syscall(SYS_CAP_CLOSE, h, 0, 0)
}

pub fn shm_create(pages: u64) -> i64 {
    syscall(SYS_SHM_CREATE, pages, 0, 0)
}

pub fn shm_map(h: u64, va: u64) -> i64 {
    syscall(SYS_SHM_MAP, h, va, 0)
}

/// Maps a shared-memory object at va only if it has exactly `pages` pages (EINVAL otherwise),
/// writable or read-only as asked; a writable mapping needs R_WRITE on the capability (EPERM
/// otherwise). Nothing is mapped on an error. Use this for objects received from a client.
pub fn shm_map_exact(h: u64, va: u64, pages: u64, writable: bool) -> i64 {
    syscall5(SYS_SHM_MAP_EXACT, [h, va, pages, u64::from(writable), 0]).0
}

/// Kills every live process of the job headed by `pid`, a child this system process started: the
/// child itself and everything that descends from it. Keeps working after `pid` has exited, as long
/// as a descendant lives. Returns how many processes were told to die, or ESRCH (-3) if the job has
/// no live process or was not started by the caller.
pub fn kill_job(pid: i64) -> i64 {
    syscall(SYS_KILL_JOB, pid as u64, 0, 0)
}

// Where a signal handler returns to: it ends the handler with SYS_SIGRETURN.
core::arch::global_asm!(
    ".section .text.__sigreturn_restorer, \"ax\"",
    ".global __sigreturn_restorer",
    "__sigreturn_restorer:",
    "mov x8, #56",
    "svc #0",
    "b .",
);

/// Signal numbers, as on Linux.
pub const SIGHUP: u64 = 1;
pub const SIGINT: u64 = 2;
pub const SIGQUIT: u64 = 3;
pub const SIGKILL: u64 = 9;
pub const SIGUSR1: u64 = 10;
pub const SIGUSR2: u64 = 12;
pub const SIGTERM: u64 = 15;
pub const SIGCONT: u64 = 18;
/// Stops the process and cannot be handled; the next three do unless they are.
pub const SIGSTOP: u64 = 19;
pub const SIGTSTP: u64 = 20;
pub const SIGTTIN: u64 = 21;
pub const SIGTTOU: u64 = 22;
pub const SIGWINCH: u64 = 28;

/// SIG_DFL and SIG_IGN for [sigaction].
pub const SIG_DFL: usize = 0;
pub const SIG_IGN: usize = 1;

/// Address of the code a handler returns to, which calls SYS_SIGRETURN.
pub fn sigreturn_restorer() -> usize {
    unsafe extern "C" {
        fn __sigreturn_restorer();
    }
    __sigreturn_restorer as *const () as usize
}

/// Sets what happens when `sig` arrives: `handler` is SIG_DFL, SIG_IGN or the address of an
/// `extern "C" fn(signal: u64, saved_state: u64)`. `block`: signals held back while it runs, besides
/// its own. Returns the previous handler or a negative error (EINVAL: SIGKILL, a bad number).
pub fn sigaction(sig: u64, handler: usize, block: u64) -> i64 {
    sigaction_flags(sig, handler, block, 0)
}

/// [sigaction] with [SA_ONSTACK] and [SA_RESTART]. A [SIGSEGV] handler is also given the address of the
/// refused access, as a third argument.
pub fn sigaction_flags(sig: u64, handler: usize, block: u64, flags: u64) -> i64 {
    syscall5(
        SYS_SIGACTION,
        [
            sig,
            handler as u64,
            sigreturn_restorer() as u64,
            block,
            flags,
        ],
    )
    .0
}

/// Sets the calling thread's alternate signal stack to [base, base + size); size 0 removes it.
pub fn sigaltstack(base: u64, size: u64) -> i64 {
    syscall(SYS_SIGALTSTACK, base, size, 0)
}

/// Blocks (how 0), unblocks (1) or sets (2) the signals in `set` (bit n = signal n); returns the
/// previous set.
pub fn sigprocmask(how: u64, set: u64) -> i64 {
    syscall(SYS_SIGPROCMASK, how, set, 0)
}

/// Sends signal `sig` to `pid`: a child of this process, or this process itself. Signal 0 or 9 ends
/// the process; the others run its handler (or the default: ending it, except SIGCHLD, SIGURG and
/// SIGWINCH, which do nothing, SIGSTOP, SIGTSTP, SIGTTIN and SIGTTOU, which stop it, and SIGCONT,
/// which continues it).
pub fn kill_signal(pid: i64, sig: u64) -> i64 {
    syscall(SYS_KILL, pid as u64, sig, 0)
}

/// Starts a copy of this process (memory shared copy-on-write, same registers and capabilities).
/// Returns the child's pid in the parent, 0 in the child, or a negative error.
pub fn fork() -> i64 {
    syscall(SYS_FORK, 0, 0, 0)
}

/// Replaces this process's program with the embedded program `name` (arguments as for [spawn_args]);
/// capabilities are kept. Returns only on an error (negative).
pub fn exec_embedded(name: &str, args: &[&str]) -> i64 {
    let mut all = [""; spawnargs::MAX_ARGS];
    all[0] = name;
    let n = args.len().min(spawnargs::MAX_ARGS - 1);
    all[1..=n].copy_from_slice(&args[..n]);
    let mut blob = [0u8; spawnargs::MAX_BYTES];
    match spawnargs::encode(&all[..=n], &mut blob) {
        Ok(len) => syscall6(SYS_EXEC, [0, 0, blob.as_ptr() as u64, len as u64, 0, 0]),
        Err(_) => -22,
    }
}

/// Replaces this process's program with the one whose file's bytes are `image`. `argv[0]` is the file's
/// absolute path. Capabilities are kept. Returns only on an error (negative).
pub fn exec_image(image: &[u8], argv: &[&str]) -> i64 {
    let mut blob = [0u8; spawnargs::MAX_BYTES];
    let Ok(n) = spawnargs::encode(argv, &mut blob) else {
        return -22;
    };
    let (at, len) = (image.as_ptr() as u64, image.len() as u64);
    syscall6(SYS_EXEC, [at, len, blob.as_ptr() as u64, n as u64, 0, 0])
}

/// Starts a thread of this process that runs `entry(arg)` on the stack that ends at `stack_top`
/// (16-byte aligned, memory the caller mapped). `entry` must end the thread with [thread_exit].
/// If `tid_word` is not null it is set to 0 and woken when the thread ends: [thread_join] waits on it.
/// Returns the thread's id or a negative error.
pub fn thread_create(
    entry: extern "C" fn(usize) -> !,
    stack_top: u64,
    arg: usize,
    tid_word: *mut u32,
) -> i64 {
    syscall5(
        SYS_THREAD,
        [
            0,
            entry as usize as u64,
            stack_top,
            arg as u64,
            tid_word as u64,
        ],
    )
    .0
}

/// Ends the calling thread (not the first one of a process: that one uses [exit], which ends the whole
/// process from any thread).
pub fn thread_exit() -> ! {
    syscall(SYS_THREAD, 1, 0, 0);
    exit(1)
}

/// The id of the calling thread.
pub fn gettid() -> u64 {
    syscall(SYS_THREAD, 2, 0, 0) as u64
}

/// Sends signal `sig` (not SIGKILL or SIGSTOP) to one thread of this process, which runs the handler
/// itself, once it does not block the signal. ESRCH: no such thread here.
pub fn thread_kill(tid: u64, sig: u64) -> i64 {
    syscall(SYS_THREAD, 3, tid, sig)
}

/// Waits until the thread that was started with `tid_word` has ended.
pub fn thread_join(tid_word: &core::sync::atomic::AtomicU32, tid: u32) {
    // the word holds the thread's id until the kernel clears it at the end of the thread
    while tid_word.load(Ordering::Acquire) == tid {
        futex_wait(tid_word, tid, FOREVER);
    }
}

/// Sleeps while `word` holds `expected`, until woken or for `timeout_ms`. Returns 0 when woken,
/// EAGAIN (-11) if the word did not hold `expected`, ETIMEDOUT (-110), EINTR (-4).
pub fn futex_wait(word: &core::sync::atomic::AtomicU32, expected: u32, timeout_ms: u64) -> i64 {
    syscall5(
        SYS_FUTEX,
        [
            0,
            word as *const _ as u64,
            u64::from(expected),
            timeout_ms,
            0,
        ],
    )
    .0
}

/// Wakes at most `count` threads that wait on `word`; returns how many.
pub fn futex_wake(word: &core::sync::atomic::AtomicU32, count: u32) -> i64 {
    syscall5(
        SYS_FUTEX,
        [1, word as *const _ as u64, u64::from(count), 0, 0],
    )
    .0
}

/// Protection bits of [mmap] and [mprotect].
pub const PROT_READ: u64 = 1;
pub const PROT_WRITE: u64 = 2;
pub const PROT_EXEC: u64 = 4;
/// [mmap] flag: at exactly the address given, if nothing is mapped there.
pub const MAP_FIXED: u64 = 1 << 8;
/// [mmap] flag: for a shared-memory object, writes reach the object (else a private copy-on-write view).
pub const MAP_SHARED: u64 = 1 << 9;
/// Page size of the mapping calls.
pub const PAGE_SIZE: u64 = 4096;

/// Maps `len` bytes lazily: zeroed memory (`shm` = NO_CAP) or pages of a shared-memory object from
/// byte `offset`. `addr` is used only with [MAP_FIXED]. Returns the address or a negative error:
/// EINVAL (bad argument), ENOMEM (no room), EEXIST (a fixed range that is taken), EBADF, EPERM.
pub fn mmap(addr: u64, len: u64, prot_flags: u64, shm: u64, offset: u64) -> i64 {
    syscall5(SYS_MMAP, [addr, len, prot_flags, shm, offset]).0
}

/// Maps `len` bytes of zeroed memory wherever there is room.
pub fn mmap_anon(len: u64, prot: u64) -> i64 {
    mmap(0, len, prot, NO_CAP, 0)
}

/// Unmaps what `mmap` mapped in [addr, addr + len) (both multiples of the page size).
pub fn munmap(addr: u64, len: u64) -> i64 {
    syscall(SYS_MUNMAP, addr, len, 0)
}

/// Changes the protection of pages `mmap` mapped.
pub fn mprotect(addr: u64, len: u64, prot: u64) -> i64 {
    syscall(SYS_MPROTECT, addr, len, prot)
}

/// Removes the mapping of a shared-memory object that starts at va.
pub fn shm_unmap(va: u64) -> i64 {
    syscall(SYS_SHM_UNMAP, va, 0, 0)
}

/// Creates a pipe: (read end, write end) handles, or the negative error (EMFILE: no room in the
/// capability table).
pub fn pipe() -> Result<(u64, u64), i64> {
    let (r, w) = syscall2(SYS_PIPE, 0, 0, 0);
    if r < 0 {
        Err(r)
    } else {
        Ok((r as u64, w as u64))
    }
}

/// A copy of the caller's capability for the console's input or output, with a handle, to give to a
/// child. EPERM for a utility and for a caller that does not hold it with R_GRANT.
pub fn console_cap(output: bool) -> i64 {
    syscall(SYS_CONSOLE_CAP, u64::from(output), 0, 0)
}

/// Takes records of what the kernel refused, as many as fit in `buf` (audit::Event::SIZE bytes each),
/// waiting `ms` milliseconds at most for the first: how many, and how many were lost. For auditd only.
pub fn audit_take(buf: &mut [u8], ms: u64) -> (i64, u64) {
    let (n, lost) = syscall5(
        SYS_AUDIT,
        [buf.as_mut_ptr() as u64, buf.len() as u64, ms, 0, 0],
    );
    (n, lost as u64)
}

/// Leaves the service manager its way to the login service at `auth_ep`, over which that one knows it. Only a
/// system process can find it. The registry keeps it until the caller ends.
pub fn offer_to_manager(registry: u64, auth_ep: u64) -> bool {
    let rights = R_SEND | R_RECV | R_GRANT; // what the registry wants to see of who offers a service
    let way = cap_derive_badged(auth_ep, rights, authproto::MANAGER_BADGE);
    if way < 0 {
        return false;
    }
    let done = service_register(registry, authproto::MANAGER_SERVICE, way as u64) == 0;
    cap_close(way as u64);
    done
}

/// How often the boot test's flood of the audit log is refused at least.
pub const AUDIT_FLOOD: u64 = 200_000;

/// The badge of the session that auditd writes the log with.
pub const AUDITD_BADGE: u64 = 3;

/// The audit service, for the program that starts the services. Nobody's work depends on it: what goes
/// wrong with it is said on the console, and everything goes on without a log.
pub struct Auditd {
    pid: AtomicI64,
    cap: AtomicU64,
    starts: AtomicU32,
}

impl Default for Auditd {
    fn default() -> Self {
        Auditd::new()
    }
}

impl Auditd {
    /// How often it is started before it is given up.
    const MAX_STARTS: u32 = 5;
    /// No process, and none that `wait` ever returns.
    const NONE: i64 = i64::MIN;

    pub const fn new() -> Auditd {
        Auditd {
            pid: AtomicI64::new(Auditd::NONE),
            cap: AtomicU64::new(NO_CAP),
            starts: AtomicU32::new(0),
        }
    }

    /// Its pid, while it runs.
    pub fn pid(&self) -> Option<i64> {
        Some(self.pid.load(Ordering::Relaxed)).filter(|p| *p >= 0)
    }

    /// How often it has been started.
    pub fn starts(&self) -> u32 {
        self.starts.load(Ordering::Relaxed)
    }

    /// Starts it with a session of its own on the file service at `ep`. A volume that has no directory for
    /// the log, and cannot be given one (it is full or read-only), is a reason to do without. `who` says so.
    pub fn start(&self, who: &str, control: &fs::Control, ep: u64) {
        let bound = control.bind_append(AUDITD_BADGE, audit::UID, audit::GID, audit::DIR);
        if let Err(e) = bound {
            let why = fsproto::wire::status_msg(e.0);
            uprintln!(
                "{who}: no audit log, {}: {why}; what is refused is not logged",
                audit::DIR
            );
            return;
        }
        let cap = cap_derive_badged(ep, R_SEND | R_GRANT, AUDITD_BADGE);
        if cap >= 0 {
            self.cap.store(cap as u64, Ordering::Relaxed);
        }
        if cap < 0 || !self.spawn() {
            uprintln!("{who}: cannot start the audit service; what is refused is not logged");
        }
    }

    fn spawn(&self) -> bool {
        self.starts.fetch_add(1, Ordering::Relaxed);
        let pid = spawn("auditd", self.cap.load(Ordering::Relaxed), R_SEND);
        self.pid.store(pid, Ordering::Relaxed);
        pid >= 0
    }

    /// To be told of every child that has ended: whether `pid` was the audit service. It is started again,
    /// a few times, and `who` says so.
    pub fn ended(&self, who: &str, pid: i64) -> bool {
        if self.pid() != Some(pid) {
            return false;
        }
        self.pid.store(Auditd::NONE, Ordering::Relaxed);
        let again = self.starts() < Auditd::MAX_STARTS && self.spawn();
        uprintln!(
            "{who}: the audit service stopped; {}",
            if again {
                "started it again"
            } else {
                "what is refused is not logged until a restart"
            }
        );
        true
    }

    pub fn stop(&self) {
        if let Some(pid) = self.pid() {
            kill(pid);
        }
    }
}

fn service(op: u64, registry: u64, name: &str, offer: u64) -> i64 {
    let (at, n) = (name.as_ptr() as u64, name.len() as u64);
    syscall5(SYS_SERVICE, [op, registry, at, n, offer]).0
}

/// Registers this process as the provider of the service `name`, until it ends: whoever connects gets
/// a copy of `offer` to send with; it is an endpoint held with the send, receive and grant rights. `registry` is a
/// capability for the service registry with R_RECV. EEXIST if the name is taken, EPERM if the
/// capability is not good for it or it is a reserved name and this is not a system process.
pub fn service_register(registry: u64, name: &str, offer: u64) -> i64 {
    service(0, registry, name, offer)
}

/// A capability to send to the service `name` (ENOENT if nobody provides it); needs R_SEND on
/// `registry`.
pub fn service_connect(registry: u64, name: &str) -> i64 {
    service(1, registry, name, 0)
}

/// A copy of `registry` that is good for `name` only, to hand to one provider or client.
pub fn service_narrow(registry: u64, name: &str) -> i64 {
    service(2, registry, name, 0)
}

/// Is this process confined, as a utility and what it starts are? Asks for a console there is none of:
/// a confined caller is refused (EPERM) before the kernel looks at that, any other is told EINVAL,
/// whether it holds the console or not. For tests; a syscall filter without the call says EPERM too.
pub fn is_confined() -> bool {
    syscall(SYS_CONSOLE_CAP, 2, 0, 0) == errno::EPERM
}

/// Reads from a stream capability (pipe read end, terminal or console input): the number of bytes, 0 at end
/// of file, or a negative error (ETIMEDOUT when timeout_ms passes; 0 only looks).
pub fn stream_read(h: u64, buf: &mut [u8], timeout_ms: u64) -> i64 {
    syscall5(
        SYS_STREAM_READ,
        [h, buf.as_mut_ptr() as u64, buf.len() as u64, timeout_ms, 0],
    )
    .0
}

/// Writes to a stream capability: how many bytes were taken (a full pipe takes fewer than offered),
/// or a negative error (EPIPE: nobody reads the pipe).
pub fn stream_write(h: u64, data: &[u8], timeout_ms: u64) -> i64 {
    syscall5(
        SYS_STREAM_WRITE,
        [h, data.as_ptr() as u64, data.len() as u64, timeout_ms, 0],
    )
    .0
}

/// Writes all of data to a stream, waiting as long as it takes; stops at the first error.
pub fn stream_write_all(h: u64, mut data: &[u8]) -> Result<(), i64> {
    while !data.is_empty() {
        let n = stream_write(h, data, FOREVER);
        if n < 0 {
            return Err(n);
        }
        if n == 0 {
            return Err(EINVAL_);
        }
        data = &data[n as usize..];
    }
    Ok(())
}

const EINVAL_: i64 = -22;

/// Starts a utility program with these arguments and capabilities: the child's handles 0, 1, 2, ...
/// are the given (handle, rights mask) pairs, in order (at most 8). Negative errors as for [spawn];
/// EBADF if a handle is not valid, EPERM if one may not be passed on.
pub fn spawn_caps(name: &str, args: &[&str], caps: &[(u64, u64)]) -> i64 {
    spawn_caps_call(SYS_SPAWN_CAPS, name, args, caps, 0)
}

/// Like [spawn_caps], but the child runs as the user `uid` (as with [spawn_user]: system processes
/// only, never a system program).
pub fn spawn_caps_user(name: &str, args: &[&str], caps: &[(u64, u64)], uid: u32) -> i64 {
    spawn_caps_call(SYS_SPAWN_CAPS_USER, name, args, caps, (uid as u64) << 32)
}

/// [spawn_caps_user] for a child that must have no network access.
pub fn spawn_caps_user_nonet(name: &str, args: &[&str], caps: &[(u64, u64)], uid: u32) -> i64 {
    spawn_caps_call(
        SYS_SPAWN_CAPS_USER,
        name,
        args,
        caps,
        1 << 8 | (uid as u64) << 32,
    )
}

/// `high` is or-ed into the capability count (options and uid of SYS_SPAWN_CAPS_USER).
fn spawn_caps_call(n_sys: u64, name: &str, args: &[&str], caps: &[(u64, u64)], high: u64) -> i64 {
    let mut blob = [0u8; spawnargs::MAX_BYTES];
    let Ok(n) = spawnargs::encode(args, &mut blob) else {
        return -22; // EINVAL
    };
    let mut list = [0u64; 16];
    if caps.len() > 8 {
        return -7; // E2BIG
    }
    for (i, (h, m)) in caps.iter().enumerate() {
        list[2 * i] = *h;
        list[2 * i + 1] = *m;
    }
    let r: u64;
    // SAFETY: svc into the kernel with six arguments; the kernel validates the name, argument and
    // capability-list buffers (the list is not read when the count is zero).
    unsafe {
        asm!("svc #0", in("x8") n_sys, inlateout("x0") name.as_ptr() as u64 => r, in("x1") name.len() as u64,
             in("x2") blob.as_ptr() as u64, in("x3") n as u64, in("x4") list.as_ptr() as u64,
             in("x5") caps.len() as u64 | high, options(nostack));
    }
    r as i64
}

/// A copy of a capability with only the rights in `mask`; EPERM if it does not have all of them.
pub fn cap_derive(h: u64, mask: u64) -> i64 {
    syscall(SYS_CAP_DERIVE, h, mask, NO_CAP)
}

/// Derives a capability with a badge (once only): receivers see the badge of the capability a
/// message came through.
pub fn cap_derive_badged(h: u64, mask: u64, badge: u64) -> i64 {
    syscall(SYS_CAP_DERIVE, h, mask, badge)
}

/// Lends a capability: a copy with the rights `mask` to give away, and the handle to take it back with
/// ([loan_end]).
pub fn cap_lend(h: u64, mask: u64) -> Result<(u64, u64), i64> {
    cap_lend_badged(h, mask, NO_CAP)
}

/// [cap_lend], and the copy gets a badge.
pub fn cap_lend_badged(h: u64, mask: u64, badge: u64) -> Result<(u64, u64), i64> {
    match syscall_ret3(SYS_LEND, [0, h, mask, badge]) {
        (copy, end, _) if copy >= 0 => Ok((copy as u64, end)),
        (e, ..) => Err(e),
    }
}

/// Takes back what was lent, and everything made from it, wherever it is now. Closing `loan` instead
/// leaves it to whoever has it.
pub fn loan_end(loan: u64) -> i64 {
    syscall(SYS_LEND, 1, loan, 0)
}

/// Starts a program from the kernel's built-in set, giving it capability 'cap' (rights masked) as
/// handle 0 and no arguments.
pub fn spawn(name: &str, cap: u64, mask: u64) -> i64 {
    spawn_blob(name, cap, mask, &[])
}

/// Like [spawn], with arguments: the child's entry point receives (pointer, length) of the block in
/// its first two arguments; decode it with [args]. Fails with -E2BIG / -EINVAL when the arguments
/// do not fit the limits of [spawnargs].
pub fn spawn_args(name: &str, args: &[&str], cap: u64, mask: u64) -> i64 {
    let mut blob = [0u8; spawnargs::MAX_BYTES];
    match spawnargs::encode(args, &mut blob) {
        Ok(n) => spawn_blob(name, cap, mask, &blob[..n]),
        Err(_) => -22, // EINVAL
    }
}

/// Like [spawn_args], with an environment: `NAME=value` entries the child reads with
/// [spawnargs::Args::env_get] from the block its entry point receives. Fails with -EINVAL when an
/// entry is not `NAME=value` (or a name repeats), -E2BIG when arguments and environment together
/// do not fit the limits of [spawnargs].
pub fn spawn_args_env(name: &str, args: &[&str], env: &[&str], cap: u64, mask: u64) -> i64 {
    let mut blob = [0u8; spawnargs::MAX_BYTES];
    match spawnargs::encode_env(args, env, &mut blob) {
        Ok(n) => spawn_blob(name, cap, mask, &blob[..n]),
        Err(spawnargs::ArgsError::TooLong | spawnargs::ArgsError::TooMany) => -7, // E2BIG
        Err(_) => -22,                                                            // EINVAL
    }
}

/// Starts a program from the bytes of an executable file, as [spawn_args] starts an embedded one.
/// `argv[0]` must be the file's absolute path and becomes the new process's name; the program
/// receives the arguments after it.
pub fn spawn_image(image: &[u8], argv: &[&str], cap: u64, mask: u64) -> i64 {
    let mut blob = [0u8; spawnargs::MAX_BYTES];
    match spawnargs::encode(argv, &mut blob) {
        Ok(n) => spawn_image_raw(
            image.as_ptr() as u64,
            image.len() as u64,
            &blob[..n],
            cap,
            mask,
        ),
        Err(_) => -22, // EINVAL
    }
}

/// [spawn_image] for an image the caller has no more use for: the whole pages of it that are `mmap`
/// memory are given back as the program is started (see SPAWN_DISCARD in the kernel), and read as
/// zeros afterwards, so the image and the program made from it are not both charged to the job.
pub fn spawn_image_discard(image: &mut [u8], argv: &[&str], cap: u64, mask: u64) -> i64 {
    spawn_image(image, argv, cap, mask | SPAWN_DISCARD)
}

/// [spawn_image] with the image's pointer and length and the argument blob exactly as given (for
/// tests of hostile values).
pub fn spawn_image_raw(ptr: u64, len: u64, blob: &[u8], cap: u64, mask: u64) -> i64 {
    let r: u64;
    // SAFETY: svc into the kernel with six arguments; the kernel validates both buffers.
    unsafe {
        asm!("svc #0", in("x8") SYS_SPAWN_IMAGE, inlateout("x0") ptr => r, in("x1") len,
             in("x2") blob.as_ptr() as u64, in("x3") blob.len() as u64, in("x4") cap,
             in("x5") mask, options(nostack));
    }
    r as i64
}

/// Spawn with a raw argument blob (for tests that send malformed ones); empty means no arguments.
pub fn spawn_blob(name: &str, cap: u64, mask: u64, blob: &[u8]) -> i64 {
    spawn_raw(name, cap, mask, blob.as_ptr() as u64, blob.len() as u64)
}

/// Spawn with an argument pointer and length exactly as given (for tests of hostile values).
pub fn spawn_raw(name: &str, cap: u64, mask: u64, ptr: u64, len: u64) -> i64 {
    let (at, n) = (name.as_ptr() as u64, name.len() as u64);
    syscall6(SYS_SPAWN, [at, n, cap, mask, ptr, len])
}

/// Starts a program as the user `uid` (the kernel allows this only to a system process, and never for
/// a system program): the child is an unprivileged session process, everything it starts inherits
/// the uid. Like [spawn_args] otherwise; the rights mask is limited to its low 8 bits.
pub fn spawn_user(name: &str, args: &[&str], cap: u64, mask: u64, uid: u32) -> i64 {
    let mut blob = [0u8; spawnargs::MAX_BYTES];
    let Ok(n) = spawnargs::encode(args, &mut blob) else {
        return -22; // EINVAL
    };
    spawn_user_raw(
        name,
        cap,
        mask | (uid as u64) << 32,
        blob.as_ptr() as u64,
        n as u64,
    )
}

/// [spawn_user] for a child that may print: it gets the caller's console output, as handle 0.
pub fn spawn_user_printing(name: &str, args: &[&str], uid: u32) -> i64 {
    let out = console_cap(true);
    if out < 0 {
        return out;
    }
    let pid = spawn_user(name, args, out as u64, R_SEND | R_GRANT, uid);
    cap_close(out as u64);
    pid
}

/// [spawn_user] for a child that must have no network access (a sandboxed application).
pub fn spawn_user_nonet(name: &str, args: &[&str], cap: u64, mask: u64, uid: u32) -> i64 {
    let mut blob = [0u8; spawnargs::MAX_BYTES];
    let Ok(n) = spawnargs::encode(args, &mut blob) else {
        return -22; // EINVAL
    };
    spawn_user_raw(
        name,
        cap,
        mask | 1 << 8 | (uid as u64) << 32,
        blob.as_ptr() as u64,
        n as u64,
    )
}

/// [spawn_user] with the mask word exactly as given (for tests of hostile values).
pub fn spawn_user_raw(name: &str, cap: u64, mask_and_uid: u64, ptr: u64, len: u64) -> i64 {
    let (at, n) = (name.as_ptr() as u64, name.len() as u64);
    syscall6(SYS_SPAWN_USER, [at, n, cap, mask_and_uid, ptr, len])
}

/// Pages the caller's job holds and the job's limit (SYS_SANDBOX_INFO, selector 1).
pub fn job_pages() -> (u64, u64) {
    let (used, limit) = syscall2(SYS_SANDBOX_INFO, 1, 0, 0);
    (used as u64, limit as u64)
}

/// For [job_lower]: this limit stays as it is.
pub const SAME: u64 = u64::MAX;

/// Leaves a line in the audit log about a unit: it was started or has ended, as the process `pid` of the
/// account `uid`. `session`: the login session that asked for that, None if nobody did. Only for the service
/// manager.
pub fn unit_record(started: bool, unit: &str, pid: i64, uid: u32, session: Option<u64>) -> i64 {
    let (at, len) = (unit.as_ptr() as u64, unit.len() as u64);
    let who = u64::from(uid) << 32 | pid as u64 & 0xffff_ffff;
    let by = session.unwrap_or(u64::MAX);
    syscall6(SYS_UNIT_RECORD, [u64::from(started), at, len, who, by, 0])
}

/// Lowers, for good, how many pages the caller's job may hold and how many live processes it may have.
/// EPERM unless the caller heads its job.
pub fn job_lower(pages: u64, processes: u64) -> i64 {
    syscall(SYS_JOB_LOWER, pages, processes, 0)
}

/// How many live processes run as `uid` (SYS_SANDBOX_INFO, selector 4). EPERM unless the caller is a
/// system process.
pub fn processes_of(uid: u32) -> i64 {
    syscall(SYS_SANDBOX_INFO, 4, u64::from(uid), 0)
}

/// The arguments a process was started with: pass the first two arguments of the entry point.
/// The kernel validated the block before starting the process; it is decoded again here, strictly.
pub fn args<'a>(ptr: usize, len: usize) -> Result<spawnargs::Args<'a>, spawnargs::ArgsError> {
    if len == 0 {
        return spawnargs::parse(&[]);
    }
    // SAFETY: a non-zero length means the kernel placed an argument block of exactly this many
    // bytes at this address in the (read-write, never unmapped) top of this process's stack, and
    // nothing writes it afterwards; it stays valid for the life of the process.
    spawnargs::parse(unsafe { core::slice::from_raw_parts(ptr as *const u8, len) })
}

/// Reads console input into buf: waits until at least one byte arrives (returns how many), or
/// timeout_ms passes (-ETIMEDOUT; FOREVER waits without limit, 0 only looks), or input was lost
/// since the last call (-EOVERFLOW, nothing consumed), or the process is killed. Needs a capability
/// for console input somewhere in the caller's table (-EPERM without one).
pub fn console_read(buf: &mut [u8], timeout_ms: u64) -> i64 {
    syscall(
        SYS_CONSOLE_READ,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        timeout_ms,
    )
}

/// Where a panic is reported: [NO_CAP] for the console.
static ERROR_STREAM: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(NO_CAP);

/// Has a panic of this program reported on the stream `h`. For a program that was not given the console
/// (nothing it prints there arrives) and holds a stream for its messages.
pub fn set_error_stream(h: u64) {
    ERROR_STREAM.store(h, core::sync::atomic::Ordering::Relaxed);
}

/// How long a panic waits for room in a full stream: a reader that has stopped reading does not keep
/// the program from ending.
const PANIC_WRITE_MS: u64 = 1000;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    let text = b"user panic\n";
    match ERROR_STREAM.load(core::sync::atomic::Ordering::Relaxed) {
        NO_CAP => write(1, text),
        h => stream_write(h, text, PANIC_WRITE_MS),
    };
    exit(101)
}

/// Defines the program's entry point for a program that checks what it finds in the FP/SIMD registers
/// when it starts: `$main(ptr, len, fp)` gets the arguments and, in `fp`, every bit set in any
/// vector register, FPCR or FPSR (0 if all of them are zero). It has to be assembly: compiled code is
/// free to use these registers before it could look.
#[macro_export]
macro_rules! entry_with_fp {
    ($main:ident) => {
        core::arch::global_asm!(
            ".section .text._start, \"ax\"",
            ".global _start",
            "_start:",
            ".irp r, 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
            r"orr v0.16b, v0.16b, v\r\().16b",
            ".endr",
            "umov x2, v0.d[0]",
            "umov x3, v0.d[1]",
            "orr x2, x2, x3",
            "mrs x3, fpcr",
            "orr x2, x2, x3",
            "mrs x3, fpsr",
            "orr x2, x2, x3",
            "b {main}",
            main = sym $main,
        );
    };
}
