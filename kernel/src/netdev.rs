//! Kernel glue for the network stack: owns the NIC and the `net::Stack`, pumps frames between
//! them, and exposes ping and interface information to the syscall layer.
//!
//! One lock (`NET`) guards both; it is always taken with interrupts masked (see `with_net`) because
//! the holder may otherwise be preempted by a thread that then spins on it with interrupts masked
//! inside a syscall. Nothing blocks or yields while holding it.
use crate::desktop::uptime_ms;
use crate::mm::heap;
use crate::sched;
use crate::virtio_net::{InitError, Nic, NicError};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use net::reassembly::Slot;
use net::tcp::{self, MAX_SOCKETS, SockId, State};
use net::udp_sock::{self, UdpId};
use net::{Error, Ipv4, Owner, Stack, eth, stack::Completion};
use sandbox::quota::{
    JOB_SOCKETS, JOB_UDP_SOCKETS, PROCESS_SOCKETS, PROCESS_UDP_SOCKETS, SOCKET_RESERVE,
    UDP_SOCKET_RESERVE,
};
use spin::Mutex;

pub const ENODEV: i64 = -19;
pub const ENETDOWN: i64 = -100;
pub const EHOSTUNREACH: i64 = -113;
pub const EBUSY: i64 = -16;
pub const EINVAL: i64 = -22;
pub const EIO: i64 = -5;
pub const ETIMEDOUT: i64 = -110;
pub const EINTR: i64 = -4;
pub const ENOENT: i64 = -2;
pub const EBADF: i64 = -9;
pub const EAGAIN: i64 = -11;
pub const EFAULT: i64 = -14;
pub const EMFILE: i64 = -24;
pub const EPIPE: i64 = -32;
pub const EBADFD: i64 = -77;
pub const EMSGSIZE: i64 = -90;
pub const EADDRINUSE: i64 = -98;
pub const ENOTSUP: i64 = -95;
pub const ECONNRESET: i64 = -104;
pub const ENOBUFS: i64 = -105;
pub const ENOTCONN: i64 = -107;
pub const ECONNREFUSED: i64 = -111;

/// Per-socket buffer size (the advertised receive window and the send queue). The buffers of the whole
/// table (9 MiB) are taken from the heap once, at boot: opening a socket needs no memory but its
/// handle, and nothing a program or a peer does can make them grow.
const SOCK_BUF: usize = 16 * 1024;
/// Queue of received datagrams of one UDP socket: 4 MiB for the whole table, taken in the same way. It
/// has room for the longest datagram there is.
const UDP_QUEUE: usize = 64 * 1024;
const _: () = assert!(UDP_QUEUE >= udp_sock::FULL_QUEUE);
/// Packets that can be put together from fragments at the same time, with 64 KiB each.
const REASSEMBLY: usize = 8;
/// Hardware address used when there is no NIC: locally administered, never put on a wire.
const NO_NIC_MAC: net::Mac = [0x02, 0, 0, 0, 0, 1];
/// Size of the buffer SYS_NET_INFO fills: ip, mask, gateway, dns (4 bytes each), mac (6), 2 zero,
/// time server (4).
pub const INFO_LEN: usize = 28;

pub struct Ip(pub Ipv4);
impl fmt::Display for Ip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}.{}", self.0[0], self.0[1], self.0[2], self.0[3])
    }
}
struct Mac([u8; 6]);
impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = &self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
    }
}

/// A kernel socket as seen by capabilities: only its identity. Dropping the last reference (a
/// capability closed, or its process gone for any reason) asks the network pump to close the
/// socket; nothing here takes the network lock, because a drop can happen while the scheduler lock
/// is held.
pub struct SockHandle {
    id: Id,
}

/// Which table a socket is in, and where.
#[derive(Clone, Copy)]
enum Id {
    Tcp(SockId),
    Udp(UdpId),
}

/// One entry for each TCP socket, then one for each UDP socket.
static CLOSE_REQ: [AtomicU64; MAX_SOCKETS + udp_sock::MAX_SOCKETS] =
    [const { AtomicU64::new(0) }; MAX_SOCKETS + udp_sock::MAX_SOCKETS];
/// Some entry of [CLOSE_REQ] is set, so that a pump with nothing to close does not look at them all.
static CLOSE_ANY: AtomicBool = AtomicBool::new(false);
static LIVE_SOCKETS: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "selftest")]
/// Socket capabilities alive right now (0 once every process that held one is gone).
pub fn live_sockets() -> usize {
    LIVE_SOCKETS.load(Ordering::Relaxed)
}

impl SockHandle {
    fn new(id: Id) -> Arc<SockHandle> {
        LIVE_SOCKETS.fetch_add(1, Ordering::Relaxed);
        Arc::new(SockHandle { id })
    }

    pub fn is_udp(&self) -> bool {
        matches!(self.id, Id::Udp(_))
    }

    /// For the calls that only a TCP socket knows.
    fn tcp(&self) -> Result<SockId, i64> {
        match self.id {
            Id::Tcp(id) => Ok(id),
            Id::Udp(_) => Err(ENOTSUP),
        }
    }
}

impl Drop for SockHandle {
    fn drop(&mut self) {
        let (slot, gen_) = match self.id {
            Id::Tcp(id) => (usize::from(id.slot), id.gen_),
            Id::Udp(id) => (MAX_SOCKETS + usize::from(id.slot), id.gen_),
        };
        // generation + 1, so that 0 means "no request"
        CLOSE_REQ[slot].store(u64::from(gen_) + 1, Ordering::Release);
        CLOSE_ANY.store(true, Ordering::Release);
        LIVE_SOCKETS.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Net {
    nic: Option<Nic>,
    stack: Box<Stack>,
    rx: Box<[u8; eth::MAX_FRAME]>,
    bad_rx: u32,
    tx_errors: u32,
    /// When the timers and the output of the stack last ran.
    polled_at: u64,
    /// Something was queued, read or closed since then.
    dirty: bool,
}

/// Sends a frame, or drops it when there is no NIC (loopback traffic never reaches here).
fn xmit(nic: &mut Option<Nic>, tx_errors: &mut u32, f: &[u8]) {
    if let Some(nic) = nic
        && nic.send(f).is_err()
    {
        *tx_errors = tx_errors.wrapping_add(1);
    }
}

static NET: Mutex<Option<Net>> = Mutex::new(None);

fn with_net<R>(f: impl FnOnce(&mut Option<Net>) -> R) -> R {
    let d = sched::irq_save();
    let r = f(&mut NET.lock());
    sched::irq_restore(d);
    r
}

impl Net {
    /// Closes the sockets whose last capability went away since the last pump.
    fn process_closes(&mut self, now: u64) {
        // cleared before the requests are read: one that is made meanwhile sets it again
        if !CLOSE_ANY.swap(false, Ordering::AcqRel) {
            return;
        }
        self.dirty = true;
        for (slot, req) in CLOSE_REQ.iter().enumerate() {
            let v = req.swap(0, Ordering::Acquire);
            if v == 0 {
                continue;
            }
            let gen_ = (v - 1) as u32;
            // a stale identity (the engine already freed the slot) is the only expected error
            if slot >= MAX_SOCKETS {
                if let Ok(u) = self.stack.udp() {
                    let slot = (slot - MAX_SOCKETS) as u16;
                    let _ = u.close(UdpId { slot, gen_ });
                }
            } else if let Ok(t) = self.stack.tcp() {
                let slot = slot as u16;
                let _ = t.close(SockId { slot, gen_ }, now);
            }
        }
    }

    /// Moves every pending received frame into the stack, runs its timers, sends what it produced
    /// and records the events. Every thread that waits for the network calls this over and over, so
    /// it looks through the sockets only when something happened or a millisecond has passed.
    fn pump(&mut self) {
        let now = uptime_ms();
        self.process_closes(now);
        // bounded per call so a flood cannot keep the lock for ever
        for _ in 0..64 {
            let Some(nic) = self.nic.as_mut() else { break };
            match nic.recv_into(&mut self.rx) {
                Ok(Some(n)) => {
                    let Net {
                        nic,
                        stack,
                        rx,
                        tx_errors,
                        ..
                    } = &mut *self;
                    stack.rx(now, &rx[..n], &mut |f| xmit(nic, tx_errors, f));
                    self.dirty = true;
                }
                Ok(None) => break,
                Err(NicError::BadFrame(_)) => self.bad_rx = self.bad_rx.wrapping_add(1),
                Err(_) => break, // device broken: nothing more can be received
            }
        }
        if self.dirty || now != self.polled_at {
            let Net {
                nic,
                stack,
                tx_errors,
                ..
            } = &mut *self;
            stack.poll(now, &mut |f| xmit(nic, tx_errors, f));
            self.polled_at = now;
            self.dirty = self.stack.tcp().is_ok_and(|t| t.loopback_pending());
        }
        while let Some(e) = self.stack.take_event() {
            match e {
                net::Event::Lease(l) => crate::println!(
                    "net: DHCP lease {} mask {} gateway {} dns {} server {} ({} s)",
                    Ip(l.ip),
                    Ip(l.mask),
                    l.router
                        .map_or_else(|| "none".into(), |r| alloc::format!("{}", Ip(r))),
                    l.dns
                        .map_or_else(|| "none".into(), |r| alloc::format!("{}", Ip(r))),
                    Ip(l.server),
                    l.lease_s
                ),
                net::Event::LeaseLost => crate::println!("net: DHCP lease lost"),
                net::Event::DhcpFailed => {
                    crate::println!("net: DHCP failed: no usable answer from any server")
                }
                // the stack keeps it for the request it belongs to; its caller collects it
                net::Event::Ping { .. } => {}
            }
        }
    }
}

fn leak(n: usize) -> &'static mut [u8] {
    Box::leak(alloc::vec![0u8; n].into_boxed_slice())
}

/// Builds the stack around an optional NIC. Without a NIC only loopback works (interface queries
/// say ENODEV). TCP is switched on only with a seed from a real entropy source (virtio-rng);
/// without one it stays off and says so, and every socket call then fails with an explicit error.
fn start(nic: Option<Nic>) {
    let mac = nic.as_ref().map_or(NO_NIC_MAC, Nic::mac);
    let seed = (uptime_ms() as u32) ^ u32::from_le_bytes([mac[2], mac[3], mac[4], mac[5]]);
    let mut stack = Box::new(Stack::new(mac, seed));
    // DNS transaction ids and ports come from the CSPRNG; without it names are not resolved. DHCP
    // does not wait for it: its transaction ids are broadcast and are no secret.
    let mut s = [0u8; 32];
    match crate::entropy::fill(&mut s) {
        Ok(()) => {
            if let Err(e) = stack.seed_rng(s) {
                crate::println!("net: DNS disabled: stack refused its seed ({e:?})");
            }
            s.fill(0);
            core::hint::black_box(&s);
        }
        Err(e) => crate::println!(
            "net: DNS disabled: no entropy source ({e:?}); attach -device virtio-rng-device"
        ),
    }
    match crate::virtio_rng::seed() {
        Ok(mut s) => {
            let socks: Vec<tcp::Sock> = (0..MAX_SOCKETS)
                .map(|_| tcp::Sock::new(leak(SOCK_BUF), leak(SOCK_BUF)))
                .collect();
            let storage = tcp::Storage {
                socks: Box::leak(socks.into_boxed_slice()),
                lo: leak(tcp::LO_STORAGE),
            };
            // 2 s segment lifetime: a closed connection frees its slot after 4 s
            let cfg = tcp::Config {
                msl_ms: 2000,
                per_process: PROCESS_SOCKETS,
                per_job: JOB_SOCKETS,
                system_reserve: SOCKET_RESERVE,
                ..tcp::Config::default()
            };
            match stack.enable_tcp(cfg, storage, s) {
                Ok(()) => crate::println!(
                    "net: TCP on ({MAX_SOCKETS} sockets, {PROCESS_SOCKETS} per process, {} KiB buffers each way, seed from virtio-rng)",
                    SOCK_BUF / 1024
                ),
                Err(e) => crate::println!("net: TCP disabled: engine refused its seed ({e:?})"),
            }
            s.fill(0);
            core::hint::black_box(&s);
        }
        Err(e) => crate::println!(
            "net: TCP disabled: no entropy source ({e:?}); attach -device virtio-rng-device"
        ),
    }
    enable_udp(&mut stack);
    let slots: Vec<Slot> = (0..REASSEMBLY)
        .map(|_| Slot::new(leak(net::ipv4::MAX_PAYLOAD)))
        .collect();
    stack
        .enable_reassembly(Box::leak(slots.into_boxed_slice()))
        .expect("room for fragments");
    let n = Net {
        nic,
        stack,
        rx: Box::new([0; eth::MAX_FRAME]),
        bad_rx: 0,
        tx_errors: 0,
        polled_at: 0,
        dirty: true,
    };
    if n.nic.is_some() {
        crate::println!("net: virtio-net up, mac {}", Mac(mac));
    }
    with_net(|g| *g = Some(n));
}

/// Turns UDP sockets on, with ports from the CSPRNG; without that they stay off, like TCP.
fn enable_udp(stack: &mut Stack) {
    let mut s = [0u8; 32];
    if let Err(e) = crate::entropy::fill(&mut s) {
        crate::println!("net: UDP sockets disabled: no entropy source ({e:?})");
        return;
    }
    let socks: Vec<udp_sock::Sock> = (0..udp_sock::MAX_SOCKETS)
        .map(|_| udp_sock::Sock::new(leak(UDP_QUEUE)))
        .collect();
    let cfg = udp_sock::Config {
        per_process: PROCESS_UDP_SOCKETS,
        per_job: JOB_UDP_SOCKETS,
        system_reserve: UDP_SOCKET_RESERVE,
    };
    match stack.enable_udp(cfg, Box::leak(socks.into_boxed_slice()), s) {
        Ok(()) => crate::println!(
            "net: UDP on ({} sockets, {PROCESS_UDP_SOCKETS} per process, {} KiB queues)",
            udp_sock::MAX_SOCKETS,
            UDP_QUEUE / 1024
        ),
        Err(e) => crate::println!("net: UDP sockets disabled: refused ({e:?})"),
    }
    s.fill(0);
    core::hint::black_box(&s);
}

fn pump() -> bool {
    with_net(|g| match g {
        Some(n) => {
            n.pump();
            true
        }
        None => false,
    })
}

/// What SYS_NET_INFO reports.
pub struct Info {
    pub ip: Ipv4,
    pub mask: Ipv4,
    pub gateway: Option<Ipv4>,
    pub dns: Option<Ipv4>,
    pub mac: [u8; 6],
    /// The time server the lease names.
    pub ntp: Option<Ipv4>,
}

impl Info {
    pub fn encode(&self) -> [u8; INFO_LEN] {
        let mut b = [0u8; INFO_LEN];
        b[0..4].copy_from_slice(&self.ip);
        b[4..8].copy_from_slice(&self.mask);
        b[8..12].copy_from_slice(&self.gateway.unwrap_or([0; 4]));
        b[12..16].copy_from_slice(&self.dns.unwrap_or([0; 4]));
        b[16..22].copy_from_slice(&self.mac);
        b[24..28].copy_from_slice(&self.ntp.unwrap_or([0; 4]));
        b
    }
}

/// Interface state: `ENODEV` without a NIC, `ENETDOWN` while there is no lease.
pub fn info() -> Result<Info, i64> {
    with_net(|g| {
        let n = g.as_ref().ok_or(ENODEV)?;
        if n.nic.is_none() {
            return Err(ENODEV);
        }
        if !n.stack.configured() {
            return Err(ENETDOWN);
        }
        Ok(Info {
            ip: n.stack.ip(),
            mask: n.stack.mask(),
            gateway: n.stack.gateway(),
            dns: n.stack.dns_server(),
            mac: n.stack.mac(),
            ntp: n.stack.dhcp_lease().and_then(|l| l.ntp),
        })
    })
}

fn errno(e: Error) -> i64 {
    match e {
        Error::Timeout => ETIMEDOUT,
        Error::ArpFailed | Error::NoRoute => EHOSTUNREACH,
        Error::NotConfigured => ENETDOWN,
        Error::Busy => EBUSY,
        Error::BadAddress | Error::BadName | Error::BadLength => EINVAL,
        Error::NxDomain | Error::NoAddress => ENOENT,
        Error::WouldBlock => EAGAIN,
        Error::ConnReset => ECONNRESET,
        Error::ConnRefused => ECONNREFUSED,
        Error::NotConnected => ENOTCONN,
        Error::AddrInUse => EADDRINUSE,
        Error::TooManySockets | Error::NoSpace => ENOBUFS,
        Error::SocketQuota => EMFILE,
        Error::BadSocket => EBADF,
        Error::TooLong => EMSGSIZE,
        Error::Closed => EPIPE,
        Error::InvalidState => EBADFD,
        Error::NoEntropy => ENOTSUP,
        _ => EIO,
    }
}

/// Sends one echo request and waits for the outcome: the round-trip time in milliseconds, or a
/// negative errno. Waits like the socket calls do (see `wait_net`); the stack times the request
/// out itself, the deadline here is a backstop. Gives up with EINTR if the calling process is
/// killed meanwhile.
pub fn ping(ip: Ipv4, timeout_ms: u64) -> Result<u64, i64> {
    let seq = with_net(|g| {
        let n = g.as_mut().ok_or(ENODEV)?;
        n.stack.ping(uptime_ms(), ip, timeout_ms).map_err(errno)
    })?;
    let deadline = Some(sched::deadline_after_ms(timeout_ms + 1000));
    let r = wait_net(deadline, |n| match n.stack.take_ping(seq) {
        Completion::Done(r) => r.map(|ok| Some(ok.rtt_ms)).map_err(errno),
        Completion::Pending => Ok(None),
        Completion::Gone => Err(EIO),
    });
    if r.is_err() {
        // timed out or killed: free the slot for the next caller
        with_net(|g| {
            if let Some(n) = g {
                n.stack.cancel_ping(seq);
            }
        });
    }
    r
}

// ---- sockets ----

/// Runs `f` against the network state (after a pump) until it produces a result, the caller is
/// killed (EINTR) or the deadline passes (ETIMEDOUT). `f` is always tried at least once, so a
/// zero timeout is a poll. Nothing blocks while the network lock is held.
fn wait_net<T>(
    deadline: Option<u64>,
    mut f: impl FnMut(&mut Net) -> Result<Option<T>, i64>,
) -> Result<T, i64> {
    let start = uptime_ms();
    loop {
        let r = with_net(|g| {
            let n = g.as_mut().ok_or(ENODEV)?;
            n.pump();
            let r = f(n);
            // an answer means that something was taken or queued, which may have to be sent
            n.dirty |= !matches!(r, Ok(None));
            r
        });
        match r {
            Ok(Some(v)) => return Ok(v),
            Err(e) => return Err(e),
            Ok(None) => {}
        }
        if sched::interrupted() {
            return Err(EINTR);
        }
        if sched::deadline_passed(deadline) {
            return Err(ETIMEDOUT);
        }
        // spin (yielding) while traffic is likely, sleep a tick once nothing has moved for a while
        if uptime_ms() < start + 50 {
            // a syscall runs with interrupts masked, and a yield with nothing else ready comes
            // straight back: without this window the timer would not tick on this CPU. The kernel's
            // own callers have them unmasked, which without_irq puts back.
            sched::without_irq(sched::preempt_point);
            sched::yield_now();
        } else {
            sched::sleep_ms(1);
        }
    }
}

/// What [wait_net] is told: an error that only takes time is no result yet.
fn unless_pending<T>(r: Result<T, Error>) -> Result<Option<T>, i64> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(Error::WouldBlock | Error::NeedArp | Error::CacheFull) => Ok(None),
        Err(e) => Err(errno(e)),
    }
}

fn with_tcp<T>(f: impl FnOnce(&mut tcp::Tcp, u64) -> Result<T, Error>) -> Result<T, i64> {
    with_net(|g| {
        let n = g.as_mut().ok_or(ENODEV)?;
        n.dirty = true;
        let t = n.stack.tcp().map_err(errno)?;
        f(t, uptime_ms()).map_err(errno)
    })
}

fn with_udp<T>(f: impl FnOnce(&mut udp_sock::Udp) -> Result<T, Error>) -> Result<T, i64> {
    with_net(|g| {
        let n = g.as_mut().ok_or(ENODEV)?;
        f(n.stack.udp().map_err(errno)?).map_err(errno)
    })
}

/// Who the sockets and the name lookups of the calling process are charged to.
fn owner() -> Owner {
    sched::with_process(|t| Owner {
        process: t.id,
        job: t.job,
        system: t.ident.class == sandbox::Class::System,
    })
}

/// Most extra pumps `sock_open` makes when there is no room: a connection closed at both ends over
/// loopback needs a few exchanges of segments before its slots are free.
const CLOSE_ROUNDS: usize = 8;

/// A new unconnected TCP socket, charged to the calling process: EMFILE when it or its job has as many as
/// it may, ENOBUFS when the table is full.
pub fn sock_open() -> Result<Arc<SockHandle>, i64> {
    let owner = owner();
    let id = with_net(|g| {
        let n = g.as_mut().ok_or(ENODEV)?;
        // a closed capability only leaves a request for the pump, and the caller may have closed
        // sockets just now
        n.pump();
        let mut r = n.stack.tcp().map_err(errno)?.open_for(owner);
        for _ in 0..CLOSE_ROUNDS {
            // a pump looks through the whole table, so none is made that cannot help: an owner at
            // its limit gains only from what its own job closed, and right after a pump the next
            // one finds something to do only if segments are still on their way over loopback
            let t = n.stack.tcp().map_err(errno)?;
            let may_help = match r {
                Err(Error::SocketQuota) => t.closing(owner),
                Err(Error::TooManySockets) => true,
                _ => false,
            };
            if !may_help || !t.loopback_pending() {
                break;
            }
            n.dirty = true;
            n.pump();
            r = n.stack.tcp().map_err(errno)?.open_for(owner);
        }
        r.map_err(errno)
    })?;
    Ok(SockHandle::new(Id::Tcp(id)))
}

/// A new UDP socket, with the same errors.
pub fn sock_open_udp() -> Result<Arc<SockHandle>, i64> {
    let owner = owner();
    let id = with_net(|g| {
        let n = g.as_mut().ok_or(ENODEV)?;
        n.pump(); // sockets the caller closed just now
        n.stack.udp().map_err(errno)?.open(owner).map_err(errno)
    })?;
    Ok(SockHandle::new(Id::Udp(id)))
}

pub fn sock_bind(h: &SockHandle, ip: Ipv4, port: u16) -> Result<(), i64> {
    match h.id {
        Id::Tcp(id) => with_tcp(|t, _| t.bind(id, ip, port)),
        Id::Udp(id) => with_udp(|u| u.bind(id, ip, port)),
    }
}

pub fn sock_listen(h: &SockHandle, backlog: usize) -> Result<(), i64> {
    let id = h.tcp()?;
    with_tcp(|t, _| t.listen(id, backlog))
}

/// Starts the handshake and waits for it to finish. On a timeout or a kill the connection attempt
/// goes on in the background until the socket is closed (its capability dropped). A UDP socket only
/// notes its peer, and drops what others sent before.
pub fn sock_connect(h: &SockHandle, remote: (Ipv4, u16), deadline: Option<u64>) -> Result<(), i64> {
    let id = match h.id {
        Id::Tcp(id) => id,
        Id::Udp(id) => return with_udp(|u| u.connect(id, remote)),
    };
    with_net(|g| {
        let n = g.as_mut().ok_or(ENODEV)?;
        n.dirty = true;
        n.stack.tcp_connect(id, uptime_ms(), remote).map_err(errno)
    })?;
    wait_net(deadline, |n| {
        let st = n.stack.tcp().map_err(errno)?.status(id).map_err(errno)?;
        if let Some(e) = st.error {
            return Err(errno(e));
        }
        match st.state {
            State::Established | State::CloseWait => Ok(Some(())),
            State::Closed => Err(ECONNRESET),
            _ => Ok(None),
        }
    })
}

/// Waits for a finished connection on a listener. It is charged to the calling process, which may be
/// another one than the listener's: EMFILE when that has as many sockets as it may, ENOBUFS when it is
/// not a system process, the listener is one's, and the connection would come out of the reserve.
pub fn sock_accept(
    h: &SockHandle,
    deadline: Option<u64>,
) -> Result<(Arc<SockHandle>, (Ipv4, u16)), i64> {
    let (listener, owner) = (h.tcp()?, owner());
    wait_net(deadline, |n| {
        match n.stack.tcp().map_err(errno)?.accept_for(listener, owner) {
            Ok((id, peer)) => Ok(Some((SockHandle::new(Id::Tcp(id)), peer))),
            Err(Error::WouldBlock) => Ok(None),
            Err(e) => Err(errno(e)),
        }
    })
}

/// Sends `len` bytes, or fewer, that `read` copies from the caller (`None`: it cannot, EFAULT). TCP:
/// queues at least one byte (a partial write is normal) and returns how many were taken. UDP: sends all
/// of it as one datagram to `to`, or to the peer; waits for the hardware address of the next hop and,
/// if it is long, for memory (ENOBUFS when that does not come in time). Nothing is read before the data
/// can go, so a caller that waits holds no memory.
pub fn sock_send(
    h: &SockHandle,
    len: usize,
    to: Option<(Ipv4, u16)>,
    deadline: Option<u64>,
    read: &dyn Fn(usize) -> Option<Vec<u8>>,
) -> Result<usize, i64> {
    let id = match h.id {
        Id::Tcp(id) => id,
        Id::Udp(id) => return udp_send(id, len, to, deadline, read),
    };
    if to.is_some() {
        return Err(EINVAL); // a connection has one destination
    }
    loop {
        let room = wait_net(deadline, |n| {
            unless_pending(n.stack.tcp().map_err(errno)?.room(id))
        })?;
        let (k, _io) = heap::io_len(room.min(len) as u64);
        let data = read(k as usize).ok_or(EFAULT)?;
        match with_tcp(|t, _| t.send(id, &data)) {
            Err(EAGAIN) => {} // another thread took the room
            r => return r,
        }
    }
}

/// How many fragments go out without a break. The device takes them one by one, and as long as that
/// lasts the lock is held: the longest datagram has 45.
const PARTS_AT_ONCE: usize = 8;

fn udp_send(
    id: UdpId,
    len: usize,
    to: Option<(Ipv4, u16)>,
    deadline: Option<u64>,
    read: &dyn Fn(usize) -> Option<Vec<u8>>,
) -> Result<usize, i64> {
    let exempt = heap::io_exempt();
    loop {
        wait_net(deadline, |n| {
            unless_pending(n.stack.udp_ready(id, uptime_ms(), to, len))
        })?;
        let _io = wait_net(deadline, |_| Ok(heap::io_datagram(len, exempt)))
            .map_err(|e| if e == ETIMEDOUT { ENOBUFS } else { e })?;
        let data = read(len).ok_or(EFAULT)?;
        let sent = with_net(|g| {
            let n = g.as_mut().ok_or(ENODEV)?;
            let Net {
                nic,
                stack,
                tx_errors,
                ..
            } = n;
            unless_pending(
                stack.udp_start(id, uptime_ms(), to, &data, &mut |f| xmit(nic, tx_errors, f)),
            )
        })?;
        // the address of the next hop was forgotten in between: wait for it again, without the memory
        let Some(rest) = sent else { continue };
        let Some(mut rest) = rest else {
            return Ok(len);
        };
        loop {
            // see wait_net: a syscall runs with interrupts masked
            sched::without_irq(sched::preempt_point);
            let done = with_net(|g| {
                let n = g.as_mut().ok_or(ENODEV)?;
                let Net {
                    nic,
                    stack,
                    tx_errors,
                    ..
                } = n;
                stack
                    .udp_go_on(&mut rest, &data, PARTS_AT_ONCE, &mut |f| {
                        xmit(nic, tx_errors, f)
                    })
                    .map_err(errno)
            })?;
            if done {
                return Ok(len);
            }
        }
    }
}

/// What [sock_recv] took, with the share of the memory it is in.
pub struct Taken {
    pub data: Vec<u8>,
    /// Of a datagram: who sent it and how long it was.
    pub about: Option<udp_sock::Received>,
    _io: heap::IoPermit,
}

/// Takes up to `room` bytes. TCP: at least one, or none at the end of the stream. UDP: one datagram. The
/// memory for it is taken when it is there, not while the caller waits. If there is none for a long
/// datagram, it stays in the queue, and the caller waits for that too: ENOBUFS when time is up.
pub fn sock_recv(h: &SockHandle, room: usize, deadline: Option<u64>) -> Result<Taken, i64> {
    let exempt = heap::io_exempt();
    let mut no_memory = false;
    let r = wait_net(deadline, |n| {
        let r = match h.id {
            Id::Tcp(id) => {
                let t = n.stack.tcp().map_err(errno)?;
                let len = t.unread(id).map_err(errno)?.min(room);
                let (len, _io) = heap::io_len_for(len as u64, exempt);
                let mut data = Vec::new();
                let r = if len == 0 {
                    t.recv(id, &mut [0]) // says why there is nothing
                } else {
                    data.resize(len as usize, 0);
                    t.recv(id, &mut data)
                };
                r.map(|_| Taken {
                    data,
                    about: None,
                    _io,
                })
            }
            Id::Udp(id) => {
                let u = n.stack.udp().map_err(errno)?;
                u.next_len(id).and_then(|len| {
                    let len = len.min(room);
                    let _io = heap::io_datagram(len, exempt);
                    no_memory = _io.is_none();
                    let _io = _io.ok_or(Error::WouldBlock)?;
                    let mut data = alloc::vec![0; len];
                    let about = Some(u.recv(id, &mut data)?);
                    Ok(Taken { data, about, _io })
                })
            }
        };
        unless_pending(r)
    });
    match r {
        Err(ETIMEDOUT) if no_memory => Err(ENOBUFS),
        r => r,
    }
}

pub fn sock_shutdown(h: &SockHandle) -> Result<(), i64> {
    let id = h.tcp()?;
    with_tcp(|t, _| t.shutdown_write(id))
}

/// Resolves a host name through the DHCP-provided DNS server. Many lookups run at the same time; one
/// for which there is no place yet (`net::dns::Queries`) waits for it, within the same deadline.
pub fn sock_resolve(name: &str, deadline: Option<u64>) -> Result<Ipv4, i64> {
    let owner = owner();
    // the answer is collected by ticket: another caller's query can neither supply nor cancel it
    let mut ticket = None;
    let r = wait_net(deadline, |n| {
        if n.nic.is_none() {
            return Err(ENODEV);
        }
        let Some(t) = ticket else {
            match n.stack.resolve_for(uptime_ms(), name, owner) {
                Ok(t) => {
                    ticket = Some(t);
                    n.dirty = true; // there is a query to send
                }
                Err(Error::Busy) => {}
                Err(e) => return Err(errno(e)),
            }
            return Ok(None);
        };
        match n.stack.take_dns(t) {
            Completion::Done(r) => r.map(|a| Some(a.addr)).map_err(errno),
            Completion::Pending => Ok(None),
            Completion::Gone => Err(EIO),
        }
    });
    if let (Err(_), Some(t)) = (&r, ticket) {
        // timed out or killed: free the place for the next caller
        with_net(|g| {
            if let Some(n) = g {
                n.stack.cancel_resolve(uptime_ms(), t);
            }
        });
    }
    r
}

/// Brings up the NIC, if there is one, and the network stack, and starts the thread that runs it.
/// Returns whether there is a NIC; `no_device` is printed when there is none.
pub fn init(no_device: &str) -> bool {
    let nic = match Nic::init() {
        Ok(n) => Some(n),
        Err(InitError::NoDevice) => {
            crate::println!("{no_device}");
            None
        }
        Err(e) => panic!("virtio-net: device present but init failed: {e:?}"),
    };
    let have_nic = nic.is_some();
    start(nic);
    sched::spawn("netd", netd, 0).expect("spawn netd");
    have_nic
}

#[cfg(feature = "selftest")]
mod selftest;
#[cfg(feature = "selftest")]
pub use selftest::selftest;

/// Background thread: answers ARP and echo requests, renews the lease, expires cache entries, runs
/// the TCP timers.
extern "C" fn netd(_: usize) {
    loop {
        pump();
        sched::sleep_ms(10);
    }
}
