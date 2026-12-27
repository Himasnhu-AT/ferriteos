//! UDP sockets: a bounded table, each socket with a bounded queue of received datagrams.
//!
//! The table does no I/O; [`crate::Stack`] hands it what arrives ([`Udp::deliver`]) and sends what
//! [`Udp::outgoing`] allows. As with TCP the memory comes from the caller, a socket is charged to its
//! [`Owner`], and a stale handle never reaches a reused slot.
//!
//! What a program can rely on:
//! - a datagram arrives whole or not at all. One that does not fit in the queue any more is dropped,
//!   and so is one for a port nobody has. UDP tells nobody: not the sender, not the receiver;
//! - only unicast. Nothing is sent to or accepted for a broadcast or multicast address;
//! - a connected socket receives only from its peer: what others sent before it was connected is
//!   dropped. A socket that sends without having been bound gets a random port, so that somebody off
//!   the path has to guess where an answer is expected.
use crate::rng::{self, ChaCha20Rng};
use crate::{Error, IP_ANY, IP_BROADCAST, Ipv4, Owner, dhcp, ipv4, udp};

/// Entries of the largest table.
pub const MAX_SOCKETS: usize = 64;
/// The most data one datagram carries.
pub const MAX_DATA: usize = ipv4::MAX_PAYLOAD - udp::HEADER_LEN;
/// The most that is sent in one packet; a longer datagram is sent in fragments.
pub const MAX_UNFRAGMENTED: usize = ipv4::MTU - ipv4::HEADER_LEN - udp::HEADER_LEN;
/// The size of a queue that can hold a datagram of any length.
pub const FULL_QUEUE: usize = RECORD + MAX_DATA;
/// Queued in front of each datagram: the sender's address and port, and the length.
const RECORD: usize = 8;
const EPHEMERAL_LO: u16 = 49152;

#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// Sockets one process may have at once.
    pub per_process: usize,
    /// Sockets the processes of one job may have at once.
    pub per_job: usize,
    /// Free sockets that only system processes may take.
    pub system_reserve: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            per_process: MAX_SOCKETS,
            per_job: MAX_SOCKETS,
            system_reserve: 0,
        }
    }
}

/// Handle of a UDP socket: slot and generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpId {
    pub slot: u16,
    pub gen_: u32,
}

/// One entry of the table, with its receive queue.
pub struct Sock {
    used: bool,
    gen_: u32,
    owner: Owner,
    ip: Ipv4,
    /// 0 while the socket is not bound.
    port: u16,
    peer: Option<(Ipv4, u16)>,
    /// Ring of records ([`RECORD`] bytes and the data).
    queue: &'static mut [u8],
    head: usize,
    len: usize,
}

impl Sock {
    pub fn new(queue: &'static mut [u8]) -> Sock {
        Sock {
            used: false,
            gen_: 0,
            owner: Owner::default(),
            ip: IP_ANY,
            port: 0,
            peer: None,
            queue,
            head: 0,
            len: 0,
        }
    }

    /// Appends `b`, for which there is room.
    fn put(&mut self, b: &[u8]) {
        let at = (self.head + self.len) % self.queue.len();
        let first = b.len().min(self.queue.len() - at);
        self.queue[at..at + first].copy_from_slice(&b[..first]);
        self.queue[..b.len() - first].copy_from_slice(&b[first..]);
        self.len += b.len();
    }

    /// Copies the first bytes of the queue to `out`, and takes `n` bytes off it.
    fn take(&mut self, out: &mut [u8], n: usize) {
        let first = out.len().min(self.queue.len() - self.head);
        let (a, b) = out.split_at_mut(first);
        a.copy_from_slice(&self.queue[self.head..self.head + first]);
        b.copy_from_slice(&self.queue[..b.len()]);
        self.head = (self.head + n) % self.queue.len();
        self.len -= n;
    }

    /// Drops what others than `peer` sent, and moves the rest together.
    fn keep_only(&mut self, peer: (Ipv4, u16)) {
        let (head, size) = (self.head, self.queue.len());
        let at = |i: usize| (head + i) % size;
        let (mut from, mut to) = (0, 0);
        while from < self.len {
            let h: [u8; RECORD] = core::array::from_fn(|i| self.queue[at(from + i)]);
            let (sender, len) = record(h);
            let n = RECORD + len;
            if sender == peer {
                if from != to {
                    for i in 0..n {
                        self.queue[at(to + i)] = self.queue[at(from + i)];
                    }
                }
                to += n;
            }
            from += n;
        }
        self.len = to;
    }
}

/// The sender and the length in the header of a record.
fn record(h: [u8; RECORD]) -> ((Ipv4, u16), usize) {
    let word = |i| u16::from_be_bytes([h[i], h[i + 1]]);
    (([h[0], h[1], h[2], h[3]], word(4)), usize::from(word(6)))
}

/// What [`Udp::recv`] took off the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Received {
    /// Bytes written to the caller's buffer.
    pub copied: usize,
    /// Length of the datagram; what did not fit in the buffer is lost.
    pub len: usize,
    pub from: (Ipv4, u16),
}

/// Addresses and ports of a datagram that may be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outgoing {
    pub src: (Ipv4, u16),
    pub dst: (Ipv4, u16),
    /// The destination is this host: the datagram never reaches the wire.
    pub local: bool,
}

pub struct Udp {
    socks: &'static mut [Sock],
    cfg: Config,
    local_ip: Ipv4,
    rng: ChaCha20Rng,
    /// See [`Udp::part_id`].
    id_key: [u8; 32],
    parts_sent: u16,
    dropped: u32,
}

impl Udp {
    /// `socks` are 1 to [`MAX_SOCKETS`] entries whose queues hold at least one datagram that came in
    /// one packet; `seed` must come from a real entropy source.
    pub fn new(cfg: Config, socks: &'static mut [Sock], seed: [u8; 32]) -> Result<Udp, Error> {
        if seed == [0; 32] {
            return Err(Error::NoEntropy);
        }
        if socks.is_empty()
            || socks.len() > MAX_SOCKETS
            || socks
                .iter()
                .any(|s| s.queue.len() < RECORD + MAX_UNFRAGMENTED)
        {
            return Err(Error::NoSpace);
        }
        let mut rng = ChaCha20Rng::from_seed(seed);
        let mut id_key = [0u8; 32];
        rng.fill(&mut id_key);
        Ok(Udp {
            socks,
            cfg,
            local_ip: IP_ANY,
            rng,
            id_key,
            parts_sent: 0,
            dropped: 0,
        })
    }

    /// The address of this host (0.0.0.0: none). Sockets bound to an address that went away stay
    /// bound to it, and receive again if it comes back.
    pub fn set_local_ip(&mut self, ip: Ipv4) {
        self.local_ip = ip;
    }

    /// Datagrams for a socket whose queue was full, for tests: no program is told.
    pub fn dropped(&self) -> u32 {
        self.dropped
    }

    pub fn in_use(&self) -> usize {
        self.socks.iter().filter(|s| s.used).count()
    }

    fn is_local(&self, a: Ipv4) -> bool {
        a[0] == 127 || (self.local_ip != IP_ANY && a == self.local_ip)
    }

    fn sock(&mut self, id: UdpId) -> Result<&mut Sock, Error> {
        self.socks
            .get_mut(usize::from(id.slot))
            .filter(|s| s.used && s.gen_ == id.gen_)
            .ok_or(Error::BadSocket)
    }

    /// A new socket, charged to `owner`: `SocketQuota` when that has as many as it may,
    /// `TooManySockets` when the table is full or only the system's reserve is left.
    pub fn open(&mut self, owner: Owner) -> Result<UdpId, Error> {
        let used = self.socks.iter().filter(|s| s.used);
        let of_process = used.clone().filter(|s| s.owner.process == owner.process);
        let of_job = used.clone().filter(|s| s.owner.job == owner.job);
        if of_process.count() >= self.cfg.per_process || of_job.count() >= self.cfg.per_job {
            return Err(Error::SocketQuota);
        }
        let reserve = if owner.system {
            0
        } else {
            self.cfg.system_reserve
        };
        if used.count() + reserve >= self.socks.len() {
            return Err(Error::TooManySockets);
        }
        let i = self
            .socks
            .iter()
            .position(|s| !s.used)
            .ok_or(Error::TooManySockets)?;
        let s = &mut self.socks[i];
        s.used = true;
        s.owner = owner;
        Ok(UdpId {
            slot: i as u16,
            gen_: s.gen_,
        })
    }

    /// Frees the socket and what it has not read.
    pub fn close(&mut self, id: UdpId) -> Result<(), Error> {
        let s = self.sock(id)?;
        s.used = false;
        s.gen_ = s.gen_.wrapping_add(1);
        s.ip = IP_ANY;
        s.port = 0;
        s.peer = None;
        s.head = 0;
        s.len = 0;
        Ok(())
    }

    /// Binds to a local address (0.0.0.0, a loopback address or our own) and a port (0: a free one).
    pub fn bind(&mut self, id: UdpId, ip: Ipv4, port: u16) -> Result<(), Error> {
        if self.sock(id)?.port != 0 {
            return Err(Error::InvalidState);
        }
        if ip != IP_ANY && !self.is_local(ip) {
            return Err(Error::BadAddress);
        }
        let port = if port == 0 {
            self.ephemeral_port()?
        } else {
            // two sockets on one port are told apart by their addresses, so those must not overlap
            let clash = self.socks.iter().any(|o| {
                o.used && o.port == port && (o.ip == IP_ANY || ip == IP_ANY || o.ip == ip)
            });
            // the stack's own DHCP client has its port on every address
            if clash || port == dhcp::CLIENT_PORT {
                return Err(Error::AddrInUse);
            }
            port
        };
        let s = self.sock(id)?;
        s.ip = ip;
        s.port = port;
        Ok(())
    }

    fn ephemeral_port(&mut self) -> Result<u16, Error> {
        for _ in 0..64 {
            let span = u32::from(u16::MAX - EPHEMERAL_LO) + 1;
            let p = EPHEMERAL_LO + (self.rng.next_u32() % span) as u16;
            if !self.socks.iter().any(|s| s.used && s.port == p) {
                return Ok(p);
            }
        }
        Err(Error::AddrInUse)
    }

    /// Sets the peer: where datagrams go that name no destination, and the only one they are accepted
    /// from. It can be changed. Nothing is sent. What others than the new peer sent before is dropped,
    /// so that what is received from now on is from the peer.
    pub fn connect(&mut self, id: UdpId, peer: (Ipv4, u16)) -> Result<(), Error> {
        self.outgoing(id, Some(peer), 0)?;
        let s = self.sock(id)?;
        s.peer = Some(peer);
        s.keep_only(peer);
        Ok(())
    }

    /// Checks a datagram of `len` bytes to `to` (or the peer) and says which addresses it carries.
    /// Binds the socket to a random port if it is not bound yet.
    pub fn outgoing(
        &mut self,
        id: UdpId,
        to: Option<(Ipv4, u16)>,
        len: usize,
    ) -> Result<Outgoing, Error> {
        let s = self.sock(id)?;
        let (bound, port) = (s.ip, s.port);
        let dst = to.or(s.peer).ok_or(Error::NotConnected)?;
        if len > MAX_DATA {
            return Err(Error::TooLong);
        }
        if dst.1 == 0 || dst.0 == IP_ANY || dst.0 == IP_BROADCAST || ipv4::is_multicast(dst.0) {
            return Err(Error::BadAddress);
        }
        let local = self.is_local(dst.0);
        let src = if bound != IP_ANY {
            // a loopback address means nothing on the wire, and one that is gone is not ours to use
            if !self.is_local(bound) || (!local && bound[0] == 127) {
                return Err(Error::BadAddress);
            }
            bound
        } else if dst.0[0] == 127 {
            [127, 0, 0, 1]
        } else if self.local_ip == IP_ANY {
            return Err(Error::NotConfigured);
        } else {
            self.local_ip
        };
        let port = if port == 0 {
            let p = self.ephemeral_port()?;
            self.sock(id)?.port = p;
            p
        } else {
            port
        };
        Ok(Outgoing {
            src: (src, port),
            dst,
            local,
        })
    }

    /// Queues a datagram for the socket it is addressed to. False if there is none; a full queue is
    /// counted in [`Udp::dropped`].
    pub fn deliver(&mut self, src: (Ipv4, u16), dst: (Ipv4, u16), data: &[u8]) -> bool {
        let Some(s) = self.socks.iter_mut().find(|s| {
            s.used
                && s.port == dst.1
                && (s.ip == IP_ANY || s.ip == dst.0)
                && s.peer.is_none_or(|p| p == src)
        }) else {
            return false;
        };
        let Ok(len) = u16::try_from(data.len()) else {
            return false;
        };
        if s.queue.len() - s.len < RECORD + data.len() {
            self.dropped = self.dropped.wrapping_add(1);
            return true;
        }
        s.put(&src.0);
        s.put(&src.1.to_be_bytes());
        s.put(&len.to_be_bytes());
        s.put(data);
        true
    }

    /// Takes the oldest datagram off the queue (`WouldBlock`: there is none). A socket that is not
    /// bound cannot receive (`InvalidState`).
    pub fn recv(&mut self, id: UdpId, out: &mut [u8]) -> Result<Received, Error> {
        let (from, len) = self.next(id)?;
        let s = self.sock(id)?;
        s.take(&mut [], RECORD);
        let copied = len.min(out.len());
        s.take(&mut out[..copied], len);
        Ok(Received { copied, len, from })
    }

    /// The length of the datagram that [`Udp::recv`] would take, with the same errors: so much memory
    /// is needed for it, and none while there is no datagram.
    pub fn next_len(&mut self, id: UdpId) -> Result<usize, Error> {
        Ok(self.next(id)?.1)
    }

    fn next(&mut self, id: UdpId) -> Result<((Ipv4, u16), usize), Error> {
        let s = self.sock(id)?;
        if s.port == 0 {
            return Err(Error::InvalidState);
        }
        if s.len == 0 {
            return Err(Error::WouldBlock);
        }
        let mut h = [0u8; RECORD];
        s.take(&mut h, 0);
        Ok(record(h))
    }

    /// The IPv4 id of a datagram that leaves in fragments. It must differ from those of the last ones
    /// to the same address. It also has to say nothing to anybody else: with the id of the answers to
    /// pings, which anyone can ask for, somebody off the path could forge a fragment that fits. So
    /// these are counted by themselves, from a start for each address that only we can compute.
    pub(crate) fn part_id(&mut self, to: Ipv4) -> u16 {
        self.parts_sent = self.parts_sent.wrapping_add(1);
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&to);
        let b = rng::block(&self.id_key, 0, &nonce);
        u16::from_le_bytes([b[0], b[1]]).wrapping_add(self.parts_sent)
    }
}
