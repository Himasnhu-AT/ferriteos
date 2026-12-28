//! The interface: glues the parsers, the ARP cache, the DHCP client and the DNS resolver together.
//!
//! The caller owns the device and the clock. It passes each received frame to [`Stack::rx`] and
//! calls [`Stack::poll`] regularly (at least whenever [`Stack::next_deadline`] passes); both hand
//! frames to transmit to a callback. What happens to the interface, and echo replies, come back as
//! [`Event`]s from a bounded queue. The outcome of a ping is also kept for the request it belongs to
//! ([`Stack::take_ping`]), and that of a DNS query only there ([`Stack::take_dns`]): callers that
//! share the stack must use these.
//!
//! Policy, in one place:
//! - frames not addressed to our MAC or to broadcast are dropped; VLAN, IPv6 and 802.3 frames too;
//! - before a lease is bound only DHCP replies (UDP 67 -> 68) are accepted;
//! - after that IP packets must be for our address, the limited broadcast or the subnet broadcast;
//!   echo requests are answered only when sent to our own unicast address;
//! - TCP is accepted only after [`Stack::enable_tcp`], to our own unicast address and from a source
//!   that is neither ours, loopback nor the subnet broadcast; segments between local addresses
//!   (127/8 and our own) never leave the engine;
//! - UDP is accepted for DHCP (port 68 from 67), for the DNS queries in flight (each on its random
//!   source port, from the configured server) and, after [`Stack::enable_udp`], for UDP sockets (to our
//!   own unicast address, with the same sources refused as for TCP); everything else is counted and
//!   dropped, no ICMP error is generated. An answer to a DNS query that has ended is dropped too;
//! - fragments are put together only after [`Stack::enable_reassembly`], for UDP and TCP to our own
//!   address (see [`crate::reassembly`]). The DHCP client and the resolver never believe a datagram
//!   that came in fragments: answers to them are short, and a forged fragment is easier to slip in
//!   than a whole answer, whose port and transaction id must be guessed;
//! - names can be resolved only after [`Stack::seed_rng`]; DHCP works without it;
//! - a packet that cannot be sent because the next hop is not resolved is not queued: the ARP
//!   request goes out and the owner of the packet (ping, DNS, DHCP) sends again on its own timer;
//! - an immediate answer to a received packet (echo reply, RST, SYN-ACK) to an on-link sender we
//!   have no neighbour entry for goes to the hardware address the packet came from and creates no
//!   entry (unless the sender is pinned, which is resolved as usual), and so do the retransmissions
//!   of such a SYN-ACK; the gateway and the servers named by the lease are pinned in the ARP cache.
use crate::arp::{self, Cache, Due, Lookup};
use crate::dhcp::{self, Client, Dest, Lease};
use crate::dns::{self, Answer, Queries};
use crate::eth::{self, MAX_FRAME};
use crate::reassembly::{self, Reassembler};
use crate::rng::{self, ChaCha20Rng};
use crate::tcp::{self, Tcp};
use crate::udp_sock::{self, Udp, UdpId};
use crate::{
    Error, IP_ANY, IP_BROADCAST, Ipv4, MAC_BROADCAST, Mac, Owner, icmp, ipv4, tcp_wire, udp,
};

const ETH_IP: usize = eth::HEADER_LEN;
const IP_UDP: usize = ETH_IP + ipv4::HEADER_LEN;
const UDP_DATA: usize = IP_UDP + udp::HEADER_LEN;
pub const EVENT_QUEUE: usize = 8;
/// Finished echo requests whose outcome can wait for its owner at the same time.
pub const DONE_SLOTS: usize = 8;
const PING_ID: u16 = 0x4645;
const PING_DATA: usize = 32;
/// How long after DHCP gave up (no lease, no answer) discovery is tried again.
pub const DHCP_RETRY_MS: u64 = 30_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingOk {
    pub from: Ipv4,
    pub rtt_ms: u64,
    pub ttl: u8,
}

/// What happened to the interface, and echo replies. The queue is short, so what programs can have many
/// of at the same time is not in it: the outcome of a DNS query is only in [`Stack::take_dns`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// A lease was acquired or renewed and the interface is configured.
    Lease(Lease),
    /// The lease was refused (NAK) or ran out; the interface is unconfigured again.
    LeaseLost,
    /// DHCP gave up after its retries.
    DhcpFailed,
    /// Outcome of the echo request with this sequence number.
    Ping {
        seq: u16,
        result: Result<PingOk, Error>,
    },
}

/// Event counters. They are driven by remote traffic, so they wrap instead of overflowing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub rx_frames: u32,
    pub rx_dropped: u32,
    pub tx_frames: u32,
    pub events_dropped: u32,
}

/// A datagram that leaves in fragments, of which some have gone out ([`Stack::udp_start`]).
pub struct InParts {
    ip: ipv4::Header,
    mac: Mac,
    /// Bytes of the packet's payload, the UDP header among them, that have gone out.
    sent: usize,
}

/// What the owner of a request learns when asking for its outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completion<T> {
    /// The request is still running.
    Pending,
    /// The request finished; the outcome is handed out once.
    Done(T),
    /// There is no such request: it was cancelled, its outcome was already taken, or nobody claimed
    /// that until newer ones displaced it (an echo request) or for too long (a DNS query, see
    /// [`dns::UNCLAIMED_MS`]).
    Gone,
}

/// Outcomes waiting for their owners, oldest first. When full, the oldest is given up.
struct Done<K, T> {
    slots: [Option<(K, T)>; DONE_SLOTS],
}

impl<K: Copy + PartialEq, T: Copy> Done<K, T> {
    fn new() -> Self {
        Done {
            slots: [None; DONE_SLOTS],
        }
    }

    fn put(&mut self, key: K, value: T) {
        if let Some(free) = self.slots.iter_mut().find(|s| s.is_none()) {
            *free = Some((key, value));
            return;
        }
        self.slots.copy_within(1.., 0);
        self.slots[DONE_SLOTS - 1] = Some((key, value));
    }

    fn take(&mut self, key: K) -> Option<T> {
        let i = self
            .slots
            .iter()
            .position(|s| s.is_some_and(|(k, _)| k == key))?;
        let (_, value) = self.slots[i].take()?;
        // keep the rest in order, with the free slot at the end
        self.slots[i..].rotate_left(1);
        Some(value)
    }
}

struct Ping {
    dst: Ipv4,
    seq: u16,
    sent_at: Option<u64>,
    deadline: u64,
}

pub struct Stack {
    mac: Mac,
    ip: Ipv4,
    mask: Ipv4,
    gateway: Option<Ipv4>,
    dns: Option<Ipv4>,
    /// Asked instead of the server the lease names (address and port).
    dns_override: Option<(Ipv4, u16)>,
    arp: Cache,
    dhcp: Client,
    /// `None` until [`Stack::seed_rng`].
    queries: Option<Queries>,
    ping: Option<Ping>,
    ping_seq: u16,
    ping_done: Done<u16, Result<PingOk, Error>>,
    tcp: Option<Tcp>,
    udp: Option<Udp>,
    parts: Option<Reassembler>,
    ip_id: u16,
    buf: [u8; MAX_FRAME],
    events: [Option<Event>; EVENT_QUEUE],
    ev_head: usize,
    ev_len: usize,
    stats: Stats,
    last_drop: Option<Error>,
    dhcp_failed_reported: bool,
    /// When discovery is tried again, while the DHCP client is in `Failed`.
    dhcp_retry_at: Option<u64>,
    /// Where the last SYN-ACKs to on-link senders without a neighbour entry were sent, for their
    /// retransmissions. At most one half-open connection per socket, so this many are enough.
    syn_ack_hops: [Option<(Ipv4, Mac)>; tcp::MAX_SOCKETS],
    syn_ack_next: usize,
}

/// Whether a TCP segment is a SYN-ACK (the flags are in byte 13 of the header).
fn is_syn_ack(seg: &[u8]) -> bool {
    seg.get(13)
        .is_some_and(|f| f & (tcp_wire::SYN | tcp_wire::ACK) == tcp_wire::SYN | tcp_wire::ACK)
}

impl Stack {
    /// `seed` feeds IP ids and, until [`Stack::seed_rng`], DHCP transaction ids (not a secret).
    pub fn new(mac: Mac, seed: u32) -> Self {
        Stack {
            mac,
            ip: IP_ANY,
            mask: IP_ANY,
            gateway: None,
            dns: None,
            dns_override: None,
            arp: Cache::new(),
            dhcp: Client::new(mac, seed ^ 0x9e37_79b9),
            queries: None,
            ping: None,
            ping_seq: 0,
            ping_done: Done::new(),
            tcp: None,
            udp: None,
            parts: None,
            ip_id: seed as u16,
            buf: [0; MAX_FRAME],
            events: [None; EVENT_QUEUE],
            ev_head: 0,
            ev_len: 0,
            stats: Stats::default(),
            last_drop: None,
            dhcp_failed_reported: false,
            dhcp_retry_at: None,
            syn_ack_hops: [None; tcp::MAX_SOCKETS],
            syn_ack_next: 0,
        }
    }

    /// Installs randomness from a real entropy source. It keys the DNS transaction ids and source
    /// ports (until then [`Stack::resolve`] fails with `NoEntropy`) and, through an independent
    /// draw, reseeds the DHCP transaction ids. A seed that fails [`rng::seed_looks_random`] is
    /// refused with `NoEntropy`.
    pub fn seed_rng(&mut self, seed: [u8; 32]) -> Result<(), Error> {
        if !rng::seed_looks_random(&seed) {
            return Err(Error::NoEntropy);
        }
        let mut master = ChaCha20Rng::from_seed(seed);
        self.queries = Some(Queries::new(&mut master));
        self.dhcp.reseed(master.next_u32());
        Ok(())
    }

    pub fn mac(&self) -> Mac {
        self.mac
    }
    /// Our address, or 0.0.0.0 while unconfigured.
    pub fn ip(&self) -> Ipv4 {
        self.ip
    }
    pub fn mask(&self) -> Ipv4 {
        self.mask
    }
    pub fn gateway(&self) -> Option<Ipv4> {
        self.gateway
    }
    pub fn dns_server(&self) -> Option<Ipv4> {
        self.dns
    }
    pub fn configured(&self) -> bool {
        self.ip != IP_ANY
    }
    pub fn dhcp_state(&self) -> dhcp::State {
        self.dhcp.state()
    }
    pub fn dhcp_lease(&self) -> Option<&Lease> {
        self.dhcp.lease()
    }
    pub fn stats(&self) -> Stats {
        self.stats
    }
    /// Reason the most recent dropped frame was dropped.
    pub fn last_drop(&self) -> Option<Error> {
        self.last_drop
    }
    pub fn arp_entries(&self) -> usize {
        self.arp.len()
    }

    /// Oldest unread event.
    pub fn take_event(&mut self) -> Option<Event> {
        if self.ev_len == 0 {
            return None;
        }
        let e = self.events[self.ev_head].take();
        self.ev_head = (self.ev_head + 1) % EVENT_QUEUE;
        self.ev_len -= 1;
        e
    }

    fn push_event(&mut self, e: Event) {
        if let Event::Ping { seq, result } = e {
            self.ping_done.put(seq, result);
        }
        if self.ev_len == EVENT_QUEUE {
            // the consumer is not reading: keep the newest, count the loss
            self.ev_head = (self.ev_head + 1) % EVENT_QUEUE;
            self.ev_len -= 1;
            self.stats.events_dropped = self.stats.events_dropped.wrapping_add(1);
        }
        self.events[(self.ev_head + self.ev_len) % EVENT_QUEUE] = Some(e);
        self.ev_len += 1;
    }

    /// Earliest time at which [`Stack::poll`] has work, for sleeping.
    pub fn next_deadline(&self) -> Option<u64> {
        [
            self.dhcp.next_deadline(),
            self.dhcp_retry_at,
            self.queries.as_ref().and_then(Queries::deadline),
            self.ping.as_ref().map(|p| p.deadline),
            self.tcp.as_ref().and_then(Tcp::next_deadline),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn on_link(&self, a: Ipv4) -> bool {
        (0..4).all(|i| a[i] & self.mask[i] == self.ip[i] & self.mask[i])
    }

    fn subnet_broadcast(&self) -> Ipv4 {
        let mut b = [0; 4];
        for (i, v) in b.iter_mut().enumerate() {
            *v = self.ip[i] | !self.mask[i];
        }
        b
    }

    /// Hardware address for a packet to `dst`: broadcast, or the next hop through the ARP cache.
    fn route(&mut self, now: u64, dst: Ipv4) -> Result<Mac, Error> {
        if dst == IP_BROADCAST {
            return Ok(MAC_BROADCAST);
        }
        if !self.configured() {
            return Err(Error::NotConfigured);
        }
        let hop = if self.on_link(dst) {
            dst
        } else {
            self.gateway.ok_or(Error::NoRoute)?
        };
        match self.arp.lookup(hop, now)? {
            Lookup::Hit(m) => Ok(m),
            Lookup::Pending => Err(Error::NeedArp),
            Lookup::Failed => Err(Error::ArpFailed),
        }
    }

    /// Hardware address for an immediate answer to a packet that came from `dst` via `from`. An
    /// on-link sender we have no entry for is answered at `from`, without starting a lookup: its
    /// address may be made up, and every lookup takes a slot of the small neighbour cache.
    fn route_reply(&mut self, now: u64, dst: Ipv4, from: Mac) -> Result<Mac, Error> {
        if self.configured() && self.on_link(dst) && !self.arp.is_pinned(dst) && from[0] & 1 == 0 {
            return Ok(self.arp.peek(dst, now).unwrap_or(from));
        }
        self.route(now, dst)
    }

    /// Remembers where a SYN-ACK to `dst` went, if that was decided without a neighbour entry.
    fn note_syn_ack(&mut self, now: u64, dst: Ipv4, mac: Mac) {
        if !self.on_link(dst) || self.arp.is_pinned(dst) || self.arp.peek(dst, now).is_some() {
            return;
        }
        let i = match self
            .syn_ack_hops
            .iter()
            .position(|h| h.is_some_and(|(ip, _)| ip == dst))
        {
            Some(i) => i,
            None => {
                let i = self.syn_ack_next;
                self.syn_ack_next = (i + 1) % self.syn_ack_hops.len();
                i
            }
        };
        self.syn_ack_hops[i] = Some((dst, mac));
    }

    /// Hardware address for a retransmitted SYN-ACK to a sender that was answered without a
    /// neighbour entry. Resolving it instead would let spoofed SYNs fill the cache after all.
    fn syn_ack_hop(&self, now: u64, dst: Ipv4) -> Option<Mac> {
        if !self.configured()
            || !self.on_link(dst)
            || self.arp.is_pinned(dst)
            || self.arp.peek(dst, now).is_some()
        {
            return None;
        }
        self.syn_ack_hops
            .iter()
            .flatten()
            .find(|(ip, _)| *ip == dst)
            .map(|(_, mac)| *mac)
    }

    /// Writes the IPv4 and Ethernet headers around a payload already placed at `IP_UDP..`.
    fn finish_ip(
        &mut self,
        src: Ipv4,
        dst: Ipv4,
        dst_mac: Mac,
        proto: u8,
        payload_len: usize,
    ) -> Result<usize, Error> {
        self.ip_id = self.ip_id.wrapping_add(1);
        let h = ipv4::Header {
            src,
            dst,
            proto,
            ttl: ipv4::DEFAULT_TTL,
            id: self.ip_id,
        };
        ipv4::emit(&mut self.buf[ETH_IP..], &h, payload_len)?;
        eth::emit(
            &mut self.buf,
            &eth::Header {
                dst: dst_mac,
                src: self.mac,
                ethertype: eth::ETHERTYPE_IPV4,
            },
        )?;
        Ok(ETH_IP + ipv4::HEADER_LEN + payload_len)
    }

    fn transmit(&mut self, n: usize, tx: &mut dyn FnMut(&[u8])) {
        tx(&self.buf[..n]);
        self.stats.tx_frames = self.stats.tx_frames.wrapping_add(1);
    }

    fn send_arp(&mut self, p: &arp::Packet, dst_mac: Mac, tx: &mut dyn FnMut(&[u8])) {
        let hdr = eth::Header {
            dst: dst_mac,
            src: self.mac,
            ethertype: eth::ETHERTYPE_ARP,
        };
        // both writes fit: the buffer is a full frame
        if eth::emit(&mut self.buf, &hdr).is_ok()
            && let Ok(n) = arp::emit(&mut self.buf[ETH_IP..], p)
        {
            self.transmit(ETH_IP + n, tx);
        }
    }

    /// Sends a UDP datagram whose payload is already at `UDP_DATA..UDP_DATA + len`.
    fn send_udp_in_place(
        &mut self,
        src: Ipv4,
        dst: Ipv4,
        dst_mac: Mac,
        ports: (u16, u16),
        len: usize,
        tx: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Error> {
        let seg_len = udp::HEADER_LEN + len;
        udp::finish(
            &mut self.buf[IP_UDP..IP_UDP + seg_len],
            src,
            dst,
            &udp::Header {
                src_port: ports.0,
                dst_port: ports.1,
            },
        )?;
        let n = self.finish_ip(src, dst, dst_mac, ipv4::PROTO_UDP, seg_len)?;
        self.transmit(n, tx);
        Ok(())
    }

    // ---- receive ----

    /// Processes one received Ethernet frame. Dropped frames are counted and the reason kept in
    /// [`Stack::last_drop`]; nothing a peer sends can make this panic or allocate.
    pub fn rx(&mut self, now: u64, frame: &[u8], tx: &mut dyn FnMut(&[u8])) {
        self.stats.rx_frames = self.stats.rx_frames.wrapping_add(1);
        if let Err(e) = self.rx_inner(now, frame, tx) {
            self.stats.rx_dropped = self.stats.rx_dropped.wrapping_add(1);
            self.last_drop = Some(e);
        }
    }

    fn rx_inner(&mut self, now: u64, frame: &[u8], tx: &mut dyn FnMut(&[u8])) -> Result<(), Error> {
        let (h, payload) = eth::parse(frame)?;
        if h.dst != self.mac && h.dst != MAC_BROADCAST {
            return Err(Error::NotForUs);
        }
        match h.ethertype {
            eth::ETHERTYPE_ARP => self.rx_arp(now, &h, payload, tx),
            eth::ETHERTYPE_IPV4 => self.rx_ip(now, h.src, payload, tx),
            _ => Err(Error::Unsupported),
        }
    }

    fn rx_arp(
        &mut self,
        now: u64,
        h: &eth::Header,
        payload: &[u8],
        tx: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Error> {
        let p = arp::parse(payload)?;
        if p.sha != h.src {
            return Err(Error::BadAddress); // ARP sender differs from the Ethernet source
        }
        let to_us = self.configured() && p.tpa == self.ip;
        let known_sender = p.spa != IP_ANY;
        match p.op {
            arp::OP_REQUEST => {
                if known_sender {
                    self.arp.learn_request(p.spa, p.sha, now, to_us);
                }
                if to_us {
                    let reply = arp::Packet {
                        op: arp::OP_REPLY,
                        sha: self.mac,
                        spa: self.ip,
                        tha: p.sha,
                        tpa: p.spa,
                    };
                    self.send_arp(&reply, p.sha, tx);
                }
            }
            _ => {
                // a reply is only believed when it is addressed to us and we are, or were, asking
                if known_sender && to_us && p.tha == self.mac {
                    self.arp.learn(p.spa, p.sha, now, false);
                }
            }
        }
        Ok(())
    }

    fn rx_ip(
        &mut self,
        now: u64,
        from: Mac,
        payload: &[u8],
        tx: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Error> {
        let (ih, part, body) = ipv4::parse_part(payload)?;
        if !part.is_whole() {
            return self.rx_part(now, from, &ih, part, body, tx);
        }
        if self.configured() {
            if ih.dst != self.ip && ih.dst != IP_BROADCAST && ih.dst != self.subnet_broadcast() {
                return Err(Error::NotForUs);
            }
        } else if ih.proto != ipv4::PROTO_UDP {
            return Err(Error::NotForUs); // unconfigured: DHCP replies only
        }
        match ih.proto {
            ipv4::PROTO_ICMP => self.rx_icmp(now, from, &ih, body, tx),
            ipv4::PROTO_UDP => self.rx_udp(now, &ih, body, true),
            ipv4::PROTO_TCP => self.rx_tcp(now, from, &ih, body, tx),
            _ => Err(Error::Unsupported),
        }
    }

    fn rx_part(
        &mut self,
        now: u64,
        from: Mac,
        ih: &ipv4::Header,
        part: ipv4::Part,
        body: &[u8],
        tx: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Error> {
        if !matches!(ih.proto, ipv4::PROTO_UDP | ipv4::PROTO_TCP) {
            return Err(Error::Fragmented);
        }
        let mut parts = self.parts.take().ok_or(Error::Fragmented)?;
        let r = self.check_for_sockets(ih).and_then(|()| {
            match parts.add(now, ih, part, body)? {
                None => Ok(()), // some are missing yet
                Some(whole) if ih.proto == ipv4::PROTO_UDP => self.rx_udp(now, ih, whole, false),
                Some(whole) => self.rx_tcp(now, from, ih, whole, tx),
            }
        });
        self.parts = Some(parts);
        r
    }

    /// What sockets accept from the wire: only packets to our own unicast address, never from an
    /// address that is ours or belongs to the loopback network or this subnet's broadcast (spoofed or
    /// martian sources).
    fn check_for_sockets(&self, ih: &ipv4::Header) -> Result<(), Error> {
        if !self.configured() || ih.dst != self.ip {
            return Err(Error::NotForUs);
        }
        if ih.src == self.ip || ih.src[0] == 127 || ih.src == self.subnet_broadcast() {
            return Err(Error::BadAddress);
        }
        Ok(())
    }

    fn rx_tcp(
        &mut self,
        now: u64,
        from: Mac,
        ih: &ipv4::Header,
        body: &[u8],
        tx: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Error> {
        if self.tcp.is_none() {
            return Err(Error::Unsupported);
        }
        self.check_for_sockets(ih)?;
        let mut tcp = self.tcp.take();
        let r = match tcp.as_mut() {
            Some(t) => t.rx_segment(now, ih.src, ih.dst, body, &mut |s, d, seg| {
                let mac = if d == ih.src {
                    let mac = self.route_reply(now, d, from)?;
                    if is_syn_ack(seg) {
                        self.note_syn_ack(now, d, mac);
                    }
                    mac
                } else {
                    self.route(now, d)?
                };
                self.tcp_egress(mac, s, d, seg, tx)
            }),
            None => Ok(()),
        };
        self.tcp = tcp;
        r
    }

    /// Sends a TCP segment produced by the engine: next hop through the ARP cache (an unresolved
    /// hop is reported so the engine retries), IP and Ethernet headers around it.
    fn tcp_egress(
        &mut self,
        mac: Mac,
        src: Ipv4,
        dst: Ipv4,
        seg: &[u8],
        tx: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Error> {
        let dst_buf = self
            .buf
            .get_mut(IP_UDP..IP_UDP + seg.len())
            .ok_or(Error::NoSpace)?;
        dst_buf.copy_from_slice(seg);
        let n = self.finish_ip(src, dst, mac, ipv4::PROTO_TCP, seg.len())?;
        self.transmit(n, tx);
        Ok(())
    }

    fn rx_icmp(
        &mut self,
        now: u64,
        from: Mac,
        ih: &ipv4::Header,
        body: &[u8],
        tx: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Error> {
        let echo = icmp::parse(body)?;
        if !echo.reply {
            if ih.dst != self.ip {
                return Err(Error::NotForUs); // never answer broadcast pings
            }
            let mac = self.route_reply(now, ih.src, from)?;
            let n = icmp::emit(
                &mut self.buf[IP_UDP..],
                &icmp::Echo {
                    reply: true,
                    ..echo
                },
            )?;
            let total = self.finish_ip(self.ip, ih.src, mac, ipv4::PROTO_ICMP, n)?;
            self.transmit(total, tx);
            return Ok(());
        }
        let done = match &self.ping {
            Some(p)
                if echo.id == PING_ID
                    && echo.seq == p.seq
                    && ih.src == p.dst
                    && ih.dst == self.ip
                    && p.sent_at.is_some() =>
            {
                Some((p.seq, p.sent_at.unwrap_or(now)))
            }
            _ => None,
        };
        let Some((seq, sent)) = done else {
            return Err(Error::Unsupported); // an echo reply nobody asked for
        };
        self.ping = None;
        self.push_event(Event::Ping {
            seq,
            result: Ok(PingOk {
                from: ih.src,
                rtt_ms: now.saturating_sub(sent),
                ttl: ih.ttl,
            }),
        });
        Ok(())
    }

    /// `whole`: the datagram did not come in fragments.
    fn rx_udp(
        &mut self,
        now: u64,
        ih: &ipv4::Header,
        body: &[u8],
        whole: bool,
    ) -> Result<(), Error> {
        let (uh, data) = udp::parse(body, ih.src, ih.dst)?;
        // without a checksum nothing says that the parts belong together
        if !whole && body[6..8] == [0, 0] {
            return Err(Error::BadChecksum);
        }
        if whole && uh.dst_port == dhcp::CLIENT_PORT && uh.src_port == dhcp::SERVER_PORT {
            let before = self.dhcp.state();
            let ev = self.dhcp.handle(now, data)?;
            match ev {
                dhcp::Event::Bound(l) => {
                    if self.ip != l.ip {
                        self.arp.clear();
                    }
                    self.ip = l.ip;
                    self.mask = l.mask;
                    self.gateway = l.router;
                    self.dns = l.dns;
                    self.arp.pin([l.router, l.dns, Some(l.server)]);
                    self.tell_sockets(l.ip);
                    self.dhcp_failed_reported = false;
                    self.push_event(Event::Lease(l));
                }
                dhcp::Event::Nak => self.unconfigure(before),
                dhcp::Event::Offered | dhcp::Event::Ignored => {}
            }
            return Ok(());
        }
        let (ours, from) = (self.ip, Some((ih.src, uh.src_port)));
        if whole
            && from == self.dns_target()
            && let Some(q) = self.queries.as_mut()
            && let Some(i) = q.on_port(uh.dst_port)
            && q.handle(i, now, data, ours)
        {
            return Ok(());
        }
        // An answer that comes twice, late or from a server that is not in use any more is for nobody. A
        // program's socket may have the same port by now, and may ask the same server: it gets the rest.
        if self
            .queries
            .as_ref()
            .is_some_and(|q| q.asked(now, uh.dst_port, data))
        {
            return Err(Error::Unsupported);
        }
        if self.udp.is_none() {
            return Err(Error::Unsupported);
        }
        self.check_for_sockets(ih)?;
        if self
            .udp()?
            .deliver((ih.src, uh.src_port), (ih.dst, uh.dst_port), data)
        {
            Ok(())
        } else {
            Err(Error::Unsupported) // nobody has this port
        }
    }

    fn unconfigure(&mut self, _was: dhcp::State) {
        if self.configured() {
            self.push_event(Event::LeaseLost);
        }
        self.ip = IP_ANY;
        self.mask = IP_ANY;
        self.gateway = None;
        self.dns = None;
        self.tell_sockets(IP_ANY);
        if let Some(p) = self.parts.as_mut() {
            p.clear();
        }
        self.arp.clear();
        self.syn_ack_hops = [None; tcp::MAX_SOCKETS];
    }

    fn tell_sockets(&mut self, ip: Ipv4) {
        if let Some(t) = self.tcp.as_mut() {
            t.set_local_ip(ip);
        }
        if let Some(u) = self.udp.as_mut() {
            u.set_local_ip(ip);
        }
    }

    // ---- requests ----

    /// Starts one echo request to `dst`; returns its sequence number. The outcome arrives as
    /// [`Event::Ping`] and through [`Stack::take_ping`] (reply, `Timeout`, or `ArpFailed`). One
    /// request at a time.
    pub fn ping(&mut self, now: u64, dst: Ipv4, timeout_ms: u64) -> Result<u16, Error> {
        if self.ping.is_some() {
            return Err(Error::Busy);
        }
        if !self.configured() {
            return Err(Error::NotConfigured);
        }
        if dst == IP_ANY || dst == IP_BROADCAST || ipv4::is_multicast(dst) {
            return Err(Error::BadAddress);
        }
        if !self.on_link(dst) && self.gateway.is_none() {
            return Err(Error::NoRoute);
        }
        self.ping_seq = self.ping_seq.wrapping_add(1);
        // after a wrap, an unclaimed outcome of the old request with this number must not be ours
        while self.ping_done.take(self.ping_seq).is_some() {}
        self.ping = Some(Ping {
            dst,
            seq: self.ping_seq,
            sent_at: None,
            deadline: now.saturating_add(timeout_ms),
        });
        Ok(self.ping_seq)
    }

    /// The outcome of the echo request [`Stack::ping`] numbered `seq`.
    pub fn take_ping(&mut self, seq: u16) -> Completion<Result<PingOk, Error>> {
        if let Some(r) = self.ping_done.take(seq) {
            return Completion::Done(r);
        }
        match &self.ping {
            Some(p) if p.seq == seq => Completion::Pending,
            _ => Completion::Gone,
        }
    }

    /// Abandons the echo request `seq`, whether it is still running or has an unclaimed outcome.
    /// Other requests are not affected.
    pub fn cancel_ping(&mut self, seq: u16) {
        if self.ping.as_ref().is_some_and(|p| p.seq == seq) {
            self.ping = None;
        }
        self.ping_done.take(seq);
    }

    /// The DNS server in use: address and port.
    fn dns_target(&self) -> Option<(Ipv4, u16)> {
        self.dns_override
            .or_else(|| self.dns.map(|ip| (ip, dns::PORT)))
    }

    /// Asks this server, at this port, instead of the one the lease names (`None`: the lease's again).
    pub fn set_dns_server(&mut self, server: Option<(Ipv4, u16)>) {
        self.dns_override = server;
    }

    /// [`Stack::resolve_for`] for the caller of the stack itself (the default [`Owner`]).
    pub fn resolve(&mut self, now: u64, name: &str) -> Result<u64, Error> {
        self.resolve_for(now, name, Owner::default())
    }

    /// Starts a DNS A query for `name`; returns the ticket that identifies it to
    /// [`Stack::take_dns`] and [`Stack::cancel_resolve`]. Many can run at the same time; `Busy`
    /// means that `owner` has to wait for one to end (see [`Queries::start`]).
    pub fn resolve_for(&mut self, now: u64, name: &str, owner: Owner) -> Result<u64, Error> {
        if !self.configured() || self.dns_target().is_none() {
            return Err(Error::NotConfigured);
        }
        let q = self.queries.as_mut().ok_or(Error::NoEntropy)?;
        q.start(now, name.as_bytes(), owner)
    }

    /// The outcome of the DNS query `ticket`.
    pub fn take_dns(&mut self, ticket: u64) -> Completion<Result<Answer, Error>> {
        self.queries
            .as_mut()
            .map_or(Completion::Gone, |q| q.take(ticket))
    }

    /// Abandons the DNS query `ticket`, whether it is still running or has an unclaimed outcome.
    /// A query with another ticket is not affected.
    pub fn cancel_resolve(&mut self, now: u64, ticket: u64) {
        if let Some(q) = self.queries.as_mut() {
            q.cancel(now, ticket);
        }
    }

    // ---- timers ----

    /// Runs everything that is due: DHCP messages, ARP requests, the ping and the DNS queries.
    pub fn poll(&mut self, now: u64, tx: &mut dyn FnMut(&[u8])) {
        self.poll_dhcp(now, tx);
        self.poll_ping(now, tx);
        self.poll_dns(now, tx);
        self.poll_tcp(now, tx);
        while let Some(d) = self.arp.poll(now) {
            if let Due::Request(ip) = d {
                let req = arp::Packet {
                    op: arp::OP_REQUEST,
                    sha: self.mac,
                    spa: self.ip,
                    tha: [0; 6],
                    tpa: ip,
                };
                self.send_arp(&req, MAC_BROADCAST, tx);
            }
            // GaveUp: the entry is now Failed; the ping or query that needed it sees ArpFailed
        }
    }

    fn poll_tcp(&mut self, now: u64, tx: &mut dyn FnMut(&[u8])) {
        let mut tcp = self.tcp.take();
        if let Some(t) = tcp.as_mut() {
            t.poll(now, &mut |s, d, seg| {
                let hop = is_syn_ack(seg).then(|| self.syn_ack_hop(now, d)).flatten();
                let mac = match hop {
                    Some(mac) => mac,
                    None => self.route(now, d)?,
                };
                self.tcp_egress(mac, s, d, seg, tx)
            });
        }
        self.tcp = tcp;
    }

    // ---- TCP sockets ----

    /// Turns TCP on. `seed` must come from a real entropy source (see [`Tcp::new`]); without this
    /// call every TCP segment is refused and every socket call fails with `NoEntropy`.
    pub fn enable_tcp(
        &mut self,
        cfg: tcp::Config,
        storage: tcp::Storage,
        seed: [u8; 32],
    ) -> Result<(), Error> {
        let mut t = Tcp::new(cfg, storage, seed)?;
        t.set_local_ip(self.ip);
        self.tcp = Some(t);
        Ok(())
    }

    /// The TCP engine, or `NoEntropy` while TCP is not enabled.
    pub fn tcp(&mut self) -> Result<&mut Tcp, Error> {
        self.tcp.as_mut().ok_or(Error::NoEntropy)
    }

    /// TCP sockets currently allocated, including closing connections (0 when TCP is off).
    pub fn tcp_in_use(&self) -> usize {
        self.tcp.as_ref().map_or(0, Tcp::in_use)
    }

    pub fn tcp_enabled(&self) -> bool {
        self.tcp.is_some()
    }

    /// Starts a connection to `remote`. Local destinations (127/8, our own address) work without a
    /// lease; anything else needs one and a route. The next hop's hardware address is looked up
    /// right away so the SYN is not delayed by a retransmission timer.
    pub fn tcp_connect(
        &mut self,
        id: tcp::SockId,
        now: u64,
        remote: (Ipv4, u16),
    ) -> Result<(), Error> {
        if self.tcp.is_none() {
            return Err(Error::NoEntropy);
        }
        let loopback = remote.0[0] == 127;
        let local = if loopback {
            [127, 0, 0, 1]
        } else if !self.configured() {
            return Err(Error::NotConfigured);
        } else if remote.0 == self.ip {
            self.ip
        } else {
            if !self.on_link(remote.0) && self.gateway.is_none() {
                return Err(Error::NoRoute);
            }
            match self.route(now, remote.0) {
                Ok(_) | Err(Error::NeedArp) => {}
                Err(e) => return Err(e),
            }
            self.ip
        };
        self.tcp()?.connect(id, now, local, remote)
    }

    // ---- UDP sockets ----

    /// Turns UDP sockets on. `seed` must come from a real entropy source (see [`Udp::new`]).
    pub fn enable_udp(
        &mut self,
        cfg: udp_sock::Config,
        socks: &'static mut [udp_sock::Sock],
        seed: [u8; 32],
    ) -> Result<(), Error> {
        let mut u = Udp::new(cfg, socks, seed)?;
        u.set_local_ip(self.ip);
        self.udp = Some(u);
        Ok(())
    }

    /// Accepts UDP and TCP packets that arrive in fragments, as many at a time as there are `slots`.
    pub fn enable_reassembly(
        &mut self,
        slots: &'static mut [reassembly::Slot],
    ) -> Result<(), Error> {
        self.parts = Some(Reassembler::new(slots)?);
        Ok(())
    }

    /// The UDP sockets, or `NoEntropy` while they are not enabled.
    pub fn udp(&mut self) -> Result<&mut Udp, Error> {
        self.udp.as_mut().ok_or(Error::NoEntropy)
    }

    /// Where a datagram of `len` bytes goes, and the hardware address of the next hop if it leaves
    /// this host.
    fn udp_route(
        &mut self,
        id: UdpId,
        now: u64,
        to: Option<(Ipv4, u16)>,
        len: usize,
    ) -> Result<(udp_sock::Outgoing, Option<Mac>), Error> {
        let o = self.udp()?.outgoing(id, to, len)?;
        if o.local {
            return Ok((o, None));
        }
        if o.dst.0 == self.subnet_broadcast() {
            return Err(Error::BadAddress);
        }
        let mac = self.route(now, o.dst.0)?;
        Ok((o, Some(mac)))
    }

    /// Whether [`Stack::udp_start`] would send a datagram of `len` bytes now. The errors are the same.
    pub fn udp_ready(
        &mut self,
        id: UdpId,
        now: u64,
        to: Option<(Ipv4, u16)>,
        len: usize,
    ) -> Result<(), Error> {
        self.udp_route(id, now, to, len).map(|_| ())
    }

    /// Sends one datagram to `to`, or to the socket's peer. One to this host goes straight into the
    /// queue of the socket it is for. `NeedArp` and `CacheFull`: nothing was sent because the hardware
    /// address of the next hop is still being looked up; try again after a [`Stack::poll`].
    pub fn udp_send(
        &mut self,
        id: UdpId,
        now: u64,
        to: Option<(Ipv4, u16)>,
        data: &[u8],
        tx: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Error> {
        if let Some(mut rest) = self.udp_start(id, now, to, data, tx)? {
            while !self.udp_go_on(&mut rest, data, usize::MAX, tx)? {}
        }
        Ok(())
    }

    /// Like [`Stack::udp_send`], but of a datagram that leaves in fragments only the first one is sent.
    /// The caller has to send the rest with [`Stack::udp_go_on`], and can do other things in between.
    pub fn udp_start(
        &mut self,
        id: UdpId,
        now: u64,
        to: Option<(Ipv4, u16)>,
        data: &[u8],
        tx: &mut dyn FnMut(&[u8]),
    ) -> Result<Option<InParts>, Error> {
        let (o, mac) = self.udp_route(id, now, to, data.len())?;
        let Some(mac) = mac else {
            self.udp()?.deliver(o.src, o.dst, data);
            return Ok(None);
        };
        if data.len() <= udp_sock::MAX_UNFRAGMENTED {
            self.buf[UDP_DATA..UDP_DATA + data.len()].copy_from_slice(data);
            let ports = (o.src.1, o.dst.1);
            self.send_udp_in_place(o.src.0, o.dst.0, mac, ports, data.len(), tx)?;
            return Ok(None);
        }
        let uh = udp::Header {
            src_port: o.src.1,
            dst_port: o.dst.1,
        };
        let head = udp::header(o.src.0, o.dst.0, &uh, data)?;
        let mut parts = InParts {
            ip: ipv4::Header {
                src: o.src.0,
                dst: o.dst.0,
                proto: ipv4::PROTO_UDP,
                ttl: ipv4::DEFAULT_TTL,
                id: self.udp()?.part_id(o.dst.0),
            },
            mac,
            sent: 0,
        };
        // the first part has the UDP header; what fits after an IP header is a multiple of 8
        let first = &data[..udp_sock::MAX_UNFRAGMENTED];
        self.buf[IP_UDP..UDP_DATA].copy_from_slice(&head);
        self.buf[UDP_DATA..UDP_DATA + first.len()].copy_from_slice(first);
        self.send_part(&mut parts, udp::HEADER_LEN + first.len(), true, tx)?;
        Ok(Some(parts))
    }

    /// Sends up to `count` more parts of a datagram, whose data must be what [`Stack::udp_start`] was
    /// given. True when it is complete. An error if the address it comes from is not ours any more.
    pub fn udp_go_on(
        &mut self,
        parts: &mut InParts,
        data: &[u8],
        count: usize,
        tx: &mut dyn FnMut(&[u8]),
    ) -> Result<bool, Error> {
        if self.ip != parts.ip.src {
            return Err(Error::NotConfigured);
        }
        let rest = data.get(parts.sent - udp::HEADER_LEN..).unwrap_or(&[]);
        let mut left = rest.len();
        for c in rest.chunks(ipv4::MTU - ipv4::HEADER_LEN).take(count) {
            left -= c.len();
            self.buf[IP_UDP..IP_UDP + c.len()].copy_from_slice(c);
            self.send_part(parts, c.len(), left > 0, tx)?;
        }
        Ok(left == 0)
    }

    /// Sends the `len` bytes that are in their place in the buffer as the next part.
    fn send_part(
        &mut self,
        parts: &mut InParts,
        len: usize,
        more: bool,
        tx: &mut dyn FnMut(&[u8]),
    ) -> Result<(), Error> {
        eth::emit(
            &mut self.buf,
            &eth::Header {
                dst: parts.mac,
                src: self.mac,
                ethertype: eth::ETHERTYPE_IPV4,
            },
        )?;
        let part = ipv4::Part {
            offset: parts.sent,
            more,
        };
        ipv4::emit_part(&mut self.buf[ETH_IP..], &parts.ip, part, len)?;
        self.transmit(IP_UDP + len, tx);
        parts.sent += len;
        Ok(())
    }

    fn poll_dhcp(&mut self, now: u64, tx: &mut dyn FnMut(&[u8])) {
        // giving up is not for ever: a server may come up later
        if self.dhcp.state() == dhcp::State::Failed {
            match self.dhcp_retry_at {
                None => self.dhcp_retry_at = Some(now + DHCP_RETRY_MS),
                Some(at) if now >= at => {
                    self.dhcp_retry_at = None;
                    self.dhcp.restart();
                }
                Some(_) => {}
            }
        }
        let before = self.dhcp.state();
        self.dhcp.tick(now);
        // the lease ran out in this tick (the client is back in Init)
        if matches!(
            before,
            dhcp::State::Bound | dhcp::State::Renewing | dhcp::State::Rebinding
        ) && self.dhcp.lease().is_none()
        {
            self.unconfigure(before);
        }
        // a unicast renewal needs the server's hardware address first: ask, and hold the message
        // back (without using up one of its retries) until it is known
        let mut server_mac = None;
        if self.dhcp.state() == dhcp::State::Renewing
            && let Some(l) = self.dhcp.lease().copied()
        {
            match self.route(now, l.server) {
                Ok(m) => server_mac = Some(m),
                Err(_) => return,
            }
        }
        let out = match self.dhcp.poll(now, &mut self.buf[UDP_DATA..]) {
            Ok(o) => o,
            Err(_) => return, // only NoSpace/BadLease from an impossible state; nothing to send
        };
        let after = self.dhcp.state();
        if after == dhcp::State::Failed && !self.dhcp_failed_reported {
            self.dhcp_failed_reported = true;
            self.push_event(Event::DhcpFailed);
        }
        let Some((n, dest)) = out else { return };
        let (dst, mac) = match dest {
            Dest::Broadcast => (IP_BROADCAST, MAC_BROADCAST),
            Dest::Server(s) => match server_mac {
                Some(m) => (s, m),
                None => return, // ARP request goes out; the client retransmits
            },
        };
        let _ = self.send_udp_in_place(
            self.ip,
            dst,
            mac,
            (dhcp::CLIENT_PORT, dhcp::SERVER_PORT),
            n,
            tx,
        );
    }

    fn poll_ping(&mut self, now: u64, tx: &mut dyn FnMut(&[u8])) {
        let Some(p) = &self.ping else { return };
        let (dst, seq, sent, deadline) = (p.dst, p.seq, p.sent_at, p.deadline);
        if now >= deadline {
            self.ping = None;
            self.push_event(Event::Ping {
                seq,
                result: Err(Error::Timeout),
            });
            return;
        }
        if sent.is_some() {
            return;
        }
        match self.route(now, dst) {
            Ok(mac) => {
                let mut data = [0u8; PING_DATA];
                for (i, b) in data.iter_mut().enumerate() {
                    *b = 0x61 + (i % 26) as u8;
                }
                let sent_ok = icmp::emit(
                    &mut self.buf[IP_UDP..],
                    &icmp::Echo {
                        reply: false,
                        id: PING_ID,
                        seq,
                        data: &data,
                    },
                )
                .and_then(|n| self.finish_ip(self.ip, dst, mac, ipv4::PROTO_ICMP, n));
                match sent_ok {
                    Ok(total) => {
                        self.transmit(total, tx);
                        if let Some(p) = &mut self.ping {
                            p.sent_at = Some(now);
                        }
                    }
                    Err(e) => {
                        self.ping = None;
                        self.push_event(Event::Ping {
                            seq,
                            result: Err(e),
                        });
                    }
                }
            }
            Err(Error::NeedArp) => {}
            Err(e) => {
                self.ping = None;
                self.push_event(Event::Ping {
                    seq,
                    result: Err(e),
                });
            }
        }
    }

    /// Ends every DNS query that is running.
    fn fail_dns(&mut self, now: u64, e: Error) {
        if let Some(q) = self.queries.as_mut() {
            for i in 0..dns::MAX_QUERIES {
                q.fail(i, now, e);
            }
        }
    }

    fn poll_dns(&mut self, now: u64, tx: &mut dyn FnMut(&[u8])) {
        if !self.queries.as_ref().is_some_and(Queries::any_active) {
            return;
        }
        let Some((server, port)) = self.dns_target().filter(|_| self.configured()) else {
            self.fail_dns(now, Error::NotConfigured);
            return;
        };
        // resolve the next hop first so that a send is never wasted on an unresolved server
        let mac = match self.route(now, server) {
            Ok(m) => m,
            Err(Error::NeedArp) => return,
            Err(e) => {
                self.fail_dns(now, e);
                return;
            }
        };
        for i in 0..dns::MAX_QUERIES {
            let Some(q) = self.queries.as_mut() else {
                return;
            };
            let Some((n, src_port)) = q.poll(i, now, &mut self.buf[UDP_DATA..]) else {
                continue;
            };
            let ports = (src_port, port);
            if let Err(e) = self.send_udp_in_place(self.ip, server, mac, ports, n, tx)
                && let Some(q) = self.queries.as_mut()
            {
                q.fail(i, now, e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statistics_wrap_instead_of_panicking() {
        let mut s = Stack::new([2, 0, 0, 0, 0, 1], 1);
        let m = u32::MAX;
        s.stats = Stats {
            rx_frames: m,
            rx_dropped: m,
            tx_frames: m,
            events_dropped: m,
        };
        s.rx(0, &[0; 4], &mut |_| {});
        assert_eq!((s.stats().rx_frames, s.stats().rx_dropped), (0, 0));
        s.poll(0, &mut |_| {}); // sends a DHCP DISCOVER
        assert_eq!(s.stats().tx_frames, 0);
        for _ in 0..=EVENT_QUEUE {
            s.push_event(Event::DhcpFailed);
        }
        assert_eq!(s.stats().events_dropped, 0);
    }
}
