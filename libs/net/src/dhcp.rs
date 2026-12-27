//! DHCPv4 (RFC 2131/2132): strict message codec and a client state machine.
//!
//! The client is driven by the caller: [`Client::poll`] says what to send now, [`Client::handle`]
//! consumes a received message. It keeps no clock; every call is given `now` in milliseconds.
//! States: Init -> Selecting (DISCOVER sent) -> Requesting (REQUEST sent) -> Bound -> Renewing (T1,
//! unicast to the server) -> Rebinding (T2, broadcast) -> Init when the lease runs out. A NAK in
//! Requesting, Renewing or Rebinding restarts discovery. After [`MAX_SENDS`] unanswered messages
//! while it has no lease the client stops in `Failed` and stays there until [`Client::restart`]
//! (the stack calls it after [`crate::stack::DHCP_RETRY_MS`]): it never pretends to have an address. While it holds a lease it never gives up: it keeps asking
//! at the longest retransmission interval until an answer arrives or the lease runs out.
use crate::{Error, IP_ANY, IP_BROADCAST, Ipv4, Mac};

pub const SERVER_PORT: u16 = 67;
pub const CLIENT_PORT: u16 = 68;
const MAGIC: [u8; 4] = [99, 130, 83, 99];
const FIXED_LEN: usize = 236;
const OP_REQUEST: u8 = 1;
const OP_REPLY: u8 = 2;
/// Broadcast flag: we cannot receive unicast before we are configured (kept for servers that honour it).
const FLAG_BROADCAST: u16 = 0x8000;

const OPT_PAD: u8 = 0;
const OPT_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS: u8 = 6;
const OPT_NTP: u8 = 42;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE: u8 = 51;
const OPT_OVERLOAD: u8 = 52;
const OPT_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_PARAM_LIST: u8 = 55;
const OPT_T1: u8 = 58;
const OPT_T2: u8 = 59;
const OPT_END: u8 = 255;

pub const DISCOVER: u8 = 1;
pub const OFFER: u8 = 2;
pub const REQUEST: u8 = 3;
pub const DECLINE: u8 = 4;
pub const ACK: u8 = 5;
pub const NAK: u8 = 6;

/// Retransmission: first timeout, doubled each time.
pub const BASE_TIMEOUT_MS: u64 = 2_000;
/// Messages sent in one state before giving up.
pub const MAX_SENDS: u8 = 5;
/// Shortest lease accepted.
pub const MIN_LEASE_S: u32 = 10;
/// Lease value meaning "forever".
pub const INFINITE: u32 = 0xffff_ffff;
const MAX_DNS: usize = 3;

/// Decoded DHCP message (only what the client uses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message {
    pub op: u8,
    pub xid: u32,
    pub flags: u16,
    pub ciaddr: Ipv4,
    pub yiaddr: Ipv4,
    pub chaddr: Mac,
    pub msg_type: u8,
    pub server_id: Option<Ipv4>,
    pub lease_s: Option<u32>,
    pub t1_s: Option<u32>,
    pub t2_s: Option<u32>,
    pub mask: Option<Ipv4>,
    pub router: Option<Ipv4>,
    pub dns: [Option<Ipv4>; MAX_DNS],
    /// The first time server.
    pub ntp: Option<Ipv4>,
    pub requested_ip: Option<Ipv4>,
}

fn ip_at(d: &[u8]) -> Ipv4 {
    [d[0], d[1], d[2], d[3]]
}
fn u32_at(d: &[u8]) -> u32 {
    u32::from_be_bytes([d[0], d[1], d[2], d[3]])
}

fn set_once<T>(slot: &mut Option<T>, v: T) -> Result<(), Error> {
    if slot.is_some() {
        return Err(Error::BadOption);
    }
    *slot = Some(v);
    Ok(())
}

/// Parses a DHCP message from a UDP payload. Strict: at least 240 bytes, op 1 or 2, htype 1, hlen 6,
/// the magic cookie, an END option, every option fully inside the buffer, only zero bytes after END,
/// a message type of 1..=8, no option overload, no repeated option among those we read, and
/// fixed-size options with exactly their size (router, DNS and time servers: a non-empty multiple of 4).
pub fn parse(p: &[u8]) -> Result<Message, Error> {
    if p.len() < FIXED_LEN + MAGIC.len() {
        return Err(Error::Truncated);
    }
    if p[0] != OP_REQUEST && p[0] != OP_REPLY {
        return Err(Error::Malformed);
    }
    if p[1] != 1 || p[2] != 6 {
        return Err(Error::Unsupported);
    }
    if p[FIXED_LEN..FIXED_LEN + 4] != MAGIC {
        return Err(Error::Malformed);
    }
    let mut m = Message {
        op: p[0],
        xid: u32_at(&p[4..8]),
        flags: u16::from_be_bytes([p[10], p[11]]),
        ciaddr: ip_at(&p[12..16]),
        yiaddr: ip_at(&p[16..20]),
        chaddr: [p[28], p[29], p[30], p[31], p[32], p[33]],
        msg_type: 0,
        server_id: None,
        lease_s: None,
        t1_s: None,
        t2_s: None,
        mask: None,
        router: None,
        dns: [None; MAX_DNS],
        ntp: None,
        requested_ip: None,
    };
    let opts = &p[FIXED_LEN + 4..];
    let mut i = 0;
    let mut ended = false;
    let mut ty = None;
    while i < opts.len() {
        let code = opts[i];
        i += 1;
        if code == OPT_PAD {
            continue;
        }
        if code == OPT_END {
            ended = true;
            break;
        }
        let len = usize::from(*opts.get(i).ok_or(Error::Truncated)?);
        i += 1;
        let d = opts.get(i..i + len).ok_or(Error::Truncated)?;
        i += len;
        let fixed4 = |d: &[u8]| -> Result<(), Error> {
            if d.len() == 4 {
                Ok(())
            } else {
                Err(Error::BadOption)
            }
        };
        match code {
            OPT_TYPE => {
                if d.len() != 1 {
                    return Err(Error::BadOption);
                }
                set_once(&mut ty, d[0])?;
            }
            OPT_SERVER_ID => {
                fixed4(d)?;
                set_once(&mut m.server_id, ip_at(d))?;
            }
            OPT_REQUESTED_IP => {
                fixed4(d)?;
                set_once(&mut m.requested_ip, ip_at(d))?;
            }
            OPT_LEASE => {
                fixed4(d)?;
                set_once(&mut m.lease_s, u32_at(d))?;
            }
            OPT_T1 => {
                fixed4(d)?;
                set_once(&mut m.t1_s, u32_at(d))?;
            }
            OPT_T2 => {
                fixed4(d)?;
                set_once(&mut m.t2_s, u32_at(d))?;
            }
            OPT_MASK => {
                fixed4(d)?;
                set_once(&mut m.mask, ip_at(d))?;
            }
            OPT_ROUTER | OPT_DNS | OPT_NTP => {
                if d.is_empty() || d.len() % 4 != 0 {
                    return Err(Error::BadOption);
                }
                if code == OPT_ROUTER {
                    set_once(&mut m.router, ip_at(d))?;
                } else if code == OPT_NTP {
                    set_once(&mut m.ntp, ip_at(d))?;
                } else {
                    if m.dns[0].is_some() {
                        return Err(Error::BadOption);
                    }
                    for (slot, c) in m.dns.iter_mut().zip(d.chunks_exact(4)) {
                        *slot = Some(ip_at(c));
                    }
                }
            }
            OPT_OVERLOAD => return Err(Error::BadOption),
            _ => {} // not used by this client: skipped, but its length was bounds-checked above
        }
    }
    if !ended {
        return Err(Error::Truncated);
    }
    if opts[i..].iter().any(|&b| b != 0) {
        return Err(Error::Malformed);
    }
    let t = ty.ok_or(Error::Malformed)?;
    if !(1..=8).contains(&t) {
        return Err(Error::Malformed);
    }
    m.msg_type = t;
    Ok(m)
}

/// Options for a message we build.
struct Build {
    ty: u8,
    xid: u32,
    secs: u16,
    ciaddr: Ipv4,
    requested_ip: Option<Ipv4>,
    server_id: Option<Ipv4>,
}

fn build(out: &mut [u8], mac: Mac, b: &Build) -> Result<usize, Error> {
    let need = FIXED_LEN + 4 + 3 + 6 + 6 + 7 + 1;
    let o = out.get_mut(..need).ok_or(Error::NoSpace)?;
    o.fill(0);
    o[0] = OP_REQUEST;
    o[1] = 1;
    o[2] = 6;
    o[4..8].copy_from_slice(&b.xid.to_be_bytes());
    o[8..10].copy_from_slice(&b.secs.to_be_bytes());
    // while we hold no address the reply must be broadcast; when renewing we can receive unicast
    let flags = if b.ciaddr == IP_ANY {
        FLAG_BROADCAST
    } else {
        0
    };
    o[10..12].copy_from_slice(&flags.to_be_bytes());
    o[12..16].copy_from_slice(&b.ciaddr);
    o[28..34].copy_from_slice(&mac);
    o[FIXED_LEN..FIXED_LEN + 4].copy_from_slice(&MAGIC);
    let mut i = FIXED_LEN + 4;
    let mut put = |code: u8, d: &[u8]| {
        o[i] = code;
        o[i + 1] = d.len() as u8;
        o[i + 2..i + 2 + d.len()].copy_from_slice(d);
        i += 2 + d.len();
    };
    put(OPT_TYPE, &[b.ty]);
    if let Some(ip) = b.requested_ip {
        put(OPT_REQUESTED_IP, &ip);
    }
    if let Some(ip) = b.server_id {
        put(OPT_SERVER_ID, &ip);
    }
    put(
        OPT_PARAM_LIST,
        &[OPT_MASK, OPT_ROUTER, OPT_DNS, OPT_LEASE, OPT_NTP],
    );
    o[i] = OPT_END;
    i += 1;
    Ok(i)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Init,
    Selecting,
    Requesting,
    Bound,
    Renewing,
    Rebinding,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    pub ip: Ipv4,
    pub mask: Ipv4,
    pub router: Option<Ipv4>,
    pub dns: Option<Ipv4>,
    pub ntp: Option<Ipv4>,
    pub server: Ipv4,
    /// Lease length in seconds ([`INFINITE`] for none).
    pub lease_s: u32,
    pub t1_s: u32,
    pub t2_s: u32,
    pub acquired_ms: u64,
}

/// Where a message built by [`Client::poll`] must go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dest {
    /// 255.255.255.255 from 0.0.0.0 (or from our address when rebinding).
    Broadcast,
    /// Unicast to the lease server (renewal).
    Server(Ipv4),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// Message ignored (wrong transaction, wrong state, not for us): not an error.
    Ignored,
    /// An acceptable OFFER arrived; the REQUEST goes out on the next [`Client::poll`].
    Offered,
    /// A lease was acquired or renewed.
    Bound(Lease),
    /// The server refused; discovery restarts.
    Nak,
}

pub struct Client {
    mac: Mac,
    state: State,
    xid: u32,
    /// Time the current exchange started (for the `secs` field).
    started: u64,
    sends: u8,
    next_at: u64,
    offer: Option<(Ipv4, Ipv4)>, // (yiaddr, server id)
    lease: Option<Lease>,
    rng: u32,
}

/// Valid subnet mask: a run of ones followed by a run of zeros, at least /1 and at most /30.
pub fn mask_prefix(mask: Ipv4) -> Option<u8> {
    let m = u32::from_be_bytes(mask);
    let ones = m.leading_ones();
    if m.checked_shl(ones).unwrap_or(0) != 0 || !(1..=30).contains(&ones) {
        return None;
    }
    Some(ones as u8)
}

fn usable_host(ip: Ipv4) -> bool {
    ip != IP_ANY && ip != IP_BROADCAST && !crate::ipv4::is_multicast(ip) && ip[0] != 127
}

impl Client {
    /// Takes new randomness for the transaction ids that follow.
    pub fn reseed(&mut self, seed: u32) {
        self.rng = seed | 1;
    }

    /// `seed` seeds transaction ids; it is not a secret (they are broadcast), and nothing else
    /// may be derived from it.
    pub fn new(mac: Mac, seed: u32) -> Self {
        Client {
            mac,
            state: State::Init,
            xid: 0,
            started: 0,
            sends: 0,
            next_at: 0,
            offer: None,
            lease: None,
            rng: seed | 1,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }
    pub fn lease(&self) -> Option<&Lease> {
        self.lease.as_ref()
    }
    pub fn xid(&self) -> u32 {
        self.xid
    }

    /// Leaves `Failed` (or abandons any state) and starts discovery again.
    pub fn restart(&mut self) {
        self.state = State::Init;
        self.sends = 0;
        self.next_at = 0;
        self.offer = None;
        self.lease = None;
    }

    fn next_xid(&mut self) -> u32 {
        // xorshift32: unpredictability is not claimed
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.rng = x;
        x
    }

    fn timeout(sends: u8) -> u64 {
        BASE_TIMEOUT_MS << sends.saturating_sub(1).min(4)
    }

    fn enter(&mut self, s: State, now: u64) {
        self.state = s;
        self.sends = 0;
        self.next_at = now;
    }

    /// Time (ms, same clock as `now`) at which [`Client::poll`] next has something to do, if any.
    pub fn next_deadline(&self) -> Option<u64> {
        let at = |s: u32| {
            self.lease
                .filter(|l| l.lease_s != INFINITE)
                .map(|l| l.acquired_ms + u64::from(s) * 1000)
        };
        let l = self.lease.as_ref();
        match self.state {
            State::Failed => None,
            State::Bound => l.and_then(|l| at(l.t1_s)),
            State::Renewing => Some(
                [Some(self.next_at), l.and_then(|l| at(l.t2_s))]
                    .into_iter()
                    .flatten()
                    .min()
                    .unwrap_or(self.next_at),
            ),
            State::Rebinding => Some(
                [Some(self.next_at), l.and_then(|l| at(l.lease_s))]
                    .into_iter()
                    .flatten()
                    .min()
                    .unwrap_or(self.next_at),
            ),
            _ => Some(self.next_at),
        }
    }

    /// Returns the message to transmit now, if any: writes it to `out` and returns its length and
    /// destination. Handles retransmission, the T1/T2 transitions and lease expiry.
    pub fn poll(&mut self, now: u64, out: &mut [u8]) -> Result<Option<(usize, Dest)>, Error> {
        self.tick(now);
        if self.state == State::Bound || self.state == State::Failed || now < self.next_at {
            return Ok(None);
        }
        self.poll_send(now, out)
    }

    /// Advances the lease timers (T1, T2, expiry) without sending anything. [`Client::poll`] calls
    /// this first; callers that must act on the new state before a message goes out call it
    /// themselves.
    pub fn tick(&mut self, now: u64) {
        // expiry is checked whenever there is a lease, whatever the state
        if let Some(l) = self.lease
            && l.lease_s != INFINITE
        {
            let since = now.saturating_sub(l.acquired_ms);
            if since >= u64::from(l.lease_s) * 1000 {
                self.lease = None;
                self.enter(State::Init, now);
            } else if since >= u64::from(l.t2_s) * 1000 && self.state != State::Rebinding {
                // (a lease only exists in Bound, Renewing and Rebinding)
                self.enter(State::Rebinding, now);
                self.xid = self.next_xid();
                self.started = now;
            } else if since >= u64::from(l.t1_s) * 1000 && self.state == State::Bound {
                self.enter(State::Renewing, now);
                self.xid = self.next_xid();
                self.started = now;
            }
        }
    }

    fn poll_send(&mut self, now: u64, out: &mut [u8]) -> Result<Option<(usize, Dest)>, Error> {
        if self.state == State::Bound || self.state == State::Failed || now < self.next_at {
            return Ok(None);
        }
        if self.sends >= MAX_SENDS {
            if self.lease.is_none() {
                self.state = State::Failed;
                return Ok(None);
            }
            // renewing or rebinding: only the end of the lease stops the client
            self.sends = MAX_SENDS - 1;
        }
        if self.state == State::Init {
            self.xid = self.next_xid();
            self.started = now;
            self.state = State::Selecting;
        }
        let secs = (now.saturating_sub(self.started) / 1000).min(0xffff) as u16;
        let (b, dest) = match self.state {
            State::Selecting => (
                Build {
                    ty: DISCOVER,
                    xid: self.xid,
                    secs,
                    ciaddr: IP_ANY,
                    requested_ip: None,
                    server_id: None,
                },
                Dest::Broadcast,
            ),
            State::Requesting => {
                let (ip, server) = self.offer.ok_or(Error::BadLease)?;
                (
                    Build {
                        ty: REQUEST,
                        xid: self.xid,
                        secs,
                        ciaddr: IP_ANY,
                        requested_ip: Some(ip),
                        server_id: Some(server),
                    },
                    Dest::Broadcast,
                )
            }
            State::Renewing | State::Rebinding => {
                let l = self.lease.ok_or(Error::BadLease)?;
                (
                    Build {
                        ty: REQUEST,
                        xid: self.xid,
                        secs,
                        ciaddr: l.ip,
                        requested_ip: None,
                        server_id: None,
                    },
                    if self.state == State::Renewing {
                        Dest::Server(l.server)
                    } else {
                        Dest::Broadcast
                    },
                )
            }
            State::Init | State::Bound | State::Failed => return Ok(None),
        };
        let n = build(out, self.mac, &b)?;
        self.sends += 1;
        self.next_at = now + Self::timeout(self.sends);
        Ok(Some((n, dest)))
    }

    /// Consumes a received DHCP message (UDP payload, already matched to port 68).
    pub fn handle(&mut self, now: u64, payload: &[u8]) -> Result<Event, Error> {
        let m = parse(payload)?;
        if m.op != OP_REPLY {
            return Err(Error::Malformed);
        }
        if m.xid != self.xid || m.chaddr != self.mac || self.state == State::Init {
            return Ok(Event::Ignored);
        }
        match (self.state, m.msg_type) {
            (State::Selecting, OFFER) => {
                let server = m.server_id.ok_or(Error::BadLease)?;
                if !usable_host(m.yiaddr) || !usable_host(server) {
                    return Err(Error::BadLease);
                }
                self.offer = Some((m.yiaddr, server));
                self.enter(State::Requesting, now);
                Ok(Event::Offered)
            }
            (State::Requesting | State::Renewing | State::Rebinding, ACK) => {
                let lease = self.lease_from(&m, now)?;
                if let State::Requesting = self.state {
                    // the ACK must confirm the address we asked for
                    if self.offer.map(|o| o.0) != Some(lease.ip) {
                        return Err(Error::BadLease);
                    }
                }
                self.lease = Some(lease);
                self.offer = None;
                self.enter(State::Bound, now);
                Ok(Event::Bound(lease))
            }
            (State::Requesting | State::Renewing | State::Rebinding, NAK) => {
                self.lease = None;
                self.offer = None;
                self.enter(State::Init, now);
                Ok(Event::Nak)
            }
            _ => Ok(Event::Ignored),
        }
    }

    fn lease_from(&self, m: &Message, now: u64) -> Result<Lease, Error> {
        let server = m.server_id.ok_or(Error::BadLease)?;
        let mask = m.mask.ok_or(Error::BadLease)?;
        if mask_prefix(mask).is_none() || !usable_host(m.yiaddr) || !usable_host(server) {
            return Err(Error::BadLease);
        }
        let lease_s = m.lease_s.ok_or(Error::BadLease)?;
        if lease_s < MIN_LEASE_S {
            return Err(Error::BadLease);
        }
        let (t1, t2) = if lease_s == INFINITE {
            (INFINITE, INFINITE)
        } else {
            (
                m.t1_s.unwrap_or(lease_s / 2),
                m.t2_s.unwrap_or((u64::from(lease_s) * 7 / 8) as u32),
            )
        };
        // RFC 2131: T1 < T2 < lease
        if lease_s != INFINITE && !(t1 < t2 && t2 < lease_s) {
            return Err(Error::BadLease);
        }
        let router = m.router.filter(|r| usable_host(*r) && *r != m.yiaddr);
        Ok(Lease {
            ip: m.yiaddr,
            mask,
            router,
            dns: m.dns.iter().flatten().copied().find(|d| usable_host(*d)),
            ntp: m.ntp.filter(|n| usable_host(*n)),
            server,
            lease_s,
            t1_s: t1,
            t2_s: t2,
            acquired_ms: now,
        })
    }
}
