//! DNS stub resolver: query builder, strict response parser, a client for one query ([`Resolver`]) and
//! a table of them ([`Queries`]).
//!
//! Only A records over UDP. A response is accepted only if its id matches, it is a response to a
//! standard query, it echoes our single question, and every length and name pointer inside it is
//! in bounds. Compression pointers must point strictly backwards, so name decoding always ends.
//! CNAME chains in the answer section are followed (at most [`MAX_CNAME`] links). A records that
//! point at this host or at a special-purpose range (see [`usable_answer`]) are skipped, so a name
//! cannot be rebound to services listening on loopback.
use crate::rng::ChaCha20Rng;
use crate::stack::Completion;
use crate::{Error, Ipv4, Owner};

pub const PORT: u16 = 53;
pub const HEADER_LEN: usize = 12;
pub const MAX_NAME: usize = 253;
pub const MAX_LABEL: usize = 63;
pub const MAX_ANSWERS: u16 = 32;
pub const MAX_CNAME: usize = 8;
pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const CLASS_IN: u16 = 1;
/// Query attempts (the first send plus retries) and the first timeout, doubled per attempt.
pub const MAX_SENDS: u8 = 3;
pub const BASE_TIMEOUT_MS: u64 = 1_000;
/// Queries in flight, or answered and not yet collected, at the same time.
pub const MAX_QUERIES: usize = 32;
/// How many of them the processes of one job may have.
pub const JOB_QUERIES: usize = 16;
/// How many are left for system processes.
pub const RESERVED_QUERIES: usize = 4;
/// How many more are left for jobs that have none, so that jobs with many cannot keep the others out.
pub const FIRST_QUERIES: usize = 4;
/// How long an answer nobody collects keeps its place.
pub const UNCLAIMED_MS: u64 = 10_000;
/// How long an answer to a query that has ended is still known as one (a question sent again can be
/// answered twice, and an answer can come after its query timed out or was abandoned).
pub const LATE_MS: u64 = 15_000;
/// How many ended queries are remembered for that, and how many of one job: one that asks a lot
/// pushes out its own.
const ENDED: usize = 128;
const JOB_ENDED: usize = 32;

/// Checks a host name: 1..=253 bytes, labels of 1..=63 bytes of ASCII letters, digits, '-' or '_';
/// one trailing dot is allowed. Returns the length without the trailing dot.
pub fn validate_name(name: &[u8]) -> Result<usize, Error> {
    let name = name.strip_suffix(b".").unwrap_or(name);
    if name.is_empty() || name.len() > MAX_NAME {
        return Err(Error::BadName);
    }
    for label in name.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > MAX_LABEL {
            return Err(Error::BadName);
        }
        if !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return Err(Error::BadName);
        }
    }
    Ok(name.len())
}

/// Builds a recursive A/IN query for `name`; returns the message length.
pub fn build_query(out: &mut [u8], id: u16, name: &[u8]) -> Result<usize, Error> {
    let n = validate_name(name)?;
    let name = &name[..n];
    let need = HEADER_LEN + n + 2 + 4;
    let o = out.get_mut(..need).ok_or(Error::NoSpace)?;
    o[0..2].copy_from_slice(&id.to_be_bytes());
    o[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // RD
    o[4..6].copy_from_slice(&1u16.to_be_bytes());
    o[6..HEADER_LEN].fill(0);
    let mut i = HEADER_LEN;
    for label in name.split(|&b| b == b'.') {
        o[i] = label.len() as u8;
        o[i + 1..i + 1 + label.len()].copy_from_slice(label);
        i += 1 + label.len();
    }
    o[i] = 0;
    o[i + 1..i + 3].copy_from_slice(&TYPE_A.to_be_bytes());
    o[i + 3..i + 5].copy_from_slice(&CLASS_IN.to_be_bytes());
    Ok(i + 5)
}

/// Decodes the name at `off` of message `m` into dotted lower-case form in `out`. Returns the
/// decoded length and the offset just past the name's first encoding (after a pointer, 2 bytes).
fn decode_name(m: &[u8], off: usize, out: &mut [u8; MAX_NAME]) -> Result<(usize, usize), Error> {
    let mut pos = off;
    let mut end = None;
    let mut n = 0;
    loop {
        let len = *m.get(pos).ok_or(Error::Truncated)?;
        match len & 0xc0 {
            0 => {
                if len == 0 {
                    return Ok((n, end.unwrap_or(pos + 1)));
                }
                let l = usize::from(len);
                let label = m.get(pos + 1..pos + 1 + l).ok_or(Error::Truncated)?;
                let add = l + usize::from(n != 0);
                if n + add > MAX_NAME {
                    return Err(Error::BadName);
                }
                if n != 0 {
                    out[n] = b'.';
                    n += 1;
                }
                for &b in label {
                    out[n] = b.to_ascii_lowercase();
                    n += 1;
                }
                pos += 1 + l;
            }
            0xc0 => {
                let lo = *m.get(pos + 1).ok_or(Error::Truncated)?;
                let target = usize::from(len & 0x3f) << 8 | usize::from(lo);
                // strictly backwards: a pointer can never loop or point at itself
                if target >= pos {
                    return Err(Error::Malformed);
                }
                end.get_or_insert(pos + 2);
                pos = target;
            }
            _ => return Err(Error::Malformed), // 0x40 / 0x80 label types are reserved
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    pub addr: Ipv4,
    pub ttl: u32,
}

/// Whether a name may resolve to `a`: not "this network" (0/8), loopback (127/8), link-local
/// (169.254/16), multicast or reserved (224/3, which includes the broadcast address). Private
/// ranges are allowed.
pub fn usable_answer(a: Ipv4) -> bool {
    !matches!(a, [0 | 127 | 224..=255, ..] | [169, 254, ..])
}

/// Parses the response to a query for `name` with transaction `id`.
pub fn parse_response(m: &[u8], id: u16, name: &[u8]) -> Result<Answer, Error> {
    if m.len() < HEADER_LEN {
        return Err(Error::Truncated);
    }
    if u16::from_be_bytes([m[0], m[1]]) != id {
        return Err(Error::Malformed);
    }
    let flags = u16::from_be_bytes([m[2], m[3]]);
    if flags & 0x8000 == 0 || (flags >> 11) & 0xf != 0 {
        return Err(Error::Malformed); // not a response, or not a standard query
    }
    if flags & 0x0200 != 0 {
        return Err(Error::DnsTruncated);
    }
    match (flags & 0xf) as u8 {
        0 => {}
        3 => return Err(Error::NxDomain),
        rc => return Err(Error::ServerFailure(rc)),
    }
    let qd = u16::from_be_bytes([m[4], m[5]]);
    let an = u16::from_be_bytes([m[6], m[7]]);
    if qd != 1 {
        return Err(Error::Malformed);
    }
    if an > MAX_ANSWERS {
        return Err(Error::BadLength);
    }
    let want_len = validate_name(name)?;
    let mut want = [0u8; MAX_NAME];
    for (d, s) in want.iter_mut().zip(&name[..want_len]) {
        *d = s.to_ascii_lowercase();
    }
    let mut cur = [0u8; MAX_NAME];
    let mut cur_len = want_len;
    cur[..want_len].copy_from_slice(&want[..want_len]);

    let mut tmp = [0u8; MAX_NAME];
    let (qlen, mut pos) = decode_name(m, HEADER_LEN, &mut tmp)?;
    if tmp[..qlen] != want[..want_len] {
        return Err(Error::Malformed);
    }
    let q = m.get(pos..pos + 4).ok_or(Error::Truncated)?;
    if u16::from_be_bytes([q[0], q[1]]) != TYPE_A || u16::from_be_bytes([q[2], q[3]]) != CLASS_IN {
        return Err(Error::Malformed);
    }
    pos += 4;
    let mut cnames = 0;
    for _ in 0..an {
        let (nlen, next) = decode_name(m, pos, &mut tmp)?;
        let rr = m.get(next..next + 10).ok_or(Error::Truncated)?;
        let ty = u16::from_be_bytes([rr[0], rr[1]]);
        let class = u16::from_be_bytes([rr[2], rr[3]]);
        let ttl = u32::from_be_bytes([rr[4], rr[5], rr[6], rr[7]]);
        let rdlen = usize::from(u16::from_be_bytes([rr[8], rr[9]]));
        let rdata = next + 10;
        let rd = m.get(rdata..rdata + rdlen).ok_or(Error::Truncated)?;
        pos = rdata + rdlen;
        if class != CLASS_IN || tmp[..nlen] != cur[..cur_len] {
            continue; // an answer for some other name or class: not ours
        }
        match ty {
            TYPE_A => {
                if rdlen != 4 {
                    return Err(Error::BadLength);
                }
                let addr = [rd[0], rd[1], rd[2], rd[3]];
                if usable_answer(addr) {
                    return Ok(Answer { addr, ttl });
                }
            }
            TYPE_CNAME => {
                cnames += 1;
                if cnames > MAX_CNAME {
                    return Err(Error::Malformed);
                }
                let (clen, _) = decode_name(m, rdata, &mut cur)?;
                cur_len = clen;
            }
            _ => {}
        }
    }
    Err(Error::NoAddress)
}

/// One outstanding query with retransmission.
pub struct Resolver {
    name: [u8; MAX_NAME],
    name_len: usize,
    id: u16,
    src_port: u16,
    active: bool,
    sends: u8,
    next_at: u64,
    rng: ChaCha20Rng,
}

impl Resolver {
    /// A resolver with reproducible transaction ids and ports, for tests and fuzzing only.
    pub fn new(seed: u32) -> Self {
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(&seed.to_le_bytes());
        Self::seeded(key)
    }

    /// A resolver whose transaction ids and source ports are keyed by `seed`, which must come
    /// from a real entropy source: they are all that stands between a query and a forged answer.
    pub fn seeded(seed: [u8; 32]) -> Self {
        Resolver {
            name: [0; MAX_NAME],
            name_len: 0,
            id: 0,
            src_port: 0,
            active: false,
            sends: 0,
            next_at: 0,
            rng: ChaCha20Rng::from_seed(seed),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
    pub fn src_port(&self) -> u16 {
        self.src_port
    }

    /// Starts a query. Fails with `Busy` while another is outstanding and `BadName` for a bad name.
    pub fn start(&mut self, name: &[u8], now: u64) -> Result<(), Error> {
        if self.active {
            return Err(Error::Busy);
        }
        let n = validate_name(name)?;
        self.name[..n].copy_from_slice(&name[..n]);
        self.name_len = n;
        self.id = self.rng.next_u32() as u16;
        self.src_port = 49152 + (self.rng.next_u32() % 16384) as u16;
        self.active = true;
        self.sends = 0;
        self.next_at = now;
        Ok(())
    }

    /// Message to send now (query bytes), or the final failure after the last timeout.
    pub fn poll(&mut self, now: u64, out: &mut [u8]) -> Result<Option<usize>, Error> {
        if !self.active || now < self.next_at {
            return Ok(None);
        }
        if self.sends >= MAX_SENDS {
            self.active = false;
            return Err(Error::Timeout);
        }
        let n = build_query(out, self.id, &self.name[..self.name_len])?;
        self.sends += 1;
        self.next_at = now + (BASE_TIMEOUT_MS << (self.sends - 1));
        Ok(Some(n))
    }

    /// Consumes a response. `None` means "not an answer to the outstanding query" (wrong id): it is
    /// dropped and the query stays outstanding. Any other result ends the query.
    pub fn handle(&mut self, m: &[u8]) -> Option<Result<Answer, Error>> {
        if !self.active {
            return None;
        }
        if m.len() < 2 || u16::from_be_bytes([m[0], m[1]]) != self.id {
            return None;
        }
        let r = parse_response(m, self.id, &self.name[..self.name_len]);
        self.active = false;
        Some(r)
    }

    /// Abandons the outstanding query (e.g. the next hop to the server is unreachable).
    pub fn cancel(&mut self) {
        self.active = false;
    }

    pub fn deadline(&self) -> Option<u64> {
        self.active.then_some(self.next_at)
    }
}

struct Query {
    resolver: Resolver,
    ticket: u64,
    owner: Owner,
    /// The outcome and when it came, until its owner takes it.
    outcome: Option<(u64, Result<Answer, Error>)>,
}

impl Query {
    fn in_use(&self) -> bool {
        self.resolver.is_active() || self.outcome.is_some()
    }
}

/// A query that was sent and has ended.
#[derive(Clone, Copy, Default)]
struct Ended {
    /// Until when an answer to it may come; 0 in a place that was never used.
    until: u64,
    job: u32,
    port: u16,
    id: u16,
}

/// The queries of all processes. Each has a transaction id, a source port and a random generator of
/// its own, and its outcome is handed out only for its ticket, so one caller can neither see, supply
/// nor cancel what another one asked for. An answer that comes late is still known as one
/// ([`Queries::asked`]), so that it is not given to whoever has the port by then.
///
/// Nothing is cached: a forged answer that got through would reach only the caller whose query it
/// hit, and asking for the same name many times at once does not make it easier to forge an answer
/// for somebody else.
pub struct Queries {
    table: [Query; MAX_QUERIES],
    ended: [Ended; ENDED],
    last_ticket: u64,
}

// it is built on the stack of the thread that starts the network
const _: () = assert!(size_of::<Queries>() <= 16 * 1024);

impl Queries {
    /// `rng` must have been seeded from a real entropy source.
    pub fn new(rng: &mut ChaCha20Rng) -> Self {
        Queries {
            table: core::array::from_fn(|_| {
                let mut seed = [0u8; 32];
                rng.fill(&mut seed);
                Query {
                    resolver: Resolver::seeded(seed),
                    ticket: 0,
                    owner: Owner::default(),
                    outcome: None,
                }
            }),
            ended: [Ended::default(); ENDED],
            last_ticket: 0,
        }
    }

    /// Starts a query for `name` and returns its ticket. `Busy` when the job of `owner` has
    /// [`JOB_QUERIES`] already, or only places are left that are kept for others: the last
    /// [`RESERVED_QUERIES`] for system processes, and [`FIRST_QUERIES`] before them for jobs that
    /// have no query.
    pub fn start(&mut self, now: u64, name: &[u8], owner: Owner) -> Result<u64, Error> {
        validate_name(name)?;
        for q in &mut self.table {
            if q.outcome
                .is_some_and(|(at, _)| now.saturating_sub(at) >= UNCLAIMED_MS)
            {
                q.outcome = None; // whoever asked is gone
            }
        }
        let used = self.table.iter().filter(|q| q.in_use());
        let of_job = used.clone().filter(|q| q.owner.job == owner.job).count();
        if of_job >= JOB_QUERIES {
            return Err(Error::Busy);
        }
        let kept = match (owner.system, of_job) {
            (true, _) => 0,
            (false, 0) => RESERVED_QUERIES,
            (false, _) => RESERVED_QUERIES + FIRST_QUERIES,
        };
        if used.count() + kept >= MAX_QUERIES {
            return Err(Error::Busy);
        }
        let i = self
            .table
            .iter()
            .position(|q| !q.in_use())
            .ok_or(Error::Busy)?;
        self.table[i].resolver.start(name, now)?;
        // answers are told apart by the port they arrive on
        while self.port_shared(i) {
            self.table[i].resolver.cancel();
            self.table[i].resolver.start(name, now)?;
        }
        self.last_ticket = self.last_ticket.wrapping_add(1);
        self.table[i].ticket = self.last_ticket;
        self.table[i].owner = owner;
        Ok(self.last_ticket)
    }

    fn port_shared(&self, i: usize) -> bool {
        let port = self.table[i].resolver.src_port();
        self.table
            .iter()
            .enumerate()
            .any(|(j, q)| j != i && q.resolver.is_active() && q.resolver.src_port() == port)
    }

    fn find(&mut self, ticket: u64) -> Option<&mut Query> {
        self.table
            .iter_mut()
            .find(|q| q.in_use() && q.ticket == ticket)
    }

    /// The outcome of the query `ticket`, handed out once.
    pub fn take(&mut self, ticket: u64) -> Completion<Result<Answer, Error>> {
        match self.find(ticket) {
            Some(q) => match q.outcome.take() {
                Some((_, r)) => Completion::Done(r),
                None => Completion::Pending,
            },
            None => Completion::Gone,
        }
    }

    /// Abandons the query `ticket`, whether it is still running or has an unclaimed outcome.
    pub fn cancel(&mut self, now: u64, ticket: u64) {
        let of_ticket = |q: &Query| q.in_use() && q.ticket == ticket;
        if let Some(i) = self.table.iter().position(of_ticket) {
            if self.table[i].resolver.is_active() {
                self.table[i].resolver.cancel();
                self.remember(i, now);
            }
            self.table[i].outcome = None;
        }
    }

    /// Remembers what an answer to query `i` looks like, which has just ended.
    fn remember(&mut self, i: usize, now: u64) {
        let Query {
            resolver, owner, ..
        } = &self.table[i];
        if resolver.sends == 0 {
            return; // nobody was asked
        }
        let new = Ended {
            until: now + LATE_MS,
            job: owner.job,
            port: resolver.src_port,
            id: resolver.id,
        };
        let of_job = |e: &Ended| e.job == new.job && e.until > now;
        let full = self.ended.iter().filter(|e| of_job(e)).count() >= JOB_ENDED;
        // the oldest one of the job, or of all, where the places that are free come first
        let place = self.ended.iter_mut().filter(|e| !full || of_job(e));
        if let Some(e) = place.min_by_key(|e| e.until) {
            *e = new;
        }
    }

    /// Whether `m`, which came to `port`, answers a query that is running or ended a short time ago.
    pub fn asked(&self, now: u64, port: u16, m: &[u8]) -> bool {
        let Some(&[a, b]) = m.first_chunk() else {
            return false;
        };
        let id = u16::from_be_bytes([a, b]);
        self.table
            .iter()
            .any(|q| q.resolver.is_active() && q.resolver.src_port == port && q.resolver.id == id)
            || self
                .ended
                .iter()
                .any(|e| e.until > now && e.port == port && e.id == id)
    }

    pub fn any_active(&self) -> bool {
        self.table.iter().any(|q| q.resolver.is_active())
    }

    pub fn deadline(&self) -> Option<u64> {
        self.table
            .iter()
            .filter_map(|q| q.resolver.deadline())
            .min()
    }

    /// The running query that expects its answer on `port`.
    pub fn on_port(&self, port: u16) -> Option<usize> {
        self.table
            .iter()
            .position(|q| q.resolver.is_active() && q.resolver.src_port() == port)
    }

    /// Hands the datagram `m` to query `i` (see [`Queries::on_port`]). False if it is no answer to it;
    /// otherwise the query has ended. An answer that names `ours`, the address of this host, is not an
    /// address: it would reach local listeners just like loopback does.
    pub fn handle(&mut self, i: usize, now: u64, m: &[u8], ours: Ipv4) -> bool {
        let Some(r) = self.table[i].resolver.handle(m) else {
            return false;
        };
        let r = match r {
            Ok(a) if a.addr == ours => Err(Error::NoAddress),
            r => r,
        };
        self.remember(i, now);
        self.table[i].outcome = Some((now, r));
        true
    }

    /// Ends query `i` with an error, if it is running.
    pub fn fail(&mut self, i: usize, now: u64, e: Error) {
        if self.table[i].resolver.is_active() {
            self.table[i].resolver.cancel();
            self.remember(i, now);
            self.table[i].outcome = Some((now, Err(e)));
        }
    }

    /// What query `i` has to send now, written to `out`: the length and the source port. An error is
    /// its outcome.
    pub fn poll(&mut self, i: usize, now: u64, out: &mut [u8]) -> Option<(usize, u16)> {
        let q = &mut self.table[i];
        match q.resolver.poll(now, out) {
            Ok(n) => n.map(|n| (n, q.resolver.src_port())),
            Err(e) => {
                q.resolver.cancel();
                q.outcome = Some((now, Err(e)));
                self.remember(i, now);
                None
            }
        }
    }
}
