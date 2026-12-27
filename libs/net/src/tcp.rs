//! TCP (RFC 9293) for a single-threaded, polled, allocation-free stack.
//!
//! What is implemented, and where:
//! - the full state machine of RFC 9293 section 3.3 (LISTEN to TIME-WAIT, simultaneous open and
//!   close), a bounded socket table, per-listener backlog that also bounds half-open connections;
//! - retransmission timer per RFC 6298 (RTT sampling with Karn's rule, exponential back-off, 1 s
//!   initial/minimum RTO, 3 s after a retransmitted SYN, bounded retries then ETIMEDOUT);
//! - congestion control per RFC 5681 and RFC 6582 (slow start, congestion avoidance, fast
//!   retransmit and NewReno fast recovery with partial acknowledgements);
//! - selective acknowledgements (RFC 2018) in both directions, when both sides offer them, and loss
//!   recovery that uses them (RFC 6675, [`crate::sack`]) instead of NewReno's: several losses in one
//!   window are repaired in one round trip. With them comes limited transmit (RFC 3042);
//! - window scaling (RFC 7323, no timestamps), the MSS option, out-of-order reassembly into the
//!   receive ring (at most [`MAX_OOO`] holes tracked), zero-window probes with back-off;
//! - RFC 5961: a RST is accepted only at exactly the expected sequence number, an in-window RST
//!   or any SYN on a synchronised connection and an out-of-range ACK get a rate-limited challenge
//!   ACK;
//! - initial sequence numbers per RFC 6528 (keyed hash of the 4-tuple plus a 4 us clock) and
//!   ephemeral ports from a ChaCha20 generator; without a seed ((`Tcp::new` needs one) nothing can
//!   be opened.
//!
//! Not implemented (and refused or ignored explicitly): timestamps, ECN, urgent data,
//! delayed ACKs (every data segment is acknowledged at once), Nagle (small writes are coalesced
//! only by the poll interval), keep-alive, IP options (the IP layer rejects them). A segment that comes
//! in fragments is whole when it gets here (see [`crate::reassembly`]).
//!
//! A socket is charged to the [`Owner`] that opened or accepted it, for as long as it is in the table.
//! That includes the time after its owner closed it, while the connection finishes, so that opening
//! and closing in a loop does not get around the limits. A connection that waits to be accepted is
//! charged to the owner of its listener. When an owner is at a limit, its own closed connections that
//! only wait (TIME-WAIT, FIN-WAIT-2) make room first.
//!
//! The engine does no I/O. Callers feed received segments to [`Tcp::rx_segment`] and call
//! [`Tcp::poll`] at least when [`Tcp::next_deadline`] passes; both emit segments through a
//! callback that returns an error when the segment could not be sent yet (`NeedArp`), in which case
//! the engine leaves its state untouched and retries on the next poll. Segments between local
//! addresses (127/8 and our own address) never leave the engine: they go through a bounded
//! internal queue.
pub use crate::Owner;
use crate::rng::{self, ChaCha20Rng};
use crate::sack::Scoreboard;
use crate::tcp_wire::{self as wire, ACK, FIN, Header, PSH, RST, SYN};
use crate::{Error, IP_ANY, Ipv4, ipv4};

/// Largest socket table (listeners, connections, connections being closed, TIME-WAIT). The caller
/// decides the size through [`Storage::socks`].
pub const MAX_SOCKETS: usize = 288;
/// Largest backlog of a listener.
pub const MAX_BACKLOG: usize = 16;
/// Holes in the receive stream that are remembered at the same time.
pub const MAX_OOO: usize = 4;
/// Our maximum segment size: Ethernet MTU 1500 minus IP and TCP headers.
pub const MSS: u16 = 1460;
/// Largest TCP segment (header and payload) that fits an IPv4 packet at MTU 1500.
pub const SEG_BUF: usize = ipv4::MTU - ipv4::HEADER_LEN;
/// Segments waiting in the loopback queue.
pub const LO_SLOTS: usize = 8;
/// Bytes of loopback storage the caller provides.
pub const LO_STORAGE: usize = LO_SLOTS * SEG_BUF;
const EPHEMERAL_LO: u16 = 49152;
/// Upper bound of the congestion window: the largest window a peer can advertise. The window
/// grows with what the peer sends (duplicate and new acknowledgements), so it needs a ceiling.
const MAX_CWND: u32 = 65535 << wire::MAX_WSCALE;

/// Sequence-number arithmetic (RFC 9293 section 3.4.1).
pub(crate) fn lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
pub(crate) fn le(a: u32, b: u32) -> bool {
    a == b || lt(a, b)
}
pub(crate) fn gt(a: u32, b: u32) -> bool {
    lt(b, a)
}
pub(crate) fn ge(a: u32, b: u32) -> bool {
    a == b || gt(a, b)
}

fn ring_write(buf: &mut [u8], start: usize, data: &[u8]) {
    let cap = buf.len();
    let s = start % cap;
    let n1 = data.len().min(cap - s);
    buf[s..s + n1].copy_from_slice(&data[..n1]);
    buf[..data.len() - n1].copy_from_slice(&data[n1..]);
}

fn ring_read(buf: &[u8], start: usize, out: &mut [u8]) {
    let cap = buf.len();
    let s = start % cap;
    let n1 = out.len().min(cap - s);
    out[..n1].copy_from_slice(&buf[s..s + n1]);
    let rest = out.len() - n1;
    out[n1..].copy_from_slice(&buf[..rest]);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Closed,
    Listen,
    SynSent,
    SynRcvd,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
}

/// Timers and limits. The defaults follow the RFCs; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// Maximum segment lifetime; TIME-WAIT lasts twice this.
    pub msl_ms: u64,
    pub initial_rto_ms: u64,
    pub min_rto_ms: u64,
    pub max_rto_ms: u64,
    /// Clock granularity G of RFC 6298.
    pub granularity_ms: u64,
    /// Consecutive retransmission timeouts of data before the connection is dropped.
    pub max_retries: u32,
    /// Same for a SYN or SYN-ACK.
    pub syn_retries: u32,
    /// How long an orphaned connection waits in FIN-WAIT-2.
    pub fin_wait2_ms: u64,
    /// How long a closed (orphaned) connection may take to finish before it is reset.
    pub orphan_linger_ms: u64,
    /// Challenge ACKs per second (RFC 5961 section 7).
    pub challenge_per_s: u32,
    /// RSTs answering segments for no socket, per second.
    pub rst_per_s: u32,
    /// How soon a segment that could not be sent (next hop unresolved) is tried again.
    pub retry_ms: u64,
    /// Offer and use selective acknowledgements.
    pub sack: bool,
    /// Sockets one process may have in the table at once (see [`Owner`]).
    pub per_process: usize,
    /// Sockets the processes of one job may have in the table at once.
    pub per_job: usize,
    /// Free sockets that only system processes may take.
    pub system_reserve: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            msl_ms: 30_000,
            initial_rto_ms: 1000,
            min_rto_ms: 1000,
            max_rto_ms: 60_000,
            granularity_ms: 10,
            max_retries: 8,
            syn_retries: 5,
            fin_wait2_ms: 60_000,
            orphan_linger_ms: 120_000,
            challenge_per_s: 10,
            rst_per_s: 50,
            retry_ms: 10,
            sack: true,
            per_process: usize::MAX,
            per_job: usize::MAX,
            system_reserve: 0,
        }
    }
}

/// Handle of a socket: slot and generation, so a stale handle never reaches a reused slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockId {
    pub slot: u16,
    pub gen_: u32,
}

/// What a caller can see of a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    /// Bytes [`Tcp::recv`] would return now.
    pub readable: usize,
    /// Bytes [`Tcp::send`] would accept now.
    pub writable: usize,
    /// The peer closed its side and everything it sent has been read.
    pub eof: bool,
    /// A listener has a finished connection to accept.
    pub acceptable: bool,
    pub error: Option<Error>,
    pub local: (Ipv4, u16),
    pub remote: (Ipv4, u16),
}

/// Internals exposed for tests and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Info {
    pub cwnd: u32,
    pub ssthresh: u32,
    pub rto_ms: u64,
    pub srtt_ms: Option<u64>,
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub snd_wnd: u32,
    pub mss: u16,
    pub snd_shift: u8,
    pub rcv_shift: u8,
    pub in_recovery: bool,
    pub ooo_ranges: usize,
}

/// Event counters. They are driven by remote traffic, so they wrap instead of overflowing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub segs_in: u32,
    pub segs_out: u32,
    pub rto_retx: u32,
    pub fast_retx: u32,
    /// Segments sent again because the peer reported what arrived around them, beyond the first one
    /// of each recovery.
    pub sack_retx: u32,
    pub ooo_stored: u32,
    pub ooo_dropped: u32,
    pub challenge_acks: u32,
    pub challenge_suppressed: u32,
    pub rsts_sent: u32,
    pub rsts_suppressed: u32,
    pub syn_dropped: u32,
    pub lo_dropped: u32,
    pub zwp_sent: u32,
    pub time_wait_evicted: u32,
}

/// The socket table and the loopback buffer, supplied by the caller (the engine itself never
/// allocates and has no large arrays, so it can be built on a small stack).
pub struct Storage {
    /// 1 to [`MAX_SOCKETS`] sockets, made with [`Sock::new`].
    pub socks: &'static mut [Sock],
    pub lo: &'static mut [u8],
}

/// One entry of the socket table, with its buffers.
pub struct Sock {
    used: bool,
    owner: Owner,
    gen_: u32,
    state: State,
    local_ip: Ipv4,
    local_port: u16,
    remote_ip: Ipv4,
    remote_port: u16,
    bound: bool,
    /// A connection was started or received on this socket. It is never cleared while the slot is
    /// allocated: once that connection is over the socket cannot connect, bind or listen again.
    spent: bool,
    /// The peer offered a window scale in its SYN.
    ws_ok: bool,
    rx: &'static mut [u8],
    tx: &'static mut [u8],
    rx_head: usize,
    rx_len: usize,
    /// Received ranges beyond the in-order data, as (offset from rcv_nxt, length); sorted,
    /// disjoint and not adjacent.
    ooo: [(u32, u32); MAX_OOO],
    n_ooo: usize,
    /// First sequence number of the segment that was last stored out of order.
    ooo_recent: u32,
    tx_head: usize,
    /// Bytes from snd_una on: sent but not acknowledged, then not yet sent.
    tx_len: usize,
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    snd_max: u32,
    snd_wnd: u32,
    snd_wl1: u32,
    snd_wl2: u32,
    max_wnd: u32,
    snd_shift: u8,
    rcv_shift: u8,
    irs: u32,
    rcv_nxt: u32,
    /// Right edge of the window we last advertised.
    rcv_adv: u32,
    mss: u16,
    cwnd: u32,
    ssthresh: u32,
    dup_acks: u32,
    recover: u32,
    in_recovery: bool,
    /// Both sides offered selective acknowledgements.
    sack_ok: bool,
    /// What the peer holds above snd_una.
    board: Scoreboard,
    /// End of what was sent again in this recovery.
    high_rxt: u32,
    /// The one extra retransmission of the last data was made in this recovery.
    rescued: bool,
    /// The peer has everything that was sent again and nothing after it: the end of the window is lost.
    tail_lost: bool,
    srtt: u64,
    rttvar: u64,
    have_rtt: bool,
    rto: u64,
    rtt_probe: Option<(u32, u64)>,
    rto_at: Option<u64>,
    retries: u32,
    persist_at: Option<u64>,
    persist_shift: u32,
    persist_unanswered: u32,
    syn_due: bool,
    retx_one: bool,
    fin_wanted: bool,
    peer_fin: bool,
    ack_pending: bool,
    rst_due: bool,
    tw_until: Option<u64>,
    orphan: bool,
    orphan_until: u64,
    err: Option<Error>,
    parent: Option<u16>,
    accepted: bool,
    backlog: u8,
    seqno: u32,
}

impl Sock {
    /// A free socket with its receive and send buffers.
    pub fn new(rx: &'static mut [u8], tx: &'static mut [u8]) -> Sock {
        Sock::with_generation(rx, tx, 0)
    }

    fn with_generation(rx: &'static mut [u8], tx: &'static mut [u8], gen_: u32) -> Sock {
        Sock {
            used: false,
            owner: Owner::default(),
            gen_,
            state: State::Closed,
            local_ip: IP_ANY,
            local_port: 0,
            remote_ip: IP_ANY,
            remote_port: 0,
            bound: false,
            spent: false,
            ws_ok: false,
            rx,
            tx,
            rx_head: 0,
            rx_len: 0,
            ooo: [(0, 0); MAX_OOO],
            n_ooo: 0,
            ooo_recent: 0,
            tx_head: 0,
            tx_len: 0,
            iss: 0,
            snd_una: 0,
            snd_nxt: 0,
            snd_max: 0,
            snd_wnd: 0,
            snd_wl1: 0,
            snd_wl2: 0,
            max_wnd: 0,
            snd_shift: 0,
            rcv_shift: 0,
            irs: 0,
            rcv_nxt: 0,
            rcv_adv: 0,
            mss: 536,
            cwnd: 0,
            ssthresh: 0,
            dup_acks: 0,
            recover: 0,
            in_recovery: false,
            sack_ok: false,
            board: Scoreboard::new(),
            high_rxt: 0,
            rescued: false,
            tail_lost: false,
            srtt: 0,
            rttvar: 0,
            have_rtt: false,
            rto: 1000,
            rtt_probe: None,
            rto_at: None,
            retries: 0,
            persist_at: None,
            persist_shift: 0,
            persist_unanswered: 0,
            syn_due: false,
            retx_one: false,
            fin_wanted: false,
            peer_fin: false,
            ack_pending: false,
            rst_due: false,
            tw_until: None,
            orphan: false,
            orphan_until: 0,
            err: None,
            parent: None,
            accepted: false,
            backlog: 0,
            seqno: 0,
        }
    }

    fn flight(&self) -> u32 {
        self.snd_nxt.wrapping_sub(self.snd_una)
    }

    fn fin_in_flight(&self) -> bool {
        self.fin_wanted && gt(self.snd_nxt, self.snd_una.wrapping_add(self.tx_len as u32))
    }

    /// Our FIN is out or still to be sent, and not yet acknowledged.
    fn fin_unacked_state(&self) -> bool {
        matches!(
            self.state,
            State::FinWait1 | State::Closing | State::LastAck
        )
    }

    /// Data bytes (from snd_una on) already sent.
    fn sent_data(&self) -> usize {
        (self.flight() - u32::from(self.fin_in_flight())) as usize
    }

    /// What the congestion window has to cover: data that is on the way.
    fn on_the_way(&self) -> u32 {
        if !self.sack_ok || self.board.is_empty() {
            self.flight()
        } else if self.in_recovery {
            let mss = u32::from(self.mss);
            self.board
                .pipe(self.snd_una, self.snd_nxt, self.high_rxt, mss)
        } else {
            self.flight() - self.board.arrived(self.snd_nxt)
        }
    }

    /// Takes in the SACK blocks of a segment that acknowledges `ack`. True if they say something new.
    /// A block that is not about data after the first missing byte and before the end of what was sent
    /// is ignored.
    fn note_sacks(&mut self, h: &Header) -> bool {
        if !self.sack_ok {
            return false;
        }
        let una = if gt(h.ack, self.snd_una) {
            h.ack
        } else {
            self.snd_una
        };
        self.board.trim(una);
        let mut news = false;
        for &(first, end) in h.sacks.blocks() {
            if gt(first, una) && lt(first, end) && le(end, self.snd_max) {
                news |= self.board.add(first, end);
            }
        }
        news
    }

    /// The ranges received out of order, the one that changed last first (RFC 2018 section 4).
    fn sack_blocks(&self) -> wire::Sacks {
        let mut out = wire::Sacks::default();
        let recent = self.ooo_recent.wrapping_sub(self.rcv_nxt);
        let is_recent = |r: &(u32, u32)| (r.0..r.0 + r.1).contains(&recent);
        let all = &self.ooo[..self.n_ooo];
        let first = all.iter().filter(|r| is_recent(r));
        for r in first.chain(all.iter().filter(|r| !is_recent(r))) {
            let at = self.rcv_nxt.wrapping_add(r.0);
            out.push(at, at.wrapping_add(r.1));
        }
        out
    }

    /// A segment with data went out. It acknowledges what was received in order; what was received
    /// beyond that is only in an acknowledgement of its own.
    fn acked_with_data(&mut self) {
        self.ack_pending &= self.sack_ok && self.n_ooo > 0;
    }

    fn free_rx(&self) -> usize {
        self.rx.len() - self.rx_len
    }

    /// The window to advertise, never smaller than what was promised before.
    fn window(&self) -> u32 {
        let free = self.free_rx() as u32;
        let sh = self.rcv_shift;
        let mut w = (free >> sh) << sh;
        let promised = self.rcv_adv.wrapping_sub(self.rcv_nxt);
        if promised <= free && promised > w {
            w = promised;
        }
        w.min(65535 << sh)
    }

    fn sample_rtt(&mut self, r: u64, cfg: &Config) {
        if self.have_rtt {
            let err = self.srtt.abs_diff(r);
            self.rttvar = (3 * self.rttvar + err) / 4;
            self.srtt = (7 * self.srtt + r) / 8;
        } else {
            self.srtt = r;
            self.rttvar = r / 2;
            self.have_rtt = true;
        }
        let var = (4 * self.rttvar).max(cfg.granularity_ms);
        self.rto = (self.srtt + var).clamp(cfg.min_rto_ms, cfg.max_rto_ms);
    }

    fn clear_timers(&mut self) {
        self.rto_at = None;
        self.persist_at = None;
        self.syn_due = false;
        self.retx_one = false;
        self.tw_until = None;
    }
}

fn shift_for(cap: usize) -> u8 {
    let mut sh = 0;
    while (cap >> sh) > 65535 && sh < wire::MAX_WSCALE {
        sh += 1;
    }
    sh
}

pub struct Tcp {
    cfg: Config,
    socks: &'static mut [Sock],
    rng: ChaCha20Rng,
    isn_key: [u8; 32],
    local_ip: Ipv4,
    seg: [u8; SEG_BUF],
    lo: &'static mut [u8],
    lo_meta: [(Ipv4, Ipv4, u16); LO_SLOTS],
    lo_head: usize,
    lo_len: usize,
    next_seqno: u32,
    chal_window: u64,
    chal_count: u32,
    rst_window: u64,
    rst_count: u32,
    stats: Stats,
}

pub type Out<'a> = &'a mut dyn FnMut(Ipv4, Ipv4, &[u8]) -> Result<(), Error>;

impl Tcp {
    /// Builds the engine. `seed` must come from a real entropy source: it keys the ISN hash and the
    /// port generator. A seed that fails [`rng::seed_looks_random`] is refused (`NoEntropy`), as are
    /// a table that is empty or larger than [`MAX_SOCKETS`], buffers smaller than 1 KiB or larger
    /// than 1 GiB and a loopback area that is too small.
    pub fn new(cfg: Config, storage: Storage, seed: [u8; 32]) -> Result<Tcp, Error> {
        if !rng::seed_looks_random(&seed) {
            return Err(Error::NoEntropy);
        }
        let Storage { socks, lo } = storage;
        if lo.len() < LO_STORAGE {
            return Err(Error::NoSpace);
        }
        if socks.is_empty()
            || socks.len() > MAX_SOCKETS
            || socks
                .iter()
                .flat_map(|s| [s.rx.len(), s.tx.len()])
                .any(|n| !(1024..=1 << 30).contains(&n))
        {
            return Err(Error::BadLength);
        }
        let mut rng = ChaCha20Rng::from_seed(seed);
        let mut isn_key = [0u8; 32];
        rng.fill(&mut isn_key);
        Ok(Tcp {
            cfg,
            socks,
            rng,
            isn_key,
            local_ip: IP_ANY,
            seg: [0; SEG_BUF],
            lo,
            lo_meta: [([0; 4], [0; 4], 0); LO_SLOTS],
            lo_head: 0,
            lo_len: 0,
            next_seqno: 0,
            chal_window: 0,
            chal_count: 0,
            rst_window: 0,
            rst_count: 0,
            stats: Stats::default(),
        })
    }

    /// Ends every connection without a word to its peer and gives the storage back, with all sockets
    /// free, for another engine.
    pub fn into_storage(mut self) -> Storage {
        for i in 0..self.socks.len() {
            self.free(i);
        }
        Storage {
            socks: self.socks,
            lo: self.lo,
        }
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// The job of `owner` has a socket that was closed and is not finished: an owner at a limit may
    /// have room when it is.
    pub fn closing(&self, owner: Owner) -> bool {
        self.socks
            .iter()
            .any(|s| s.used && s.orphan && s.owner.job == owner.job)
    }

    /// Sockets currently allocated (including connections that are closing).
    pub fn in_use(&self) -> usize {
        self.socks.iter().filter(|s| s.used).count()
    }

    /// Our interface address (0.0.0.0 while there is none). Segments to it, and to 127/8, stay inside.
    pub fn set_local_ip(&mut self, ip: Ipv4) {
        let old = self.local_ip;
        self.local_ip = ip;
        if old != IP_ANY && old != ip {
            // connections bound to the address that went away cannot continue
            for i in 0..self.socks.len() {
                let s = &self.socks[i];
                if s.used && s.local_ip == old && s.state != State::Listen {
                    self.fail(i, Error::ConnReset);
                }
            }
        }
    }

    fn is_local(&self, a: Ipv4) -> bool {
        a[0] == 127 || (self.local_ip != IP_ANY && a == self.local_ip)
    }

    fn idx(&self, id: SockId) -> Result<usize, Error> {
        let i = usize::from(id.slot);
        match self.socks.get(i) {
            Some(s) if s.used && s.gen_ == id.gen_ => Ok(i),
            _ => Err(Error::BadSocket),
        }
    }

    fn free(&mut self, i: usize) {
        let s = &mut self.socks[i];
        let gen_ = s.gen_.wrapping_add(1);
        let rx = core::mem::take(&mut s.rx);
        let tx = core::mem::take(&mut s.tx);
        *s = Sock::with_generation(rx, tx, gen_);
    }

    /// Ends a connection with an error the owner will see; an orphan has no owner and is freed.
    fn fail(&mut self, i: usize, e: Error) {
        let s = &mut self.socks[i];
        s.clear_timers();
        s.state = State::Closed;
        s.err = Some(e);
        s.rst_due = false;
        if s.orphan || (s.parent.is_some() && !s.accepted) {
            self.free(i);
        }
    }

    /// A closed connection that can make room, among those `of` picks: the oldest in TIME-WAIT (its
    /// only purpose is to absorb stray segments of the old connection; losing it risks that, not
    /// correctness here), and failing that the oldest in FIN-WAIT-2: everything it sent has been
    /// acknowledged, it only waits for a peer that may never close.
    fn victim(&self, of: impl Fn(&Sock) -> bool) -> Option<usize> {
        let oldest = |state: State, since: fn(&Sock) -> u64| {
            self.socks
                .iter()
                .enumerate()
                .filter(|(_, s)| s.used && s.orphan && s.state == state && of(s))
                .min_by_key(|(_, s)| since(s))
                .map(|(i, _)| i)
        };
        oldest(State::TimeWait, |s| s.tw_until.unwrap_or(0))
            .or_else(|| oldest(State::FinWait2, |s| s.orphan_until))
    }

    /// Gives up one closed connection that `of` picks; false if there is none.
    fn evict(&mut self, of: impl Fn(&Sock) -> bool) -> bool {
        let Some(i) = self.victim(of) else {
            return false;
        };
        self.stats.time_wait_evicted = self.stats.time_wait_evicted.wrapping_add(1);
        self.free(i);
        true
    }

    /// Makes sure `owner` can be charged one more socket. `had` is who is charged for it now, if
    /// the socket exists already.
    fn check_quota(&mut self, owner: Owner, had: Option<Owner>) -> Result<(), Error> {
        let of_process = |s: &Sock| s.used && s.owner.process == owner.process;
        let of_job = |s: &Sock| s.used && s.owner.job == owner.job;
        if had.is_none_or(|h| h.process != owner.process) {
            while self.socks.iter().filter(|s| of_process(s)).count() >= self.cfg.per_process {
                if !self.evict(of_process) {
                    return Err(Error::SocketQuota);
                }
            }
        }
        if had.is_none_or(|h| h.job != owner.job) {
            while self.socks.iter().filter(|s| of_job(s)).count() >= self.cfg.per_job {
                if !self.evict(of_job) {
                    return Err(Error::SocketQuota);
                }
            }
        }
        Ok(())
    }

    /// Makes sure at least `free` sockets are free.
    fn make_room(&mut self, free: usize) -> Result<(), Error> {
        while self.socks.iter().filter(|s| !s.used).count() < free {
            if !self.evict(|_| true) {
                return Err(Error::TooManySockets);
            }
        }
        Ok(())
    }

    /// A free slot, charged to `owner`.
    fn alloc_slot(&mut self, owner: Owner) -> Result<usize, Error> {
        self.check_quota(owner, None)?;
        let reserve = if owner.system {
            0
        } else {
            self.cfg.system_reserve
        };
        self.make_room(reserve.saturating_add(1))?;
        let i = self
            .socks
            .iter()
            .position(|s| !s.used)
            .ok_or(Error::TooManySockets)?;
        let s = &mut self.socks[i];
        s.used = true;
        s.owner = owner;
        s.seqno = self.next_seqno;
        self.next_seqno = self.next_seqno.wrapping_add(1);
        Ok(i)
    }

    fn init_conn_params(&mut self, i: usize) {
        let cfg = self.cfg;
        let s = &mut self.socks[i];
        s.rcv_shift = shift_for(s.rx.len());
        s.rto = cfg.initial_rto_ms;
        s.have_rtt = false;
        s.retries = 0;
        s.cwnd = 0;
        s.ssthresh = u32::MAX >> 1;
    }

    // ---- socket calls ----

    /// A new unconnected socket of the caller of the engine itself (the default [`Owner`]).
    pub fn open(&mut self) -> Result<SockId, Error> {
        self.open_for(Owner::default())
    }

    /// A new unconnected socket, charged to `owner`: `SocketQuota` when the owner has as many as it
    /// may, `TooManySockets` when the table is full (less the reserve, for a process that is not a
    /// system process).
    pub fn open_for(&mut self, owner: Owner) -> Result<SockId, Error> {
        let i = self.alloc_slot(owner)?;
        Ok(SockId {
            slot: i as u16,
            gen_: self.socks[i].gen_,
        })
    }

    fn port_taken(&self, port: u16) -> bool {
        self.socks.iter().any(|s| s.used && s.local_port == port)
    }

    fn ephemeral_port(&mut self) -> Result<u16, Error> {
        for _ in 0..64 {
            let span = u32::from(u16::MAX - EPHEMERAL_LO) + 1;
            let p = EPHEMERAL_LO + (self.rng.next_u32() % span) as u16;
            if !self.port_taken(p) {
                return Ok(p);
            }
        }
        Err(Error::AddrInUse)
    }

    /// Binds to a local address and port (0 = pick a free ephemeral port). The address must be
    /// 0.0.0.0, a loopback address or our own. A port is refused while a listener or another bound
    /// socket holds it (connections left over from a closed listener do not count).
    pub fn bind(&mut self, id: SockId, ip: Ipv4, port: u16) -> Result<(), Error> {
        let i = self.idx(id)?;
        if self.socks[i].bound
            || self.socks[i].spent
            || self.socks[i].state != State::Closed
            || self.socks[i].err.is_some()
        {
            return Err(Error::InvalidState);
        }
        if ip != IP_ANY && !self.is_local(ip) {
            return Err(Error::BadAddress);
        }
        let port = if port == 0 {
            self.ephemeral_port()?
        } else {
            let clash = self.socks.iter().enumerate().any(|(j, o)| {
                j != i
                    && o.used
                    && o.local_port == port
                    && (o.state == State::Listen || (o.bound && o.state == State::Closed))
                    && (o.local_ip == IP_ANY || ip == IP_ANY || o.local_ip == ip)
            });
            if clash {
                return Err(Error::AddrInUse);
            }
            port
        };
        let s = &mut self.socks[i];
        s.local_ip = ip;
        s.local_port = port;
        s.bound = true;
        Ok(())
    }

    /// Makes a bound socket a listener; at most `backlog` (1 to [`MAX_BACKLOG`]) connections are half-open or
    /// waiting to be accepted at any time, further SYNs are dropped.
    pub fn listen(&mut self, id: SockId, backlog: usize) -> Result<(), Error> {
        let i = self.idx(id)?;
        let s = &mut self.socks[i];
        if !s.bound || s.spent || s.state != State::Closed || s.err.is_some() {
            return Err(Error::InvalidState);
        }
        if backlog == 0 || backlog > MAX_BACKLOG {
            return Err(Error::BadLength);
        }
        s.state = State::Listen;
        s.backlog = backlog as u8;
        Ok(())
    }

    /// Starts the three-way handshake to `remote` from `local_ip` (an address of ours or 127.x).
    /// Returns at once; poll [`Tcp::status`] for the outcome.
    pub fn connect(
        &mut self,
        id: SockId,
        now: u64,
        local_ip: Ipv4,
        remote: (Ipv4, u16),
    ) -> Result<(), Error> {
        let i = self.idx(id)?;
        // single use: a closed connection leaves its buffers and, for an accepted socket, its
        // provenance behind, so another connection needs a new socket
        if self.socks[i].spent
            || self.socks[i].state != State::Closed
            || self.socks[i].err.is_some()
        {
            return Err(Error::InvalidState);
        }
        if remote.1 == 0
            || remote.0 == IP_ANY
            || remote.0 == crate::IP_BROADCAST
            || ipv4::is_multicast(remote.0)
        {
            return Err(Error::BadAddress);
        }
        if !self.is_local(local_ip) && local_ip == IP_ANY {
            return Err(Error::NotConfigured);
        }
        let lip = if self.socks[i].bound && self.socks[i].local_ip != IP_ANY {
            self.socks[i].local_ip
        } else {
            local_ip
        };
        let lport = if self.socks[i].bound {
            self.socks[i].local_port
        } else {
            self.ephemeral_port()?
        };
        let dup = self.socks.iter().enumerate().any(|(j, o)| {
            j != i
                && o.used
                && o.state != State::Closed
                && o.state != State::Listen
                && o.local_port == lport
                && o.local_ip == lip
                && o.remote_port == remote.1
                && o.remote_ip == remote.0
        });
        if dup {
            return Err(Error::AddrInUse);
        }
        let iss = self.isn(now, lip, lport, remote.0, remote.1);
        self.init_conn_params(i);
        let s = &mut self.socks[i];
        s.local_ip = lip;
        s.local_port = lport;
        s.remote_ip = remote.0;
        s.remote_port = remote.1;
        s.iss = iss;
        s.snd_una = iss;
        s.snd_nxt = iss;
        s.snd_max = iss;
        s.recover = iss;
        s.snd_shift = 0;
        s.spent = true;
        s.state = State::SynSent;
        s.syn_due = true;
        Ok(())
    }

    /// Takes the oldest finished connection of a listener; it stays charged to the listener's owner.
    pub fn accept(&mut self, id: SockId) -> Result<(SockId, (Ipv4, u16)), Error> {
        let owner = self.socks[self.idx(id)?].owner;
        self.accept_for(id, owner)
    }

    /// Like [`Tcp::accept`], but the connection is charged to `owner` from now on. An owner at its
    /// limit gets `SocketQuota`, and one that is not a system process gets `TooManySockets` when it
    /// would take over a system process's socket while less than the reserve is free. In both cases
    /// the connection goes on waiting.
    pub fn accept_for(&mut self, id: SockId, owner: Owner) -> Result<(SockId, (Ipv4, u16)), Error> {
        let l = self.idx(id)?;
        if self.socks[l].state != State::Listen {
            return Err(Error::InvalidState);
        }
        let c = (0..self.socks.len())
            .filter(|&j| {
                let s = &self.socks[j];
                s.used && s.parent == Some(l as u16) && !s.accepted && s.state != State::SynRcvd
            })
            .min_by_key(|&j| self.socks[j].seqno)
            .ok_or(Error::WouldBlock)?;
        // room is made only among closed connections, so `c` stays where it is
        let had = self.socks[c].owner;
        self.check_quota(owner, Some(had))?;
        if had.system && !owner.system {
            // the slot was taken without regard to the reserve, which must be whole without it
            self.make_room(self.cfg.system_reserve)?;
        }
        let s = &mut self.socks[c];
        s.owner = owner;
        s.accepted = true;
        s.parent = None;
        Ok((
            SockId {
                slot: c as u16,
                gen_: s.gen_,
            },
            (s.remote_ip, s.remote_port),
        ))
    }

    /// How many bytes [`Tcp::send`] would take now, at least 1 (`WouldBlock`: none).
    pub fn room(&self, id: SockId) -> Result<usize, Error> {
        let s = &self.socks[self.idx(id)?];
        if let Some(e) = s.err {
            return Err(e);
        }
        match s.state {
            State::Established | State::CloseWait => {}
            State::SynSent | State::SynRcvd => return Err(Error::NotConnected),
            State::Closed | State::Listen => return Err(Error::NotConnected),
            _ => return Err(Error::Closed),
        }
        match s.tx.len() - s.tx_len {
            0 => Err(Error::WouldBlock),
            free => Ok(free),
        }
    }

    /// Queues data for sending; returns how many bytes were taken (0 is never returned for a
    /// non-empty buffer: a full buffer is `WouldBlock`).
    pub fn send(&mut self, id: SockId, data: &[u8]) -> Result<usize, Error> {
        let room = self.room(id);
        if data.is_empty() && matches!(room, Ok(_) | Err(Error::WouldBlock)) {
            return Ok(0);
        }
        let n = room?.min(data.len());
        let i = self.idx(id)?;
        let s = &mut self.socks[i];
        let at = s.tx_head + s.tx_len;
        ring_write(s.tx, at, &data[..n]);
        s.tx_len += n;
        Ok(n)
    }

    /// How many bytes were received and not read yet.
    pub fn unread(&self, id: SockId) -> Result<usize, Error> {
        Ok(self.socks[self.idx(id)?].rx_len)
    }

    /// Reads received data. `Ok(0)` means the peer closed its side and everything was read; a
    /// connection that was reset reports the error once the buffered data is gone.
    pub fn recv(&mut self, id: SockId, out: &mut [u8]) -> Result<usize, Error> {
        let i = self.idx(id)?;
        let s = &mut self.socks[i];
        if s.rx_len > 0 && !out.is_empty() {
            let n = s.rx_len.min(out.len());
            ring_read(s.rx, s.rx_head, &mut out[..n]);
            s.rx_head = (s.rx_head + n) % s.rx.len();
            s.rx_len -= n;
            return Ok(n);
        }
        if let Some(e) = s.err.take() {
            return Err(e);
        }
        match s.state {
            State::Closed | State::Listen | State::SynSent | State::SynRcvd if !s.peer_fin => {
                if s.state == State::Closed || s.state == State::Listen {
                    Err(Error::NotConnected)
                } else {
                    Err(Error::WouldBlock)
                }
            }
            _ if s.peer_fin => Ok(0),
            _ if out.is_empty() => Ok(0),
            _ => Err(Error::WouldBlock),
        }
    }

    /// Closes the sending direction: everything queued is sent, then a FIN.
    pub fn shutdown_write(&mut self, id: SockId) -> Result<(), Error> {
        let i = self.idx(id)?;
        let s = &mut self.socks[i];
        if let Some(e) = s.err {
            return Err(e);
        }
        match s.state {
            State::Established => {
                s.state = State::FinWait1;
                s.fin_wanted = true;
            }
            State::CloseWait => {
                s.state = State::LastAck;
                s.fin_wanted = true;
            }
            State::FinWait1
            | State::FinWait2
            | State::Closing
            | State::LastAck
            | State::TimeWait => {}
            _ => return Err(Error::NotConnected),
        }
        Ok(())
    }

    /// Releases the socket. A connection finishes in the background: queued data is delivered and a
    /// FIN sent (an orphan, bounded by the linger time), unless unread data is discarded, in which
    /// case the peer is reset.
    pub fn close(&mut self, id: SockId, now: u64) -> Result<(), Error> {
        let i = self.idx(id)?;
        match self.socks[i].state {
            State::Closed | State::SynSent => self.free(i),
            State::Listen => {
                for j in 0..self.socks.len() {
                    let c = &mut self.socks[j];
                    if c.used && c.parent == Some(i as u16) && !c.accepted {
                        c.parent = None;
                        c.orphan = true;
                        c.rst_due = true;
                    }
                }
                self.free(i);
            }
            State::SynRcvd => {
                let s = &mut self.socks[i];
                s.orphan = true;
                s.rst_due = true;
            }
            State::Established | State::CloseWait => {
                let s = &mut self.socks[i];
                s.orphan = true;
                s.orphan_until = now + self.cfg.orphan_linger_ms;
                if s.rx_len > 0 {
                    s.rst_due = true; // unread data is thrown away: tell the peer
                } else {
                    s.state = if s.state == State::Established {
                        State::FinWait1
                    } else {
                        State::LastAck
                    };
                    s.fin_wanted = true;
                }
            }
            State::FinWait1
            | State::FinWait2
            | State::Closing
            | State::LastAck
            | State::TimeWait => {
                let s = &mut self.socks[i];
                s.orphan = true;
                s.orphan_until = now + self.cfg.orphan_linger_ms;
                if s.state == State::FinWait2 {
                    s.orphan_until = now + self.cfg.fin_wait2_ms;
                }
                if s.rx_len > 0 {
                    s.rst_due = true;
                }
            }
        }
        Ok(())
    }

    /// Drops the connection with a RST (sent on the next poll) and releases the socket.
    pub fn abort(&mut self, id: SockId) -> Result<(), Error> {
        let i = self.idx(id)?;
        match self.socks[i].state {
            State::Closed | State::Listen | State::SynSent => self.free(i),
            _ => {
                let s = &mut self.socks[i];
                s.orphan = true;
                s.rst_due = true;
            }
        }
        Ok(())
    }

    pub fn status(&self, id: SockId) -> Result<Status, Error> {
        let i = self.idx(id)?;
        let s = &self.socks[i];
        let writable = match s.state {
            State::Established | State::CloseWait => s.tx.len() - s.tx_len,
            _ => 0,
        };
        let acceptable = s.state == State::Listen
            && self.socks.iter().any(|c| {
                c.used && c.parent == Some(i as u16) && !c.accepted && c.state != State::SynRcvd
            });
        Ok(Status {
            state: s.state,
            readable: s.rx_len,
            writable,
            eof: s.peer_fin && s.rx_len == 0,
            acceptable,
            error: s.err,
            local: (s.local_ip, s.local_port),
            remote: (s.remote_ip, s.remote_port),
        })
    }

    pub fn info(&self, id: SockId) -> Result<Info, Error> {
        let i = self.idx(id)?;
        let s = &self.socks[i];
        Ok(Info {
            cwnd: s.cwnd,
            ssthresh: s.ssthresh,
            rto_ms: s.rto,
            srtt_ms: s.have_rtt.then_some(s.srtt),
            snd_una: s.snd_una,
            snd_nxt: s.snd_nxt,
            rcv_nxt: s.rcv_nxt,
            snd_wnd: s.snd_wnd,
            mss: s.mss,
            snd_shift: s.snd_shift,
            rcv_shift: s.rcv_shift,
            in_recovery: s.in_recovery,
            ooo_ranges: s.n_ooo,
        })
    }

    /// RFC 6528: ISN = M + F(local, remote, secret), M a 4 microsecond counter.
    fn isn(&self, now: u64, lip: Ipv4, lport: u16, rip: Ipv4, rport: u16) -> u32 {
        let mut nonce = [0u8; 12];
        nonce[0..4].copy_from_slice(&lip);
        nonce[4..8].copy_from_slice(&rip);
        nonce[8..10].copy_from_slice(&lport.to_be_bytes());
        nonce[10..12].copy_from_slice(&rport.to_be_bytes());
        let b = rng::block(&self.isn_key, 0, &nonce);
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]).wrapping_add((now.wrapping_mul(250)) as u32)
    }

    // ---- receive ----

    /// Processes one segment received from the network (or from the loopback queue). The IP layer
    /// has validated the addresses. Errors name why a segment was dropped before it reached a
    /// socket; segments a socket drops or answers are not errors.
    pub fn rx_segment(
        &mut self,
        now: u64,
        src: Ipv4,
        dst: Ipv4,
        seg: &[u8],
        out: Out<'_>,
    ) -> Result<(), Error> {
        let (h, data) = wire::parse(seg, src, dst)?;
        self.input(now, src, dst, &h, data, out);
        self.drain_lo(now, out);
        Ok(())
    }

    fn find_conn(&self, lip: Ipv4, lport: u16, rip: Ipv4, rport: u16) -> Option<usize> {
        (0..self.socks.len()).find(|&i| {
            let s = &self.socks[i];
            s.used
                && !matches!(s.state, State::Closed | State::Listen)
                && s.local_port == lport
                && s.remote_port == rport
                && s.local_ip == lip
                && s.remote_ip == rip
        })
    }

    fn find_listener(&self, ip: Ipv4, port: u16) -> Option<usize> {
        (0..self.socks.len()).find(|&i| {
            let s = &self.socks[i];
            s.used
                && s.state == State::Listen
                && s.local_port == port
                && (s.local_ip == IP_ANY || s.local_ip == ip)
        })
    }

    fn input(&mut self, now: u64, src: Ipv4, dst: Ipv4, h: &Header, data: &[u8], out: Out<'_>) {
        self.stats.segs_in = self.stats.segs_in.wrapping_add(1);
        if let Some(i) = self.find_conn(dst, h.dst_port, src, h.src_port) {
            let s = &self.socks[i];
            // not while somebody holds the socket (it was shut down, not closed): its slot is not
            // ours to give away, and the SYN gets a challenge ACK like on any other connection
            let reopen = s.state == State::TimeWait
                && s.orphan
                && h.has(SYN)
                && !h.has(ACK)
                && gt(h.seq, s.rcv_nxt)
                && self.find_listener(dst, h.dst_port).is_some();
            if !reopen {
                if self.socks[i].state == State::SynSent {
                    self.input_syn_sent(i, now, h, out);
                } else {
                    self.input_sync(i, now, h, data, out);
                }
                self.output(i, now, out);
                return;
            }
            // RFC 9293: a new SYN with a higher sequence number may reopen a TIME-WAIT connection
            self.free(i);
        }
        if let Some(l) = self.find_listener(dst, h.dst_port) {
            self.input_listen(l, now, src, dst, h, out);
            return;
        }
        if !h.has(RST) {
            self.send_reset(now, dst, src, h, data.len(), out);
        }
    }

    fn input_listen(&mut self, l: usize, now: u64, src: Ipv4, dst: Ipv4, h: &Header, out: Out<'_>) {
        if h.has(RST) {
            return;
        }
        if h.has(ACK) {
            self.send_reset(now, dst, src, h, 0, out);
            return;
        }
        if !h.has(SYN) {
            return;
        }
        let waiting = self
            .socks
            .iter()
            .filter(|c| c.used && c.parent == Some(l as u16) && !c.accepted)
            .count();
        if waiting >= usize::from(self.socks[l].backlog) {
            self.stats.syn_dropped = self.stats.syn_dropped.wrapping_add(1);
            return;
        }
        let Ok(c) = self.alloc_slot(self.socks[l].owner) else {
            self.stats.syn_dropped = self.stats.syn_dropped.wrapping_add(1);
            return;
        };
        let iss = self.isn(now, dst, h.dst_port, src, h.src_port);
        let s = &mut self.socks[c];
        s.local_ip = dst;
        s.local_port = h.dst_port;
        s.remote_ip = src;
        s.remote_port = h.src_port;
        s.bound = true;
        s.spent = true;
        s.parent = Some(l as u16);
        s.state = State::SynRcvd;
        s.irs = h.seq;
        s.rcv_nxt = h.seq.wrapping_add(1);
        s.iss = iss;
        s.snd_una = iss;
        s.snd_nxt = iss;
        s.snd_max = iss;
        s.recover = iss;
        s.syn_due = true;
        self.init_conn_params(c);
        self.apply_syn_options(c, h);
        self.output(c, now, out);
    }

    /// Takes the peer's SYN options: MSS, the window scale (ours is used only if it sent one) and
    /// whether it knows selective acknowledgements.
    fn apply_syn_options(&mut self, i: usize, h: &Header) {
        let sack = self.cfg.sack;
        let s = &mut self.socks[i];
        s.sack_ok = sack && h.sack_permitted;
        s.mss = h.mss.map_or(536, |m| m.min(MSS)).max(64);
        s.rcv_adv = s.rcv_nxt;
        s.ws_ok = h.wscale.is_some();
        match h.wscale {
            Some(w) => s.snd_shift = w,
            None => {
                s.snd_shift = 0;
                s.rcv_shift = 0;
            }
        }
        s.snd_wnd = u32::from(h.window);
        s.max_wnd = s.max_wnd.max(s.snd_wnd);
    }

    fn become_established(&mut self, i: usize, now: u64, h: &Header) {
        let cfg = self.cfg;
        let s = &mut self.socks[i];
        s.state = State::Established;
        s.snd_una = h.ack;
        if lt(s.snd_nxt, s.snd_una) {
            s.snd_nxt = s.snd_una;
        }
        s.snd_wl1 = h.seq;
        s.snd_wl2 = h.ack;
        let m = u32::from(s.mss);
        s.cwnd = (4 * m).min((2 * m).max(4380));
        s.rto_at = None;
        s.syn_due = false;
        if let Some((_, t)) = s.rtt_probe.take()
            && s.retries == 0
        {
            s.sample_rtt(now.saturating_sub(t), &cfg);
        }
        if s.retries > 0 {
            // RFC 6298 section 5.7
            s.rto = s.rto.max(3000);
        }
        s.retries = 0;
    }

    fn input_syn_sent(&mut self, i: usize, now: u64, h: &Header, out: Out<'_>) {
        let (iss, snd_nxt) = (self.socks[i].iss, self.socks[i].snd_nxt);
        let ack_ok = h.has(ACK) && gt(h.ack, iss) && le(h.ack, snd_nxt);
        if h.has(ACK) && !ack_ok {
            if !h.has(RST) {
                let (l, r) = (self.socks[i].local_ip, self.socks[i].remote_ip);
                self.send_reset(now, l, r, h, 0, out);
            }
            return;
        }
        if h.has(RST) {
            if ack_ok {
                self.fail(i, Error::ConnRefused);
            }
            return;
        }
        if !h.has(SYN) {
            return;
        }
        {
            let s = &mut self.socks[i];
            s.irs = h.seq;
            s.rcv_nxt = h.seq.wrapping_add(1);
        }
        self.apply_syn_options(i, h);
        if ack_ok {
            self.become_established(i, now, h);
            self.socks[i].ack_pending = true;
        } else {
            // simultaneous open: answer with SYN-ACK
            let s = &mut self.socks[i];
            s.state = State::SynRcvd;
            s.syn_due = true;
            s.rto_at = None;
        }
    }

    fn challenge_ack(&mut self, i: usize, now: u64) {
        if now.saturating_sub(self.chal_window) >= 1000 {
            self.chal_window = now;
            self.chal_count = 0;
        }
        if self.chal_count >= self.cfg.challenge_per_s {
            self.stats.challenge_suppressed = self.stats.challenge_suppressed.wrapping_add(1);
            return;
        }
        self.chal_count += 1;
        self.stats.challenge_acks = self.stats.challenge_acks.wrapping_add(1);
        self.socks[i].ack_pending = true;
    }

    fn input_sync(&mut self, i: usize, now: u64, h: &Header, data: &[u8], out: Out<'_>) {
        let (state, rcv_nxt, wnd) = {
            let s = &self.socks[i];
            (s.state, s.rcv_nxt, s.window())
        };
        let in_window = |seq: u32| seq.wrapping_sub(rcv_nxt) < wnd;
        // RFC 5961 section 3: a RST counts only at exactly rcv_nxt
        if h.has(RST) {
            if state == State::TimeWait {
                return; // RFC 1337: TIME-WAIT is not shortened by a RST
            }
            if h.seq == rcv_nxt {
                if state == State::SynRcvd && self.socks[i].parent.is_some() {
                    self.socks[i].orphan = true; // never reached the owner: just discard
                    self.fail(i, Error::ConnReset);
                } else {
                    let e = if state == State::SynRcvd {
                        Error::ConnRefused
                    } else {
                        Error::ConnReset
                    };
                    self.fail(i, e);
                }
            } else if in_window(h.seq) {
                self.challenge_ack(i, now);
            }
            return;
        }
        // RFC 5961 section 4: a SYN on a synchronised connection is never accepted
        if h.has(SYN) {
            if state == State::SynRcvd && h.seq == self.socks[i].irs {
                self.socks[i].syn_due = true; // the peer did not get our SYN-ACK
            } else {
                self.challenge_ack(i, now);
            }
            return;
        }
        let seg_len = data.len() as u32 + u32::from(h.has(FIN));
        let acceptable = if seg_len == 0 {
            if wnd == 0 {
                h.seq == rcv_nxt
            } else {
                in_window(h.seq)
            }
        } else {
            wnd != 0 && (in_window(h.seq) || in_window(h.seq.wrapping_add(seg_len - 1)))
        };
        if !acceptable {
            let s = &mut self.socks[i];
            s.ack_pending = true;
            if state == State::TimeWait && h.has(FIN) {
                s.tw_until = Some(now + 2 * self.cfg.msl_ms);
            }
            return;
        }
        if !h.has(ACK) {
            return;
        }
        let ack = h.ack;
        // SYN-RECEIVED: the ACK of our SYN completes the handshake
        if state == State::SynRcvd {
            let s = &self.socks[i];
            if gt(ack, s.iss) && le(ack, s.snd_nxt) {
                let mut hh = *h;
                hh.window = h.window;
                self.become_established(i, now, &hh);
                let s = &mut self.socks[i];
                s.snd_wnd = u32::from(h.window) << s.snd_shift;
                s.max_wnd = s.max_wnd.max(s.snd_wnd);
            } else {
                // not an ACK of our SYN-ACK: refuse with a RST at that sequence number
                let (l, r) = (s.local_ip, s.remote_ip);
                self.send_reset(now, l, r, h, data.len(), out);
                return;
            }
        } else if !self.process_ack(i, now, h, data) {
            return;
        }
        self.process_text(i, now, h, data);
    }

    /// ACK processing of a synchronised connection. Returns false when the segment must be dropped.
    fn process_ack(&mut self, i: usize, now: u64, h: &Header, data: &[u8]) -> bool {
        let cfg = self.cfg;
        let s = &mut self.socks[i];
        let ack = h.ack;
        if s.state == State::TimeWait {
            return true;
        }
        // RFC 5961 section 5: acks of unsent data and acks too far in the past are challenged
        if gt(ack, s.snd_max) || lt(ack, s.snd_una.wrapping_sub(s.max_wnd)) {
            self.challenge_ack(i, now);
            return false;
        }
        let s = &mut self.socks[i];
        s.persist_unanswered = 0;
        let mss = u32::from(s.mss);
        let wnd_new = u32::from(h.window) << s.snd_shift;
        let news = s.note_sacks(h);
        if gt(ack, s.snd_una) {
            let acked = ack.wrapping_sub(s.snd_una);
            let data_end = s.tx_len as u32;
            let fin_acked = s.fin_wanted && acked > data_end;
            let data_acked = acked.min(data_end);
            s.tx_head = (s.tx_head + data_acked as usize) % s.tx.len();
            s.tx_len -= data_acked as usize;
            s.snd_una = ack;
            if lt(s.snd_nxt, ack) {
                s.snd_nxt = ack;
            }
            if let Some((seq, t)) = s.rtt_probe
                && ge(ack, seq)
            {
                s.rtt_probe = None;
                s.sample_rtt(now.saturating_sub(t), &cfg);
            }
            let flight = s.flight();
            if s.in_recovery {
                if gt(ack, s.recover) {
                    // full acknowledgement: leave fast recovery (RFC 6582 section 3.2 step 3)
                    s.in_recovery = false;
                    s.dup_acks = 0;
                    s.cwnd = s.ssthresh.min(flight.max(mss) + mss);
                } else if s.sack_ok {
                    // what was sent again has arrived and the segment after it, which was sent
                    // before, has not: it is lost even if the peer reports nothing beyond it
                    if ge(ack, s.high_rxt) {
                        s.retx_one = true;
                        s.tail_lost |= s.board.is_empty();
                    }
                } else {
                    // partial acknowledgement: retransmit the next hole, deflate
                    s.retx_one = true;
                    s.cwnd = s.cwnd.saturating_sub(data_acked);
                    if data_acked >= mss {
                        s.cwnd = s.cwnd.saturating_add(mss);
                    }
                    s.cwnd = s.cwnd.min(MAX_CWND);
                }
            } else {
                s.dup_acks = 0;
                if s.cwnd < s.ssthresh {
                    s.cwnd = s.cwnd.saturating_add(data_acked.min(mss)); // slow start, RFC 3465 with L = 1
                } else {
                    s.cwnd = s.cwnd.saturating_add((mss * mss / s.cwnd.max(1)).max(1));
                }
                s.cwnd = s.cwnd.min(MAX_CWND);
            }
            s.retries = 0;
            s.rto_at = if s.flight() > 0 || s.fin_in_flight() {
                Some(now + s.rto)
            } else {
                None
            };
            // window update (RFC 9293 section 3.10.7.4)
            if lt(s.snd_wl1, h.seq) || (s.snd_wl1 == h.seq && le(s.snd_wl2, ack)) {
                s.snd_wnd = wnd_new;
                s.snd_wl1 = h.seq;
                s.snd_wl2 = ack;
                s.max_wnd = s.max_wnd.max(wnd_new);
            }
            if fin_acked {
                self.fin_acked(i, now);
            }
        } else if ack == s.snd_una {
            // a duplicate acknowledgement (RFC 5681 section 2) must not carry data or change the
            // window, and something must be outstanding. With selective acknowledgements it is one that
            // reports more data (RFC 6675 section 2).
            let is_dup = s.flight() > 0
                && s.rto_at.is_some()
                && if s.sack_ok {
                    news
                } else {
                    data.is_empty() && !h.has(FIN) && wnd_new == s.snd_wnd
                };
            if lt(s.snd_wl1, h.seq) || (s.snd_wl1 == h.seq && le(s.snd_wl2, ack)) {
                s.snd_wnd = wnd_new;
                s.snd_wl1 = h.seq;
                s.snd_wl2 = ack;
                s.max_wnd = s.max_wnd.max(wnd_new);
            }
            if is_dup {
                s.dup_acks = s.dup_acks.saturating_add(1);
                if s.sack_ok {
                    // decided below, also for an acknowledgement that is no duplicate
                } else if s.in_recovery {
                    s.cwnd = s.cwnd.saturating_add(mss).min(MAX_CWND); // window inflation
                } else if s.dup_acks == 3 && gt(ack, s.recover) {
                    let flight = s.flight();
                    s.ssthresh = (flight / 2).max(2 * mss);
                    s.recover = s.snd_max.wrapping_sub(1);
                    s.cwnd = s.ssthresh + 3 * mss;
                    s.in_recovery = true;
                    s.retx_one = true;
                    s.rtt_probe = None;
                    self.stats.fast_retx = self.stats.fast_retx.wrapping_add(1);
                }
            }
        }
        let s = &mut self.socks[i];
        if !s.in_recovery
            && !s.board.is_empty()
            && s.flight() > 0
            && gt(s.snd_una, s.recover)
            && (s.dup_acks >= 3 || s.board.first_lost(mss))
        {
            // RFC 6675 section 5 step 4; output sends the first segment again and then what fits
            s.ssthresh = (s.flight().min(s.cwnd) / 2).max(2 * mss);
            s.cwnd = s.ssthresh;
            s.recover = s.snd_max.wrapping_sub(1);
            s.in_recovery = true;
            s.high_rxt = s.snd_una;
            s.rescued = false;
            s.tail_lost = false;
            s.retx_one = true;
            s.rtt_probe = None;
            self.stats.fast_retx = self.stats.fast_retx.wrapping_add(1);
        }
        if s.snd_wnd > 0 {
            s.persist_at = None;
            s.persist_shift = 0;
        }
        true
    }

    /// Our FIN was acknowledged.
    fn fin_acked(&mut self, i: usize, now: u64) {
        let (msl, fw2) = (self.cfg.msl_ms, self.cfg.fin_wait2_ms);
        let s = &mut self.socks[i];
        match s.state {
            State::FinWait1 => {
                s.state = State::FinWait2;
                if s.orphan {
                    s.orphan_until = now + fw2;
                }
            }
            State::Closing => {
                s.state = State::TimeWait;
                s.clear_timers();
                s.tw_until = Some(now + 2 * msl);
            }
            State::LastAck => {
                s.state = State::Closed;
                s.clear_timers();
                if s.orphan {
                    self.free(i);
                }
            }
            _ => {}
        }
    }

    /// Data and FIN of an acceptable segment.
    fn process_text(&mut self, i: usize, now: u64, h: &Header, data: &[u8]) {
        let msl2 = 2 * self.cfg.msl_ms;
        let s = &mut self.socks[i];
        if !s.used {
            return;
        }
        let mut seq = h.seq;
        let mut d = data;
        let mut fin = h.has(FIN);
        if !matches!(
            s.state,
            State::Established | State::FinWait1 | State::FinWait2
        ) {
            // after the peer's FIN nothing more may arrive; the segment is just acknowledged
            if !d.is_empty() || fin {
                s.ack_pending = true;
            }
            return;
        }
        if s.orphan && !d.is_empty() {
            // nobody can read this data: the owner closed, so the peer is reset
            s.rst_due = true;
            return;
        }
        if lt(seq, s.rcv_nxt) {
            let skip = s.rcv_nxt.wrapping_sub(seq) as usize;
            if skip > d.len() {
                d = &[];
                fin = false; // the FIN was already taken
            } else {
                d = &d[skip..];
            }
            seq = s.rcv_nxt;
            s.ack_pending = true;
        }
        let free = s.free_rx();
        let off = seq.wrapping_sub(s.rcv_nxt) as usize;
        if off >= free && !(off == 0 && d.is_empty()) {
            s.ack_pending = true;
            return; // beyond the window
        }
        let room = free - off.min(free);
        if d.len() > room {
            d = &d[..room];
            fin = false;
        }
        if !d.is_empty() {
            s.ack_pending = true;
            let at = s.rx_head + s.rx_len + off;
            ring_write(s.rx, at, d);
            if off == 0 {
                let mut adv = d.len() as u32;
                // merge ranges that are now contiguous
                let mut k = 0;
                while k < s.n_ooo && s.ooo[k].0 <= adv {
                    adv = adv.max(s.ooo[k].0 + s.ooo[k].1);
                    k += 1;
                }
                s.ooo.copy_within(k..s.n_ooo, 0);
                s.n_ooo -= k;
                for r in s.ooo[..s.n_ooo].iter_mut() {
                    r.0 -= adv;
                }
                s.rx_len += adv as usize;
                s.rcv_nxt = s.rcv_nxt.wrapping_add(adv);
                if adv as usize != d.len() {
                    fin = false; // a FIN inside the merged data cannot be valid
                }
            } else if !Self::ooo_insert(s, off as u32, d.len() as u32) {
                self.stats.ooo_dropped = self.stats.ooo_dropped.wrapping_add(1);
            } else {
                s.ooo_recent = seq;
                self.stats.ooo_stored = self.stats.ooo_stored.wrapping_add(1);
            }
        }
        let s = &mut self.socks[i];
        if fin && off == 0 {
            s.rcv_nxt = s.rcv_nxt.wrapping_add(1);
            s.peer_fin = true;
            s.ack_pending = true;
            match s.state {
                State::Established => s.state = State::CloseWait,
                State::FinWait1 => {
                    s.state = State::Closing;
                }
                State::FinWait2 => {
                    s.state = State::TimeWait;
                    s.clear_timers();
                    s.tw_until = Some(now + msl2);
                }
                _ => {}
            }
        }
    }

    /// Adds [off, off+len) to the hole list, merging overlapping and adjacent ranges. Returns false
    /// (and stores nothing) when the list is full.
    fn ooo_insert(s: &mut Sock, off: u32, len: u32) -> bool {
        let (mut lo, mut hi) = (off, off + len);
        let mut merged = [(0u32, 0u32); MAX_OOO + 1];
        let mut n = 0;
        let mut placed = false;
        for k in 0..s.n_ooo {
            let (o, l) = s.ooo[k];
            let (a, b) = (o, o + l);
            if b < lo {
                merged[n] = (a, b - a);
                n += 1;
            } else if a > hi {
                if !placed {
                    merged[n] = (lo, hi - lo);
                    n += 1;
                    placed = true;
                }
                merged[n] = (a, b - a);
                n += 1;
            } else {
                lo = lo.min(a);
                hi = hi.max(b);
            }
        }
        if !placed {
            merged[n] = (lo, hi - lo);
            n += 1;
        }
        if n > MAX_OOO {
            return false;
        }
        s.ooo[..n].copy_from_slice(&merged[..n]);
        s.n_ooo = n;
        true
    }

    fn send_reset(
        &mut self,
        now: u64,
        local: Ipv4,
        remote: Ipv4,
        h: &Header,
        data_len: usize,
        out: Out<'_>,
    ) {
        if now.saturating_sub(self.rst_window) >= 1000 {
            self.rst_window = now;
            self.rst_count = 0;
        }
        if self.rst_count >= self.cfg.rst_per_s {
            self.stats.rsts_suppressed = self.stats.rsts_suppressed.wrapping_add(1);
            return;
        }
        self.rst_count += 1;
        let (seq, ack, flags) = if h.has(ACK) {
            (h.ack, 0, RST)
        } else {
            let len = data_len as u32 + u32::from(h.has(SYN)) + u32::from(h.has(FIN));
            (0, h.seq.wrapping_add(len), RST | ACK)
        };
        let rh = Header {
            src_port: h.dst_port,
            dst_port: h.src_port,
            seq,
            ack,
            flags,
            ..Header::default()
        };
        if let Ok(n) = wire::finish(&mut self.seg, local, remote, &rh, 0) {
            self.stats.rsts_sent = self.stats.rsts_sent.wrapping_add(1);
            let _ = self.deliver(local, remote, n, out);
        }
    }

    // ---- transmit ----

    /// Hands the segment in self.seg to its destination: the loopback queue for local addresses,
    /// otherwise the caller's callback.
    fn deliver(&mut self, src: Ipv4, dst: Ipv4, n: usize, out: Out<'_>) -> Result<(), Error> {
        if self.is_local(dst) {
            self.stats.segs_out = self.stats.segs_out.wrapping_add(1);
            if self.lo_len == LO_SLOTS {
                self.stats.lo_dropped = self.stats.lo_dropped.wrapping_add(1); // a full queue behaves like a full link: the segment is lost
                return Ok(());
            }
            let slot = (self.lo_head + self.lo_len) % LO_SLOTS;
            self.lo[slot * SEG_BUF..slot * SEG_BUF + n].copy_from_slice(&self.seg[..n]);
            self.lo_meta[slot] = (src, dst, n as u16);
            self.lo_len += 1;
            return Ok(());
        }
        out(src, dst, &self.seg[..n])?;
        self.stats.segs_out = self.stats.segs_out.wrapping_add(1);
        Ok(())
    }

    fn drain_lo(&mut self, now: u64, out: Out<'_>) {
        let mut tmp = [0u8; SEG_BUF];
        let mut budget = 4 * LO_SLOTS;
        while self.lo_len > 0 && budget > 0 {
            budget -= 1;
            let slot = self.lo_head;
            let (src, dst, n) = self.lo_meta[slot];
            let n = usize::from(n);
            tmp[..n].copy_from_slice(&self.lo[slot * SEG_BUF..slot * SEG_BUF + n]);
            self.lo_head = (slot + 1) % LO_SLOTS;
            self.lo_len -= 1;
            if let Ok((h, data)) = wire::parse(&tmp[..n], src, dst) {
                self.input(now, src, dst, &h, data, out);
            }
        }
    }

    fn send_seg(&mut self, i: usize, t: Tx, out: Out<'_>) -> Result<(), Error> {
        let (l, r, n) = {
            let Tcp {
                socks, seg, cfg, ..
            } = self;
            let s = &mut socks[i];
            let syn = t.flags & SYN != 0;
            let mut h = Header {
                src_port: s.local_port,
                dst_port: s.remote_port,
                seq: t.seq,
                ack: if t.flags & ACK != 0 { s.rcv_nxt } else { 0 },
                flags: t.flags,
                ..Header::default()
            };
            if syn {
                h.mss = Some(MSS);
                if s.state == State::SynSent || s.ws_ok {
                    h.wscale = Some(s.rcv_shift);
                }
                h.sack_permitted = s.sack_ok || (s.state == State::SynSent && cfg.sack);
                h.window = s.free_rx().min(65535) as u16;
            } else {
                h.window = (s.window() >> s.rcv_shift) as u16;
            }
            if t.flags == ACK && t.len == 0 && s.sack_ok {
                h.sacks = s.sack_blocks();
            }
            let hl = wire::header_len(&h);
            if t.len > 0 {
                ring_read(s.tx, s.tx_head + t.off, &mut seg[hl..hl + t.len]);
            }
            let n = wire::finish(seg, s.local_ip, s.remote_ip, &h, t.len)?;
            if t.flags & ACK != 0 {
                let w = if syn {
                    u32::from(h.window)
                } else {
                    u32::from(h.window) << s.rcv_shift
                };
                let edge = s.rcv_nxt.wrapping_add(w);
                if gt(edge, s.rcv_adv) {
                    s.rcv_adv = edge;
                }
            }
            (s.local_ip, s.remote_ip, n)
        };
        self.deliver(l, r, n, out)
    }

    /// Interprets the result of a send. `early` connections (handshake) fail on routing errors; for
    /// established ones a segment that cannot be sent is a lost segment and the timers cover it.
    fn classify(&mut self, i: usize, r: Result<(), Error>, early: bool) -> Flow {
        match r {
            Ok(()) => Flow::Sent,
            Err(Error::NeedArp) => Flow::Retry,
            Err(e) if early => {
                self.fail(i, e);
                Flow::Dead
            }
            Err(_) => Flow::Sent,
        }
    }

    fn output(&mut self, i: usize, now: u64, out: Out<'_>) {
        if !self.socks[i].used {
            return;
        }
        if self.socks[i].rst_due {
            let s = &self.socks[i];
            if !matches!(s.state, State::Closed | State::Listen | State::SynSent) {
                let t = Tx {
                    seq: s.snd_nxt,
                    flags: RST | ACK,
                    off: 0,
                    len: 0,
                };
                let r = self.send_seg(i, t, out);
                if r == Err(Error::NeedArp) {
                    return;
                }
                self.stats.rsts_sent = self.stats.rsts_sent.wrapping_add(1);
            }
            self.free(i);
            return;
        }
        match self.socks[i].state {
            State::Closed | State::Listen => {}
            State::SynSent | State::SynRcvd => {
                let s = &self.socks[i];
                if !s.syn_due {
                    return;
                }
                let flags = if s.state == State::SynSent {
                    SYN
                } else {
                    SYN | ACK
                };
                let t = Tx {
                    seq: s.iss,
                    flags,
                    off: 0,
                    len: 0,
                };
                let r = self.send_seg(i, t, out);
                if self.classify(i, r, true) != Flow::Sent {
                    return;
                }
                let rto = self.socks[i].rto;
                let s = &mut self.socks[i];
                s.syn_due = false;
                s.snd_nxt = s.iss.wrapping_add(1);
                s.snd_max = s.snd_nxt;
                s.rto_at = Some(now + rto);
                s.rtt_probe = if s.retries == 0 {
                    Some((s.snd_nxt, now))
                } else {
                    None
                };
                s.ack_pending = false;
            }
            State::TimeWait => {
                if self.socks[i].ack_pending {
                    self.send_ack(i, out);
                }
            }
            _ => self.output_sync(i, now, out),
        }
    }

    fn send_ack(&mut self, i: usize, out: Out<'_>) {
        let t = Tx {
            seq: self.socks[i].snd_nxt,
            flags: ACK,
            off: 0,
            len: 0,
        };
        let r = self.send_seg(i, t, out);
        if self.classify(i, r, false) == Flow::Sent {
            self.socks[i].ack_pending = false;
        }
    }

    /// In a recovery with selective acknowledgements: sends again what is missing, as far as the
    /// congestion window allows (NextSeg of RFC 6675). With `lost` only gaps that count as lost;
    /// otherwise all gaps, and then, when the end of the window is known to be lost, once its last segment:
    /// the report about that one shows what else is missing. (RFC 6675 sends it without knowing.)
    /// False if a segment could not be sent yet.
    fn fill_gaps(&mut self, i: usize, lost: bool, out: Out<'_>) -> bool {
        loop {
            let s = &self.socks[i];
            let mss = u32::from(s.mss);
            if !s.sack_ok || !s.in_recovery || s.cwnd.saturating_sub(s.on_the_way()) < mss {
                return true;
            }
            let top = s.board.top(s.snd_una);
            let (start, end, rescue) = match s.board.gap(s.snd_una, s.high_rxt, mss, lost) {
                Some((a, b)) => (a, b, false),
                None if !lost && s.tail_lost && !s.rescued => {
                    // what was sent since the recovery began may well be on its way
                    let end = s.recover.wrapping_add(1);
                    let end = if lt(s.snd_nxt, end) { s.snd_nxt } else { end };
                    let last = end.wrapping_sub(mss);
                    let from = if gt(s.high_rxt, top) { s.high_rxt } else { top };
                    if !lt(from, end) {
                        return true;
                    }
                    (if gt(last, from) { last } else { from }, end, true)
                }
                None => return true,
            };
            let off = start.wrapping_sub(s.snd_una) as usize;
            let want = end.wrapping_sub(start);
            let len = s.tx_len.saturating_sub(off).min(want.min(mss) as usize);
            let fin = s.fin_in_flight() && off + len == s.tx_len && want as usize > len;
            if len == 0 && !fin {
                return true;
            }
            let t = Tx {
                seq: start,
                flags: if fin { FIN | ACK } else { ACK },
                off,
                len,
            };
            let r = self.send_seg(i, t, out);
            if self.classify(i, r, false) != Flow::Sent {
                return false;
            }
            self.stats.sack_retx = self.stats.sack_retx.wrapping_add(1);
            let s = &mut self.socks[i];
            if rescue {
                s.rescued = true;
            } else {
                s.high_rxt = start.wrapping_add(len as u32 + u32::from(fin));
            }
            s.rtt_probe = None; // Karn
            s.acked_with_data();
        }
    }

    fn output_sync(&mut self, i: usize, now: u64, out: Out<'_>) {
        // a fast retransmit or a partial acknowledgement asks for the first unacknowledged segment
        if self.socks[i].retx_one {
            self.socks[i].retx_one = false;
            let s = &self.socks[i];
            // not into what the peer has already
            let gap = s.board.ranges().first();
            let gap = gap.map_or(usize::MAX, |r| r.0.wrapping_sub(s.snd_una) as usize);
            let (flags, len) = if s.tx_len > 0 {
                (ACK, s.tx_len.min(usize::from(s.mss)).min(gap))
            } else if s.fin_in_flight() {
                (FIN | ACK, 0)
            } else {
                (0, 0)
            };
            if flags != 0 {
                let t = Tx {
                    seq: s.snd_una,
                    flags,
                    off: 0,
                    len,
                };
                let r = self.send_seg(i, t, out);
                if self.classify(i, r, false) == Flow::Retry {
                    self.socks[i].retx_one = true;
                    return;
                }
                let rto = self.socks[i].rto;
                let s = &mut self.socks[i];
                s.rtt_probe = None;
                s.high_rxt = s
                    .snd_una
                    .wrapping_add(len as u32 + u32::from(flags & FIN != 0));
                s.acked_with_data();
                if s.rto_at.is_none() {
                    s.rto_at = Some(now + rto);
                }
            }
        }
        // what is lost goes before new data, and what may be lost after it
        if !self.fill_gaps(i, true, out) {
            return;
        }
        loop {
            let s = &self.socks[i];
            let flight = s.flight();
            let sent = s.sent_data();
            let unsent = s.tx_len - sent;
            let usable = s
                .cwnd
                .saturating_sub(s.on_the_way())
                .min(s.snd_wnd.saturating_sub(flight));
            let mss = usize::from(s.mss);
            let (flags, len) = if unsent > 0 {
                if s.snd_wnd == 0 || usable == 0 {
                    break;
                }
                let n = unsent.min(usable as usize).min(mss);
                if n < mss && n < unsent && flight > 0 {
                    break; // sender-side silly window avoidance: wait for a full segment
                }
                (ACK | if n == unsent { PSH } else { 0 }, n)
            } else if s.fin_wanted && s.fin_unacked_state() && !s.fin_in_flight() {
                if usable == 0 {
                    break;
                }
                (FIN | ACK, 0)
            } else {
                break;
            };
            let t = Tx {
                seq: s.snd_nxt,
                flags,
                off: sent,
                len,
            };
            let r = self.send_seg(i, t, out);
            if self.classify(i, r, false) != Flow::Sent {
                return;
            }
            let rto = self.socks[i].rto;
            let s = &mut self.socks[i];
            s.snd_nxt = s
                .snd_nxt
                .wrapping_add(len as u32 + u32::from(flags & FIN != 0));
            if gt(s.snd_nxt, s.snd_max) {
                s.snd_max = s.snd_nxt;
            }
            if s.rtt_probe.is_none() {
                s.rtt_probe = Some((s.snd_nxt, now));
            }
            if s.rto_at.is_none() {
                s.rto_at = Some(now + rto);
            }
            s.acked_with_data();
        }
        if !self.fill_gaps(i, false, out) {
            return;
        }
        // acknowledgements and window updates
        let s = &mut self.socks[i];
        if matches!(
            s.state,
            State::Established | State::FinWait1 | State::FinWait2
        ) {
            let edge = s.rcv_nxt.wrapping_add(s.window());
            let thresh = (s.rx.len() / 2).min(usize::from(s.mss)) as u32;
            if gt(edge, s.rcv_adv) && edge.wrapping_sub(s.rcv_adv) >= thresh {
                s.ack_pending = true;
            }
        }
        if self.socks[i].ack_pending {
            self.send_ack(i, out);
        }
        // zero-window probing is armed when the peer's window is closed and nothing is in flight
        let max_rto = self.cfg.max_rto_ms;
        let s = &mut self.socks[i];
        let pending = s.tx_len > s.sent_data()
            || (s.fin_wanted && s.fin_unacked_state() && !s.fin_in_flight());
        if s.snd_wnd == 0 && s.flight() == 0 && pending {
            if s.persist_at.is_none() {
                let d = (s.rto << s.persist_shift.min(10)).min(max_rto);
                s.persist_at = Some(now + d);
            }
        } else {
            s.persist_at = None;
        }
    }

    // ---- timers ----

    fn timers(&mut self, i: usize, now: u64, out: Out<'_>) {
        let s = &self.socks[i];
        if !s.used {
            return;
        }
        if let Some(t) = s.tw_until {
            if now >= t {
                if s.orphan {
                    self.free(i);
                } else {
                    let s = &mut self.socks[i];
                    s.state = State::Closed;
                    s.tw_until = None;
                }
            }
            return;
        }
        if s.orphan
            && s.state != State::Closed
            && !s.rst_due
            && now >= s.orphan_until
            && s.orphan_until != 0
        {
            self.socks[i].rst_due = true; // closed for too long without finishing: reset it
            return;
        }
        if s.rto_at.is_some_and(|t| now >= t) {
            self.on_rto(i);
        }
        if self.socks[i].persist_at.is_some_and(|t| now >= t) {
            self.on_persist(i, now, out);
        }
    }

    fn on_rto(&mut self, i: usize) {
        let cfg = self.cfg;
        let s = &mut self.socks[i];
        s.rto_at = None;
        s.rtt_probe = None; // Karn: no sample from a retransmitted segment
        match s.state {
            State::SynSent | State::SynRcvd => {
                s.retries += 1;
                if s.retries > cfg.syn_retries {
                    self.fail(i, Error::Timeout);
                    return;
                }
                s.rto = (s.rto * 2).min(cfg.max_rto_ms);
                s.syn_due = true;
            }
            State::Closed | State::Listen | State::TimeWait => {}
            _ => {
                if s.flight() == 0 {
                    return;
                }
                s.retries += 1;
                if s.retries > cfg.max_retries {
                    self.fail(i, Error::Timeout);
                    return;
                }
                let mss = u32::from(s.mss);
                if s.snd_wnd > 0 {
                    // loss: RFC 5681 section 3.1 (a closed window is not a loss signal)
                    s.ssthresh = (s.flight() / 2).max(2 * mss);
                    s.cwnd = mss;
                }
                s.in_recovery = false;
                s.dup_acks = 0;
                s.recover = s.snd_max.wrapping_sub(1);
                s.board.clear(); // RFC 2018: the peer may have thrown away what it reported
                s.rto = (s.rto * 2).min(cfg.max_rto_ms);
                s.snd_nxt = s.snd_una; // go back: everything unacknowledged is sent again
                self.stats.rto_retx = self.stats.rto_retx.wrapping_add(1);
            }
        }
    }

    fn on_persist(&mut self, i: usize, now: u64, out: Out<'_>) {
        let (max_rto, max_retries) = (self.cfg.max_rto_ms, self.cfg.max_retries);
        let s = &mut self.socks[i];
        s.persist_at = None;
        if s.snd_wnd != 0 || s.flight() != 0 {
            return;
        }
        let (flags, len) = if s.tx_len > 0 {
            (ACK, 1)
        } else if s.fin_wanted && s.fin_unacked_state() {
            (FIN | ACK, 0)
        } else {
            return;
        };
        s.persist_unanswered += 1;
        if s.persist_unanswered > max_retries + 4 {
            self.fail(i, Error::Timeout);
            return;
        }
        let t = Tx {
            seq: s.snd_nxt,
            flags,
            off: 0,
            len,
        };
        let probe_end = s.snd_nxt.wrapping_add(1);
        let r = self.send_seg(i, t, out);
        if self.classify(i, r, false) == Flow::Retry {
            self.socks[i].persist_unanswered -= 1;
            self.socks[i].persist_at = Some(now + self.cfg.retry_ms);
            return;
        }
        self.stats.zwp_sent = self.stats.zwp_sent.wrapping_add(1);
        let s = &mut self.socks[i];
        // the probe byte is not counted as sent, but an acknowledgement of it must be believed
        if gt(probe_end, s.snd_max) {
            s.snd_max = probe_end;
        }
        s.persist_shift = s.persist_shift.saturating_add(1);
        let d = (s.rto << s.persist_shift.min(10)).min(max_rto);
        s.persist_at = Some(now + d);
    }

    /// Runs timers and sends whatever is due. Call at least when [`Tcp::next_deadline`] passes and
    /// after socket calls that queue data or change state.
    pub fn poll(&mut self, now: u64, out: Out<'_>) {
        self.drain_lo(now, out);
        for i in 0..self.socks.len() {
            if !self.socks[i].used {
                continue;
            }
            self.timers(i, now, out);
            self.output(i, now, out);
            // the loopback queue is short, and every socket may have something for it
            if self.lo_len > 0 {
                self.drain_lo(now, out);
            }
        }
    }

    /// Segments between local addresses are waiting: [`Tcp::poll`] has work right now.
    pub fn loopback_pending(&self) -> bool {
        self.lo_len > 0
    }

    /// Earliest time at which [`Tcp::poll`] has work; 0 when work is waiting already.
    pub fn next_deadline(&self) -> Option<u64> {
        if self.lo_len > 0 {
            return Some(0);
        }
        let mut best: Option<u64> = None;
        let mut consider = |t: u64| best = Some(best.map_or(t, |b| b.min(t)));
        for s in self.socks.iter().filter(|s| s.used) {
            if s.syn_due || s.ack_pending || s.retx_one || s.rst_due {
                consider(0);
            }
            for t in [s.rto_at, s.persist_at, s.tw_until].into_iter().flatten() {
                consider(t);
            }
            if s.orphan && s.orphan_until != 0 && s.state != State::Closed {
                consider(s.orphan_until);
            }
        }
        best
    }
}

#[derive(Debug, Clone, Copy)]
struct Tx {
    seq: u32,
    flags: u8,
    off: usize,
    len: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Sent,
    Retry,
    Dead,
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    const TABLE: usize = 8;

    fn engine() -> Tcp {
        fn leak(n: usize) -> &'static mut [u8] {
            std::boxed::Box::leak(std::vec![0u8; n].into_boxed_slice())
        }
        let socks: std::vec::Vec<Sock> = (0..TABLE)
            .map(|_| Sock::new(leak(1024), leak(1024)))
            .collect();
        let storage = Storage {
            socks: std::boxed::Box::leak(socks.into_boxed_slice()),
            lo: leak(LO_STORAGE),
        };
        let seed = core::array::from_fn(|i| (i * 7) as u8);
        Tcp::new(Config::default(), storage, seed).unwrap()
    }

    const LOCAL: Ipv4 = [10, 0, 0, 1];
    const REMOTE: Ipv4 = [10, 0, 0, 2];

    /// An established socket in slot 0 with one segment in flight.
    fn established(t: &mut Tcp) -> SockId {
        t.set_local_ip(LOCAL);
        let id = t.open().unwrap();
        t.connect(id, 0, LOCAL, (REMOTE, 80)).unwrap();
        let s = &mut t.socks[0];
        s.state = State::Established;
        s.syn_due = false;
        s.snd_una = 1000;
        s.snd_nxt = 1100;
        s.snd_max = 1100;
        s.tx_len = 100;
        s.snd_wnd = 4096;
        s.max_wnd = 4096;
        s.irs = 4999;
        s.rcv_nxt = 5000;
        s.snd_wl1 = 5000;
        s.snd_wl2 = 1000;
        s.mss = MSS;
        s.rto_at = Some(1_000_000);
        id
    }

    fn ack(t: &mut Tcp, ack: u32) {
        let s = &t.socks[0];
        let h = Header {
            src_port: s.remote_port,
            dst_port: s.local_port,
            seq: s.rcv_nxt,
            ack,
            flags: ACK,
            window: 4096,
            ..Header::default()
        };
        let mut seg = [0u8; 64];
        let n = wire::finish(&mut seg, REMOTE, LOCAL, &h, 0).unwrap();
        t.rx_segment(1, REMOTE, LOCAL, &seg[..n], &mut |_, _, _| Ok(()))
            .unwrap();
    }

    #[test]
    fn duplicate_acks_in_fast_recovery_cannot_overflow_cwnd() {
        let mut t = engine();
        established(&mut t);
        let s = &mut t.socks[0];
        s.in_recovery = true;
        s.recover = 1099;
        s.cwnd = u32::MAX - 1;
        s.dup_acks = u32::MAX;
        for _ in 0..3 {
            ack(&mut t, 1000);
        }
        assert!(t.socks[0].in_recovery);
        assert!(t.socks[0].cwnd <= 65535 << wire::MAX_WSCALE);
    }

    #[test]
    fn partial_acks_cannot_overflow_cwnd() {
        let mut t = engine();
        established(&mut t);
        let s = &mut t.socks[0];
        s.tx_len = 3000;
        s.snd_nxt = 4000;
        s.snd_max = 4000;
        s.mss = 100;
        s.in_recovery = true;
        s.recover = 3999;
        s.cwnd = u32::MAX;
        ack(&mut t, 1100);
        assert!(t.socks[0].cwnd <= 65535 << wire::MAX_WSCALE);
    }

    #[test]
    fn congestion_avoidance_cannot_overflow_cwnd() {
        let mut t = engine();
        established(&mut t);
        let s = &mut t.socks[0];
        s.cwnd = u32::MAX;
        s.ssthresh = 1;
        ack(&mut t, 1050);
        assert!(t.socks[0].cwnd <= 65535 << wire::MAX_WSCALE);
    }

    #[test]
    fn a_full_table_gives_up_an_orphan_that_only_waits_for_the_peer_to_close() {
        let mut t = engine();
        for _ in 0..TABLE {
            t.open().unwrap();
        }
        assert_eq!(t.open().unwrap_err(), Error::TooManySockets);
        // not one that still has data or a FIN to deliver
        t.socks[2].state = State::FinWait1;
        t.socks[2].orphan = true;
        // and not one somebody still holds
        t.socks[3].state = State::FinWait2;
        assert_eq!(t.open().unwrap_err(), Error::TooManySockets);
        t.socks[5].state = State::FinWait2;
        t.socks[5].orphan = true;
        assert_eq!(t.open().unwrap().slot, 5);
        // TIME-WAIT goes first
        t.socks[6].state = State::FinWait2;
        t.socks[6].orphan = true;
        t.socks[7].state = State::TimeWait;
        t.socks[7].orphan = true;
        t.socks[7].tw_until = Some(u64::MAX);
        assert_eq!(t.open().unwrap().slot, 7);
    }

    #[test]
    fn statistics_wrap_instead_of_panicking() {
        let mut t = engine();
        established(&mut t);
        let m = u32::MAX;
        t.stats = Stats {
            segs_in: m,
            segs_out: m,
            rto_retx: m,
            fast_retx: m,
            sack_retx: m,
            ooo_stored: m,
            ooo_dropped: m,
            challenge_acks: m,
            challenge_suppressed: m,
            rsts_sent: m,
            rsts_suppressed: m,
            syn_dropped: m,
            lo_dropped: m,
            zwp_sent: m,
            time_wait_evicted: m,
        };
        // an acknowledgement of data never sent: counted in, challenged, answered
        ack(&mut t, 9999);
        assert_eq!(t.stats().segs_in, 0);
        assert_eq!(t.stats().challenge_acks, 0);
        assert_eq!(t.stats().segs_out, 0);
    }
}
