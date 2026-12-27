//! The client side of the Network Time Protocol (RFC 5905 in the simple form of section 14): the
//! request, a strict check of the answer, and what the answer says about the time.
//!
//! Nothing here authenticates the server: who can read and change the packets can set the clock. What
//! an outsider would have to guess is the 64-bit cookie of the request and the port it came from. The
//! request says nothing about this machine, not even what time it thinks it is.
use crate::Ipv4;
use crate::http::{Host, parse_host};

pub const PORT: u16 = 123;
/// A message without extensions.
pub const LEN: usize = 48;
/// The server, as `HOST` or `HOST:PORT`, that is asked when neither the boot options nor the DHCP lease
/// name one. `None`: nobody is asked then. A name here is an outside service that every machine contacts
/// by itself; docs/ARCHITECTURE.md ("The clock") says what it is sent and when.
pub const DEFAULT_SERVER: Option<&str> = None;
/// Times outside this range are no times we believe: 2025-01-01 and 2100-01-01, in ms since 1970.
pub const MIN_UNIX_MS: u64 = 1_735_689_600_000;
pub const MAX_UNIX_MS: u64 = 4_102_444_800_000;

/// 1970-01-01 in seconds of NTP's first era, which began in 1900.
const UNIX_IN_NTP: u64 = 2_208_988_800;
/// Largest distance to the reference clock a server may admit to, in 1/65536 s.
const MAX_DISTANCE: u64 = 5 << 16;

/// The server and its port, from `HOST` or `HOST:PORT`.
pub fn parse_server(s: &str) -> Option<(Host<'_>, u16)> {
    let (host, port) = match s.split_once(':') {
        Some((h, p)) => {
            if !p.bytes().all(|b| b.is_ascii_digit()) {
                return None; // "+123" is a number to parse()
            }
            (h, p.parse().ok().filter(|p| *p != 0)?)
        }
        None => (s, PORT),
    };
    Some((parse_host(host)?, port))
}

/// The server to ask: the one the boot options name, else the one the DHCP lease names, else `default`.
pub fn choose<'a>(
    named: Option<(Host<'a>, u16)>,
    lease: Option<Ipv4>,
    default: Option<&'a str>,
) -> Option<(Host<'a>, u16)> {
    named
        .or(lease.map(|ip| (Host::Addr(ip), PORT)))
        .or_else(|| parse_server(default?))
}

/// The request. `cookie` must be random: the answer repeats it.
pub fn request(cookie: u64) -> [u8; LEN] {
    let mut b = [0; LEN];
    b[0] = 4 << 3 | 3; // version 4, client
    b[40..].copy_from_slice(&cookie.to_be_bytes());
    b
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyError {
    Truncated,
    /// Not a server's message of version 3 or 4.
    NotAReply,
    /// It does not repeat our cookie.
    NotOurs,
    /// The server will not serve us; the code says why (`RATE`: too often, `DENY`, `RSTR`: never).
    Refused([u8; 4]),
    /// The server says that its own clock is not set, or not well.
    Unsynchronized,
    /// A missing or impossible time.
    BadTime,
}

/// When the server got the request and when it answered, in ms since 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    pub received: u64,
    pub sent: u64,
}

/// A 64-bit time in ms since 1970. Its seconds begin again in 2036: of the times it can mean, this is
/// the first after [`MIN_UNIX_MS`].
fn unix_ms(t: u64) -> Option<u64> {
    let fraction = ((t & 0xffff_ffff) * 1000) >> 32;
    let mut s = t >> 32;
    if s < UNIX_IN_NTP + MIN_UNIX_MS / 1000 {
        s += 1 << 32;
    }
    let ms = (s - UNIX_IN_NTP) * 1000 + fraction;
    (t != 0 && ms < MAX_UNIX_MS).then_some(ms)
}

/// Checks the answer to the request with this cookie. What follows the first 48 bytes (extensions, a
/// signature nobody asked for) is ignored.
pub fn parse(b: &[u8], cookie: u64) -> Result<Reply, ReplyError> {
    let b: &[u8; LEN] = b.first_chunk().ok_or(ReplyError::Truncated)?;
    let u32_at = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    let u64_at = |i: usize| u64::from(u32_at(i)) << 32 | u64::from(u32_at(i + 4));
    let (leap, version, mode, stratum) = (b[0] >> 6, b[0] >> 3 & 7, b[0] & 7, b[1]);
    if mode != 4 || !(3..=4).contains(&version) {
        return Err(ReplyError::NotAReply);
    }
    if u64_at(24) != cookie {
        return Err(ReplyError::NotOurs);
    }
    if stratum == 0 {
        return Err(ReplyError::Refused([b[12], b[13], b[14], b[15]]));
    }
    let distance = u64::from(u32_at(4)) / 2 + u64::from(u32_at(8));
    if leap == 3 || stratum > 15 || distance > MAX_DISTANCE {
        return Err(ReplyError::Unsynchronized);
    }
    let time = |i| unix_ms(u64_at(i)).ok_or(ReplyError::BadTime);
    let (received, sent) = (time(32)?, time(40)?);
    if sent < received {
        return Err(ReplyError::BadTime);
    }
    Ok(Reply { received, sent })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// The time in ms since 1970 when the answer arrived.
    pub unix_ms: u64,
    /// How wrong that can be at most, if the server is right.
    pub error_ms: u64,
}

impl Reply {
    /// The time on arrival, given how long the answer took from the request on. `None` if the server says
    /// that it kept the request for longer than that.
    pub fn reading(&self, took_ms: u64) -> Option<Reading> {
        // the server's milliseconds and ours can begin at different moments: 1 ms is no contradiction
        let on_the_way = (took_ms + 1).checked_sub(self.sent - self.received)?;
        Some(Reading {
            unix_ms: self.sent + on_the_way / 2,
            error_ms: on_the_way.div_ceil(2),
        })
    }
}

/// How long to wait before the next question, after this many failures in a row: an hour after a
/// success, otherwise 4 s, doubled each time up to 17 minutes.
pub fn next_wait_ms(failures: u32) -> u64 {
    match failures {
        0 => 3_600_000,
        n => 4_000 << (n - 1).min(8),
    }
}
