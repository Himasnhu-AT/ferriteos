#![no_std]
#![no_main]

use net::http::Host;
use net::ntp::{self, Reading, ReplyError};
use userland::errno::*;
use userland::*;

/// timed: sets the clock from a time server (NTP) as soon as there is a network, and again every hour.
/// The kernel starts it; only a system process can set the clock.
///   timed [HOST[:PORT]]
/// Without an argument it asks the server the DHCP lease names, or else ntp::DEFAULT_SERVER, if there is
/// one. The kernel writes down each change of the clock. Without an answer the clock is left alone; that
/// is said once, until there is an answer again.
/// The server is not authenticated (see net::ntp).
const TIMEOUT_MS: u64 = 5_000;
/// How long an answer is waited for.
const ANSWER_MS: u64 = 2_000;
/// The kernel's limit for one sleep.
const MAX_SLEEP_MS: u64 = 60_000;

enum Failure {
    /// There will be no time for this program: it ends.
    Never(&'static str),
    /// No lease yet.
    NoNetwork,
    /// Nobody named a server.
    NoServer,
    /// A system call failed.
    Net(&'static str, i64),
    Reply(ReplyError),
}

fn wait_ms(mut ms: u64) {
    while ms > 0 {
        let part = ms.min(MAX_SLEEP_MS);
        sleep_ms(part);
        ms -= part;
    }
}

/// Asks the server once.
fn ask(host: Host<'_>, port: u16) -> Result<Reading, Failure> {
    let ip = match host {
        Host::Addr(ip) => ip,
        Host::Name(n) => net_resolve(n, TIMEOUT_MS).map_err(|e| Failure::Net("name lookup", e))?,
    };
    let h = net_udp();
    if h < 0 {
        return Err(Failure::Net("socket", h));
    }
    let h = h as u64;
    let r = exchange(h, ip, port);
    cap_close(h);
    r
}

fn exchange(h: u64, ip: [u8; 4], port: u16) -> Result<Reading, Failure> {
    let check = |what, r: i64| {
        if r < 0 {
            Err(Failure::Net(what, r))
        } else {
            Ok(r)
        }
    };
    // connected: the kernel drops what does not come from the server
    check("connect", sock_connect(h, ip, port, TIMEOUT_MS))?;
    let mut cookie = [0; 8];
    getrandom(&mut cookie).map_err(|e| Failure::Net("random cookie", e))?;
    let cookie = u64::from_le_bytes(cookie);
    let asked = uptime_ms();
    check("send", sock_send(h, &ntp::request(cookie), TIMEOUT_MS))?;
    let mut last = Failure::Net("answer", ETIMEDOUT);
    loop {
        let left = (asked + ANSWER_MS).saturating_sub(uptime_ms());
        if left == 0 {
            return Err(last);
        }
        let mut b = [0; 256];
        let n = match sock_recv(h, &mut b, left) {
            ETIMEDOUT => return Err(last),
            n => check("receive", n)? as usize,
        };
        let took = uptime_ms() - asked;
        match ntp::parse(&b[..n], cookie) {
            Ok(r) => match r.reading(took) {
                Some(r) => return Ok(r),
                None => return Err(Failure::Reply(ReplyError::BadTime)),
            },
            // a guess, or something damaged: the real answer may still come
            Err(e @ (ReplyError::Truncated | ReplyError::NotAReply | ReplyError::NotOurs)) => {
                last = Failure::Reply(e);
            }
            Err(e) => return Err(Failure::Reply(e)),
        }
    }
}

/// The time server of the lease, if it names one.
fn lease_server() -> Result<Option<[u8; 4]>, Failure> {
    let mut info = [0u8; NET_INFO_LEN];
    match net_info(&mut info) {
        ENODEV => Err(Failure::Never("no network device")),
        ENETDOWN => Err(Failure::NoNetwork),
        r if r < 0 => Err(Failure::Net("network state", r)),
        _ => Ok(info.last_chunk().copied().filter(|ip| *ip != [0; 4])),
    }
}

fn sync(named: Option<(Host<'_>, u16)>) -> Result<Reading, Failure> {
    let lease = lease_server()?;
    let (host, port) = ntp::choose(named, lease, ntp::DEFAULT_SERVER).ok_or(Failure::NoServer)?;
    let now = ask(host, port)?;
    let r = clock_set(now.unix_ms);
    if r < 0 {
        return Err(Failure::Net("set the clock", r));
    }
    Ok(now)
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let named = match args(ptr, len) {
        Ok(a) if a.len() == 0 => None,
        Ok(a) if a.len() == 1 => match a.get(0).and_then(ntp::parse_server) {
            Some(s) => Some(s),
            None => {
                print("timed: the server must be HOST or HOST:PORT\n");
                exit(2)
            }
        },
        _ => {
            print("usage: timed [HOST[:PORT]]\n");
            exit(2)
        }
    };
    let mut failures = 0;
    // what the last line on the console said: the clock is right, or it is left alone
    let mut said: Option<bool> = None;
    loop {
        match sync(named) {
            Ok(now) => {
                failures = 0;
                if said.replace(true) != Some(true) {
                    let error = now.error_ms;
                    uprintln!(
                        "timed: the clock follows the time server (error at most {error} ms)"
                    );
                }
            }
            Err(Failure::Never(why)) => {
                uprintln!("timed: {why}: the clock is not set");
                exit(0)
            }
            Err(Failure::Net(what, ENOTSUP)) => {
                uprintln!("timed: {what}: no entropy source, the clock is not set");
                exit(0)
            }
            Err(Failure::NoNetwork) => {
                sleep_ms(200);
                continue;
            }
            Err(Failure::Reply(ReplyError::Refused(code)))
                if [*b"DENY", *b"RSTR"].contains(&code) =>
            {
                let code = core::str::from_utf8(&code).unwrap_or("?");
                uprintln!(
                    "timed: the server refuses to answer ({code}) and is not asked again: the clock is left alone"
                );
                exit(1)
            }
            Err(e) => {
                if said.replace(false) != Some(false) {
                    match e {
                        Failure::Net(what, e) => uprintln!(
                            "timed: {what} failed (error {e}): the clock is left alone, trying again"
                        ),
                        Failure::Reply(e) => uprintln!(
                            "timed: unusable answer ({e:?}): the clock is left alone, trying again"
                        ),
                        _ => uprintln!("timed: no time server is named: the clock is left alone"),
                    }
                }
                failures += 1;
                if matches!(e, Failure::Reply(ReplyError::Refused(_))) {
                    failures = 9; // the longest wait: it said that it is asked too often
                }
            }
        }
        wait_ms(ntp::next_wait_ms(failures));
    }
}
