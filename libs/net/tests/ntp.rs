//! The time client: every check of an answer, and the arithmetic.
use net::http::Host;
use net::ntp::*;

const COOKIE: u64 = 0x0123_4567_89ab_cdef;
/// 2026-12-27 00:00:00 UTC.
const NOW_S: u64 = 1_798_329_600;

/// An NTP time from seconds since 1970 and 1/2^32 s.
fn stamp(unix_s: u64, fraction: u32) -> [u8; 8] {
    let s = (unix_s + 2_208_988_800) as u32; // the era is not sent
    (u64::from(s) << 32 | u64::from(fraction)).to_be_bytes()
}

/// A good answer: the server got the request at NOW_S + 0.25 s and answered at NOW_S + 0.5 s.
fn good() -> [u8; LEN] {
    let mut b = [0; LEN];
    b[0] = 4 << 3 | 4;
    b[1] = 2;
    b[4..8].copy_from_slice(&0x1000u32.to_be_bytes());
    b[8..12].copy_from_slice(&0x0800u32.to_be_bytes());
    b[24..32].copy_from_slice(&COOKIE.to_be_bytes());
    b[32..40].copy_from_slice(&stamp(NOW_S, 1 << 30));
    b[40..48].copy_from_slice(&stamp(NOW_S, 1 << 31));
    b
}

fn with(f: impl FnOnce(&mut [u8; LEN])) -> Result<Reply, ReplyError> {
    let mut b = good();
    f(&mut b);
    parse(&b, COOKIE)
}

#[test]
fn the_request_carries_only_the_cookie() {
    let b = request(COOKIE);
    assert_eq!(b[0], 0x23);
    assert_eq!(b[1..40], [0; 39]);
    assert_eq!(b[40..], COOKIE.to_be_bytes());
}

#[test]
fn a_good_answer_gives_the_time() {
    let r = parse(&good(), COOKIE).unwrap();
    let want = Reply {
        received: NOW_S * 1000 + 250,
        sent: NOW_S * 1000 + 500,
    };
    assert_eq!(r, want);
    // 350 ms from the request to the answer, 250 of them at the server
    let reading = r.reading(350).unwrap();
    assert!(reading.unix_ms.abs_diff(NOW_S * 1000 + 550) <= 1);
    assert!((50..=51).contains(&reading.error_ms));
    // it cannot have kept the request for longer than the answer took
    assert_eq!(r.reading(248), None);
    assert!(r.reading(250).is_some());
    // version 3, the edges of the strata, and something after the message
    assert_eq!(with(|b| b[0] = 3 << 3 | 4), Ok(want));
    assert_eq!(with(|b| b[1] = 1), Ok(want));
    assert_eq!(with(|b| b[1] = 15), Ok(want));
    let long = [&good()[..], &[7; 20]].concat();
    assert_eq!(parse(&long, COOKIE), Ok(want));
}

#[test]
fn every_bad_answer_has_its_error() {
    for n in 0..LEN {
        assert_eq!(parse(&good()[..n], COOKIE), Err(ReplyError::Truncated));
    }
    // a request, a broadcast, versions 2 and 5
    for first in [4 << 3 | 3, 4 << 3 | 5, 2 << 3 | 4, 5 << 3 | 4] {
        assert_eq!(with(|b| b[0] = first), Err(ReplyError::NotAReply));
    }
    for i in 24..32 {
        assert_eq!(with(|b| b[i] ^= 1), Err(ReplyError::NotOurs));
    }
    let rate = with(|b| {
        b[1] = 0;
        b[12..16].copy_from_slice(b"RATE");
    });
    assert_eq!(rate, Err(ReplyError::Refused(*b"RATE")));
    let bad = Err(ReplyError::Unsynchronized);
    assert_eq!(with(|b| b[0] |= 3 << 6), bad);
    assert_eq!(with(|b| b[1] = 16), bad);
    assert_eq!(with(|b| b[9] = 6), bad); // dispersion 6 s
    assert_eq!(with(|b| b[5] = 11), bad); // delay 11 s
    assert_eq!(with(|b| b[4..12].fill(0xff)), bad);
    let bad = Err(ReplyError::BadTime);
    assert_eq!(with(|b| b[32..40].fill(0)), bad);
    assert_eq!(with(|b| b[40..48].fill(0)), bad);
    let earlier = stamp(NOW_S - 1, 0);
    assert_eq!(with(|b| b[40..48].copy_from_slice(&earlier)), bad);
    // a server that is in 1999, or one second before the range: no time that we believe
    for s in [946_000_000, MIN_UNIX_MS / 1000 - 1] {
        let old = stamp(s, 0);
        let r = with(|b| {
            b[32..40].copy_from_slice(&old);
            b[40..48].copy_from_slice(&old);
        });
        assert_eq!(r, bad, "{s}");
    }
}

#[test]
fn the_seconds_that_begin_again_in_2036_are_understood() {
    for s in [
        MIN_UNIX_MS / 1000,
        2_085_978_495, // the last second of the first era
        2_085_978_496,
        2_085_978_497,
        MAX_UNIX_MS / 1000 - 1,
    ] {
        let t = stamp(s, 1);
        let r = with(|b| {
            b[32..40].copy_from_slice(&t);
            b[40..48].copy_from_slice(&t);
        });
        assert_eq!(r.unwrap().sent, s * 1000, "{s}");
    }
}

#[test]
fn servers_are_named_with_or_without_a_port() {
    let name = Host::Name("time.test");
    assert_eq!(parse_server("time.test"), Some((name, 123)));
    assert_eq!(parse_server("time.test:4123"), Some((name, 4123)));
    let ip = Host::Addr([10, 0, 2, 2]);
    assert_eq!(parse_server("10.0.2.2:1"), Some((ip, 1)));
    assert!(DEFAULT_SERVER.is_none_or(|s| parse_server(s).is_some()));
    for bad in [
        "", ":1", "a:", "a:0", "a:65536", "a:+1", "a:1:2", "a b", "1.2.3", "-a", "a/b",
    ] {
        assert_eq!(parse_server(bad), None, "{bad:?}");
    }
}

#[test]
fn a_named_server_comes_before_the_lease_and_the_default() {
    let named = Some((Host::Name("boot.test"), 4123));
    let lease = Some([10, 0, 2, 9]);
    let default = Some("default.test");
    assert_eq!(choose(named, lease, default), named);
    assert_eq!(choose(named, None, None), named);
    let of_lease = Some((Host::Addr([10, 0, 2, 9]), 123));
    assert_eq!(choose(None, lease, default), of_lease);
    assert_eq!(choose(None, lease, None), of_lease);
    let of_default = Some((Host::Name("default.test"), 123));
    assert_eq!(choose(None, None, default), of_default);
    assert_eq!(choose(None, None, None), None);
}

#[test]
fn it_waits_longer_after_each_failure() {
    assert_eq!(next_wait_ms(0), 3_600_000);
    assert_eq!([1, 2, 3].map(next_wait_ms), [4_000, 8_000, 16_000]);
    assert_eq!([9, 10, u32::MAX].map(next_wait_ms), [1_024_000; 3]);
}

#[test]
fn random_answers_never_panic() {
    let mut x = 88_172_645_463_325_252u64;
    for _ in 0..200_000 {
        let mut b = good();
        for _ in 0..4 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            b[(x >> 8) as usize % LEN] = x as u8;
        }
        if let Ok(r) = parse(&b, COOKIE) {
            assert!((MIN_UNIX_MS..MAX_UNIX_MS).contains(&r.sent) && r.received <= r.sent);
            let _ = r.reading(x >> 40);
        }
    }
}
