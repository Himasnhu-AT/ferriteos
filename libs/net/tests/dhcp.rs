//! DHCP codec strictness and the client state machine.
#![allow(clippy::type_complexity)]
mod common;
use common::*;
use net::Error;
use net::dhcp::{self, Client, Dest, Event, State};

fn client() -> Client {
    Client::new(US, 0x1234_5678)
}

/// Polls and returns the (message type, dest) sent, if any.
fn poll(c: &mut Client, now: u64) -> Option<(dhcp::Message, Dest)> {
    let mut b = [0u8; 400];
    let (n, d) = c.poll(now, &mut b).unwrap()?;
    Some((dhcp::parse(&b[..n]).unwrap(), d))
}

fn to_bound(c: &mut Client, now: u64) -> dhcp::Lease {
    let (m, _) = poll(c, now).unwrap();
    assert_eq!(m.msg_type, dhcp::DISCOVER);
    assert_eq!(
        c.handle(now, &Reply::offer(c.xid()).bytes()).unwrap(),
        Event::Offered
    );
    let (m, d) = poll(c, now).unwrap();
    assert_eq!((m.msg_type, d), (dhcp::REQUEST, Dest::Broadcast));
    match c.handle(now, &Reply::ack(c.xid()).bytes()).unwrap() {
        Event::Bound(l) => l,
        e => panic!("{e:?}"),
    }
}

#[test]
fn discover_offer_request_ack() {
    let mut c = client();
    assert_eq!(c.state(), State::Init);
    let (d, dest) = poll(&mut c, 0).unwrap();
    assert_eq!(dest, Dest::Broadcast);
    assert_eq!((d.op, d.msg_type, d.chaddr, d.xid), (1, 1, US, c.xid()));
    assert_eq!(
        d.flags, 0x8000,
        "ask for a broadcast reply while unconfigured"
    );
    assert_eq!(c.state(), State::Selecting);
    assert_eq!(
        c.handle(5, &Reply::offer(c.xid()).bytes()).unwrap(),
        Event::Offered
    );
    assert_eq!(c.state(), State::Requesting);
    let (r, _) = poll(&mut c, 5).unwrap();
    assert_eq!(r.msg_type, dhcp::REQUEST);
    assert_eq!((r.requested_ip, r.server_id), (Some(IP), Some(GW)));
    let Event::Bound(l) = c.handle(9, &Reply::ack(c.xid()).bytes()).unwrap() else {
        panic!()
    };
    assert_eq!(
        (l.ip, l.mask, l.router, l.dns, l.server),
        (IP, MASK, Some(GW), Some(DNS), GW)
    );
    assert_eq!((l.lease_s, l.t1_s, l.t2_s), (86400, 43200, 75600));
    assert_eq!(c.state(), State::Bound);
    assert_eq!(poll(&mut c, 1_000_000), None, "bound: silent until T1");
}

#[test]
fn wrong_xid_wrong_mac_wrong_state_are_ignored_not_errors() {
    let mut c = client();
    poll(&mut c, 0).unwrap();
    let x = c.xid();
    assert_eq!(
        c.handle(0, &Reply::offer(x ^ 1).bytes()).unwrap(),
        Event::Ignored
    );
    let mut r = Reply::offer(x);
    r.chaddr = [2, 2, 2, 2, 2, 2];
    assert_eq!(c.handle(0, &r.bytes()).unwrap(), Event::Ignored);
    // an ACK while selecting
    assert_eq!(c.handle(0, &Reply::ack(x).bytes()).unwrap(), Event::Ignored);
    assert_eq!(c.state(), State::Selecting);
    // nothing arrives in Init
    let mut c2 = client();
    assert_eq!(
        c2.handle(0, &Reply::offer(0).bytes()).unwrap(),
        Event::Ignored
    );
}

#[test]
fn requests_from_other_clients_are_errors() {
    // op=1 (BOOTREQUEST) arriving at a client is malformed
    let mut c = client();
    poll(&mut c, 0).unwrap();
    let mut m = Reply::offer(c.xid()).bytes();
    m[0] = 1;
    assert_eq!(c.handle(0, &m).unwrap_err(), Error::Malformed);
}

#[test]
fn discover_retransmits_with_backoff_then_fails_explicitly() {
    let mut c = client();
    let mut t = 0;
    let mut sent = 0;
    let mut gaps = vec![];
    let mut last = 0;
    while c.state() != State::Failed && t < 1_000_000 {
        if poll(&mut c, t).is_some() {
            sent += 1;
            gaps.push(t - last);
            last = t;
        }
        t += 1;
    }
    assert_eq!(sent, dhcp::MAX_SENDS as usize);
    assert_eq!(c.state(), State::Failed);
    assert_eq!(&gaps[1..], &[2000, 4000, 8000, 16000], "doubling timeout");
    // stays failed: never sends, never claims a lease
    assert_eq!(poll(&mut c, t + 1_000_000), None);
    assert!(c.lease().is_none());
    assert_eq!(c.next_deadline(), None);
    c.restart();
    assert_eq!(
        poll(&mut c, t + 1_000_000).unwrap().0.msg_type,
        dhcp::DISCOVER
    );
}

#[test]
fn retransmitted_discover_keeps_xid_and_counts_seconds() {
    let mut c = client();
    let (a, _) = poll(&mut c, 0).unwrap();
    assert_eq!(poll(&mut c, 1999), None);
    let (b, _) = poll(&mut c, 2000).unwrap();
    assert_eq!(a.xid, b.xid);
}

#[test]
fn request_unanswered_is_retried_then_fails() {
    let mut c = client();
    poll(&mut c, 0).unwrap();
    c.handle(0, &Reply::offer(c.xid()).bytes()).unwrap();
    let mut n = 0;
    for t in (0..200_000).step_by(100) {
        if poll(&mut c, t).is_some() {
            n += 1;
        }
    }
    assert_eq!(n, dhcp::MAX_SENDS);
    assert_eq!(c.state(), State::Failed);
}

#[test]
fn nak_restarts_discovery() {
    let mut c = client();
    poll(&mut c, 0).unwrap();
    c.handle(0, &Reply::offer(c.xid()).bytes()).unwrap();
    poll(&mut c, 0).unwrap();
    let nak = Reply::ack(c.xid()).set(53, &[6]);
    let nak = Reply { ty: 6, ..nak };
    assert_eq!(c.handle(1, &nak.bytes()).unwrap(), Event::Nak);
    assert_eq!(c.state(), State::Init);
    assert!(c.lease().is_none());
    let (m, _) = poll(&mut c, 1).unwrap();
    assert_eq!(m.msg_type, dhcp::DISCOVER);
}

#[test]
fn ack_must_confirm_the_offered_address() {
    let mut c = client();
    poll(&mut c, 0).unwrap();
    c.handle(0, &Reply::offer(c.xid()).bytes()).unwrap();
    poll(&mut c, 0).unwrap();
    let mut a = Reply::ack(c.xid());
    a.yiaddr = [10, 0, 2, 99];
    assert_eq!(c.handle(0, &a.bytes()).unwrap_err(), Error::BadLease);
    assert_eq!(c.state(), State::Requesting);
    assert!(c.lease().is_none());
}

#[test]
fn bad_leases_are_refused_each_for_its_own_reason() {
    let bad_offers: Vec<(&str, Reply)> = vec![
        ("no server id", Reply::offer(0).without(54)),
        ("yiaddr 0", {
            let mut r = Reply::offer(0);
            r.yiaddr = [0; 4];
            r
        }),
        ("yiaddr broadcast", {
            let mut r = Reply::offer(0);
            r.yiaddr = [255; 4];
            r
        }),
        ("yiaddr multicast", {
            let mut r = Reply::offer(0);
            r.yiaddr = [224, 0, 0, 1];
            r
        }),
        ("yiaddr loopback", {
            let mut r = Reply::offer(0);
            r.yiaddr = [127, 0, 0, 1];
            r
        }),
        ("server 0", Reply::offer(0).set(54, &[0; 4])),
    ];
    for (name, r) in bad_offers {
        let mut c = client();
        poll(&mut c, 0).unwrap();
        let r = Reply { xid: c.xid(), ..r };
        assert_eq!(
            c.handle(0, &r.bytes()).unwrap_err(),
            Error::BadLease,
            "{name}"
        );
        assert_eq!(c.state(), State::Selecting, "{name}");
    }
    let bad_acks: Vec<(&str, fn(Reply) -> Reply)> = vec![
        ("no mask", |r| r.without(1)),
        ("non-contiguous mask", |r| r.set(1, &[255, 0, 255, 0])),
        ("mask 0", |r| r.set(1, &[0; 4])),
        ("mask /32", |r| r.set(1, &[255; 4])),
        ("mask /31", |r| r.set(1, &[255, 255, 255, 254])),
        ("no lease time", |r| r.without(51)),
        ("lease 0", |r| r.set(51, &0u32.to_be_bytes())),
        ("lease below minimum", |r| r.set(51, &9u32.to_be_bytes())),
        ("T1 >= T2", |r| {
            r.with(58, &500u32.to_be_bytes())
                .with(59, &400u32.to_be_bytes())
        }),
        ("T2 >= lease", |r| r.with(59, &86400u32.to_be_bytes())),
    ];
    for (name, f) in bad_acks {
        let mut c = client();
        poll(&mut c, 0).unwrap();
        c.handle(0, &Reply::offer(c.xid()).bytes()).unwrap();
        poll(&mut c, 0).unwrap();
        let r = f(Reply::ack(c.xid()));
        assert_eq!(
            c.handle(0, &r.bytes()).unwrap_err(),
            Error::BadLease,
            "{name}"
        );
        assert!(c.lease().is_none(), "{name}");
    }
}

#[test]
fn the_lease_can_name_a_time_server() {
    let lease = |f: fn(Reply) -> Reply| {
        let mut c = client();
        let (m, _) = poll(&mut c, 0).unwrap();
        assert_eq!(m.msg_type, dhcp::DISCOVER);
        c.handle(0, &Reply::offer(c.xid()).bytes()).unwrap();
        poll(&mut c, 0).unwrap();
        c.handle(0, &f(Reply::ack(c.xid())).bytes())?;
        Ok(c.lease().unwrap().ntp)
    };
    assert_eq!(lease(|r| r), Ok(None));
    assert_eq!(
        lease(|r| r.set(42, &[10, 0, 2, 9, 10, 0, 2, 10])),
        Ok(Some([10, 0, 2, 9]))
    );
    // no address of a host: not used
    assert_eq!(lease(|r| r.set(42, &[255; 4])), Ok(None));
    assert_eq!(lease(|r| r.set(42, &[10; 5])), Err(Error::BadOption));
    assert_eq!(lease(|r| r.set(42, &[])), Err(Error::BadOption));
    // and we ask for it, among the others
    let mut c = client();
    let mut b = [0u8; 600];
    let (n, _) = c.poll(0, &mut b).unwrap().unwrap();
    let asked = [55, 5, 1, 3, 6, 51, 42];
    assert!(b[..n].windows(asked.len()).any(|w| w == asked));
}

#[test]
fn router_and_dns_are_optional_but_bad_values_are_not_used() {
    let mut c = client();
    poll(&mut c, 0).unwrap();
    c.handle(0, &Reply::offer(c.xid()).bytes()).unwrap();
    poll(&mut c, 0).unwrap();
    let r = Reply::ack(c.xid()).without(3).without(6);
    let Event::Bound(l) = c.handle(0, &r.bytes()).unwrap() else {
        panic!()
    };
    assert_eq!((l.router, l.dns), (None, None));
    // router equal to our own address is not a gateway
    let mut c = client();
    poll(&mut c, 0).unwrap();
    c.handle(0, &Reply::offer(c.xid()).bytes()).unwrap();
    poll(&mut c, 0).unwrap();
    let r = Reply::ack(c.xid())
        .set(3, &IP)
        .set(6, &[0, 0, 0, 0, 10, 0, 2, 3]);
    let Event::Bound(l) = c.handle(0, &r.bytes()).unwrap() else {
        panic!()
    };
    assert_eq!(
        (l.router, l.dns),
        (None, Some(DNS)),
        "first usable DNS server"
    );
}

#[test]
fn explicit_t1_t2_and_infinite_lease() {
    let mut c = client();
    poll(&mut c, 0).unwrap();
    c.handle(0, &Reply::offer(c.xid()).bytes()).unwrap();
    poll(&mut c, 0).unwrap();
    let r = Reply::ack(c.xid())
        .with(58, &100u32.to_be_bytes())
        .with(59, &200u32.to_be_bytes());
    let Event::Bound(l) = c.handle(0, &r.bytes()).unwrap() else {
        panic!()
    };
    assert_eq!((l.t1_s, l.t2_s), (100, 200));
    let mut c = client();
    poll(&mut c, 0).unwrap();
    c.handle(0, &Reply::offer(c.xid()).bytes()).unwrap();
    poll(&mut c, 0).unwrap();
    let r = Reply::ack(c.xid()).set(51, &0xffff_ffffu32.to_be_bytes());
    assert!(matches!(c.handle(0, &r.bytes()).unwrap(), Event::Bound(_)));
    assert_eq!(
        poll(&mut c, u64::MAX / 2),
        None,
        "an infinite lease never renews or expires"
    );
    assert_eq!(c.state(), State::Bound);
}

#[test]
fn renew_at_t1_unicast_then_rebind_at_t2_then_expire() {
    let mut c = client();
    let l = to_bound(&mut c, 0);
    let t1 = u64::from(l.t1_s) * 1000;
    let t2 = u64::from(l.t2_s) * 1000;
    let end = u64::from(l.lease_s) * 1000;
    assert_eq!(poll(&mut c, t1 - 1), None);
    let old = c.xid();
    let (m, d) = poll(&mut c, t1).unwrap();
    assert_eq!(c.state(), State::Renewing);
    assert_eq!(
        (m.msg_type, d, m.ciaddr),
        (dhcp::REQUEST, Dest::Server(GW), IP)
    );
    assert_eq!(
        (m.requested_ip, m.server_id),
        (None, None),
        "renewal carries ciaddr only"
    );
    assert_eq!(m.flags, 0);
    assert_ne!(c.xid(), old, "fresh transaction for the renewal");
    // unanswered renewals are retried but the lease stays usable
    assert!(poll(&mut c, t1 + 2000).is_some());
    let (m, d) = poll(&mut c, t2).unwrap();
    assert_eq!(
        (c.state(), m.msg_type, d),
        (State::Rebinding, dhcp::REQUEST, Dest::Broadcast)
    );
    assert_eq!(m.ciaddr, IP);
    // lease runs out: back to Init, address dropped, discovery starts
    let (m, _) = poll(&mut c, end).unwrap();
    assert_eq!(m.msg_type, dhcp::DISCOVER);
    assert!(c.lease().is_none());
    assert_eq!(c.state(), State::Selecting);
}

#[test]
fn renewal_ack_extends_the_lease() {
    let mut c = client();
    let l = to_bound(&mut c, 0);
    let t1 = u64::from(l.t1_s) * 1000;
    poll(&mut c, t1).unwrap();
    let Event::Bound(n) = c.handle(t1 + 5, &Reply::ack(c.xid()).bytes()).unwrap() else {
        panic!()
    };
    assert_eq!(n.acquired_ms, t1 + 5);
    assert_eq!(c.state(), State::Bound);
    assert_eq!(poll(&mut c, t1 + 6), None);
}

#[test]
fn renewal_nak_drops_the_lease() {
    let mut c = client();
    let l = to_bound(&mut c, 0);
    poll(&mut c, u64::from(l.t1_s) * 1000).unwrap();
    let nak = Reply {
        ty: 6,
        ..Reply::ack(c.xid()).set(53, &[6])
    };
    assert_eq!(
        c.handle(u64::from(l.t1_s) * 1000, &nak.bytes()).unwrap(),
        Event::Nak
    );
    assert!(c.lease().is_none());
    assert_eq!(c.state(), State::Init);
}

// ---- codec strictness ----

fn good() -> Vec<u8> {
    Reply::offer(1).bytes()
}

#[test]
fn parse_accepts_slirp_style_message() {
    let m = dhcp::parse(&good()).unwrap();
    assert_eq!(
        (m.op, m.msg_type, m.yiaddr, m.server_id, m.mask, m.router),
        (2, 2, IP, Some(GW), Some(MASK), Some(GW))
    );
}

#[test]
fn parse_rejections() {
    let g = good();
    assert_eq!(dhcp::parse(&g[..239]).unwrap_err(), Error::Truncated);
    let mut p = g.clone();
    p[0] = 0;
    assert_eq!(dhcp::parse(&p).unwrap_err(), Error::Malformed);
    let mut p = g.clone();
    p[1] = 6;
    assert_eq!(dhcp::parse(&p).unwrap_err(), Error::Unsupported);
    let mut p = g.clone();
    p[2] = 8;
    assert_eq!(dhcp::parse(&p).unwrap_err(), Error::Unsupported);
    let mut p = g.clone();
    p[236] = 0;
    assert_eq!(dhcp::parse(&p).unwrap_err(), Error::Malformed, "cookie");
    // no END
    let r = Reply::offer(1);
    let mut p = r.bytes();
    let end = p.iter().rposition(|&b| b == 255).unwrap();
    p.truncate(end);
    assert_eq!(dhcp::parse(&p).unwrap_err(), Error::Truncated);
    // option length runs past the buffer
    let mut p = g.clone();
    p.truncate(240);
    p.extend_from_slice(&[53, 1]);
    assert_eq!(dhcp::parse(&p).unwrap_err(), Error::Truncated);
    let mut p = g.clone();
    p.truncate(240);
    p.extend_from_slice(&[12, 200, 1, 2, 3, 255]);
    assert_eq!(dhcp::parse(&p).unwrap_err(), Error::Truncated);
    // option code with no length byte
    let mut p = g.clone();
    p.truncate(240);
    p.push(12);
    assert_eq!(dhcp::parse(&p).unwrap_err(), Error::Truncated);
    // non-zero bytes after END
    let mut p = g.clone();
    p.push(7);
    assert_eq!(dhcp::parse(&p).unwrap_err(), Error::Malformed);
    // missing / invalid message type
    assert_eq!(
        dhcp::parse(&Reply::offer(1).without(53).bytes()).unwrap_err(),
        Error::Malformed
    );
    for t in [0u8, 9, 255] {
        assert_eq!(
            dhcp::parse(&Reply::offer(1).set(53, &[t]).bytes()).unwrap_err(),
            Error::Malformed
        );
    }
    // overload
    assert_eq!(
        dhcp::parse(&Reply::offer(1).with(52, &[1]).bytes()).unwrap_err(),
        Error::BadOption
    );
}

#[test]
fn option_lengths_and_duplicates_are_enforced() {
    for (code, d) in [
        (53u8, vec![2, 2]),
        (54, vec![1, 2, 3]),
        (51, vec![0; 5]),
        (1, vec![255; 3]),
        (58, vec![]),
        (59, vec![0; 8]),
        (50, vec![1]),
        (3, vec![]),
        (3, vec![1, 2, 3]),
        (6, vec![1; 5]),
    ] {
        let r = Reply::offer(1).set(code, &d);
        assert_eq!(
            dhcp::parse(&r.bytes()).unwrap_err(),
            Error::BadOption,
            "code {code} len {}",
            d.len()
        );
    }
    for (code, d) in [
        (53u8, vec![2]),
        (54, GW.to_vec()),
        (51, vec![0; 4]),
        (1, MASK.to_vec()),
        (3, GW.to_vec()),
        (6, DNS.to_vec()),
    ] {
        let r = Reply::offer(1).with(code, &d);
        assert_eq!(
            dhcp::parse(&r.bytes()).unwrap_err(),
            Error::BadOption,
            "duplicate {code}"
        );
    }
}

#[test]
fn pad_options_and_unknown_options_are_skipped() {
    let mut p = good();
    // splice a PAD, hostname (12) and a vendor option (43) before END
    let end = p.iter().rposition(|&b| b == 255).unwrap();
    let mut tail = p.split_off(end);
    p.extend_from_slice(&[0, 0, 12, 3, b'a', b'b', b'c', 43, 0]);
    p.append(&mut tail);
    assert!(dhcp::parse(&p).is_ok());
}

#[test]
fn three_dns_servers_and_extra_ones_are_bounded() {
    let r = Reply::offer(1).set(6, &[1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4]);
    let m = dhcp::parse(&r.bytes()).unwrap();
    assert_eq!(m.dns, [Some([1; 4]), Some([2; 4]), Some([3; 4])]);
}

#[test]
fn mask_prefix_validation() {
    assert_eq!(dhcp::mask_prefix([255, 255, 255, 0]), Some(24));
    assert_eq!(dhcp::mask_prefix([255, 255, 255, 252]), Some(30));
    assert_eq!(dhcp::mask_prefix([128, 0, 0, 0]), Some(1));
    for m in [
        [0, 0, 0, 0],
        [255; 4],
        [255, 255, 255, 254],
        [255, 0, 255, 0],
        [0, 255, 255, 255],
        [255, 255, 255, 1],
    ] {
        assert_eq!(dhcp::mask_prefix(m), None, "{m:?}");
    }
}

#[test]
fn build_buffer_too_small_is_an_error() {
    let mut c = client();
    let mut b = [0u8; 100];
    assert_eq!(c.poll(0, &mut b).unwrap_err(), Error::NoSpace);
}
