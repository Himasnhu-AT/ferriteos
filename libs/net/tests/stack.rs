//! End-to-end behaviour of the stack against a simulated gateway.
mod common;
use common::world::World;
use common::*;
use net::{Error, Event, Stack, dhcp, eth, ipv4};

fn bound() -> World {
    let mut w = World::new();
    w.run(100);
    assert!(w.stack.configured(), "events: {:?}", w.events);
    w
}

fn pings(w: &World) -> Vec<(u16, Result<net::stack::PingOk, Error>)> {
    w.events
        .iter()
        .filter_map(|e| match e {
            Event::Ping { seq, result } => Some((*seq, *result)),
            _ => None,
        })
        .collect()
}

#[test]
fn boots_through_dhcp() {
    let mut w = World::new();
    assert!(!w.stack.configured());
    w.run(100);
    assert_eq!(
        (
            w.stack.ip(),
            w.stack.mask(),
            w.stack.gateway(),
            w.stack.dns_server()
        ),
        (IP, MASK, Some(GW), Some(DNS))
    );
    assert_eq!(w.stack.dhcp_state(), dhcp::State::Bound);
    assert!(matches!(w.events[0], Event::Lease(l) if l.ip == IP));
    // first frame is a broadcast DISCOVER from 0.0.0.0
    let (h, p) = eth::parse(&w.sent[0]).unwrap();
    assert_eq!(h.dst, net::MAC_BROADCAST);
    assert_eq!((&p[12..16], &p[16..20]), (&[0u8; 4][..], &[255u8; 4][..]));
}

#[test]
fn ping_resolves_gateway_with_arp_then_gets_a_reply() {
    let mut w = bound();
    assert_eq!(w.stack.arp_entries(), 0);
    let seq = w.stack.ping(w.now, GW, 1000).unwrap();
    w.run(100);
    let p = pings(&w);
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].0, seq);
    let ok = p[0].1.unwrap();
    assert_eq!(ok.from, GW);
    assert!(ok.rtt_ms <= 20, "rtt {}", ok.rtt_ms);
    assert_eq!(w.stack.arp_entries(), 1);
    // a second ping uses the cache: no new ARP request
    let arps = |w: &World| w.sent.iter().filter(|f| f[12..14] == [8, 6]).count();
    let before = arps(&w);
    w.stack.ping(w.now, GW, 1000).unwrap();
    w.run(50);
    assert_eq!(arps(&w), before);
    assert_eq!(pings(&w).len(), 2);
}

#[test]
fn ping_outside_subnet_goes_via_the_gateway_mac() {
    let mut w = bound();
    w.stack.ping(w.now, [8, 8, 8, 8], 1000).unwrap();
    w.run(100);
    let echo = w
        .sent
        .iter()
        .rev()
        .find(|f| f[12..14] == [8, 0] && f[23] == 1)
        .unwrap();
    assert_eq!(echo[0..6], GW_MAC);
    assert_eq!(echo[30..34], [8, 8, 8, 8]);
    assert!(pings(&w)[0].1.is_ok());
}

#[test]
fn ping_timeout_when_nobody_answers() {
    let mut w = bound();
    w.answer_ping = false;
    let seq = w.stack.ping(w.now, GW, 300).unwrap();
    w.run(200);
    assert!(pings(&w).is_empty());
    w.run(200);
    assert_eq!(pings(&w), vec![(seq, Err(Error::Timeout))]);
    // the slot is free again
    assert!(w.stack.ping(w.now, GW, 300).is_ok());
}

#[test]
fn ping_fails_with_arp_failed_when_the_neighbour_is_silent() {
    let mut w = bound();
    w.answer_arp = false;
    let seq = w.stack.ping(w.now, GW, 10_000).unwrap();
    w.run(3000);
    assert_eq!(pings(&w), vec![(seq, Err(Error::ArpFailed))]);
    let reqs = w.sent.iter().filter(|f| f[12..14] == [8, 6]).count();
    assert_eq!(
        reqs,
        usize::from(net::arp::MAX_REQUESTS),
        "ARP retries are bounded"
    );
    // and it does not hammer the address afterwards
    w.run(3000);
    assert_eq!(w.sent.iter().filter(|f| f[12..14] == [8, 6]).count(), reqs);
}

#[test]
fn ping_argument_checks() {
    let mut w = World::new();
    assert_eq!(w.stack.ping(0, GW, 100).unwrap_err(), Error::NotConfigured);
    let mut w = bound();
    for bad in [[0; 4], [255; 4], [224, 0, 0, 1]] {
        assert_eq!(
            w.stack.ping(w.now, bad, 100).unwrap_err(),
            Error::BadAddress
        );
    }
    w.stack.ping(w.now, GW, 100).unwrap();
    assert_eq!(w.stack.ping(w.now, GW, 100).unwrap_err(), Error::Busy);
}

#[test]
fn reply_with_wrong_id_seq_or_source_is_not_accepted() {
    let mut w = bound();
    w.answer_ping = false;
    let seq = w.stack.ping(w.now, GW, 500).unwrap();
    w.run(50); // request is out (ARP done)
    let ids = [
        (0x4645, seq + 1, GW),
        (0x4646, seq, GW),
        (0x4645, seq, [10, 0, 2, 9]),
    ];
    for (id, s, src) in ids {
        let f = icmp_echo_frame(US, GW_MAC, src, IP, true, id, s, b"x");
        w.deliver(&f);
    }
    // unsolicited reply to the wrong destination address
    w.deliver(&icmp_echo_frame(
        US,
        GW_MAC,
        GW,
        [10, 0, 2, 77],
        true,
        0x4645,
        seq,
        b"x",
    ));
    w.drain_events();
    assert!(pings(&w).is_empty());
    w.run(600);
    assert_eq!(pings(&w), vec![(seq, Err(Error::Timeout))]);
}

#[test]
fn answers_arp_and_echo_requests_for_its_own_address() {
    let mut w = bound();
    // ARP request for us
    let out = w.deliver(&arp_frame(1, GW_MAC, GW, [0; 6], IP));
    assert_eq!(out.len(), 1);
    let (h, p) = eth::parse(&out[0]).unwrap();
    assert_eq!((h.dst, h.src), (GW_MAC, US));
    let a = net::arp::parse(p).unwrap();
    assert_eq!((a.op, a.sha, a.spa, a.tha, a.tpa), (2, US, IP, GW_MAC, GW));
    // echo request: needs the sender in the cache, which the ARP request just put there
    let out = w.deliver(&icmp_echo_frame(US, GW_MAC, GW, IP, false, 5, 6, b"abcd"));
    assert_eq!(out.len(), 1);
    let (_, p) = eth::parse(&out[0]).unwrap();
    let (ih, body) = ipv4::parse(p).unwrap();
    assert_eq!((ih.src, ih.dst), (IP, GW));
    let e = net::icmp::parse(body).unwrap();
    assert_eq!((e.reply, e.id, e.seq, e.data), (true, 5, 6, &b"abcd"[..]));
}

#[test]
fn arp_requests_for_other_hosts_get_no_answer_and_no_cache_entry() {
    let mut w = bound();
    let n = w.stack.arp_entries();
    let out = w.deliver(&arp_frame(1, GW_MAC, GW, [0; 6], [10, 0, 2, 99]));
    assert!(out.is_empty());
    assert_eq!(
        w.stack.arp_entries(),
        n,
        "a request for someone else creates nothing"
    );
}

#[test]
fn spoofed_arp_is_dropped() {
    let mut w = bound();
    // ARP says the sender is GW_MAC but the Ethernet source differs
    let mut f = arp_frame(1, GW_MAC, GW, [0; 6], IP);
    f[6..12].copy_from_slice(&[2, 9, 9, 9, 9, 9]);
    assert!(w.deliver(&f).is_empty());
    assert_eq!(w.stack.last_drop(), Some(Error::BadAddress));
    // unsolicited reply (nobody asked): ignored, nothing cached
    let n = w.stack.arp_entries();
    w.deliver(&arp_frame(2, GW_MAC, GW, US, IP));
    assert_eq!(w.stack.arp_entries(), n);
}

#[test]
fn broadcast_ping_is_not_answered() {
    let mut w = bound();
    let out = w.deliver(&icmp_echo_frame(
        net::MAC_BROADCAST,
        GW_MAC,
        GW,
        [255; 4],
        false,
        1,
        1,
        b"x",
    ));
    assert!(out.is_empty());
    let out = w.deliver(&icmp_echo_frame(
        net::MAC_BROADCAST,
        GW_MAC,
        GW,
        [10, 0, 2, 255],
        false,
        1,
        1,
        b"x",
    ));
    assert!(out.is_empty(), "subnet broadcast too");
}

#[test]
fn frames_for_other_hosts_are_dropped() {
    let mut w = bound();
    let f = icmp_echo_frame([2, 0, 0, 0, 0, 9], GW_MAC, GW, IP, false, 1, 1, b"x");
    assert!(w.deliver(&f).is_empty());
    assert_eq!(w.stack.last_drop(), Some(Error::NotForUs));
    let f = icmp_echo_frame(US, GW_MAC, GW, [10, 0, 2, 16], false, 1, 1, b"x");
    assert!(w.deliver(&f).is_empty());
    assert_eq!(w.stack.last_drop(), Some(Error::NotForUs));
    // multicast destination MAC
    let f = icmp_echo_frame([1, 0, 0x5e, 0, 0, 1], GW_MAC, GW, IP, false, 1, 1, b"x");
    assert!(w.deliver(&f).is_empty());
}

#[test]
fn fragments_and_options_are_dropped_with_their_own_reason() {
    let mut w = bound();
    let mut f = icmp_echo_frame(US, GW_MAC, GW, IP, false, 1, 1, b"x");
    f[14 + 6] = 0x20;
    let mut ip = f[14..34].to_vec();
    fix_ip_checksum(&mut ip);
    f[14..34].copy_from_slice(&ip);
    w.answer_arp = true;
    assert!(w.deliver(&f).is_empty());
    assert_eq!(w.stack.last_drop(), Some(Error::Fragmented));
    let mut f = icmp_echo_frame(US, GW_MAC, GW, IP, false, 1, 1, b"x");
    f[14] = 0x46;
    let mut ip = f[14..34].to_vec();
    fix_ip_checksum(&mut ip);
    f[14..34].copy_from_slice(&ip);
    assert!(w.deliver(&f).is_empty());
    assert_eq!(w.stack.last_drop(), Some(Error::Options));
    assert!(w.stack.stats().rx_dropped >= 2);
}

#[test]
fn before_a_lease_only_dhcp_replies_are_accepted() {
    let mut w = World::new();
    w.dhcp_server = false; // stay unconfigured
    w.run(50);
    // echo request addressed to the address we are about to get
    let out = w.deliver(&icmp_echo_frame(US, GW_MAC, GW, IP, false, 1, 1, b"x"));
    assert!(out.is_empty());
    // UDP to a port nobody listens on
    let f = udp_frame(US, GW_MAC, GW, IP, 53, 5000, b"junk");
    assert!(w.deliver(&f).is_empty());
    assert!(!w.stack.configured());
    // a DHCP reply with the wrong transaction is ignored
    let x = w.stack.dhcp_state();
    w.deliver(&Reply::offer(0x1111).frame());
    assert_eq!(w.stack.dhcp_state(), x);
}

#[test]
fn dhcp_failure_is_reported_and_leaves_the_stack_unconfigured() {
    let mut w = World::new();
    w.dhcp_server = false;
    w.run(70_000);
    assert!(w.events.contains(&Event::DhcpFailed));
    assert_eq!(
        w.events.iter().filter(|e| **e == Event::DhcpFailed).count(),
        1
    );
    assert!(!w.stack.configured());
    assert_eq!(w.stack.ip(), [0; 4]);
    assert_eq!(w.stack.dhcp_state(), dhcp::State::Failed);
    assert_eq!(
        w.stack.resolve(w.now, "example.com").unwrap_err(),
        Error::NotConfigured
    );
}

#[test]
fn lease_renewal_and_expiry_reconfigure_the_stack() {
    let mut w = World::new();
    w.dhcp_lease_s = 20; // T1 10 s, T2 17.5 s
    w.run(100);
    assert!(w.stack.configured());
    let leases = |w: &World| {
        w.events
            .iter()
            .filter(|e| matches!(e, Event::Lease(_)))
            .count()
    };
    assert_eq!(leases(&w), 1);
    w.run(11_000);
    assert_eq!(
        leases(&w),
        2,
        "renewed at T1 through ARP + unicast to the server"
    );
    assert!(w.stack.configured());
    // the server disappears: the lease runs out and the address is dropped
    w.dhcp_server = false;
    w.run(25_000);
    assert!(w.events.contains(&Event::LeaseLost));
    assert!(!w.stack.configured());
    assert_eq!(w.stack.gateway(), None);
    assert_eq!(
        w.stack.arp_entries(),
        0,
        "ARP cache cleared with the address"
    );
    // the server comes back: a new lease
    w.dhcp_server = true;
    w.stack.resolve(w.now, "x.com").unwrap_err();
    w.run(65_000);
    assert!(w.stack.configured() || w.stack.dhcp_state() == dhcp::State::Failed);
}

#[test]
fn dns_resolution_end_to_end() {
    let mut w = bound();
    w.stack.resolve(w.now, "example.com").unwrap();
    w.run(200);
    let a = w.events.iter().find_map(|e| match e {
        Event::Dns(r) => Some(*r),
        _ => None,
    });
    assert_eq!(a.unwrap().unwrap().addr, [93, 184, 216, 34]);
    // the query went out only after the DNS server's MAC was known, exactly once
    let queries = w
        .sent
        .iter()
        .filter(|f| f[12..14] == [8, 0] && f[23] == 17 && f[36..38] == [0, 53])
        .count();
    assert_eq!(queries, 1);
}

#[test]
fn dns_timeout_after_retries() {
    let mut w = bound();
    w.dns_answer = None;
    w.stack.resolve(w.now, "example.com").unwrap();
    w.run(8000);
    let r = w.events.iter().find_map(|e| match e {
        Event::Dns(r) => Some(*r),
        _ => None,
    });
    assert_eq!(r, Some(Err(Error::Timeout)));
    let queries = w
        .sent
        .iter()
        .filter(|f| f[12..14] == [8, 0] && f[23] == 17 && f[36..38] == [0, 53])
        .count();
    assert_eq!(queries, usize::from(net::dns::MAX_SENDS));
}

#[test]
fn dns_response_from_the_wrong_place_is_ignored() {
    let mut w = bound();
    w.dns_answer = None;
    w.stack.resolve(w.now, "example.com").unwrap();
    w.run(100);
    let q = w
        .sent
        .iter()
        .rev()
        .find(|f| f[23] == 17 && f[36..38] == [0, 53])
        .unwrap()
        .clone();
    let sport = u16::from_be_bytes([q[34], q[35]]);
    let id = u16::from_be_bytes([q[42], q[43]]);
    let evil = dns_response(id, 0x8180, "example.com", &[(PTR_Q, 1, vec![6, 6, 6, 6])]);
    // wrong source address, wrong source port, wrong destination port
    for (src, sp, dp) in [
        ([10, 0, 2, 99], 53, sport),
        (DNS, 5353, sport),
        (DNS, 53, sport.wrapping_add(1)),
    ] {
        w.deliver(&udp_frame(US, GW_MAC, src, IP, sp, dp, &evil));
    }
    w.drain_events();
    assert!(!w.events.iter().any(|e| matches!(e, Event::Dns(_))));
    // the real server's answer is accepted
    w.deliver(&udp_frame(US, GW_MAC, DNS, IP, 53, sport, &evil));
    w.drain_events();
    assert!(
        w.events
            .iter()
            .any(|e| matches!(e, Event::Dns(Ok(a)) if a.addr == [6, 6, 6, 6]))
    );
}

#[test]
fn dns_bad_name_is_refused_up_front() {
    let mut w = bound();
    assert_eq!(w.stack.resolve(w.now, "a..b").unwrap_err(), Error::BadName);
    assert_eq!(w.stack.resolve(w.now, "").unwrap_err(), Error::BadName);
}

#[test]
fn event_queue_is_bounded_and_counts_losses() {
    let mut w = bound();
    w.stack.ping(w.now, GW, 100).unwrap(); // resolves ARP so later pings go out at once
    w.run(100);
    w.drain_events();
    // generate more events than the queue holds without reading them
    for _ in 0..net::stack::EVENT_QUEUE + 3 {
        w.answer_ping = true;
        w.stack.ping(w.now, GW, 100).unwrap();
        let mut sink: Vec<Vec<u8>> = vec![];
        let now = w.now;
        w.stack.poll(now, &mut |f| sink.push(f.to_vec()));
        for f in sink {
            for r in w.gateway_for_test(&f) {
                w.deliver(&r);
            }
        }
        w.now += 10;
    }
    assert!(w.stack.stats().events_dropped >= 3);
    let mut n = 0;
    while w.stack.take_event().is_some() {
        n += 1;
    }
    assert_eq!(n, net::stack::EVENT_QUEUE);
}

#[test]
fn next_deadline_tracks_outstanding_work() {
    let mut w = bound();
    // idle: the only deadline is the lease renewal (T1 = half of 86400 s)
    assert_eq!(w.stack.next_deadline(), Some(10 + 43_200_000));
    w.stack.ping(w.now, GW, 500).unwrap();
    assert_eq!(w.stack.next_deadline(), Some(w.now + 500));
}

#[test]
fn unused_stack_constructor_is_cheap() {
    let s = Stack::new(US, 1);
    assert!(!s.configured());
    assert_eq!(s.stats().rx_frames, 0);
}
