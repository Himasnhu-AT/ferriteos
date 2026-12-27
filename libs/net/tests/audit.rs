//! Regression tests for the findings of the networking audit.
mod common;
mod tcp_common;

use common::world::World;
use common::*;
use net::stack::Completion;
use net::{Error, Event, arp, dhcp, dns, eth, virtio_net};
use tcp_common::{A_IP, B_IP, Duo};

/// C4: a frame larger than the driver's receive slot (an ordinary full-size VLAN frame is 1518
/// bytes) must be refused here, before the driver copies it into a `[u8; MAX_FRAME]`.
#[test]
fn oversized_received_frames_are_refused() {
    let buf = [0u8; 2048];
    for modern in [false, true] {
        let hl = virtio_net::header_len(modern);
        let rx =
            |frame: usize| virtio_net::rx_frame(&buf, (hl + frame) as u32, modern).map(<[u8]>::len);
        assert_eq!(rx(eth::MAX_FRAME), Ok(1514));
        assert_eq!(rx(1515), Err(Error::BadLength));
        assert_eq!(rx(1518), Err(Error::BadLength));
        assert_eq!(rx(buf.len() - hl), Err(Error::BadLength));
    }
}

fn dns_answer(addrs: &[[u8; 4]]) -> Vec<u8> {
    let answers: Vec<_> = addrs.iter().map(|a| (PTR_Q, 1, a.to_vec())).collect();
    dns_response(7, 0x8180, "example.com", &answers)
}

/// L6: an answer that points a public name at this machine or at a special-purpose range is not
/// an address.
#[test]
fn dns_answers_in_special_ranges_are_not_addresses() {
    for a in [
        [127, 0, 0, 1],
        [127, 255, 255, 254],
        [0, 0, 0, 0],
        [0, 1, 2, 3],
        [169, 254, 1, 1],
        [224, 0, 0, 1],
        [240, 0, 0, 1],
        [255, 255, 255, 255],
    ] {
        assert_eq!(
            dns::parse_response(&dns_answer(&[a]), 7, b"example.com"),
            Err(Error::NoAddress),
            "{a:?}"
        );
    }
    // a usable record behind an unusable one is still found; private ranges stay allowed
    for good in [[93, 184, 216, 34], [10, 1, 2, 3], [192, 168, 1, 1]] {
        let r = dns::parse_response(&dns_answer(&[[127, 0, 0, 1], good]), 7, b"example.com");
        assert_eq!(r.map(|a| a.addr), Ok(good));
    }
}

/// M20: a renewal nobody answers must not park the client in a state where the lease can no
/// longer expire.
#[test]
fn an_unanswered_renewal_still_loses_the_lease_at_expiry() {
    let mut c = dhcp::Client::new(US, 1);
    let mut b = [0u8; 600];
    c.poll(0, &mut b).unwrap().unwrap();
    c.handle(0, &Reply::offer(c.xid()).bytes()).unwrap();
    c.poll(0, &mut b).unwrap().unwrap();
    let lease_s: u32 = 600;
    let ack = Reply::ack(c.xid()).set(51, &lease_s.to_be_bytes());
    assert!(matches!(
        c.handle(0, &ack.bytes()).unwrap(),
        dhcp::Event::Bound(_)
    ));
    let mut rebinding_sends = 0;
    for t in (0..600_000).step_by(100) {
        let sent = c.poll(t, &mut b).unwrap();
        assert_ne!(c.state(), dhcp::State::Failed, "gave up at {t} ms");
        assert!(c.lease().is_some(), "lease dropped early, at {t} ms");
        if sent.is_some() && c.state() == dhcp::State::Rebinding {
            rebinding_sends += 1;
        }
    }
    assert!(rebinding_sends > 0, "T2 was reached and the client rebound");
    c.poll(600_000, &mut b).unwrap();
    assert!(c.lease().is_none(), "the lease ran out");
    assert!(matches!(
        c.state(),
        dhcp::State::Init | dhcp::State::Selecting
    ));
}

/// M20, through the stack: the address is given up when the lease ends.
#[test]
fn an_unanswered_renewal_unconfigures_the_stack_at_expiry() {
    let mut w = World::new();
    w.dhcp_lease_s = 600;
    w.run(100);
    assert!(w.stack.configured());
    w.dhcp_server = false;
    w.run(590_000);
    assert!(w.stack.configured());
    w.run(15_000);
    assert!(w.events.contains(&Event::LeaseLost));
    assert!(!w.stack.configured());
    assert_eq!(w.stack.ip(), [0; 4]);
}

fn bound() -> World {
    let mut w = World::new();
    w.run(100);
    assert!(w.stack.configured());
    w
}

fn peer_mac(n: u8) -> [u8; 6] {
    [2, 0xee, 0, 0, 0, n]
}

/// M9: unsolicited traffic from made-up on-link addresses must not fill the neighbour cache.
#[test]
fn spoofed_echo_requests_do_not_fill_the_arp_cache() {
    let mut w = bound();
    let before = w.stack.arp_entries();
    for n in 0..arp::CACHE_SIZE as u8 {
        let src = [10, 0, 2, 100 + n];
        let out = w.deliver(&icmp_echo_frame(
            US,
            peer_mac(n),
            src,
            IP,
            false,
            1,
            u16::from(n),
            b"x",
        ));
        // the answer goes back to the hardware address the request came from
        assert_eq!(out.len(), 1);
        assert_eq!(eth::parse(&out[0]).unwrap().0.dst, peer_mac(n));
    }
    assert_eq!(w.stack.arp_entries(), before);
}

#[test]
fn resets_for_spoofed_segments_do_not_fill_the_arp_cache() {
    let mut w = bound();
    let st = tcp_common::storage(4096, 4096);
    w.stack
        .enable_tcp(net::tcp::Config::default(), st, tcp_common::seed(3))
        .unwrap();
    let before = w.stack.arp_entries();
    for n in 0..arp::CACHE_SIZE as u8 {
        let src = [10, 0, 2, 100 + n];
        let h = net::tcp_wire::Header {
            src_port: 4000,
            dst_port: 81,
            seq: 1,
            ack: 0,
            flags: net::tcp_wire::SYN,
            window: 1024,
            mss: None,
            wscale: None,
            ..net::tcp_wire::Header::default()
        };
        let mut seg = [0u8; 64];
        let len = net::tcp_wire::finish(&mut seg, src, IP, &h, 0).unwrap();
        let f = eth_frame(
            US,
            peer_mac(n),
            eth::ETHERTYPE_IPV4,
            &ip_packet(src, IP, net::ipv4::PROTO_TCP, 64, &seg[..len]),
        );
        let out = w.deliver(&f);
        assert_eq!(out.len(), 1, "a RST goes out");
        assert_eq!(eth::parse(&out[0]).unwrap().0.dst, peer_mac(n));
    }
    assert_eq!(w.stack.arp_entries(), before);
}

/// M9: even a cache full of unresolved entries leaves room for the gateway.
#[test]
fn the_gateway_resolves_when_the_cache_is_full_of_unresolved_entries() {
    let mut w = bound();
    w.answer_arp = false;
    // fill every slot with a lookup that will not be answered for a while
    for n in 0..arp::CACHE_SIZE as u8 {
        let l = w.stack.tcp_enabled();
        assert!(!l);
        w.stack.ping(w.now, [10, 0, 2, 100 + n], 5).unwrap();
        w.run(20);
    }
    assert_eq!(w.stack.arp_entries(), arp::CACHE_SIZE);
    w.events.clear();
    w.answer_arp = true;
    let seq = w.stack.ping(w.now, GW, 400).unwrap();
    w.run(450);
    assert!(
        w.events
            .iter()
            .any(|e| matches!(e, Event::Ping { seq: s, result: Ok(_) } if *s == seq)),
        "{:?}",
        w.events
    );
}

/// M9: learning from ARP requests addressed to us never evicts the gateway.
#[test]
fn arp_requests_from_many_senders_do_not_evict_the_gateway() {
    let mut w = bound();
    w.stack.ping(w.now, GW, 400).unwrap();
    w.run(200);
    for n in 0..3 * arp::CACHE_SIZE as u8 {
        w.now += 10;
        w.deliver(&arp_frame(1, peer_mac(n), [10, 0, 2, 100 + n], [0; 6], IP));
    }
    w.stack.ping(w.now, GW, 400).unwrap();
    let mut out = vec![];
    let now = w.now;
    w.stack.poll(now, &mut |f| out.push(f.to_vec()));
    assert!(
        out.iter().any(|f| f[12..14] == [8, 0] && f[..6] == GW_MAC),
        "the echo request goes out at once: the gateway is still resolved"
    );
}

fn closed(t: &mut net::tcp::Tcp, id: net::tcp::SockId) -> bool {
    t.status(id).unwrap().state == net::tcp::State::Closed
}

/// H7: a socket that carried a connection, on either side, is spent once that connection is over.
#[test]
fn a_gracefully_closed_socket_cannot_be_reused() {
    let cfg = net::tcp::Config {
        msl_ms: 50,
        ..net::tcp::Config::default()
    };
    let mut d = Duo::new(cfg, 8 * 1024, 8 * 1024);
    let (c, s, _l) = d.connect(80);
    d.a.shutdown_write(c).unwrap();
    d.run(100);
    d.b.shutdown_write(s).unwrap();
    assert!(d.run_until(20_000, |d| closed(&mut d.a, c) && closed(&mut d.b, s)));
    assert_eq!(d.a.status(c).unwrap().error, None);
    assert_eq!(d.b.status(s).unwrap().error, None);
    assert_eq!(
        d.a.connect(c, d.now, A_IP, (B_IP, 80)),
        Err(Error::InvalidState)
    );
    assert_eq!(d.a.bind(c, [0; 4], 1234), Err(Error::InvalidState));
    assert_eq!(d.a.listen(c, 1), Err(Error::InvalidState));
    assert_eq!(
        d.b.connect(s, d.now, B_IP, (A_IP, 80)),
        Err(Error::InvalidState)
    );
    assert_eq!(d.b.bind(s, [0; 4], 1234), Err(Error::InvalidState));
    assert_eq!(d.b.listen(s, 1), Err(Error::InvalidState));
}

/// M21: reading the reset off a socket clears the error, but must not make the socket (and the
/// bytes still in its buffers) available for another peer.
#[test]
fn a_reset_socket_cannot_be_reused_after_its_error_was_read() {
    let mut d = Duo::new(net::tcp::Config::default(), 8 * 1024, 8 * 1024);
    let (c, s, _l) = d.connect(80);
    d.ab.cut = true;
    d.a.send(c, b"meant for the first peer").unwrap();
    d.ab.cut = false;
    // the peer closes with unread data, which resets the connection
    d.a.send(c, b"more").unwrap();
    d.run(100);
    d.b.close(s, d.now).unwrap();
    assert!(d.run_until(10_000, |d| d.a.status(c).unwrap().error.is_some()));
    let mut buf = [0u8; 64];
    assert_eq!(d.a.recv(c, &mut buf), Err(Error::ConnReset));
    assert_eq!(d.a.status(c).unwrap().error, None);
    assert_eq!(
        d.a.connect(c, d.now, A_IP, (B_IP, 80)),
        Err(Error::InvalidState)
    );
    assert_eq!(d.a.bind(c, [0; 4], 1234), Err(Error::InvalidState));
    assert_eq!(d.a.listen(c, 1), Err(Error::InvalidState));
}

/// H8: a result belongs to the query that produced it, however late its owner collects it.
#[test]
fn a_dns_answer_goes_to_the_query_that_asked_for_it() {
    let mut w = bound();
    let bank = w.stack.resolve(w.now, "bank.example").unwrap();
    assert_eq!(w.stack.take_dns(bank), Completion::Pending);
    w.run(200);
    // another caller runs a whole query before the first one has woken up
    w.dns_answer = Some([6, 6, 6, 6]);
    let evil = w.stack.resolve(w.now, "evil.example").unwrap();
    assert_ne!(bank, evil);
    w.run(200);
    let done = |addr| Completion::Done(Ok(dns::Answer { addr, ttl: 300 }));
    assert_eq!(w.stack.take_dns(bank), done([93, 184, 216, 34]));
    assert_eq!(w.stack.take_dns(bank), Completion::Gone, "handed out once");
    assert_eq!(w.stack.take_dns(evil), done([6, 6, 6, 6]));
}

/// H8: only the owner of the query in flight can cancel it.
#[test]
fn cancelling_a_finished_dns_query_leaves_the_running_one_alone() {
    let mut w = bound();
    let first = w.stack.resolve(w.now, "one.example").unwrap();
    w.run(200);
    let second = w.stack.resolve(w.now, "two.example").unwrap();
    w.stack.cancel_resolve(w.now, first);
    assert_eq!(w.stack.take_dns(first), Completion::Gone);
    assert_eq!(w.stack.take_dns(second), Completion::Pending);
    w.run(200);
    assert!(matches!(w.stack.take_dns(second), Completion::Done(Ok(_))));
}

/// H13: the same for echo requests.
#[test]
fn a_ping_result_goes_to_the_request_that_sent_it() {
    let mut w = bound();
    let first = w.stack.ping(w.now, GW, 1000).unwrap();
    assert_eq!(w.stack.take_ping(first), Completion::Pending);
    w.run(200);
    w.answer_ping = false;
    let second = w.stack.ping(w.now, GW, 100).unwrap();
    w.stack.cancel_ping(first + 100); // not a request in flight: no effect
    assert_eq!(w.stack.take_ping(second), Completion::Pending);
    w.run(400);
    assert_eq!(
        w.stack.take_ping(second),
        Completion::Done(Err(Error::Timeout))
    );
    assert!(matches!(w.stack.take_ping(first), Completion::Done(Ok(_))));
    assert_eq!(w.stack.take_ping(first), Completion::Gone);
}

#[test]
fn a_cancelled_ping_frees_the_slot_for_the_next_caller() {
    let mut w = bound();
    w.answer_ping = false;
    let first = w.stack.ping(w.now, GW, 10_000).unwrap();
    assert_eq!(w.stack.ping(w.now, GW, 100), Err(Error::Busy));
    w.stack.cancel_ping(first);
    assert_eq!(w.stack.take_ping(first), Completion::Gone);
    w.stack.ping(w.now, GW, 100).unwrap();
}

/// L6, the part the parser cannot know: an answer naming our own address also reaches local
/// listeners.
#[test]
fn a_dns_answer_naming_our_own_address_is_refused() {
    let mut w = bound();
    w.dns_answer = Some(IP);
    let t = w.stack.resolve(w.now, "me.example").unwrap();
    w.run(200);
    assert_eq!(w.stack.take_dns(t), Completion::Done(Err(Error::NoAddress)));
}

/// (transaction id, source port) of every DNS query the stack sent.
fn queries(w: &World) -> Vec<(u16, u16)> {
    w.sent
        .iter()
        .filter(|f| f[12..14] == [8, 0] && f[23] == 17 && f[36..38] == [0, 53])
        .map(|f| {
            (
                u16::from_be_bytes([f[42], f[43]]),
                u16::from_be_bytes([f[34], f[35]]),
            )
        })
        .collect()
}

/// M8: DNS transaction ids and ports are unguessable without a real seed, so there are none.
#[test]
fn no_entropy_no_dns() {
    let mut w = World::new();
    w.stack = net::Stack::new(US, 42);
    w.run(100);
    assert!(w.stack.configured(), "DHCP does not need the seed");
    assert_eq!(w.stack.resolve(w.now, "example.com"), Err(Error::NoEntropy));
    assert_eq!(w.stack.seed_rng([7; 32]), Err(Error::NoEntropy));
    assert_eq!(w.stack.resolve(w.now, "example.com"), Err(Error::NoEntropy));
}

/// M8: DNS ids and ports come from the installed seed alone. Neither the constructor's seed nor
/// the DHCP transaction id, which is broadcast on the LAN, says anything about them.
#[test]
fn dns_ids_and_ports_depend_only_on_the_entropy_seed() {
    let run = |basic: u32, entropy: u8| {
        let mut w = World::new();
        w.stack = net::Stack::new(US, basic);
        w.stack.seed_rng(tcp_common::seed(entropy)).unwrap();
        w.run(100);
        for _ in 0..3 {
            w.stack.resolve(w.now, "example.com").unwrap();
            w.run(200);
        }
        let q = queries(&w);
        assert_eq!(q.len(), 3);
        q
    };
    assert_eq!(run(42, 1), run(0xdead_beef, 1));
    assert_ne!(run(42, 1), run(42, 2));
}

/// The echo request to the gateway that goes out next, resolving it first if needed: the hardware
/// address it was sent to.
fn gateway_mac_in_use(w: &mut World) -> [u8; 6] {
    let from = w.sent.len();
    let seq = w.stack.ping(w.now, GW, 400).unwrap();
    w.run(450);
    w.stack.cancel_ping(seq);
    let f = w.sent[from..]
        .iter()
        .find(|f| f[12..14] == [8, 0] && f[23] == 1)
        .expect("an echo request went out");
    f[..6].try_into().unwrap()
}

/// An ARP request or reply that claims the gateway's address for another hardware address must not
/// replace the resolved entry.
#[test]
fn the_resolved_gateway_cannot_be_replaced_by_another_hardware_address() {
    const EVIL: [u8; 6] = [2, 0xba, 0xd, 0, 0, 1];
    for poison in [
        arp_frame(1, EVIL, GW, [0; 6], IP),
        arp_frame(1, EVIL, GW, [0; 6], [10, 0, 2, 99]),
        arp_frame(2, EVIL, GW, US, IP),
    ] {
        let mut w = bound();
        assert_eq!(gateway_mac_in_use(&mut w), GW_MAC);
        w.deliver(&poison);
        assert_eq!(gateway_mac_in_use(&mut w), GW_MAC, "{poison:02x?}");
    }
}

/// Once the entry has run out, only an answer to our own request brings the gateway back.
#[test]
fn an_arp_request_cannot_claim_the_gateway_after_its_entry_expired() {
    const EVIL: [u8; 6] = [2, 0xba, 0xd, 0, 0, 1];
    let mut w = bound();
    assert_eq!(gateway_mac_in_use(&mut w), GW_MAC);
    w.run(arp::TTL_MS + 1000);
    w.deliver(&arp_frame(1, EVIL, GW, [0; 6], IP));
    assert_eq!(gateway_mac_in_use(&mut w), GW_MAC);
}

/// The pinning is for the addresses the lease names. Other neighbours may change their hardware
/// address at any time.
#[test]
fn another_neighbour_can_still_change_its_hardware_address() {
    let mut c = arp::Cache::new();
    let peer = [10, 0, 2, 40];
    c.pin([Some(GW), None, None]);
    c.learn_request(peer, peer_mac(1), 0, true);
    c.learn_request(peer, peer_mac(2), 10, true);
    assert_eq!(c.peek(peer, 20), Some(peer_mac(2)));
    // a renewal of the lease pins the same addresses again and forgets nothing about them
    c.learn_request(GW, GW_MAC, 30, true);
    c.pin([Some(GW), None, None]);
    c.learn_request(GW, peer_mac(3), 40, true);
    assert_eq!(c.peek(GW, 50), Some(GW_MAC));
}

fn dhcp_comes_back(w: &mut World) {
    assert_eq!(w.stack.dhcp_state(), dhcp::State::Failed);
    w.dhcp_server = true;
    w.run(120_000);
    assert_eq!(w.stack.dhcp_state(), dhcp::State::Bound);
    assert!(w.stack.configured());
    assert_eq!(w.stack.ip(), IP);
}

/// A server that answers only later still configures the interface: Failed is not forever.
#[test]
fn dhcp_tries_again_after_it_failed_at_boot() {
    let mut w = World::new();
    w.dhcp_server = false;
    w.run(70_000);
    dhcp_comes_back(&mut w);
}

#[test]
fn dhcp_tries_again_after_a_lease_ran_out_unanswered() {
    let mut w = World::new();
    w.dhcp_lease_s = 600;
    w.run(100);
    assert!(w.stack.configured());
    w.dhcp_server = false;
    w.run(600_000 + 70_000);
    assert!(!w.stack.configured());
    dhcp_comes_back(&mut w);
}

/// A server that stays away costs a few messages now and then, and is reported once.
#[test]
fn dhcp_retries_are_slow_and_the_failure_is_reported_once() {
    let mut w = World::new();
    w.dhcp_server = false;
    w.run(600_000);
    let sent = w.sent.len();
    assert!(sent > usize::from(dhcp::MAX_SENDS), "it asked again");
    assert!(
        sent <= 8 * usize::from(dhcp::MAX_SENDS),
        "{sent} messages in 10 minutes"
    );
    assert_eq!(
        w.events.iter().filter(|e| **e == Event::DhcpFailed).count(),
        1
    );
}

/// The retransmitted SYN-ACK to a spoofed on-link sender goes where the first one went: it must not
/// start an ARP lookup, which would take a slot of the neighbour cache.
#[test]
fn retransmitted_syn_acks_to_spoofed_senders_do_not_fill_the_arp_cache() {
    let mut w = bound();
    let st = tcp_common::storage(4096, 4096);
    w.stack
        .enable_tcp(net::tcp::Config::default(), st, tcp_common::seed(3))
        .unwrap();
    let t = w.stack.tcp().unwrap();
    let l = t.open().unwrap();
    t.bind(l, [0; 4], 80).unwrap();
    t.listen(l, 4).unwrap();
    let before = w.stack.arp_entries();
    for n in 0..3u8 {
        let src = [10, 0, 2, 100 + n];
        let h = net::tcp_wire::Header {
            src_port: 4000,
            dst_port: 80,
            seq: 1,
            ack: 0,
            flags: net::tcp_wire::SYN,
            window: 1024,
            mss: None,
            wscale: None,
            ..net::tcp_wire::Header::default()
        };
        let mut seg = [0u8; 64];
        let len = net::tcp_wire::finish(&mut seg, src, IP, &h, 0).unwrap();
        let f = eth_frame(
            US,
            peer_mac(n),
            eth::ETHERTYPE_IPV4,
            &ip_packet(src, IP, net::ipv4::PROTO_TCP, 64, &seg[..len]),
        );
        w.deliver(&f);
    }
    // only the clock runs: the senders are made up, so nobody answers
    let mut later: Vec<Vec<u8>> = vec![];
    for _ in 0..800 {
        w.now += 10;
        w.stack.poll(w.now, &mut |f| later.push(f.to_vec()));
        assert_eq!(w.stack.arp_entries(), before);
    }
    assert!(
        !later.iter().any(|f| f[12..14] == [8, 6]),
        "no ARP request for a spoofed sender"
    );
    for n in 0..3u8 {
        assert!(
            later.iter().any(|f| f[12..14] == [8, 0]
                && f[23] == 6
                && f[30..34] == [10, 0, 2, 100 + n]
                && f[..6] == peer_mac(n)),
            "the SYN-ACK to sender {n} is retransmitted to the address the SYN came from"
        );
    }
}
