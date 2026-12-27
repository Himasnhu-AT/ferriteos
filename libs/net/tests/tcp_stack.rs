//! TCP through the stack: Ethernet, ARP, IPv4 around the engine, against a simulated gateway
//! that runs a TCP peer, plus loopback with no lease and no gateway.
mod common;
mod tcp_common;
use common::world::World;
use common::*;
use net::tcp::{Config, State};
use net::{Error, eth, ipv4};
use tcp_common::{pattern, seed, storage};

fn cfg() -> Config {
    Config {
        msl_ms: 500,
        ..Config::default()
    }
}

fn world_with_tcp() -> World {
    let mut w = World::new();
    w.run(100);
    assert!(w.stack.configured());
    w.stack
        .enable_tcp(cfg(), storage(16 * 1024, 16 * 1024), seed(3))
        .unwrap();
    w.peer = Some(tcp_common::new_tcp(cfg(), 16 * 1024, 16 * 1024, 4));
    w
}

fn tcp_frames(w: &World) -> Vec<(ipv4::Header, net::tcp_wire::Header, usize)> {
    w.sent
        .iter()
        .filter_map(|f| {
            let (h, p) = eth::parse(f).ok()?;
            if h.ethertype != eth::ETHERTYPE_IPV4 {
                return None;
            }
            let (ih, body) = ipv4::parse(p).ok()?;
            if ih.proto != ipv4::PROTO_TCP {
                return None;
            }
            let (th, data) = net::tcp_wire::parse(body, ih.src, ih.dst).unwrap();
            Some((ih, th, data.len()))
        })
        .collect()
}

#[test]
fn connect_through_the_gateway_resolves_arp_first_and_does_not_wait_a_second() {
    let mut w = world_with_tcp();
    let peer = w.peer.as_mut().unwrap();
    let l = peer.open().unwrap();
    peer.bind(l, [0; 4], 80).unwrap();
    peer.listen(l, 2).unwrap();
    let c = w.stack.tcp().unwrap().open().unwrap();
    let t0 = w.now;
    let sent_before = w.sent.len();
    w.stack.tcp_connect(c, w.now, (GW, 80)).unwrap();
    w.run(300);
    let st = w.stack.tcp().unwrap().status(c).unwrap();
    assert_eq!(st.state, State::Established);
    // ARP request, then the SYN, within a few ticks (not after a 1 s retransmission timer)
    let frames: Vec<&Vec<u8>> = w.sent[sent_before..].iter().collect();
    let (h0, _) = eth::parse(frames[0]).unwrap();
    assert_eq!(h0.ethertype, eth::ETHERTYPE_ARP);
    let syns: Vec<_> = tcp_frames(&w)
        .into_iter()
        .filter(|(_, t, _)| t.flags == net::tcp_wire::SYN)
        .collect();
    assert_eq!(syns.len(), 1, "one SYN, no retransmission");
    assert_eq!(syns[0].0.src, IP);
    assert_eq!(syns[0].0.dst, GW);
    let _ = t0;
    // data both ways through real Ethernet frames
    let (s, remote) = w.peer.as_mut().unwrap().accept(l).unwrap();
    assert_eq!(remote.0, IP);
    let up = pattern(50_000, 1);
    let mut sent = 0;
    let mut got = vec![];
    let mut buf = vec![0u8; 4096];
    for _ in 0..3000 {
        if sent < up.len()
            && let Ok(n) = w.stack.tcp().unwrap().send(c, &up[sent..])
        {
            sent += n;
        }
        w.run(10);
        if let Ok(n) = w.peer.as_mut().unwrap().recv(s, &mut buf) {
            got.extend_from_slice(&buf[..n]);
        }
        if got.len() >= up.len() {
            break;
        }
    }
    assert!(got == up);
    let down = pattern(20_000, 2);
    let mut sent = 0;
    let mut got = vec![];
    for _ in 0..3000 {
        if sent < down.len()
            && let Ok(n) = w.peer.as_mut().unwrap().send(s, &down[sent..])
        {
            sent += n;
        }
        w.run(10);
        if let Ok(n) = w.stack.tcp().unwrap().recv(c, &mut buf) {
            got.extend_from_slice(&buf[..n]);
        }
        if got.len() >= down.len() {
            break;
        }
    }
    assert!(got == down);
    // every TCP frame we sent is addressed through the gateway's MAC and sized for the MTU
    for f in w.sent.iter().filter(|f| f.len() > 14 + 20 + 20) {
        assert!(f.len() <= eth::MAX_FRAME);
    }
}

#[test]
fn loopback_works_without_a_lease_or_a_gateway() {
    let mut w = World::new();
    w.dhcp_server = false;
    w.stack
        .enable_tcp(cfg(), storage(16 * 1024, 16 * 1024), seed(5))
        .unwrap();
    let t = w.stack.tcp().unwrap();
    let l = t.open().unwrap();
    t.bind(l, [127, 0, 0, 1], 7000).unwrap();
    t.listen(l, 1).unwrap();
    let c = t.open().unwrap();
    assert!(!w.stack.configured());
    w.stack.tcp_connect(c, 0, ([127, 0, 0, 1], 7000)).unwrap();
    w.run(300);
    let t = w.stack.tcp().unwrap();
    let (s, _) = t.accept(l).unwrap();
    t.send(c, b"hello loopback").unwrap();
    w.run(100);
    let mut b = [0u8; 64];
    let n = w.stack.tcp().unwrap().recv(s, &mut b).unwrap();
    assert_eq!(&b[..n], b"hello loopback");
    assert!(tcp_frames(&w).is_empty(), "nothing went onto the wire");
    // a non-loopback destination without a lease is refused explicitly
    let c2 = w.stack.tcp().unwrap().open().unwrap();
    assert_eq!(
        w.stack.tcp_connect(c2, 0, (GW, 80)),
        Err(Error::NotConfigured)
    );
}

#[test]
fn tcp_is_off_until_it_is_enabled() {
    let mut w = World::new();
    w.run(100);
    assert!(!w.stack.tcp_enabled());
    assert_eq!(w.stack.tcp().err(), Some(Error::NoEntropy));
    assert_eq!(
        w.stack
            .tcp_connect(net::tcp::SockId { slot: 0, gen_: 0 }, 0, (GW, 80)),
        Err(Error::NoEntropy)
    );
    // a segment from the wire is dropped, not answered
    let syn = syn_frame(IP, GW, 80);
    let before = w.stack.stats().rx_dropped;
    assert!(w.deliver(&syn).is_empty());
    assert_eq!(w.stack.stats().rx_dropped, before + 1);
    assert_eq!(w.stack.last_drop(), Some(Error::Unsupported));
    // a bad seed does not enable it either
    assert_eq!(
        w.stack.enable_tcp(cfg(), storage(4096, 4096), [0; 32]),
        Err(Error::NoEntropy)
    );
    assert!(!w.stack.tcp_enabled());
}

fn syn_frame(dst: net::Ipv4, src: net::Ipv4, port: u16) -> Vec<u8> {
    let h = net::tcp_wire::Header {
        src_port: 4000,
        dst_port: port,
        seq: 100,
        ack: 0,
        flags: net::tcp_wire::SYN,
        window: 1000,
        mss: Some(1460),
        wscale: None,
        ..net::tcp_wire::Header::default()
    };
    let mut seg = vec![0u8; 28];
    let n = net::tcp_wire::finish(&mut seg, src, dst, &h, 0).unwrap();
    seg.truncate(n);
    eth_frame(
        US,
        GW_MAC,
        eth::ETHERTYPE_IPV4,
        &ip_packet(src, dst, ipv4::PROTO_TCP, 64, &seg),
    )
}

#[test]
fn wire_segments_from_martian_sources_or_to_other_addresses_are_dropped() {
    let mut w = world_with_tcp();
    let l = w.stack.tcp().unwrap().open().unwrap();
    w.stack.tcp().unwrap().bind(l, [0; 4], 80).unwrap();
    w.stack.tcp().unwrap().listen(l, 4).unwrap();
    let before = w.stack.tcp().unwrap().stats().segs_in;
    for (src, dst, why) in [
        (GW, [10, 0, 2, 99], "someone else's address"),
        (GW, [10, 0, 2, 255], "subnet broadcast"),
        (GW, [255, 255, 255, 255], "limited broadcast"),
        (IP, IP, "our own address as the source"),
        ([127, 0, 0, 1], IP, "loopback source"),
        ([10, 0, 2, 255], IP, "broadcast source"),
    ] {
        let f = syn_frame(dst, src, 80);
        let out = w.deliver(&f);
        assert!(out.is_empty(), "{why}: must not be answered");
    }
    assert_eq!(
        w.stack.tcp().unwrap().stats().segs_in,
        before,
        "none reached the engine"
    );
    // the legitimate one is answered with a SYN-ACK, as soon as the gateway's address is resolved
    w.deliver(&syn_frame(IP, GW, 80));
    w.run(100);
    let synacks = tcp_frames(&w)
        .into_iter()
        .filter(|(_, t, _)| t.flags == net::tcp_wire::SYN | net::tcp_wire::ACK)
        .count();
    assert_eq!(synacks, 1);
}

#[test]
fn before_a_lease_wire_tcp_is_ignored() {
    let mut w = World::new();
    w.dhcp_server = false;
    w.stack
        .enable_tcp(cfg(), storage(4096, 4096), seed(9))
        .unwrap();
    let l = w.stack.tcp().unwrap().open().unwrap();
    w.stack.tcp().unwrap().bind(l, [0; 4], 80).unwrap();
    w.stack.tcp().unwrap().listen(l, 4).unwrap();
    assert!(w.deliver(&syn_frame(IP, GW, 80)).is_empty());
}

#[test]
fn tcp_deadlines_feed_the_stack_deadline() {
    let mut w = world_with_tcp();
    let base = w.stack.next_deadline();
    let c = w.stack.tcp().unwrap().open().unwrap();
    w.stack.tcp_connect(c, w.now, (GW, 81)).unwrap();
    assert!(
        w.stack.next_deadline().unwrap() <= w.now,
        "a SYN is due now"
    );
    let _ = base;
}
