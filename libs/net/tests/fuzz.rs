//! Mutation fuzzing: valid packets are corrupted in thousands of ways (bit flips, byte stores,
//! truncation, extension, splicing, with and without re-sealing the checksums so that the inner
//! parsers are reached) and fed to every parser and to a live stack. Nothing may panic, hang or
//! allocate without bound, and every frame the stack sends in response must itself be well-formed.
mod common;
use common::world::World;
use common::*;
use net::reassembly::Slot;
use net::udp_sock::{Config, Sock, UdpId};
use net::{Error, Owner, arp, checksum, dhcp, dns, eth, icmp, ipv4, udp};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn mutate(r: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut f = seed.to_vec();
    for _ in 0..1 + r.below(4) {
        match r.below(7) {
            0 if !f.is_empty() => {
                let i = r.below(f.len());
                f[i] ^= 1 << r.below(8);
            }
            1 if !f.is_empty() => {
                let i = r.below(f.len());
                f[i] = r.next() as u8;
            }
            2 if !f.is_empty() => {
                let i = r.below(f.len());
                f[i] = [0, 0xff, 0x80, 0x7f, 1][r.below(5)];
            }
            3 => {
                let n = r.below(f.len() + 1);
                f.truncate(n);
            }
            4 => {
                for _ in 0..r.below(64) {
                    f.push(r.next() as u8);
                }
            }
            5 if f.len() > 4 => {
                // duplicate a chunk somewhere else
                let a = r.below(f.len() - 2);
                let n = 1 + r.below((f.len() - a).min(16));
                let chunk = f[a..a + n].to_vec();
                let at = r.below(f.len());
                f.splice(at..at, chunk);
            }
            _ if f.len() > 2 => {
                let i = r.below(f.len() - 1);
                f.swap(i, i + 1);
            }
            _ => {}
        }
    }
    if r.below(2) == 0 {
        reseal(&mut f);
    }
    f
}

/// A part of a UDP packet to a port that has a socket.
fn fragment(offset: usize, more: bool, data: &[u8]) -> Vec<u8> {
    let whole = udp_datagram(GW, IP, 1234, 5678, &[7; 101]);
    let part = ipv4::Part { offset, more };
    let h = ipv4::Header {
        src: GW,
        dst: IP,
        proto: ipv4::PROTO_UDP,
        ttl: 64,
        id: 1,
    };
    let mut p = vec![0; 20];
    ipv4::emit_part(&mut p, &h, part, data.len()).unwrap();
    p.extend_from_slice(&whole[offset..offset + data.len()]);
    eth_frame(US, GW_MAC, eth::ETHERTYPE_IPV4, &p)
}

fn seeds() -> Vec<Vec<u8>> {
    let mut s = vec![
        arp_frame(1, GW_MAC, GW, [0; 6], IP),
        arp_frame(2, GW_MAC, GW, US, IP),
        icmp_echo_frame(US, GW_MAC, GW, IP, false, 1, 1, b"abcdefgh"),
        icmp_echo_frame(US, GW_MAC, GW, IP, true, 0x4645, 1, b"abcdefgh"),
        udp_frame(US, GW_MAC, GW, IP, 1234, 5678, b"junk"),
        fragment(0, true, &[7; 64]),
        fragment(64, true, &[7; 32]),
        fragment(96, false, &[7; 13]),
        udp_frame(
            US,
            GW_MAC,
            DNS,
            IP,
            53,
            50000,
            &dns_response(1, 0x8180, "example.com", &[(PTR_Q, 1, vec![1, 2, 3, 4])]),
        ),
        Reply::offer(1).frame(),
        Reply::ack(1).frame(),
    ];
    // frames captured from QEMU's slirp (see common/slirp.rs)
    for h in slirp::ALL {
        s.push(slirp::decode(h));
    }
    // valid answers for whatever xid/ports a stack under test chose are not known in advance;
    // these seeds still reach the deep parsers through reseal
    s.push(udp_frame(
        US,
        GW_MAC,
        GW,
        IP,
        67,
        68,
        &Reply::offer(2).bytes(),
    ));
    s
}

/// Makes room for fragments and opens UDP sockets on the ports that the seeds are sent to: the caller
/// connects the second one to the DNS server.
fn sockets(w: &mut World) -> [UdpId; 2] {
    let slots: Vec<Slot> = (0..3)
        .map(|_| Slot::new(Box::leak(vec![0; ipv4::MAX_PAYLOAD].into_boxed_slice())))
        .collect();
    w.stack
        .enable_reassembly(Box::leak(slots.into_boxed_slice()))
        .unwrap();
    let queue = || Box::leak(vec![0; 4096].into_boxed_slice());
    let socks = Box::leak(Box::new([Sock::new(queue()), Sock::new(queue())]));
    w.stack
        .enable_udp(Config::default(), socks, [3; 32])
        .unwrap();
    let u = w.stack.udp().unwrap();
    [5678, 50000].map(|port| {
        let s = u.open(Owner::default()).unwrap();
        u.bind(s, [0; 4], port).unwrap();
        s
    })
}

/// Takes one datagram from each socket; returns how many there were.
fn receive(w: &mut World, socks: [UdpId; 2]) -> u32 {
    let mut b = [0u8; 2048];
    let mut n = 0;
    for s in socks {
        match w.stack.udp().unwrap().recv(s, &mut b, 2048) {
            Ok(r) => {
                assert_eq!(r.copied, r.len);
                n += 1;
            }
            Err(e) => assert_eq!(e, Error::WouldBlock),
        }
    }
    n
}

fn check_sent(frame: &[u8]) {
    let (h, p) = eth::parse(frame).expect("sent frame: bad Ethernet");
    match h.ethertype {
        eth::ETHERTYPE_ARP => {
            arp::parse(p).expect("sent frame: bad ARP");
        }
        eth::ETHERTYPE_IPV4 => {
            let mut q = p.to_vec();
            if q[12..16] == [0; 4] {
                // DHCP client source; validate with a stand-in source
                q[12] = 1;
                q[10] = 0;
                q[11] = 0;
                let c = checksum::checksum(&q[..20]);
                q[10..12].copy_from_slice(&c.to_be_bytes());
            }
            let (ih, body) = ipv4::parse(&q).expect("sent frame: bad IPv4");
            assert!(ih.ttl > 0);
            match ih.proto {
                1 => {
                    icmp::parse(body).expect("sent frame: bad ICMP");
                }
                17 => {
                    let real_src = [p[12], p[13], p[14], p[15]]; // may be 0.0.0.0 (DHCP client)
                    let (_, d) = udp::parse(body, real_src, ih.dst).expect("sent frame: bad UDP");
                    let _ = (dhcp::parse(d), dns::HEADER_LEN);
                }
                p => panic!("sent protocol {p}"),
            }
        }
        t => panic!("sent ethertype {t:#x}"),
    }
}

#[test]
fn stack_survives_mutated_frames_in_every_state() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let seeds = seeds();
    let mut total = 0u32;
    for state in 0..4 {
        let mut w = World::new();
        let socks = sockets(&mut w);
        let mut received = 0;
        match state {
            0 => w.dhcp_server = false, // unconfigured, sending DISCOVERs
            1 => w.run(100),            // bound
            2 => {
                w.run(100);
                w.answer_ping = false;
                w.dns_answer = None;
                w.stack.ping(w.now, GW, 60_000).unwrap();
                w.stack.resolve(w.now, "example.com").unwrap();
                w.run(100); // ping and query in flight
            }
            _ => {
                w.run(100);
                w.answer_arp = false;
            }
        }
        if state != 0 {
            let peer = (DNS, 53);
            w.stack.udp().unwrap().connect(socks[1], peer).unwrap();
        }
        let before = w.stack.stats().rx_frames;
        for i in 0..6000 {
            let seed = &seeds[i % seeds.len()];
            let f = mutate(&mut r, seed);
            let mut sent = vec![];
            let now = w.now;
            w.stack.rx(now, &f, &mut |x| sent.push(x.to_vec()));
            for x in &sent {
                check_sent(x);
            }
            total += 1;
            if i % 50 == 0 {
                w.now += 10;
                let mut sent = vec![];
                let now = w.now;
                w.stack.poll(now, &mut |x| sent.push(x.to_vec()));
                for x in &sent {
                    check_sent(x);
                }
                while w.stack.take_event().is_some() {}
                received += receive(&mut w, socks);
            }
        }
        let st = w.stack.stats();
        assert_eq!(st.rx_frames - before, 6000);
        assert!(st.rx_dropped <= st.rx_frames);
        assert!(w.stack.arp_entries() <= arp::CACHE_SIZE);
        // both sockets had datagrams all the time, except before there was an address
        assert!(
            if state == 0 {
                received == 0
            } else {
                received > 200
            },
            "{received}"
        );
    }
    assert_eq!(total, 24000);
}

#[test]
fn a_stack_that_is_being_fuzzed_still_works_afterwards() {
    let mut r = Rng(12345);
    let mut w = World::new();
    sockets(&mut w);
    w.run(100);
    let seeds = seeds();
    for i in 0..5000 {
        let f = mutate(&mut r, &seeds[i % seeds.len()]);
        let now = w.now;
        w.stack.rx(now, &f, &mut |_| {});
    }
    w.drain_events();
    w.events.clear();
    w.stack.ping(w.now, GW, 1000).unwrap();
    w.run(200);
    assert!(
        w.events
            .iter()
            .any(|e| matches!(e, net::Event::Ping { result: Ok(_), .. })),
        "{:?}",
        w.events
    );
}

#[test]
fn pure_random_bytes_never_panic_any_parser() {
    let mut r = Rng(0xdead_beef_1234_5678);
    for _ in 0..20_000 {
        let n = r.below(700);
        let b: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
        let _ = eth::parse(&b);
        let _ = arp::parse(&b);
        let _ = ipv4::parse(&b);
        let _ = icmp::parse(&b);
        let _ = udp::parse(&b, GW, IP);
        let _ = dhcp::parse(&b);
        let _ = dns::parse_response(&b, 1, b"example.com");
        let _ = net::virtio_net::rx_frame(&b, r.next() as u32, r.below(2) == 0);
    }
}

#[test]
fn mutated_valid_messages_never_panic_the_deep_parsers() {
    let mut r = Rng(77);
    let dhcp_seed = Reply::offer(5).bytes();
    let dns_seed = dns_response(
        9,
        0x8180,
        "www.example.com",
        &[
            (PTR_Q, 5, vec![3, b'a', b'b', b'c', 0xc0, 16]),
            (&[3, b'a', b'b', b'c', 0xc0, 16], 1, vec![1, 2, 3, 4]),
        ],
    );
    for _ in 0..40_000 {
        let mut m = dhcp_seed.clone();
        for _ in 0..1 + r.below(4) {
            let i = r.below(m.len());
            m[i] = r.next() as u8;
        }
        m.truncate(r.below(m.len() + 1));
        let _ = dhcp::parse(&m);
        let mut d = dns_seed.clone();
        for _ in 0..1 + r.below(4) {
            let i = r.below(d.len());
            d[i] = r.next() as u8;
        }
        d.truncate(r.below(d.len() + 1));
        let _ = dns::parse_response(&d, 9, b"www.example.com");
    }
}

#[test]
fn dhcp_client_survives_a_hostile_server() {
    let mut r = Rng(31337);
    let mut c = dhcp::Client::new(US, 1);
    let mut out = [0u8; 400];
    let seed = Reply::offer(0).bytes();
    for i in 0..20_000u64 {
        let _ = c.poll(i * 700, &mut out);
        let mut m = seed.clone();
        // usually the right transaction so the state machine is reached
        m[4..8].copy_from_slice(&c.xid().to_be_bytes());
        for _ in 0..r.below(4) {
            let k = 8 + r.below(m.len() - 8);
            m[k] = r.next() as u8;
        }
        if r.below(3) == 0 {
            m[240] = 53;
            m[241] = 1;
            m[242] = [1, 2, 3, 5, 6, 7][r.below(6)];
        }
        let _ = c.handle(i * 700, &m);
        if c.state() == dhcp::State::Failed {
            c.restart();
        }
    }
}
