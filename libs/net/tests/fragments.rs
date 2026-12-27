//! Packets that arrive in fragments: put together whatever the order, refused when somebody plays
//! tricks, and bounded in memory and time. And datagrams that leave in fragments.
mod common;
use common::world::World;
use common::*;
use net::ipv4::{self, Header, Part};
use net::reassembly::{PER_SOURCE, Reassembler, Slot, TIMEOUT_MS};
use net::stack::Completion;
use net::udp_sock::{self, MAX_DATA, MAX_UNFRAGMENTED, UdpId};
use net::{Error, Ipv4, Owner, udp};

const PEER: Ipv4 = [192, 0, 2, 7];

fn slots(n: usize, len: usize) -> &'static mut [Slot] {
    let v: Vec<Slot> = (0..n)
        .map(|_| Slot::new(Box::leak(vec![0; len].into_boxed_slice())))
        .collect();
    Box::leak(v.into_boxed_slice())
}

fn table() -> Reassembler {
    Reassembler::new(slots(8, ipv4::MAX_PAYLOAD)).unwrap()
}

fn head(src: Ipv4, id: u16) -> Header {
    Header {
        src,
        dst: IP,
        proto: ipv4::PROTO_UDP,
        ttl: 64,
        id,
    }
}

fn bytes(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + i / 251) as u8).collect()
}

/// `data` cut into parts of `size` bytes.
fn cut(data: &[u8], size: usize) -> Vec<(Part, Vec<u8>)> {
    let n = data.len().div_ceil(size);
    data.chunks(size)
        .enumerate()
        .map(|(i, c)| {
            let part = Part {
                offset: i * size,
                more: i + 1 < n,
            };
            (part, c.to_vec())
        })
        .collect()
}

fn part(offset: usize, more: bool) -> Part {
    Part { offset, more }
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % n
    }
    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            v.swap(i, self.below(i + 1));
        }
    }
}

// ---- the table by itself ----

#[test]
fn parts_in_any_order_and_with_copies_make_the_packet() {
    let mut r = Rng(0x1234_5678_9abc_def1);
    let mut t = table();
    for round in 0..400u16 {
        let data = bytes(
            1 + r.below(if round % 20 == 0 {
                ipv4::MAX_PAYLOAD
            } else {
                5000
            }),
        );
        let size = 8 * (1 + r.below(185));
        let mut parts = cut(&data, size);
        if parts.len() < 2 {
            continue; // that is not a fragment
        }
        let copies: Vec<_> = (0..r.below(4))
            .map(|_| parts[r.below(parts.len())].clone())
            .collect();
        r.shuffle(&mut parts);
        // copies of parts come at any time before the last part that was missing
        let last = parts.pop().unwrap();
        for c in copies {
            if c != last {
                parts.push(c);
            }
        }
        r.shuffle(&mut parts);
        let h = head(PEER, round);
        for (p, d) in &parts {
            assert_eq!(t.add(0, &h, *p, d), Ok(None));
        }
        assert_eq!(t.add(0, &h, last.0, &last.1), Ok(Some(&data[..])));
        assert_eq!(t.pending(), 0);
    }
}

type Piece = (Part, Vec<u8>);

#[test]
fn what_overlaps_or_contradicts_ends_the_packet() {
    let d = |n| bytes(n);
    let other = |n| vec![0xee; n];
    // parts that are there, and one that must not be added to them
    let cases: Vec<(Vec<Piece>, Piece)> = vec![
        // the same place, other bytes
        (vec![(part(0, true), d(16))], (part(0, true), other(16))),
        // partly the same place, even with the same bytes
        (
            vec![(part(0, true), d(16))],
            (part(8, true), d(24)[8..].to_vec()),
        ),
        (
            vec![(part(8, true), d(24)[8..].to_vec())],
            (part(0, true), d(16)),
        ),
        // around what is there
        (vec![(part(8, true), other(8))], (part(0, true), other(24))),
        // inside what is there
        (vec![(part(0, true), d(24))], (part(8, true), other(8))),
        // beyond the end
        (vec![(part(16, false), d(5))], (part(24, true), d(8))),
        (vec![(part(16, false), d(5))], (part(24, false), d(8))),
        (vec![(part(16, false), d(5))], (part(16, true), d(8))),
        // another end, before what is there or at a part that said there is more
        (vec![(part(16, true), d(8))], (part(0, false), d(8))),
        (vec![(part(16, true), d(8))], (part(16, false), d(8))),
        (vec![(part(16, false), d(8))], (part(16, true), d(8))),
        (vec![(part(16, false), d(8))], (part(8, false), d(8))),
    ];
    for (i, (there, bad)) in cases.into_iter().enumerate() {
        let mut t = table();
        let h = head(PEER, 1);
        for (p, x) in &there {
            assert_eq!(t.add(0, &h, *p, x), Ok(None), "case {i}");
        }
        assert_eq!(t.add(0, &h, bad.0, &bad.1), Err(Error::Overlap), "case {i}");
        assert_eq!(t.pending(), 0, "case {i}");
    }
}

#[test]
fn parts_that_cannot_be_are_refused() {
    let mut t = table();
    let h = head(PEER, 1);
    assert_eq!(t.add(0, &h, part(0, true), &[]), Err(Error::BadField));
    assert_eq!(t.add(0, &h, part(8, false), &[]), Err(Error::BadField));
    assert_eq!(t.add(0, &h, part(0, true), &[1; 9]), Err(Error::BadField));
    // the "ping of death": the last part ends beyond the longest packet
    assert_eq!(
        t.add(0, &h, part(65528, false), &[1; 8]),
        Err(Error::TooLong)
    );
    assert_eq!(t.pending(), 0);
    assert_eq!(t.add(0, &h, part(0, true), &[1; 8]), Ok(None));
    assert_eq!(
        t.add(0, &h, part(65512, false), &[1; 4]),
        Err(Error::TooLong)
    );
    assert_eq!(t.pending(), 0, "and takes the packet with it");
    assert_eq!(t.add(0, &h, part(65512, false), &[1; 3]), Ok(None));
}

#[test]
fn packets_are_told_apart_by_addresses_protocol_and_id() {
    let mut t = table();
    let a = head(PEER, 1);
    let others = [
        head(PEER, 2),
        head([192, 0, 2, 8], 1),
        Header {
            dst: [10, 0, 2, 16],
            ..a
        },
    ];
    t.add(0, &a, part(0, true), &[1; 8]).unwrap();
    for h in &others {
        assert_eq!(t.add(0, h, part(8, false), &[2; 8]), Ok(None));
    }
    let tcp = Header {
        proto: ipv4::PROTO_TCP,
        ..a
    };
    assert_eq!(t.add(0, &tcp, part(8, false), &[2; 8]), Ok(None));
    let mut want = vec![1; 8];
    want.extend([3; 8]);
    assert_eq!(t.add(0, &a, part(8, false), &[3; 8]), Ok(Some(&want[..])));
}

#[test]
fn a_sender_replaces_its_own_packets_and_not_those_of_others() {
    let mut t = table();
    let other = head([192, 0, 2, 8], 1);
    t.add(0, &other, part(0, true), &[1; 8]).unwrap();
    for id in 0..1000 {
        t.add(1, &head(PEER, id), part(0, true), &[1; 8]).unwrap();
        assert!(t.pending() <= 1 + PER_SOURCE);
    }
    assert!(t.add(1, &other, part(8, false), &[2; 8]).unwrap().is_some());
    // of its own the newest are left
    for id in 1000 - PER_SOURCE as u16..1000 {
        let r = t.add(1, &head(PEER, id), part(8, false), &[2; 8]).unwrap();
        assert!(r.is_some(), "{id}");
    }
    assert_eq!(t.pending(), 0);
}

#[test]
fn many_senders_get_no_more_memory_than_there_is() {
    let mut t = table();
    for i in 0..5000u16 {
        let [a, b] = i.to_be_bytes();
        t.add(0, &head([198, 18, a, b], 1), part(0, true), &[1; 1480])
            .unwrap();
        assert!(t.pending() <= 8);
    }
    // the newest are the ones that are kept, so a sender that goes on at once is served
    let h = head([198, 18, 0x13, 0x87], 1);
    assert!(t.add(0, &h, part(1480, false), &[2; 8]).unwrap().is_some());
}

#[test]
fn an_incomplete_packet_is_forgotten_in_time() {
    let mut t = table();
    let h = head(PEER, 1);
    t.add(100, &h, part(0, true), &[1; 8]).unwrap();
    // later parts do not make it live longer
    let late = 100 + TIMEOUT_MS;
    t.add(late - 1, &h, part(16, true), &[1; 8]).unwrap();
    assert_eq!(t.add(late, &h, part(8, true), &[1; 8]), Ok(None));
    assert_eq!(t.add(late, &h, part(24, false), &[1; 8]), Ok(None));
    assert_eq!(t.pending(), 1, "a new packet, without the first part");
}

/// Random parts, forged ones among them, against a model that keeps a list of bytes.
#[test]
fn random_parts_agree_with_a_simple_model() {
    let mut r = Rng(99);
    let (mut complete, mut refused) = (0, 0);
    for _ in 0..30_000 {
        let mut t = Reassembler::new(slots_once()).unwrap();
        t.clear();
        let h = head(PEER, 1);
        // byte -> value, and the end if the last part was seen
        let mut have: Vec<Option<u8>> = vec![None; 64];
        let (mut end, mut last, mut reach) = (0, false, 0);
        for _ in 0..8 {
            let offset = 8 * r.below(5);
            let more = r.below(3) != 0;
            let len = if more {
                8 * (1 + r.below(2))
            } else {
                1 + r.below(16)
            };
            let forged = r.below(8) == 0;
            let data: Vec<u8> = (offset..offset + len)
                .map(|i| if forged { 0xff } else { i as u8 })
                .collect();
            let stop = offset + len;
            let said = if last {
                stop > end || (stop == end && more) || (stop < end && !more)
            } else {
                !more && stop <= reach
            };
            // what is there is compared in units of 8 bytes
            let there: Vec<bool> = (offset..stop.next_multiple_of(8))
                .map(|i| have[i / 8 * 8].is_some())
                .collect();
            let same = (offset..stop).all(|i| have[i] == Some(data[i - offset]));
            let bad = said || (there.contains(&true) && !same);
            let got = t
                .add(0, &h, part(offset, more), &data)
                .map(|o| o.map(<[u8]>::to_vec));
            if bad {
                assert_eq!(got, Err(Error::Overlap));
                refused += 1;
                break;
            }
            for (i, b) in data.iter().enumerate() {
                have[offset + i] = Some(*b);
            }
            reach = reach.max(stop);
            if !more {
                (end, last) = (stop, true);
            }
            let whole: Option<Vec<u8>> = have[..end].iter().copied().collect();
            if last && whole.is_some() {
                assert_eq!(got, Ok(whole));
                complete += 1;
                break;
            }
            assert_eq!(got, Ok(None));
        }
    }
    assert!(complete > 1000 && refused > 1000, "{complete} {refused}");
}

/// A small table; the test above makes many and memory for a table is never given back.
fn slots_once() -> &'static mut [Slot] {
    slots(1, 64)
}

// ---- through the stack ----

fn world() -> World {
    world_with_lease(86_400)
}

/// A configured stack with sockets and room for fragments, whose lease lasts `seconds`.
fn world_with_lease(seconds: u32) -> World {
    let mut w = World::new();
    w.dhcp_lease_s = seconds;
    let socks: Vec<udp_sock::Sock> = (0..4)
        .map(|_| udp_sock::Sock::new(Box::leak(vec![0; udp_sock::FULL_QUEUE].into_boxed_slice())))
        .collect();
    w.stack
        .enable_udp(
            udp_sock::Config::default(),
            Box::leak(socks.into_boxed_slice()),
            [9; 32],
        )
        .unwrap();
    w.stack
        .enable_reassembly(slots(8, ipv4::MAX_PAYLOAD))
        .unwrap();
    w.run(100);
    assert!(w.stack.configured());
    // the first datagram is refused until the gateway's hardware address is known
    let s = bound(&mut w, 9);
    let send = |w: &mut World| w.stack.udp_send(s, w.now, Some((GW, 9)), b"x", &mut |_| {});
    assert_eq!(send(&mut w), Err(Error::NeedArp));
    w.run(20);
    assert_eq!(send(&mut w), Ok(()));
    w.stack.udp().unwrap().close(s).unwrap();
    w
}

fn bound(w: &mut World, port: u16) -> UdpId {
    let u = w.stack.udp().unwrap();
    let s = u.open(Owner::default()).unwrap();
    u.bind(s, [0; 4], port).unwrap();
    s
}

fn recv(w: &mut World, s: UdpId) -> Result<Vec<u8>, Error> {
    let mut b = vec![0u8; MAX_DATA];
    let r = w.stack.udp().unwrap().recv(s, &mut b)?;
    b.truncate(r.len);
    Ok(b)
}

fn frame(h: &Header, p: Part, data: &[u8]) -> Vec<u8> {
    let mut ip = vec![0; 20];
    ipv4::emit_part(&mut ip, h, p, data.len()).unwrap();
    ip.extend_from_slice(data);
    eth_frame(US, GW_MAC, net::eth::ETHERTYPE_IPV4, &ip)
}

/// The frames of a UDP datagram that a router cut to pieces of `size` bytes.
fn frames(src: (Ipv4, u16), dst: (Ipv4, u16), id: u16, data: &[u8], size: usize) -> Vec<Vec<u8>> {
    let u = udp_datagram_any(src, dst, data);
    let h = Header {
        dst: dst.0,
        ..head(src.0, id)
    };
    cut(&u, size)
        .iter()
        .map(|(p, d)| frame(&h, *p, d))
        .collect()
}

fn udp_datagram_any(src: (Ipv4, u16), dst: (Ipv4, u16), data: &[u8]) -> Vec<u8> {
    let h = udp::Header {
        src_port: src.1,
        dst_port: dst.1,
    };
    let mut u = udp::header(src.0, dst.0, &h, data).unwrap().to_vec();
    u.extend_from_slice(data);
    u
}

#[test]
fn a_fragmented_datagram_is_delivered() {
    let mut w = world();
    let s = bound(&mut w, 700);
    for (id, len) in [(1, 1473), (2, 8000), (3, MAX_DATA)] {
        let data = bytes(len);
        let mut f = frames((PEER, 9), (IP, 700), id, &data, 1480);
        f.reverse();
        let last = f.pop().unwrap();
        for f in &f {
            w.deliver(f);
        }
        assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
        w.deliver(&last);
        assert_eq!(recv(&mut w, s), Ok(data));
    }
}

#[test]
fn a_datagram_whose_parts_do_not_add_up_is_not_delivered() {
    let mut w = world();
    let s = bound(&mut w, 700);
    // a part of another datagram with the same id: the checksum of the whole does not match
    let mut f = frames((PEER, 9), (IP, 700), 1, &bytes(3000), 1480);
    f[1] = frames((PEER, 9), (IP, 700), 1, &[1; 3000], 1480).remove(1);
    for f in &f {
        w.deliver(f);
    }
    assert_eq!(w.stack.last_drop(), Some(Error::BadChecksum));
    assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
}

#[test]
fn fragments_have_to_be_for_us_and_from_somebody_else() {
    let mut w = world();
    let s = bound(&mut w, 700);
    for (src, dst, want) in [
        (PEER, [10, 0, 2, 255], Error::NotForUs),
        (PEER, [255; 4], Error::NotForUs),
        (PEER, [10, 0, 2, 16], Error::NotForUs),
        (IP, IP, Error::BadAddress),
        ([127, 0, 0, 1], IP, Error::BadAddress),
    ] {
        for f in frames((src, 9), (dst, 700), 1, &bytes(3000), 1480) {
            w.deliver(&f);
            assert_eq!(w.stack.last_drop(), Some(want));
        }
    }
    // an echo request is not worth it
    let h = Header {
        proto: ipv4::PROTO_ICMP,
        ..head(PEER, 1)
    };
    assert!(w.deliver(&frame(&h, part(0, true), &[8; 64])).is_empty());
    assert_eq!(w.stack.last_drop(), Some(Error::Fragmented));
    assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
}

#[test]
fn a_dns_answer_in_fragments_is_not_believed() {
    let mut w = world();
    w.dns_answer = None;
    let t = w.stack.resolve(w.now, "a.test").unwrap();
    w.run(50);
    let q = w.sent.last().unwrap().clone();
    let port = u16::from_be_bytes([q[34], q[35]]);
    let id = u16::from_be_bytes([q[42], q[43]]);
    let m = dns_response(id, 0x8180, "a.test", &[(PTR_Q, 1, vec![6, 6, 6, 6])]);
    let s = bound(&mut w, port);
    for f in frames((DNS, 53), (IP, port), 1, &m, 16) {
        w.deliver(&f);
    }
    assert_eq!(w.stack.take_dns(t), Completion::Pending);
    // nor is it shown to a program that has the port
    assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
    w.deliver(&udp_frame(US, GW_MAC, DNS, IP, 53, port, &m));
    assert!(matches!(w.stack.take_dns(t), Completion::Done(Ok(_))));
}

#[test]
fn a_dhcp_refusal_in_fragments_does_not_end_the_lease() {
    let mut w = world_with_lease(100);
    // nobody answers the renewal that is due after half the time
    w.dhcp_server = false;
    let before = w.sent.len();
    w.run(51_000);
    let renewal = w.sent[before..]
        .iter()
        .rfind(|f| f[12..14] == [8, 0] && f[23] == 17 && f[36..38] == [0, 67])
        .expect("no renewal was sent");
    let xid = u32::from_be_bytes(renewal[46..50].try_into().unwrap());
    let nak = Reply {
        ty: 6,
        ..Reply::ack(xid).set(53, &[6])
    };
    for f in frames((GW, 67), (IP, 68), 1, &nak.bytes(), 64) {
        w.deliver(&f);
    }
    assert!(w.stack.configured(), "a refusal in fragments was believed");
    // the same one in one piece is what ends it
    w.deliver(&udp_frame(US, GW_MAC, GW, IP, 67, 68, &nak.bytes()));
    assert!(!w.stack.configured());
}

#[test]
fn a_datagram_in_fragments_needs_a_checksum() {
    let mut w = world();
    let s = bound(&mut w, 700);
    let mut u = udp_datagram_any((PEER, 9), (IP, 700), &bytes(3000));
    u[6..8].copy_from_slice(&[0, 0]);
    for (p, d) in cut(&u, 1480) {
        w.deliver(&frame(&head(PEER, 1), p, &d));
    }
    assert_eq!(w.stack.last_drop(), Some(Error::BadChecksum));
    assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
    // in one piece it may do without, as RFC 768 allows
    let mut u = udp_datagram_any((PEER, 9), (IP, 700), b"plain");
    u[6..8].copy_from_slice(&[0, 0]);
    w.deliver(&frame(&head(PEER, 2), part(0, false), &u));
    assert_eq!(recv(&mut w, s), Ok(b"plain".to_vec()));
}

/// The id in the IPv4 header of a frame.
fn ip_id(f: &[u8]) -> u16 {
    u16::from_be_bytes([f[18], f[19]])
}

#[test]
fn the_ids_of_fragments_are_not_those_that_a_ping_shows() {
    let mut w = world();
    let s = bound(&mut w, 700);
    let far = ([192, 0, 2, 9], 9);
    let ping = |w: &mut World| {
        let out = w.deliver(&icmp_echo_frame(US, GW_MAC, GW, IP, false, 1, 1, b"x"));
        ip_id(&out[0])
    };
    let send = |w: &mut World, to| {
        let mut out = vec![];
        w.stack
            .udp_send(s, w.now, Some(to), &[0; 3000], &mut |f| out.push(ip_id(f)))
            .unwrap();
        out.dedup();
        assert_eq!(out.len(), 1, "the parts have one id");
        out[0]
    };
    let first = ping(&mut w);
    let near: Vec<u16> = (0..5).map(|_| send(&mut w, (GW, 9))).collect();
    // whoever pings us sees neither the ids nor that there were any
    assert_eq!(ping(&mut w), first.wrapping_add(1));
    assert!(near.iter().all(|n| n.wrapping_sub(first) > 16));
    // one after the other to one address, so that none comes twice soon
    assert!(near.windows(2).all(|n| n[1] == n[0].wrapping_add(1)));
    // and from what one receiver sees the ids for another one do not follow
    assert!(send(&mut w, far).wrapping_sub(near[4]) > 16);
}

#[test]
fn a_datagram_can_be_sent_a_few_fragments_at_a_time() {
    let mut w = world_with_lease(100);
    let s = bound(&mut w, 700);
    let data = bytes(MAX_DATA);
    let mut t = table();
    let mut whole = None;
    let mut frames = vec![];
    let start = |w: &mut World, out: &mut Vec<Vec<u8>>| {
        w.stack
            .udp_start(s, w.now, Some((GW, 9)), &data, &mut |f| {
                out.push(f.to_vec())
            })
            .unwrap()
            .expect("in parts")
    };
    let mut rest = start(&mut w, &mut frames);
    assert_eq!(frames.len(), 1);
    loop {
        // other packets go out in between, and use the same buffer
        frames.extend(w.deliver(&icmp_echo_frame(US, GW_MAC, GW, IP, false, 1, 1, b"x")));
        let n = frames.len();
        let done = w
            .stack
            .udp_go_on(&mut rest, &data, 8, &mut |f| frames.push(f.to_vec()))
            .unwrap();
        assert!(frames.len() - n == 8 || done);
        if done {
            break;
        }
    }
    for f in frames.iter().filter(|f| f[23] == ipv4::PROTO_UDP) {
        let (h, part, body) = ipv4::parse_part(&f[14..]).unwrap();
        assert!(whole.is_none());
        whole = t.add(0, &h, part, body).unwrap().map(<[u8]>::to_vec);
    }
    let whole = whole.expect("the parts are not the whole");
    assert_eq!(udp::parse(&whole, IP, GW).unwrap().1, data);
    // an address that is lost in the middle is not used any more
    let mut rest = start(&mut w, &mut frames);
    w.dhcp_server = false;
    w.run(110_000);
    assert!(!w.stack.configured());
    let r = w.stack.udp_go_on(&mut rest, &data, 8, &mut |_| {
        panic!("sent from an address that is gone")
    });
    assert_eq!(r, Err(Error::NotConfigured));
}

#[test]
fn a_long_datagram_leaves_in_fragments_that_fit_together() {
    let mut w = world();
    let s = bound(&mut w, 700);
    let mut t = table();
    let mut ids = vec![];
    for len in [
        MAX_UNFRAGMENTED,
        MAX_UNFRAGMENTED + 1,
        2952,
        2953,
        8000,
        MAX_DATA,
    ] {
        let data = bytes(len);
        let mut out = vec![];
        w.stack
            .udp_send(s, w.now, Some((GW, 9)), &data, &mut |f| {
                out.push(f.to_vec())
            })
            .unwrap();
        assert_eq!(out.len(), (len + 8).div_ceil(1480));
        let mut whole = None;
        for f in &out {
            assert!(f.len() <= 14 + ipv4::MTU);
            let (eh, p) = net::eth::parse(f).unwrap();
            assert_eq!((eh.dst, eh.src), (GW_MAC, US));
            let (h, part, body) = ipv4::parse_part(p).unwrap();
            assert_eq!((h.src, h.dst, h.proto), (IP, GW, ipv4::PROTO_UDP));
            assert!(whole.is_none());
            if out.len() == 1 {
                assert!(part.is_whole());
                whole = Some(body.to_vec());
            } else {
                whole = t.add(0, &h, part, body).unwrap().map(<[u8]>::to_vec);
                if part.offset == 0 {
                    ids.push(h.id);
                }
            }
        }
        let whole = whole.expect("the parts are not the whole");
        let (uh, d) = udp::parse(&whole, IP, GW).unwrap();
        assert_eq!((uh.src_port, uh.dst_port), (700, 9));
        assert_eq!(d, data);
    }
    let n = ids.len();
    ids.dedup();
    assert_eq!(ids.len(), n, "two datagrams with one id");
    let r = w
        .stack
        .udp_send(s, w.now, Some((GW, 9)), &[0; MAX_DATA + 1], &mut |_| {});
    assert_eq!(r, Err(Error::TooLong));
    // to ourselves nothing is cut
    let data = bytes(MAX_DATA);
    w.stack
        .udp_send(s, w.now, Some((IP, 700)), &data, &mut |_| {
            panic!("on the wire")
        })
        .unwrap();
    assert_eq!(recv(&mut w, s), Ok(data));
}

#[test]
fn a_tcp_segment_in_fragments_reaches_tcp() {
    let mut w = world();
    let n = 8;
    let socks: Vec<net::tcp::Sock> = (0..n)
        .map(|_| {
            net::tcp::Sock::new(
                Box::leak(vec![0; 2048].into_boxed_slice()),
                Box::leak(vec![0; 2048].into_boxed_slice()),
            )
        })
        .collect();
    let storage = net::tcp::Storage {
        socks: Box::leak(socks.into_boxed_slice()),
        lo: Box::leak(vec![0; net::tcp::LO_STORAGE].into_boxed_slice()),
    };
    let seed: [u8; 32] = std::array::from_fn(|i| (i * 11 + 3) as u8);
    w.stack
        .enable_tcp(net::tcp::Config::default(), storage, seed)
        .unwrap();
    let t = w.stack.tcp().unwrap();
    let l = t.open().unwrap();
    t.bind(l, [0; 4], 80).unwrap();
    t.listen(l, 1).unwrap();
    // a SYN with a data offset of 5, cut after 8 bytes
    let mut syn = vec![0u8; 20];
    syn[0..2].copy_from_slice(&5000u16.to_be_bytes());
    syn[2..4].copy_from_slice(&80u16.to_be_bytes());
    syn[4..8].copy_from_slice(&1000u32.to_be_bytes());
    syn[12] = 5 << 4;
    syn[13] = 2;
    syn[14..16].copy_from_slice(&1024u16.to_be_bytes());
    let acc = net::checksum::pseudo_header(PEER, IP, ipv4::PROTO_TCP, 20);
    let c = net::checksum::finish(net::checksum::add(acc, &syn));
    syn[16..18].copy_from_slice(&c.to_be_bytes());
    let h = Header {
        proto: ipv4::PROTO_TCP,
        ..head(PEER, 1)
    };
    assert!(w.deliver(&frame(&h, part(8, false), &syn[8..])).is_empty());
    let out = w.deliver(&frame(&h, part(0, true), &syn[..8]));
    assert_eq!(out.len(), 1, "a SYN-ACK");
    assert_eq!(out[0][14 + 20 + 13], 0x12);
}
