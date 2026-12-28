//! UDP sockets: the table by itself, and over a simulated link.
mod common;
use common::world::World;
use common::*;
use net::stack::Completion;
use net::udp_sock::{Config, MAX_DATA, Received, Sock, Udp, UdpId};
use net::{Error, Ipv4, Owner, Stack, dns};

const LO: Ipv4 = [127, 0, 0, 1];
const QUEUE: usize = 4096;

fn socks(n: usize, queue: usize) -> &'static mut [Sock] {
    let v: Vec<Sock> = (0..n)
        .map(|_| Sock::new(Box::leak(vec![0; queue].into_boxed_slice())))
        .collect();
    Box::leak(v.into_boxed_slice())
}

fn owner(process: u32, job: u32, system: bool) -> Owner {
    Owner {
        process,
        job,
        user: None,
        system,
    }
}

fn enable(s: &mut Stack) {
    s.enable_udp(Config::default(), socks(8, QUEUE), [9; 32])
        .unwrap();
}

/// A configured stack with UDP sockets.
fn world() -> World {
    let mut w = World::new();
    enable(&mut w.stack);
    find_gateway(&mut w);
    w
}

/// Waits for the lease and for the gateway's hardware address: the first datagram is refused until that
/// is known.
fn find_gateway(w: &mut World) {
    w.run(100);
    assert!(w.stack.configured());
    let s = open(w);
    assert_eq!(send(w, s, Some((GW, 9)), b"x"), Err(Error::NeedArp));
    w.run(20);
    assert_eq!(send(w, s, Some((GW, 9)), b"x").unwrap().len(), 1);
    w.stack.udp().unwrap().close(s).unwrap();
}

fn open(w: &mut World) -> UdpId {
    w.stack.udp().unwrap().open(Owner::default()).unwrap()
}

fn bound(w: &mut World, ip: Ipv4, port: u16) -> UdpId {
    let s = open(w);
    w.stack.udp().unwrap().bind(s, ip, port).unwrap();
    s
}

fn connect(w: &mut World, s: UdpId, to: (Ipv4, u16)) {
    w.stack.udp().unwrap().connect(s, to).unwrap();
}

/// Sends and returns the frames that went out.
fn send(
    w: &mut World,
    s: UdpId,
    to: Option<(Ipv4, u16)>,
    data: &[u8],
) -> Result<Vec<Vec<u8>>, Error> {
    let mut out = vec![];
    w.stack
        .udp_send(s, w.now, to, data, &mut |f| out.push(f.to_vec()))?;
    Ok(out)
}

fn recv(w: &mut World, s: UdpId) -> Result<(Vec<u8>, (Ipv4, u16)), Error> {
    let mut b = [0u8; 2048];
    let r = w.stack.udp().unwrap().recv(s, &mut b)?;
    assert_eq!(r.copied, r.len);
    Ok((b[..r.len].to_vec(), r.from))
}

fn port_of(f: &[u8]) -> u16 {
    u16::from_be_bytes([f[34], f[35]])
}

fn from_wire(w: &mut World, src: (Ipv4, u16), dst: (Ipv4, u16), data: &[u8]) {
    w.deliver(&udp_frame(US, GW_MAC, src.0, dst.0, src.1, dst.1, data));
}

#[test]
fn a_datagram_goes_out_and_the_answer_comes_back() {
    let mut w = world();
    let s = open(&mut w);
    let to = ([192, 0, 2, 7], 9000); // behind the gateway
    let f = send(&mut w, s, Some(to), b"question").unwrap();
    assert_eq!(f.len(), 1);
    let (eh, p) = net::eth::parse(&f[0]).unwrap();
    assert_eq!(eh.dst, GW_MAC);
    let (ih, body) = net::ipv4::parse(p).unwrap();
    let (uh, data) = net::udp::parse(body, ih.src, ih.dst).unwrap();
    assert_eq!((ih.src, ih.dst, uh.dst_port), (IP, to.0, 9000));
    assert_eq!(data, b"question");
    assert!(uh.src_port >= 49152);
    assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
    from_wire(&mut w, to, (IP, uh.src_port), b"answer");
    from_wire(&mut w, ([192, 0, 2, 8], 1), (IP, uh.src_port), b"");
    assert_eq!(recv(&mut w, s), Ok((b"answer".to_vec(), to)));
    // an empty datagram is a datagram; an unconnected socket takes it from anybody
    assert_eq!(recv(&mut w, s), Ok((vec![], ([192, 0, 2, 8], 1))));
    assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
}

#[test]
fn an_unresolved_next_hop_is_asked_for_and_given_up_on() {
    let mut w = world();
    let s = open(&mut w);
    let near = ([10, 0, 2, 77], 9);
    assert_eq!(send(&mut w, s, Some(near), b"x"), Err(Error::NeedArp));
    w.run(500);
    assert_eq!(send(&mut w, s, Some(near), b"x"), Err(Error::NeedArp));
    w.run(1500); // nobody answers for that address
    assert_eq!(send(&mut w, s, Some(near), b"x"), Err(Error::ArpFailed));
}

#[test]
fn only_what_is_meant_for_the_socket_reaches_it() {
    let mut w = world();
    let peer = ([192, 0, 2, 7], 53);
    let any = bound(&mut w, [0; 4], 700);
    let lo = bound(&mut w, LO, 701);
    let con = bound(&mut w, IP, 702);
    connect(&mut w, con, peer);
    let dropped = w.stack.stats().rx_dropped;
    let bad: [((Ipv4, u16), (Ipv4, u16)); 9] = [
        (peer, (IP, 703)),                  // nobody's port
        (peer, ([10, 0, 2, 255], 700)),     // subnet broadcast
        (peer, ([255; 4], 700)),            // broadcast
        ((LO, 53), (IP, 700)),              // spoofed sources
        ((IP, 53), (IP, 700)),              //
        (([10, 0, 2, 255], 53), (IP, 700)), //
        (peer, (IP, 701)),                  // bound to loopback only
        (([192, 0, 2, 7], 54), (IP, 702)),  // not the peer's port
        (([192, 0, 2, 8], 53), (IP, 702)),  // not the peer
    ];
    for (src, dst) in bad {
        from_wire(&mut w, src, dst, b"no");
    }
    assert_eq!(w.stack.stats().rx_dropped, dropped + bad.len() as u32);
    for s in [any, lo, con] {
        assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
    }
    from_wire(&mut w, peer, (IP, 702), b"yes");
    assert_eq!(recv(&mut w, con), Ok((b"yes".to_vec(), peer)));
}

#[test]
fn local_datagrams_never_reach_the_wire() {
    let mut w = world();
    let server = bound(&mut w, [0; 4], 700);
    let client = open(&mut w);
    assert!(
        send(&mut w, client, Some((LO, 700)), b"a")
            .unwrap()
            .is_empty()
    );
    let (d, from) = recv(&mut w, server).unwrap();
    assert_eq!((&d[..], from.0), (&b"a"[..], LO));
    assert!(
        send(&mut w, client, Some((IP, 700)), b"b")
            .unwrap()
            .is_empty()
    );
    assert_eq!(recv(&mut w, server), Ok((b"b".to_vec(), (IP, from.1))));
    // the answer finds the client's random port
    assert!(send(&mut w, server, Some(from), b"c").unwrap().is_empty());
    assert_eq!(recv(&mut w, client), Ok((b"c".to_vec(), (LO, 700))));
    // nobody there: lost, as on a network
    assert!(
        send(&mut w, client, Some((LO, 9)), b"d")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn loopback_needs_no_lease_and_the_network_does() {
    let mut s = Stack::new(US, 1);
    assert!(s.udp().is_err());
    enable(&mut s);
    let a = s.udp().unwrap().open(Owner::default()).unwrap();
    let mut go = |to| s.udp_send(a, 0, Some(to), b"x", &mut |_| panic!("sent a frame"));
    assert_eq!(go((LO, 5)), Ok(()));
    assert_eq!(go(([192, 0, 2, 1], 5)), Err(Error::NotConfigured));
}

#[test]
fn addresses_that_are_not_one_host_are_refused() {
    let mut w = world();
    let s = open(&mut w);
    for ip in [[0; 4], [255; 4], [224, 0, 0, 251], [10, 0, 2, 255]] {
        assert_eq!(send(&mut w, s, Some((ip, 5)), b"x"), Err(Error::BadAddress));
    }
    assert_eq!(send(&mut w, s, Some((GW, 0)), b"x"), Err(Error::BadAddress));
    assert_eq!(send(&mut w, s, None, b"x"), Err(Error::NotConnected));
    // a socket on the loopback address cannot send from it to the network
    let lo = bound(&mut w, LO, 700);
    assert_eq!(
        send(&mut w, lo, Some((GW, 5)), b"x"),
        Err(Error::BadAddress)
    );
    let u = w.stack.udp().unwrap();
    let t = u.open(Owner::default()).unwrap();
    assert_eq!(u.bind(t, [10, 0, 2, 16], 5), Err(Error::BadAddress));
}

#[test]
fn ports_are_taken_once_per_address() {
    let mut w = world();
    let (a, b) = (bound(&mut w, LO, 700), bound(&mut w, IP, 700));
    let u = w.stack.udp().unwrap();
    let c = u.open(Owner::default()).unwrap();
    for ip in [[0; 4], LO, IP] {
        assert_eq!(u.bind(c, ip, 700), Err(Error::AddrInUse));
    }
    // the DHCP client's port
    assert_eq!(u.bind(c, [0; 4], 68), Err(Error::AddrInUse));
    u.bind(c, [0; 4], 0).unwrap();
    assert_eq!(u.bind(c, [0; 4], 701), Err(Error::InvalidState));
    u.close(a).unwrap();
    u.close(b).unwrap();
    let d = u.open(Owner::default()).unwrap();
    u.bind(d, [0; 4], 700).unwrap();
}

#[test]
fn a_full_queue_drops_the_newest_and_keeps_the_rest_whole() {
    let mut w = world();
    let s = bound(&mut w, [0; 4], 700);
    let c = open(&mut w);
    // many rounds, so that records wrap around the end of the ring at every offset
    let mut next = 0u32;
    for round in 0..300usize {
        let mut sent = vec![];
        let before = w.stack.udp().unwrap().dropped();
        while w.stack.udp().unwrap().dropped() == before {
            let len = (round * 37 + sent.len() * 211) % (MAX_DATA + 1);
            let d: Vec<u8> = (0..len as u32).map(|i| (i + next) as u8).collect();
            next += 1;
            send(&mut w, c, Some((LO, 700)), &d).unwrap();
            sent.push(d);
        }
        sent.pop();
        assert!(!sent.is_empty());
        for d in sent {
            assert_eq!(recv(&mut w, s).unwrap().0, d);
        }
        assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
    }
}

#[test]
fn a_datagram_that_does_not_fit_the_buffer_says_so() {
    let mut w = world();
    let s = bound(&mut w, [0; 4], 700);
    let c = open(&mut w);
    send(&mut w, c, Some((LO, 700)), b"0123456789").unwrap();
    send(&mut w, c, Some((LO, 700)), b"next").unwrap();
    let mut b = [0u8; 4];
    let r = w.stack.udp().unwrap().recv(s, &mut b).unwrap();
    assert!(matches!(
        r,
        Received {
            copied: 4,
            len: 10,
            ..
        }
    ));
    assert_eq!(&b, b"0123");
    assert_eq!(recv(&mut w, s).unwrap().0, b"next");
}

#[test]
fn the_largest_datagram_fills_a_frame() {
    let mut w = world();
    let s = open(&mut w);
    let f = send(&mut w, s, Some((GW, 5)), &[7; MAX_DATA]).unwrap();
    assert_eq!(f[0].len(), 14 + 1500);
    assert_eq!(
        send(&mut w, s, Some((GW, 5)), &[7; MAX_DATA + 1]),
        Err(Error::TooLong)
    );
    assert_eq!(
        send(&mut w, s, Some((LO, 5)), &[7; MAX_DATA + 1]),
        Err(Error::TooLong)
    );
}

#[test]
fn a_table_has_limits_and_a_reserve() {
    let cfg = Config {
        per_process: 2,
        per_job: 3,
        system_reserve: 2,
        ..Config::default()
    };
    let mut u = Udp::new(cfg, socks(6, QUEUE), [1; 32]).unwrap();
    let a = u.open(owner(1, 1, false)).unwrap();
    u.open(owner(1, 1, false)).unwrap();
    assert_eq!(u.open(owner(1, 1, false)), Err(Error::SocketQuota));
    u.open(owner(2, 1, false)).unwrap();
    assert_eq!(u.open(owner(2, 1, false)), Err(Error::SocketQuota));
    u.open(owner(3, 2, false)).unwrap();
    assert_eq!(u.open(owner(4, 3, false)), Err(Error::TooManySockets));
    u.open(owner(5, 4, true)).unwrap();
    u.open(owner(5, 4, true)).unwrap();
    assert_eq!(u.open(owner(6, 5, true)), Err(Error::TooManySockets));
    // a closed socket counts no more, and its handle is worth nothing
    u.close(a).unwrap();
    assert_eq!(u.close(a), Err(Error::BadSocket));
    let b = u.open(owner(6, 5, true)).unwrap();
    assert_eq!(b.slot, a.slot);
    assert_eq!(u.bind(a, [0; 4], 5), Err(Error::BadSocket));
    assert_eq!(u.recv(a, &mut []), Err(Error::BadSocket));
    assert_eq!(u.in_use(), 6);
}

#[test]
fn a_user_is_limited_over_all_jobs() {
    let cfg = Config {
        per_job: 3,
        per_user: 4,
        ..Config::default()
    };
    let mut u = Udp::new(cfg, socks(12, QUEUE), [1; 32]).unwrap();
    let of = |job: u32, user| Owner {
        user,
        ..owner(job, job, false)
    };
    let (alice, bob) = (Some(1000), Some(1001));
    let first = u.open(of(7, alice)).unwrap();
    for job in [7, 7, 8] {
        u.open(of(job, alice)).unwrap();
    }
    assert_eq!(u.open(of(8, alice)), Err(Error::SocketQuota));
    assert_eq!(u.open(of(9, alice)), Err(Error::SocketQuota));
    // another user, and those without a limit, do not notice
    u.open(of(10, bob)).unwrap();
    for job in 20..25 {
        u.open(of(job, None)).unwrap();
    }
    // one of its own goes, in whichever job, and there is room for one
    u.close(first).unwrap();
    u.open(of(9, alice)).unwrap();
    assert_eq!(u.open(of(9, alice)), Err(Error::SocketQuota));
}

#[test]
fn a_new_socket_has_nothing_of_the_old_one() {
    let mut w = world();
    let s = bound(&mut w, [0; 4], 700);
    let c = open(&mut w);
    connect(&mut w, s, (LO, 99));
    from_wire(&mut w, (GW, 1), (IP, 700), b"refused");
    w.stack.udp().unwrap().close(s).unwrap();
    let n = open(&mut w);
    assert_eq!(n.slot, s.slot);
    assert_eq!(recv(&mut w, n), Err(Error::InvalidState));
    w.stack.udp().unwrap().bind(n, [0; 4], 700).unwrap();
    send(&mut w, c, Some((LO, 700)), b"new").unwrap();
    assert_eq!(recv(&mut w, n).unwrap().0, b"new");
    assert_eq!(send(&mut w, n, None, b"x"), Err(Error::NotConnected));
}

#[test]
fn a_program_that_asks_the_dns_server_itself_does_not_disturb_a_lookup() {
    let mut w = world();
    w.dns_answer = None;
    let t = w.stack.resolve(w.now, "a.test").unwrap();
    w.run(50);
    let q = w.sent.last().unwrap().clone();
    let id = u16::from_be_bytes([q[42], q[43]]);
    // the same port as the lookup
    let s = bound(&mut w, [0; 4], port_of(&q));
    let mine = dns_response(!id, 0x8180, "b.test", &[(PTR_Q, 1, vec![6, 6, 6, 6])]);
    let answer = dns_response(id, 0x8180, "a.test", &[(PTR_Q, 1, vec![10, 0, 0, 1])]);
    from_wire(&mut w, (DNS, 53), (IP, port_of(&q)), &mine);
    assert_eq!(w.stack.take_dns(t), Completion::Pending);
    assert_eq!(recv(&mut w, s), Ok((mine, (DNS, 53))));
    from_wire(&mut w, (DNS, 53), (IP, port_of(&q)), &answer);
    assert!(matches!(w.stack.take_dns(t), Completion::Done(Ok(a)) if a.addr == [10, 0, 0, 1]));
    assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
    // a second copy, as after a question that was sent again, shows the program nothing
    from_wire(&mut w, (DNS, 53), (IP, port_of(&q)), &answer);
    assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
}

/// Starts a lookup that is not answered, and has a program bind to its port. Returns the ticket, the
/// socket, the port and the answer.
fn lookup(w: &mut World, name: &str, owner: Owner) -> (u64, UdpId, u16, Vec<u8>) {
    let t = w.stack.resolve_for(w.now, name, owner).unwrap();
    w.run(50); // the address of the server is asked for first
    let q = w.sent.last().unwrap().clone();
    let id = u16::from_be_bytes([q[42], q[43]]);
    let answer = dns_response(id, 0x8180, name, &[(PTR_Q, 1, vec![10, 0, 0, 1])]);
    (t, bound(w, [0; 4], port_of(&q)), port_of(&q), answer)
}

#[test]
fn an_answer_that_comes_too_late_is_shown_to_nobody() {
    let mut w = world();
    w.dns_answer = None;
    // while it runs: from a server that is not asked any more
    let (t, s, port, answer) = lookup(&mut w, "a.test", owner(1, 1, false));
    from_wire(&mut w, (GW, 53), (IP, port), &answer);
    assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
    // after the caller gave up
    w.stack.cancel_resolve(w.now, t);
    from_wire(&mut w, (DNS, 53), (IP, port), &answer);
    assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
    // after it timed out
    let (t, s, port, answer) = lookup(&mut w, "b.test", owner(1, 1, false));
    w.run(7_500);
    assert_eq!(w.stack.take_dns(t), Completion::Done(Err(Error::Timeout)));
    w.run(dns::LATE_MS - 1_000);
    from_wire(&mut w, (DNS, 53), (IP, port), &answer);
    assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
    // another id is no answer to it, and it is not remembered for ever
    let mut other = answer.clone();
    other[0] ^= 1;
    from_wire(&mut w, (DNS, 53), (IP, port), &other);
    assert_eq!(recv(&mut w, s), Ok((other, (DNS, 53))));
    w.run(1_000);
    from_wire(&mut w, (DNS, 53), (IP, port), &answer);
    assert_eq!(recv(&mut w, s), Ok((answer, (DNS, 53))));
}

#[test]
fn a_job_that_asks_a_lot_does_not_make_the_lookups_of_others_forgotten() {
    let mut w = world();
    w.dns_answer = None;
    let (t, s, port, answer) = lookup(&mut w, "a.test", owner(1, 1, false));
    w.stack.cancel_resolve(w.now, t);
    let mut last = None;
    for _ in 0..600 {
        let t = w
            .stack
            .resolve_for(w.now, "b.test", owner(2, 2, false))
            .unwrap();
        let mut out = vec![];
        w.stack.poll(w.now, &mut |f| out.push(f.to_vec()));
        w.stack.cancel_resolve(w.now, t);
        last = out.pop();
    }
    from_wire(&mut w, (DNS, 53), (IP, port), &answer);
    assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
    // and its own latest one is known too
    let q = last.unwrap();
    let (port, id) = (port_of(&q), u16::from_be_bytes([q[42], q[43]]));
    let s = bound(&mut w, [0; 4], port);
    let answer = dns_response(id, 0x8180, "b.test", &[(PTR_Q, 1, vec![10, 0, 0, 1])]);
    from_wire(&mut w, (DNS, 53), (IP, port), &answer);
    assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
}

#[test]
fn connecting_drops_what_others_sent_before() {
    let mut w = world();
    let (a, b) = (([192, 0, 2, 7], 53), ([192, 0, 2, 7], 54));
    for round in 0..60usize {
        let s = bound(&mut w, [0; 4], 700);
        // the queue starts somewhere else each time, so that its end falls into every part of a record
        for len in [1000, 1000, 1000, 300 + 13 * round] {
            from_wire(&mut w, b, (IP, 700), &vec![1; len]);
            assert_eq!(recv(&mut w, s).unwrap().0.len(), len);
        }
        let data = |i: usize| vec![(round ^ i) as u8; 100 + 61 * i];
        for (i, from) in [b, a, b, b, a, a, b].into_iter().enumerate() {
            from_wire(&mut w, from, (IP, 700), &data(i));
        }
        connect(&mut w, s, a);
        for i in [1, 4, 5] {
            assert_eq!(recv(&mut w, s), Ok((data(i), a)), "round {round}");
        }
        assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
        // the space of the others is free again
        for i in 0..3 {
            from_wire(&mut w, a, (IP, 700), &vec![i; 1300]);
        }
        for i in 0..3 {
            assert_eq!(recv(&mut w, s), Ok((vec![i; 1300], a)));
        }
        // with another peer, the first one is a stranger
        from_wire(&mut w, a, (IP, 700), b"old");
        connect(&mut w, s, b);
        assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
        from_wire(&mut w, a, (IP, 700), b"stranger");
        from_wire(&mut w, b, (IP, 700), b"new");
        assert_eq!(recv(&mut w, s), Ok((b"new".to_vec(), b)));
        w.stack.udp().unwrap().close(s).unwrap();
    }
}

#[test]
fn a_lost_address_is_not_used_any_more() {
    let mut w = World::new();
    enable(&mut w.stack);
    w.dhcp_lease_s = 20;
    find_gateway(&mut w);
    let s = bound(&mut w, IP, 700);
    send(&mut w, s, Some((GW, 5)), b"x").unwrap();
    w.dhcp_server = false;
    w.run(25_000);
    assert!(!w.stack.configured());
    from_wire(&mut w, (GW, 5), (IP, 700), b"late");
    assert_eq!(recv(&mut w, s), Err(Error::WouldBlock));
    assert_eq!(send(&mut w, s, Some((GW, 5)), b"x"), Err(Error::BadAddress));
    let t = open(&mut w);
    assert_eq!(
        send(&mut w, t, Some((GW, 5)), b"x"),
        Err(Error::NotConfigured)
    );
}

#[test]
fn the_table_refuses_no_entropy_and_small_queues() {
    let new = |n, queue, seed| Udp::new(Config::default(), socks(n, queue), seed).err();
    assert_eq!(new(1, QUEUE, [0; 32]), Some(Error::NoEntropy));
    assert_eq!(new(1, MAX_DATA + 7, [1; 32]), Some(Error::NoSpace));
    assert_eq!(new(0, QUEUE, [1; 32]), Some(Error::NoSpace));
    assert_eq!(new(65, QUEUE, [1; 32]), Some(Error::NoSpace));
    assert_eq!(new(1, MAX_DATA + 8, [1; 32]), None);
}
