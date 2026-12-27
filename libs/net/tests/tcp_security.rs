//! TCP engine: RFC 5961 attack resistance, TIME-WAIT, loopback, table exhaustion, rate limits,
//! routing hiccups. Segments are crafted by hand and injected into a live connection.
mod tcp_common;
use net::Error;
use net::tcp::{Config, LO_SLOTS, SockId, State, Tcp};
use net::tcp_wire::{self, ACK, FIN, Header, RST, SYN};
use tcp_common::*;

fn cfg() -> Config {
    Config {
        msl_ms: 500,
        ..Config::default()
    }
}

fn craft(src: net::Ipv4, dst: net::Ipv4, h: &Header, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 1500];
    let hl = tcp_wire::header_len(h);
    b[hl..hl + payload.len()].copy_from_slice(payload);
    let n = tcp_wire::finish(&mut b, src, dst, h, payload.len()).unwrap();
    b.truncate(n);
    b
}

struct Conn {
    d: Duo,
    c: SockId,
    s: SockId,
    port: u16,
}

impl Conn {
    fn new() -> Conn {
        let mut d = Duo::new(cfg(), 8 * 1024, 8 * 1024);
        let (c, s, _) = d.connect(80);
        let port = d.a.status(c).unwrap().local.1;
        Conn { d, c, s, port }
    }

    /// A segment as B would send it to A on this connection.
    fn seg_from_b(&self, flags: u8, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        let h = Header {
            src_port: 80,
            dst_port: self.port,
            seq,
            ack,
            flags,
            window: 8192,
            mss: None,
            wscale: None,
            ..Header::default()
        };
        craft(B_IP, A_IP, &h, payload)
    }

    /// Feeds a segment to A; returns what A sent back.
    fn inject(&mut self, seg: &[u8]) -> Vec<Header> {
        let mut out = vec![];
        let now = self.d.now;
        self.d
            .a
            .rx_segment(now, B_IP, A_IP, seg, &mut |s, d, b| {
                out.push(tcp_wire::parse(b, s, d).unwrap().0);
                Ok(())
            })
            .unwrap();
        out
    }

    fn a_info(&self) -> net::tcp::Info {
        self.d.a.info(self.c).unwrap()
    }
}

#[test]
fn rst_with_the_exact_sequence_number_resets() {
    let mut k = Conn::new();
    let i = k.a_info();
    let rst = k.seg_from_b(RST, i.rcv_nxt, 0, &[]);
    assert!(k.inject(&rst).is_empty());
    let st = k.d.a.status(k.c).unwrap();
    assert_eq!(st.state, State::Closed);
    assert_eq!(st.error, Some(Error::ConnReset));
}

#[test]
fn rst_inside_the_window_but_not_exact_gets_a_challenge_ack() {
    let mut k = Conn::new();
    let i = k.a_info();
    for delta in [1u32, 100, 8000] {
        let rst = k.seg_from_b(RST, i.rcv_nxt.wrapping_add(delta), 0, &[]);
        let out = k.inject(&rst);
        assert_eq!(out.len(), 1, "delta {delta}");
        assert_eq!(out[0].flags, ACK);
        assert_eq!(out[0].ack, i.rcv_nxt);
        assert_eq!(out[0].seq, i.snd_nxt);
    }
    assert_eq!(k.d.a.status(k.c).unwrap().state, State::Established);
    assert_eq!(k.d.a.stats().challenge_acks, 3);
}

#[test]
fn rst_outside_the_window_is_dropped_silently() {
    let mut k = Conn::new();
    let i = k.a_info();
    for seq in [
        i.rcv_nxt.wrapping_sub(1),
        i.rcv_nxt.wrapping_add(8192),
        i.rcv_nxt.wrapping_add(1 << 30),
        i.rcv_nxt ^ 0x8000_0000,
    ] {
        let rst = k.seg_from_b(RST, seq, 0, &[]);
        assert!(k.inject(&rst).is_empty(), "seq {seq:#x} must be ignored");
    }
    assert_eq!(k.d.a.status(k.c).unwrap().state, State::Established);
    assert_eq!(k.d.a.stats().challenge_acks, 0);
}

#[test]
fn syn_on_an_established_connection_is_challenged_not_obeyed() {
    let mut k = Conn::new();
    let i = k.a_info();
    // a SYN with a fresh sequence number must not reset or restart the connection
    let h = Header {
        src_port: 80,
        dst_port: k.port,
        seq: i.rcv_nxt.wrapping_add(5000),
        ack: 0,
        flags: SYN,
        window: 100,
        mss: Some(536),
        wscale: None,
        ..Header::default()
    };
    let seg = craft(B_IP, A_IP, &h, &[]);
    let out = k.inject(&seg);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].flags, ACK);
    assert_eq!(out[0].ack, i.rcv_nxt);
    assert_eq!(k.d.a.status(k.c).unwrap().state, State::Established);
    assert_eq!(k.a_info().rcv_nxt, i.rcv_nxt);
    // and the real connection still works
    k.d.a.send(k.c, b"still alive").unwrap();
    k.d.run(50);
    let mut b = [0u8; 32];
    let n = k.d.b.recv(k.s, &mut b).unwrap();
    assert_eq!(&b[..n], b"still alive");
}

#[test]
fn challenge_acks_are_rate_limited() {
    let mut k = Conn::new();
    let i = k.a_info();
    let mut sent = 0;
    for n in 0..60u32 {
        let rst = k.seg_from_b(RST, i.rcv_nxt.wrapping_add(1 + n), 0, &[]);
        sent += k.inject(&rst).len();
    }
    assert_eq!(sent, 10, "10 per second");
    let st = k.d.a.stats();
    assert_eq!(st.challenge_acks, 10);
    assert_eq!(st.challenge_suppressed, 50);
    // a second later the budget is back
    k.d.run(1100);
    let rst = k.seg_from_b(RST, i.rcv_nxt.wrapping_add(7), 0, &[]);
    assert_eq!(k.inject(&rst).len(), 1);
}

#[test]
fn acks_for_unsent_data_or_from_the_distant_past_are_challenged() {
    let mut k = Conn::new();
    let i = k.a_info();
    for ack in [
        i.snd_nxt.wrapping_add(1),
        i.snd_nxt.wrapping_add(100_000),
        i.snd_una.wrapping_sub(1 << 20),
    ] {
        let seg = k.seg_from_b(ACK, i.rcv_nxt, ack, &[]);
        let out = k.inject(&seg);
        assert_eq!(out.len(), 1, "ack {ack:#x}");
        assert_eq!(out[0].ack, i.rcv_nxt);
    }
    assert_eq!(k.a_info().snd_una, i.snd_una);
    assert_eq!(k.d.a.status(k.c).unwrap().state, State::Established);
}

#[test]
fn data_outside_the_window_is_not_accepted() {
    let mut k = Conn::new();
    let i = k.a_info();
    let far = k.seg_from_b(ACK, i.rcv_nxt.wrapping_add(1 << 20), i.snd_nxt, b"forged");
    let out = k.inject(&far);
    assert_eq!(out.len(), 1, "answered with an ACK");
    assert_eq!(k.d.a.status(k.c).unwrap().readable, 0);
    let before = k.d.a.status(k.c).unwrap();
    assert_eq!(before.state, State::Established);
}

#[test]
fn overlapping_retransmissions_are_trimmed_not_duplicated() {
    let mut k = Conn::new();
    let i = k.a_info();
    let s1 = k.seg_from_b(ACK, i.rcv_nxt, i.snd_nxt, b"abcdef");
    k.inject(&s1);
    // the same bytes again plus new ones: only the new part is taken
    let s2 = k.seg_from_b(ACK, i.rcv_nxt.wrapping_add(3), i.snd_nxt, b"defghi");
    k.inject(&s2);
    let mut b = [0u8; 32];
    let n = k.d.a.recv(k.c, &mut b).unwrap();
    assert_eq!(&b[..n], b"abcdefghi");
    // entirely old data changes nothing but is acknowledged again
    let s3 = k.seg_from_b(ACK, i.rcv_nxt, i.snd_nxt, b"abc");
    let out = k.inject(&s3);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].ack, i.rcv_nxt.wrapping_add(9));
    assert_eq!(k.d.a.status(k.c).unwrap().readable, 0);
}

#[test]
fn time_wait_ignores_rst_and_reacks_a_retransmitted_fin() {
    let mut k = Conn::new();
    k.d.a.shutdown_write(k.c).unwrap();
    k.d.b.shutdown_write(k.s).unwrap();
    k.d.run(100);
    assert_eq!(k.d.a.status(k.c).unwrap().state, State::TimeWait);
    let i = k.a_info();
    // a RST (even an exact one) does not shorten TIME-WAIT (RFC 1337)
    let rst = k.seg_from_b(RST, i.rcv_nxt, 0, &[]);
    assert!(k.inject(&rst).is_empty());
    assert_eq!(k.d.a.status(k.c).unwrap().state, State::TimeWait);
    // B's FIN arrives again: acknowledged, and the timer restarts
    k.d.run(300);
    let fin = k.seg_from_b(FIN | ACK, i.rcv_nxt.wrapping_sub(1), i.snd_nxt, &[]);
    let t0 = k.d.now;
    k.inject(&fin);
    k.d.a.poll(t0, &mut |_, _, _| Ok(()));
    k.d.run(700); // 300 + 700 > 2 MSL = 1000 since the first entry, but not since the restart
    assert_eq!(k.d.a.status(k.c).unwrap().state, State::TimeWait);
    k.d.run(400);
    assert!(k.d.a.status(k.c).is_err() || k.d.a.status(k.c).unwrap().state != State::TimeWait);
}

/// A is the server, B the client; A shuts its connection down first and is in TIME-WAIT. Returns
/// A's listener, A's end of the connection, which is still held, and a new SYN of the same client
/// with a higher sequence number.
fn server_in_time_wait() -> (Duo, SockId, SockId, Header) {
    let mut d = Duo::new(cfg(), 8 * 1024, 8 * 1024);
    let l = d.a.open().unwrap();
    d.a.bind(l, [0; 4], 80).unwrap();
    d.a.listen(l, 2).unwrap();
    let c = d.b.open().unwrap();
    d.b.bind(c, [0; 4], 5555).unwrap();
    d.b.connect(c, d.now, B_IP, (A_IP, 80)).unwrap();
    d.run_until(5000, |d| d.a.status(l).unwrap().acceptable);
    let (s, _) = d.a.accept(l).unwrap();
    d.a.shutdown_write(s).unwrap();
    d.b.shutdown_write(c).unwrap();
    d.run(100);
    assert_eq!(d.a.status(s).unwrap().state, State::TimeWait);
    let rcv = d.a.info(s).unwrap().rcv_nxt;
    let h = Header {
        src_port: 5555,
        dst_port: 80,
        seq: rcv.wrapping_add(1000),
        ack: 0,
        flags: SYN,
        window: 1000,
        mss: Some(1460),
        wscale: None,
        ..Header::default()
    };
    (d, l, s, h)
}

/// Feeds a segment of B to A; returns what A sent back.
fn from_b(d: &mut Duo, h: &Header) -> Vec<Header> {
    let mut out = vec![];
    let now = d.now;
    d.a.rx_segment(
        now,
        B_IP,
        A_IP,
        &craft(B_IP, A_IP, h, &[]),
        &mut |s, d, b| {
            out.push(tcp_wire::parse(b, s, d).unwrap().0);
            Ok(())
        },
    )
    .unwrap();
    out
}

#[test]
fn a_new_syn_with_a_higher_sequence_reopens_time_wait_for_a_listener() {
    let (mut d, _, s, h) = server_in_time_wait();
    d.a.close(s, d.now).unwrap();
    let out = from_b(&mut d, &h);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].flags, SYN | ACK);
    assert_eq!(out[0].ack, h.seq.wrapping_add(1));
    assert_eq!(d.a.status(s), Err(Error::BadSocket));
    // a SYN that is not higher is challenged instead
}

#[test]
fn a_new_syn_does_not_take_a_time_wait_socket_from_its_holder() {
    let (mut d, l, s, h) = server_in_time_wait();
    let before = d.a.info(s).unwrap();
    let out = from_b(&mut d, &h);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].flags, ACK, "a challenge ACK");
    assert_eq!(out[0].ack, before.rcv_nxt);
    assert_eq!(d.a.stats().challenge_acks, 1);
    assert_eq!(d.a.status(s).unwrap().state, State::TimeWait);
    assert_eq!(d.a.in_use(), 2, "the listener and the old connection");
    // once it is closed, the client's next try gets through
    d.a.close(s, d.now).unwrap();
    assert_eq!(from_b(&mut d, &h)[0].flags, SYN | ACK);
    assert_eq!(d.a.in_use(), 2);
    assert!(d.a.status(l).is_ok());
}

#[test]
fn the_table_makes_room_by_evicting_the_oldest_time_wait() {
    let mut d = Duo::new(
        Config {
            msl_ms: 60_000,
            ..cfg()
        },
        4 * 1024,
        4 * 1024,
    );
    let l = d.b.open().unwrap();
    d.b.bind(l, [0; 4], 80).unwrap();
    d.b.listen(l, 4).unwrap();
    // open and close connections until the client table is full of TIME-WAIT slots
    for _ in 0..tcp_common::TABLE {
        let c = d.a.open().unwrap();
        d.a.connect(c, d.now, A_IP, (B_IP, 80)).unwrap();
        d.run_until(5000, |d| d.b.status(l).unwrap().acceptable);
        let (s, _) = d.b.accept(l).unwrap();
        d.a.close(c, d.now).unwrap();
        d.run(60);
        d.b.close(s, d.now).unwrap();
        d.run(60);
    }
    assert_eq!(d.a.in_use(), tcp_common::TABLE);
    // everything is TIME-WAIT, yet a new connection can still be made
    let c = d.a.open().unwrap();
    assert!(d.a.stats().time_wait_evicted >= 1);
    d.a.connect(c, d.now, A_IP, (B_IP, 80)).unwrap();
    assert!(d.run_until(5000, |d| d.a.status(c).unwrap().state == State::Established));
}

#[test]
fn syn_flood_cannot_starve_established_connections_or_the_table() {
    let mut k = Conn::new();
    let l = k.d.b.open().unwrap();
    k.d.b.bind(l, [0; 4], 8080).unwrap();
    k.d.b.listen(l, 3).unwrap();
    let mut answered = 0;
    for p in 0..2000u32 {
        let h = Header {
            src_port: 1024 + (p % 60000) as u16,
            dst_port: 8080,
            seq: p.wrapping_mul(2_654_435_761),
            ack: 0,
            flags: SYN,
            window: 1000,
            mss: Some(1460),
            wscale: None,
            ..Header::default()
        };
        let seg = craft([10, 0, 0, 9], B_IP, &h, &[]);
        let now = k.d.now;
        k.d.b
            .rx_segment(now, [10, 0, 0, 9], B_IP, &seg, &mut |_, _, _| {
                answered += 1;
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(answered, 3, "only the backlog is answered");
    assert!(k.d.b.in_use() <= 1 + 1 + 3 + 1);
    assert!(k.d.b.stats().syn_dropped >= 1990);
    // the old connection is untouched
    k.d.a.send(k.c, b"x").unwrap();
    k.d.run(50);
    let mut b = [0u8; 4];
    assert_eq!(k.d.b.recv(k.s, &mut b), Ok(1));
    // half-open entries time out and free their slots
    k.d.run(70_000);
    assert_eq!(
        k.d.b.in_use(),
        3,
        "connection, its listener, the new listener"
    );
}

#[test]
fn segments_for_closed_ports_get_a_rate_limited_rst() {
    let mut k = Conn::new();
    let mut sent = 0;
    for p in 0..200u16 {
        let h = Header {
            src_port: 4000,
            dst_port: 2000 + p,
            seq: 1,
            ack: 5,
            flags: ACK,
            window: 10,
            mss: None,
            wscale: None,
            ..Header::default()
        };
        let seg = craft(B_IP, A_IP, &h, &[]);
        let now = k.d.now;
        k.d.a
            .rx_segment(now, B_IP, A_IP, &seg, &mut |s, d, b| {
                let r = tcp_wire::parse(b, s, d).unwrap().0;
                assert_eq!(r.flags, RST);
                assert_eq!(
                    r.seq, 5,
                    "RST for an ACK carries the ack as its sequence number"
                );
                sent += 1;
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(sent, 50);
    assert_eq!(k.d.a.stats().rsts_suppressed, 150);
}

#[test]
fn malformed_segments_are_rejected_before_any_socket_sees_them() {
    let mut k = Conn::new();
    let i = k.a_info();
    let good = k.seg_from_b(ACK, i.rcv_nxt, i.snd_nxt, b"data");
    let now = k.d.now;
    let mut try_seg = |seg: &[u8]| {
        k.d.a
            .rx_segment(now, B_IP, A_IP, seg, &mut |_, _, _| Ok(()))
    };
    assert!(try_seg(&good).is_ok());
    let mut bad = good.clone();
    bad[16] ^= 1;
    assert_eq!(try_seg(&bad), Err(Error::BadChecksum));
    assert_eq!(try_seg(&good[..10]), Err(Error::Truncated));
    assert_eq!(try_seg(&[]), Err(Error::Truncated));
}

#[test]
fn a_full_loopback_queue_drops_like_a_full_link() {
    let mut t = new_tcp(cfg(), 64 * 1024, 64 * 1024, 5);
    t.set_local_ip([10, 1, 1, 1]);
    let l = t.open().unwrap();
    t.bind(l, [0; 4], 7).unwrap();
    t.listen(l, 2).unwrap();
    let c = t.open().unwrap();
    t.connect(c, 1000, [127, 0, 0, 1], ([127, 0, 0, 1], 7))
        .unwrap();
    let mut now = 1000;
    let mut wire = 0;
    for _ in 0..300 {
        now += 1;
        t.poll(now, &mut |_, _, _| {
            wire += 1;
            Ok(())
        });
    }
    assert_eq!(wire, 0, "loopback never reaches the wire");
    let (s, _) = t.accept(l).unwrap();
    // push more than the queue holds in one go; everything is retransmitted or flow controlled
    let data = pattern(200_000, 3);
    let (mut sent, mut got) = (0, Vec::new());
    let mut buf = vec![0u8; 8192];
    for _ in 0..400_000 {
        now += 1;
        if sent < data.len()
            && let Ok(n) = t.send(c, &data[sent..])
        {
            sent += n;
        }
        t.poll(now, &mut |_, _, _| Ok(()));
        if let Ok(n) = t.recv(s, &mut buf) {
            got.extend_from_slice(&buf[..n]);
        }
        if got.len() >= data.len() {
            break;
        }
    }
    assert!(got == data);
    assert_eq!(LO_SLOTS, 8);
}

#[test]
fn loopback_to_our_own_address_and_between_two_sockets() {
    let mut t = new_tcp(cfg(), 8 * 1024, 8 * 1024, 6);
    t.set_local_ip([10, 1, 1, 1]);
    let l = t.open().unwrap();
    t.bind(l, [10, 1, 1, 1], 9000).unwrap();
    t.listen(l, 1).unwrap();
    let c = t.open().unwrap();
    t.connect(c, 5, [10, 1, 1, 1], ([10, 1, 1, 1], 9000))
        .unwrap();
    let mut now = 5;
    for _ in 0..50 {
        now += 1;
        t.poll(now, &mut |_, _, _| panic!("own address stays inside"));
    }
    let (s, remote) = t.accept(l).unwrap();
    assert_eq!(remote.0, [10, 1, 1, 1]);
    t.send(c, b"ping").unwrap();
    for _ in 0..20 {
        now += 1;
        t.poll(now, &mut |_, _, _| panic!());
    }
    let mut b = [0u8; 8];
    assert_eq!(t.recv(s, &mut b), Ok(4));
    // a listener bound to 127.0.0.1 is not reachable by our public address
    let l2 = t.open().unwrap();
    t.bind(l2, [127, 0, 0, 1], 9100).unwrap();
    t.listen(l2, 1).unwrap();
    let c2 = t.open().unwrap();
    t.connect(c2, now, [10, 1, 1, 1], ([10, 1, 1, 1], 9100))
        .unwrap();
    for _ in 0..50 {
        now += 1;
        t.poll(now, &mut |_, _, _| panic!());
    }
    assert_eq!(t.status(c2).unwrap().error, Some(Error::ConnRefused));
}

#[test]
fn an_unresolved_next_hop_defers_the_syn_without_spending_a_retry() {
    let mut t = new_tcp(cfg(), 4 * 1024, 4 * 1024, 7);
    t.set_local_ip(A_IP);
    let c = t.open().unwrap();
    t.connect(c, 1000, A_IP, (B_IP, 80)).unwrap();
    let mut now = 1000;
    let mut sent_at = vec![];
    for _ in 0..4000 {
        now += 1;
        let arp_ready = now >= 1500;
        t.poll(now, &mut |_, _, _| {
            if arp_ready {
                sent_at.push(now);
                Ok(())
            } else {
                Err(Error::NeedArp)
            }
        });
    }
    // first send as soon as the next hop was known, then the usual 1 s, 2 s back-off
    assert_eq!(sent_at, vec![1500, 2500, 4500]);
    assert_eq!(t.status(c).unwrap().state, State::SynSent);
}

#[test]
fn an_unreachable_destination_fails_the_connect_with_the_routing_error() {
    let mut t = new_tcp(cfg(), 4 * 1024, 4 * 1024, 8);
    t.set_local_ip(A_IP);
    let c = t.open().unwrap();
    t.connect(c, 10, A_IP, (B_IP, 80)).unwrap();
    t.poll(11, &mut |_, _, _| Err(Error::NoRoute));
    assert_eq!(t.status(c).unwrap().error, Some(Error::NoRoute));
    assert_eq!(t.status(c).unwrap().state, State::Closed);
}

#[test]
fn an_orphan_that_cannot_finish_is_reset_after_the_linger_time() {
    let cfg = Config {
        orphan_linger_ms: 5000,
        ..cfg()
    };
    let mut d = Duo::new(cfg, 8 * 1024, 8 * 1024);
    let (c, _s, _) = d.connect(80);
    d.ab.cut = true;
    d.a.send(c, &pattern(5000, 1)).unwrap();
    d.a.close(c, d.now).unwrap();
    d.run(4000);
    assert_eq!(d.a.in_use(), 1, "still trying");
    d.ab.cut = false;
    d.run(3000);
    assert_eq!(d.a.in_use(), 0, "gave up and was reset");
    assert!(count_flag(&d.ab, RST) >= 1);
}

#[test]
fn an_orphan_in_fin_wait_2_does_not_wait_for_ever() {
    let cfg = Config {
        fin_wait2_ms: 2000,
        ..cfg()
    };
    let mut d = Duo::new(cfg, 8 * 1024, 8 * 1024);
    let (c, s, _) = d.connect(80);
    d.a.close(c, d.now).unwrap();
    d.run(200);
    assert_eq!(d.b.status(s).unwrap().state, State::CloseWait); // B never closes
    assert_eq!(d.a.in_use(), 1);
    d.run(2500);
    assert_eq!(d.a.in_use(), 0);
}

#[test]
fn set_local_ip_change_resets_connections_bound_to_the_old_address() {
    let mut d = Duo::new(cfg(), 8 * 1024, 8 * 1024);
    let (c, _s, _) = d.connect(80);
    d.a.set_local_ip([10, 0, 0, 77]);
    let st = d.a.status(c).unwrap();
    assert_eq!(st.state, State::Closed);
    assert_eq!(st.error, Some(Error::ConnReset));
}

#[test]
fn recv_and_send_report_state_errors_explicitly() {
    let mut d = Duo::new(cfg(), 8 * 1024, 8 * 1024);
    let c = d.a.open().unwrap();
    assert_eq!(d.a.send(c, b"x"), Err(Error::NotConnected));
    assert_eq!(d.a.recv(c, &mut [0u8; 4]), Err(Error::NotConnected));
    assert_eq!(d.a.shutdown_write(c), Err(Error::NotConnected));
    assert_eq!(d.a.accept(c), Err(Error::InvalidState));
    assert_eq!(d.a.connect(c, 0, A_IP, (B_IP, 0)), Err(Error::BadAddress));
    assert_eq!(
        d.a.connect(c, 0, A_IP, ([255; 4], 80)),
        Err(Error::BadAddress)
    );
    assert_eq!(
        d.a.connect(c, 0, [0; 4], (B_IP, 80)),
        Err(Error::NotConfigured)
    );
    let (c2, s2, l) = d.connect(81);
    assert_eq!(
        d.a.connect(c2, 0, A_IP, (B_IP, 81)),
        Err(Error::InvalidState)
    );
    assert_eq!(d.b.accept(l), Err(Error::WouldBlock));
    // a full send buffer is WouldBlock, never a short silent success of 0 bytes
    let big = vec![1u8; 100_000];
    let n = d.a.send(c2, &big).unwrap();
    assert_eq!(n, 8 * 1024);
    assert_eq!(d.a.send(c2, &big), Err(Error::WouldBlock));
    assert_eq!(d.a.send(c2, &[]), Ok(0));
    let _ = (s2, SockId { slot: 0, gen_: 0 });
    let _: Option<&Tcp> = None;
}

#[test]
fn a_sender_that_ignores_the_window_cannot_overrun_the_receive_buffer() {
    let mut k = Conn::new();
    let i = k.a_info();
    let mut seq = i.rcv_nxt;
    for _ in 0..8 {
        let seg = k.seg_from_b(ACK, seq, i.snd_nxt, &[0x5a; 1400]);
        k.inject(&seg);
        seq = seq.wrapping_add(1400);
    }
    let st = k.d.a.status(k.c).unwrap();
    assert_eq!(st.readable, 8 * 1024, "exactly the free space, no more");
    // the excess was not taken: the next expected byte is right after the buffer
    assert_eq!(k.a_info().rcv_nxt, i.rcv_nxt.wrapping_add(8 * 1024));
    let mut buf = vec![0u8; 16 * 1024];
    let n = k.d.a.recv(k.c, &mut buf).unwrap();
    assert_eq!(n, 8 * 1024);
    assert!(buf[..n].iter().all(|b| *b == 0x5a));
    // a FIN beyond the trimmed data is not taken either
    let fin = k.seg_from_b(FIN | ACK, seq, i.snd_nxt, &[]);
    k.inject(&fin);
    assert_ne!(k.d.a.status(k.c).unwrap().state, State::CloseWait);
}
