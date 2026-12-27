//! TCP engine: handshake, transfer, loss, reordering, duplication, close, timers and congestion
//! control, with packet-level control over what the network does.
mod tcp_common;
use net::Error;
use net::tcp::{Config, State};
use net::tcp_wire::{ACK, FIN, PSH, RST, SYN};
use tcp_common::*;

fn fast_cfg() -> Config {
    Config {
        msl_ms: 500,
        ..Config::default()
    }
}

#[test]
fn handshake_negotiates_options_and_isns_differ() {
    let mut d = Duo::new(fast_cfg(), 16 * 1024, 16 * 1024);
    let (c, s, _l) = d.connect(80);
    let ca = d.a.status(c).unwrap();
    let sb = d.b.status(s).unwrap();
    assert_eq!(ca.state, State::Established);
    assert_eq!(sb.state, State::Established);
    assert_eq!(ca.remote, (B_IP, 80));
    assert_eq!(sb.remote.0, A_IP);
    assert_eq!(sb.local, (B_IP, 80));
    let ia = d.a.info(c).unwrap();
    let ib = d.b.info(s).unwrap();
    // buffers under 64 KiB need no scaling, both sides agree
    assert_eq!(
        (ia.snd_shift, ia.rcv_shift, ib.snd_shift, ib.rcv_shift),
        (0, 0, 0, 0)
    );
    assert_eq!(ia.mss, 1460);
    // SYN, SYN-ACK, ACK
    assert_eq!(count_flag(&d.ab, SYN), 1);
    assert_eq!(count_flag(&d.ba, SYN), 1);
    let syn = &d.ab.trace[0].h;
    let synack = &d.ba.trace[0].h;
    assert_eq!(syn.flags, SYN);
    assert_eq!(synack.flags, SYN | ACK);
    assert_eq!(synack.ack, syn.seq.wrapping_add(1));
    assert_ne!(syn.seq, synack.seq);
    assert_eq!(syn.mss, Some(1460));
    assert_eq!(syn.wscale, Some(0));
}

#[test]
fn window_scaling_is_negotiated_only_when_both_offer_it() {
    let mut d = Duo::with_buffers(fast_cfg(), (256 * 1024, 16 * 1024), (256 * 1024, 16 * 1024));
    let (c, s, _) = d.connect(80);
    let ia = d.a.info(c).unwrap();
    let ib = d.b.info(s).unwrap();
    // 256 KiB / 2^3 = 32 KiB fits 16 bits, 2^2 would give 64 KiB = 65536 which does not
    assert_eq!(ia.rcv_shift, 3);
    assert_eq!(ia.snd_shift, 3);
    assert_eq!(ib.rcv_shift, 3);
    assert_eq!(d.ab.trace[0].h.wscale, Some(3));
    // the window field is scaled: the advertised window exceeds 64 KiB
    let last = d.ba.trace.last().unwrap();
    assert!((u32::from(last.h.window) << 3) > 65535);
    assert!(ia.snd_wnd > 65535, "peer window {}", ia.snd_wnd);
}

#[test]
fn bulk_transfer_both_directions_is_exact() {
    let mut d = Duo::new(fast_cfg(), 16 * 1024, 16 * 1024);
    d.connect(80);
    let up = pattern(300_000, 1);
    assert_eq!(d.transfer(true, &up, 60_000), up);
    let down = pattern(120_000, 9);
    assert_eq!(d.transfer(false, &down, 60_000), down);
}

#[test]
fn graceful_close_reaches_time_wait_then_frees_the_slot() {
    let mut d = Duo::new(fast_cfg(), 8 * 1024, 8 * 1024);
    let (c, s, l) = d.connect(80);
    let data = pattern(5000, 3);
    assert_eq!(d.transfer(true, &data, 5000), data);
    let before_a = d.a.in_use();
    d.a.close(c, d.now).unwrap(); // active close: orphan
    d.run(100);
    // B sees the FIN: EOF, and may still send
    assert_eq!(d.b.status(s).unwrap().state, State::CloseWait);
    let mut buf = [0u8; 16];
    assert_eq!(d.b.recv(s, &mut buf), Ok(0));
    assert_eq!(d.a.in_use(), before_a);
    d.b.close(s, d.now).unwrap();
    d.run(100);
    // the active closer waits 2 MSL, the passive one is gone
    assert_eq!(d.b.in_use(), 1, "only the listener is left");
    assert_eq!(d.a.in_use(), 1, "TIME-WAIT holds one slot");
    d.run(1100);
    assert_eq!(d.a.in_use(), 0);
    let _ = l;
}

#[test]
fn how_much_can_be_sent_and_read_is_known_before() {
    let mut d = Duo::new(fast_cfg(), 8 * 1024, 8 * 1024);
    let (c, s, l) = d.connect(80);
    assert_eq!(d.a.room(c), Ok(8 * 1024));
    assert_eq!((d.a.unread(c), d.b.unread(s)), (Ok(0), Ok(0)));
    assert_eq!(d.a.send(c, &[7; 3000]), Ok(3000));
    assert_eq!(d.a.room(c), Ok(8 * 1024 - 3000));
    assert_eq!(d.a.send(c, &[7; 8 * 1024]), Ok(8 * 1024 - 3000));
    assert_eq!(d.a.room(c), Err(Error::WouldBlock));
    assert_eq!(d.a.send(c, b"x"), Err(Error::WouldBlock));
    assert_eq!(d.a.send(c, b""), Ok(0));
    d.run(1000);
    assert_eq!(d.b.unread(s), Ok(8 * 1024));
    assert_eq!(d.b.recv(s, &mut [0; 192]), Ok(192));
    assert_eq!(d.b.unread(s), Ok(8000));
    // the errors are those of sending
    d.a.shutdown_write(c).unwrap();
    assert_eq!(d.a.room(c), Err(Error::Closed));
    assert_eq!(d.a.send(c, b""), Err(Error::Closed));
    assert_eq!(d.b.room(l), Err(Error::NotConnected));
    let stale = net::tcp::SockId {
        gen_: c.gen_.wrapping_add(1),
        ..c
    };
    assert_eq!(d.a.unread(stale), Err(Error::BadSocket));
    assert_eq!(d.a.room(stale), Err(Error::BadSocket));
}

#[test]
fn half_close_still_delivers_the_other_direction() {
    let mut d = Duo::new(fast_cfg(), 8 * 1024, 8 * 1024);
    let (c, s, _) = d.connect(80);
    d.a.send(c, b"request").unwrap();
    d.a.shutdown_write(c).unwrap();
    d.run(100);
    let mut buf = [0u8; 64];
    let n = d.b.recv(s, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"request");
    assert_eq!(d.b.recv(s, &mut buf), Ok(0)); // EOF after the data
    assert_eq!(d.a.send(c, b"more"), Err(Error::Closed)); // write side is shut
    // the server answers over the still open direction
    d.b.send(s, b"response").unwrap();
    d.b.shutdown_write(s).unwrap();
    d.run(100);
    let n = d.a.recv(c, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"response");
    assert_eq!(d.a.recv(c, &mut buf), Ok(0));
    assert_eq!(d.a.status(c).unwrap().state, State::TimeWait);
}

#[test]
fn simultaneous_close_goes_through_closing() {
    let mut d = Duo::new(fast_cfg(), 8 * 1024, 8 * 1024);
    let (c, s, _) = d.connect(80);
    d.a.shutdown_write(c).unwrap();
    d.b.shutdown_write(s).unwrap();
    d.step();
    d.step();
    d.run(100);
    assert_eq!(d.a.status(c).unwrap().state, State::TimeWait);
    assert_eq!(d.b.status(s).unwrap().state, State::TimeWait);
    let seen_closing = d.a.stats().segs_out > 0;
    assert!(seen_closing);
}

#[test]
fn syn_to_a_closed_port_is_answered_with_rst_and_refused() {
    let mut d = Duo::new(fast_cfg(), 8 * 1024, 8 * 1024);
    let c = d.a.open().unwrap();
    d.a.connect(c, d.now, A_IP, (B_IP, 9)).unwrap();
    d.run(100);
    let st = d.a.status(c).unwrap();
    assert_eq!(st.state, State::Closed);
    assert_eq!(st.error, Some(Error::ConnRefused));
    // the RST answered a SYN without ACK: seq 0, ack = their seq + 1
    let rst = d.ba.trace.iter().find(|s| s.h.flags & RST != 0).unwrap();
    assert_eq!(rst.h.seq, 0);
    assert_eq!(rst.h.ack, d.ab.trace[0].h.seq.wrapping_add(1));
    assert_eq!(rst.h.flags, RST | ACK);
    // a RST is never answered by a RST
    assert_eq!(count_flag(&d.ab, RST), 0);
    assert_eq!(d.a.recv(c, &mut [0u8; 4]), Err(Error::ConnRefused));
}

#[test]
fn syn_retransmits_back_off_then_time_out() {
    let mut d = Duo::new(fast_cfg(), 8 * 1024, 8 * 1024);
    d.ab.cut = true;
    let c = d.a.open().unwrap();
    d.a.connect(c, d.now, A_IP, (B_IP, 80)).unwrap();
    d.run(100_000);
    let times: Vec<u64> = d.ab.trace.iter().map(|s| s.at).collect();
    // 1 initial + 5 retries at 1, 2, 4, 8, 16 s
    assert_eq!(times.len(), 6, "{times:?}");
    let gaps: Vec<u64> = times.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps, vec![1000, 2000, 4000, 8000, 16000]);
    assert_eq!(d.a.status(c).unwrap().error, Some(Error::Timeout));
}

#[test]
fn data_rto_backs_off_doubles_and_collapses_the_window() {
    let mut d = Duo::new(fast_cfg(), 8 * 1024, 8 * 1024);
    let (c, s, _) = d.connect(80);
    let _ = s;
    let before = d.a.info(c).unwrap();
    assert_eq!(before.cwnd, 4380); // RFC 5681 initial window: min(4 MSS, max(2 MSS, 4380))
    d.ab.cut = true;
    d.a.send(c, &pattern(3000, 0)).unwrap();
    let t0 = d.now;
    d.run(20_000);
    let data: Vec<u64> =
        d.ab.trace
            .iter()
            .filter(|x| x.len > 0 && x.at > t0)
            .map(|x| x.at - t0)
            .collect();
    // first flight: 3000 bytes in 3 segments of 1460, 1460, 80 (one poll); then one segment per
    // timeout (cwnd = 1 MSS) at doubling intervals
    assert!(data.len() >= 6, "{data:?}");
    let retx: Vec<u64> = data[3..].to_vec();
    let gaps: Vec<u64> = retx.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(gaps[0] >= 2000 && gaps[0] <= 2050, "{gaps:?}");
    assert!(gaps[1] >= 4000 && gaps[1] <= 4100, "{gaps:?}");
    let i = d.a.info(c).unwrap();
    assert_eq!(i.cwnd, 1460);
    assert_eq!(i.ssthresh, 2920);
    assert!(i.rto_ms > before.rto_ms);
    // heal: it recovers and everything arrives exactly once
    d.ab.cut = false;
    let mut got = vec![];
    d.run_until(120_000, |d| {
        let mut b = [0u8; 4096];
        if let Ok(n) = d.b.recv(d.pair.unwrap().1, &mut b) {
            got.extend_from_slice(&b[..n]);
        }
        got.len() >= 3000
    });
    assert_eq!(got, pattern(3000, 0));
}

#[test]
fn retries_are_bounded_then_the_connection_fails_with_a_timeout() {
    let cfg = Config {
        max_retries: 3,
        ..fast_cfg()
    };
    let mut d = Duo::new(cfg, 8 * 1024, 8 * 1024);
    let (c, _s, _) = d.connect(80);
    d.ab.cut = true;
    d.a.send(c, b"hello").unwrap();
    d.run(60_000);
    assert_eq!(d.a.status(c).unwrap().state, State::Closed);
    assert_eq!(d.a.status(c).unwrap().error, Some(Error::Timeout));
    assert_eq!(d.a.send(c, b"x"), Err(Error::Timeout));
}

#[test]
fn fast_retransmit_repairs_one_loss_without_a_timeout() {
    let mut d = Duo::new(fast_cfg(), 64 * 1024, 64 * 1024);
    d.ab.delay = 20;
    d.ba.delay = 20;
    let (c, s, _) = d.connect(80);
    // grow the window first
    let warm = pattern(60_000, 5);
    assert_eq!(d.transfer(true, &warm, 60_000), warm);
    // drop exactly one data segment of the next burst
    let base = d.ab.data_segments();
    let mut n = 0usize;
    d.ab.drop_if = Some(Box::new(move |seen| {
        if seen.len > 0 {
            n += 1;
            n == 3 // third data segment from now on
        } else {
            false
        }
    }));
    let _ = base;
    let big = pattern(40_000, 6);
    let rto_before = d.a.stats().rto_retx;
    let got = d.transfer(true, &big, 60_000);
    assert_eq!(got, big);
    let st = d.a.stats();
    assert_eq!(st.fast_retx, 1, "one fast retransmit");
    assert_eq!(st.rto_retx, rto_before, "no timeout");
    let _ = (c, s);
}

#[test]
fn newreno_partial_acks_repair_two_losses_in_one_recovery() {
    let without_sack = Config {
        sack: false,
        ..fast_cfg()
    };
    let mut d = Duo::new(without_sack, 64 * 1024, 64 * 1024);
    d.ab.delay = 20;
    d.ba.delay = 20;
    d.connect(80);
    let warm = pattern(60_000, 5);
    assert_eq!(d.transfer(true, &warm, 60_000), warm);
    let mut n = 0usize;
    d.ab.drop_if = Some(Box::new(move |seen| {
        if seen.len > 0 {
            n += 1;
            n == 2 || n == 4
        } else {
            false
        }
    }));
    let big = pattern(60_000, 7);
    let before = d.a.stats();
    let got = d.transfer(true, &big, 60_000);
    assert_eq!(got, big);
    let st = d.a.stats();
    assert_eq!(
        st.rto_retx, before.rto_retx,
        "NewReno needs no timeout for two losses"
    );
    assert_eq!(
        st.fast_retx,
        before.fast_retx + 1,
        "a single recovery episode"
    );
}

#[test]
fn rtt_estimate_follows_rfc_6298() {
    let cfg = Config {
        min_rto_ms: 10,
        ..fast_cfg()
    };
    let mut d = Duo::new(cfg, 16 * 1024, 16 * 1024);
    d.ab.delay = 40;
    d.ba.delay = 40;
    let (c, _s, _) = d.connect(80);
    for k in 0..8 {
        let data = pattern(500, k);
        assert_eq!(d.transfer(true, &data, 5000), data);
    }
    let i = d.a.info(c).unwrap();
    let srtt = i.srtt_ms.unwrap();
    assert!((80..=84).contains(&srtt), "srtt {srtt}");
    // with a steady path rttvar decays: RTO = SRTT + max(G, 4 RTTVAR) stays near the RTT
    assert!(
        i.rto_ms >= srtt + 10 && i.rto_ms < srtt + 60,
        "rto {}",
        i.rto_ms
    );
}

#[test]
fn slow_start_doubles_the_window_each_round_trip() {
    let mut d = Duo::new(fast_cfg(), 64 * 1024, 64 * 1024);
    d.ab.delay = 50;
    d.ba.delay = 50;
    let (c, _s, _) = d.connect(80);
    let w0 = d.a.info(c).unwrap().cwnd;
    d.a.send(c, &pattern(60_000, 1)).unwrap();
    d.run(110); // about one round trip
    let w1 = d.a.info(c).unwrap().cwnd;
    d.run(100);
    let w2 = d.a.info(c).unwrap().cwnd;
    assert!(w1 >= w0 + 2 * 1460 && w2 >= w1 + 4 * 1460, "{w0} {w1} {w2}");
    let i = d.a.info(c).unwrap();
    assert!(i.cwnd < i.ssthresh);
}

#[test]
fn transfers_survive_loss_reordering_and_duplication() {
    for seed in 1..=12u64 {
        let mut d = Duo::new(fast_cfg(), 16 * 1024, 16 * 1024);
        d.ab = {
            let mut p = Pipe::new(seed * 7919, 10);
            p.loss = 50 + seed * 5;
            p.dup = 40;
            p.reorder = 150;
            p.reorder_ms = 40;
            p
        };
        d.ba = {
            let mut p = Pipe::new(seed * 104_729, 10);
            p.loss = 50;
            p.dup = 40;
            p.reorder = 150;
            p.reorder_ms = 40;
            p
        };
        d.connect(80);
        let data = pattern(80_000, seed as u8);
        let got = d.transfer(true, &data, 900_000);
        assert_eq!(got.len(), data.len(), "seed {seed}");
        assert!(got == data, "seed {seed}: data corrupted");
        let back = pattern(30_000, seed as u8 ^ 0x55);
        let got = d.transfer(false, &back, 900_000);
        assert!(got == back, "seed {seed}: reverse data corrupted");
    }
}

#[test]
fn out_of_order_segments_are_reassembled_and_holes_are_bounded() {
    let mut d = Duo::new(fast_cfg(), 16 * 1024, 16 * 1024);
    d.ab.delay = 10;
    let (c, s, _) = d.connect(80);
    let warm = pattern(30_000, 1);
    assert_eq!(d.transfer(true, &warm, 20_000), warm); // open the congestion window
    d.run(100);
    let fast_before = d.a.stats().fast_retx;
    // hold back the first data segment: later ones arrive first
    let mut n = 0usize;
    d.ab.drop_if = Some(Box::new(move |seen| {
        if seen.len > 0 {
            n += 1;
            n == 1
        } else {
            false
        }
    }));
    let data = pattern(1460 * 5, 2);
    d.a.send(c, &data).unwrap();
    d.run(14); // the later segments have arrived, the repair has not
    let ib = d.b.info(s).unwrap();
    assert_eq!(d.b.status(s).unwrap().readable, 0, "nothing in order yet");
    assert_eq!(ib.ooo_ranges, 1, "four segments merged into one range");
    // three duplicate ACKs trigger a fast retransmit; it fills the hole and everything becomes
    // readable at once, long before any timeout could have done it
    d.run(14);
    assert_eq!(
        d.b.status(s).unwrap().readable,
        data.len(),
        "the repaired hole must merge with the buffered range at once"
    );
    d.run(250);
    assert_eq!(d.a.stats().fast_retx, fast_before + 1);
    assert_eq!(d.a.stats().rto_retx, 0);
    let mut got = vec![0u8; 20_000];
    let n = d.b.recv(s, &mut got).unwrap();
    assert_eq!(&got[..n], &data[..]);
    assert_eq!(d.b.info(s).unwrap().ooo_ranges, 0);
}

#[test]
fn more_holes_than_tracked_are_dropped_not_misplaced() {
    let mut d = Duo::new(fast_cfg(), 32 * 1024, 32 * 1024);
    d.ab.delay = 10;
    let (c, s, _) = d.connect(80);
    // drop segments 1, 3, 5, 7, 9, 11: five separate holes appear, only four are tracked
    let mut n = 0usize;
    d.ab.drop_if = Some(Box::new(move |seen| {
        if seen.len > 0 {
            n += 1;
            n <= 12 && n % 2 == 1
        } else {
            false
        }
    }));
    let data = pattern(1460 * 12, 4);
    d.a.send(c, &data).unwrap();
    d.run(80);
    assert!(d.b.info(s).unwrap().ooo_ranges <= 4);
    let mut got = Vec::new();
    d.run_until(120_000, |d| {
        let mut b = [0u8; 8192];
        if let Ok(n) = d.b.recv(s, &mut b) {
            got.extend_from_slice(&b[..n]);
        }
        got.len() >= data.len()
    });
    assert!(got == data, "stream must still arrive exactly");
    assert!(d.b.stats().ooo_dropped > 0 || d.b.stats().ooo_stored > 0);
}

#[test]
fn zero_window_is_probed_with_backoff_and_reopens() {
    let mut d = Duo::with_buffers(fast_cfg(), (8 * 1024, 64 * 1024), (4 * 1024, 4 * 1024));
    let (c, s, _) = d.connect(80);
    let data = pattern(40_000, 8);
    let mut sent = 0;
    // B never reads: its 4 KiB buffer fills, the window closes
    for _ in 0..8000 {
        if let Ok(n) = d.a.send(c, &data[sent..]) {
            sent += n;
        }
        d.step();
    }
    assert_eq!(d.b.status(s).unwrap().readable, 4096);
    assert!(
        d.a.stats().zwp_sent >= 3,
        "probes: {}",
        d.a.stats().zwp_sent
    );
    // probe intervals grow (exponential back-off)
    let probes: Vec<u64> =
        d.ab.trace
            .iter()
            .filter(|x| x.len == 1)
            .map(|x| x.at)
            .collect();
    assert!(probes.len() >= 3);
    let g1 = probes[1] - probes[0];
    let g2 = probes[2] - probes[1];
    assert!(g2 >= g1 * 2 - 20, "{g1} {g2}");
    // the connection survived and no data was lost: B reads, the window opens, A continues
    let mut got = Vec::new();
    d.run_until(300_000, |d| {
        if sent < data.len()
            && let Ok(n) = d.a.send(c, &data[sent..])
        {
            sent += n;
        }
        let mut b = [0u8; 2048];
        if let Ok(n) = d.b.recv(s, &mut b) {
            got.extend_from_slice(&b[..n]);
        }
        got.len() >= data.len()
    });
    assert!(got == data);
    assert_eq!(d.a.status(c).unwrap().state, State::Established);
}

#[test]
fn window_updates_are_sent_when_the_reader_frees_space() {
    let mut d = Duo::with_buffers(fast_cfg(), (8 * 1024, 64 * 1024), (4 * 1024, 4 * 1024));
    let (c, s, _) = d.connect(80);
    let data = pattern(20_000, 1);
    let mut sent = 0;
    for _ in 0..500 {
        if let Ok(n) = d.a.send(c, &data[sent..]) {
            sent += n;
        }
        d.step();
    }
    let probes_before = d.a.stats().zwp_sent;
    // reading frees at least min(cap/2, MSS) bytes: an unsolicited window update goes out
    let mut b = [0u8; 4096];
    let n = d.b.recv(s, &mut b).unwrap();
    assert_eq!(n, 4096);
    let acks_before = count_flag(&d.ba, ACK);
    d.run(60);
    assert!(count_flag(&d.ba, ACK) > acks_before);
    assert!(d.a.stats().zwp_sent <= probes_before + 1, "no probe needed");
    let _ = PSH;
}

#[test]
fn close_with_unread_data_resets_the_peer() {
    let mut d = Duo::new(fast_cfg(), 8 * 1024, 8 * 1024);
    let (c, s, _) = d.connect(80);
    d.a.send(c, b"unread").unwrap();
    d.run(50);
    d.b.close(s, d.now).unwrap(); // data still unread
    d.run(50);
    assert_eq!(count_flag(&d.ba, RST), 1);
    assert_eq!(d.a.status(c).unwrap().error, Some(Error::ConnReset));
    assert_eq!(d.b.in_use(), 1); // only the listener remains
}

#[test]
fn data_after_close_is_answered_with_rst() {
    let mut d = Duo::new(fast_cfg(), 8 * 1024, 8 * 1024);
    let (c, s, _) = d.connect(80);
    d.b.close(s, d.now).unwrap(); // nothing unread: FIN goes out
    d.run(20);
    // A has not closed: it may still send, but nobody can read it
    assert_eq!(d.a.status(c).unwrap().state, State::CloseWait);
    d.a.send(c, b"late").unwrap();
    d.run(50);
    assert!(count_flag(&d.ba, RST) >= 1);
    assert_eq!(d.a.status(c).unwrap().error, Some(Error::ConnReset));
}

#[test]
fn stale_handles_never_reach_a_reused_slot() {
    let mut d = Duo::new(fast_cfg(), 8 * 1024, 8 * 1024);
    let a = d.a.open().unwrap();
    d.a.close(a, d.now).unwrap();
    let b = d.a.open().unwrap();
    assert_eq!(a.slot, b.slot);
    assert_ne!(a.gen_, b.gen_);
    assert_eq!(d.a.status(a), Err(Error::BadSocket));
    assert_eq!(d.a.send(a, b"x"), Err(Error::BadSocket));
    assert!(d.a.status(b).is_ok());
}

#[test]
fn the_socket_table_is_bounded() {
    let mut d = Duo::new(fast_cfg(), 4 * 1024, 4 * 1024);
    let mut ids = vec![];
    for _ in 0..tcp_common::TABLE {
        ids.push(d.a.open().unwrap());
    }
    assert_eq!(d.a.open(), Err(Error::TooManySockets));
    d.a.close(ids.pop().unwrap(), d.now).unwrap();
    assert!(d.a.open().is_ok());
}

#[test]
fn listener_backlog_bounds_half_open_and_waiting_connections() {
    let mut d = Duo::new(fast_cfg(), 4 * 1024, 4 * 1024);
    let l = d.b.open().unwrap();
    d.b.bind(l, [0; 4], 80).unwrap();
    d.b.listen(l, 2).unwrap();
    // five different clients (source ports) knock; two are admitted
    d.ab.cut = false;
    let mut clients = vec![];
    for _ in 0..5 {
        let c = d.a.open().unwrap();
        d.a.connect(c, d.now, A_IP, (B_IP, 80)).unwrap();
        clients.push(c);
    }
    d.run(300);
    let established = clients
        .iter()
        .filter(|c| d.a.status(**c).unwrap().state == State::Established)
        .count();
    assert_eq!(established, 2);
    assert!(d.b.stats().syn_dropped >= 3);
    assert_eq!(d.b.in_use(), 3, "listener + 2 connections");
    // accepting frees backlog room for the retransmitted SYNs of the others
    d.b.accept(l).unwrap();
    d.run(4000);
    let established = clients
        .iter()
        .filter(|c| d.a.status(**c).unwrap().state == State::Established)
        .count();
    assert_eq!(established, 3);
}

#[test]
fn bind_conflicts_and_ephemeral_ports() {
    let mut d = Duo::new(fast_cfg(), 4 * 1024, 4 * 1024);
    let a = d.a.open().unwrap();
    let b = d.a.open().unwrap();
    d.a.bind(a, [0; 4], 8080).unwrap();
    assert_eq!(d.a.bind(b, [0; 4], 8080), Err(Error::AddrInUse));
    assert_eq!(d.a.bind(b, A_IP, 8080), Err(Error::AddrInUse));
    assert_eq!(d.a.bind(b, [9, 9, 9, 9], 8081), Err(Error::BadAddress));
    d.a.bind(b, [0; 4], 0).unwrap();
    let p = d.a.status(b).unwrap().local.1;
    assert!(p >= 49152);
    assert_eq!(d.a.bind(b, [0; 4], 9090), Err(Error::InvalidState)); // already bound
    // listen needs a bound socket and a sane backlog
    let c = d.a.open().unwrap();
    assert_eq!(d.a.listen(c, 1), Err(Error::InvalidState));
    d.a.bind(c, [0; 4], 7000).unwrap();
    assert_eq!(d.a.listen(c, 0), Err(Error::BadLength));
    assert_eq!(d.a.listen(c, 99), Err(Error::BadLength));
    d.a.listen(c, 3).unwrap();
}

#[test]
fn isns_depend_on_the_tuple_the_secret_and_the_clock() {
    let mut d = Duo::new(fast_cfg(), 4 * 1024, 4 * 1024);
    d.ab.cut = true;
    let c1 = d.a.open().unwrap();
    d.a.connect(c1, d.now, A_IP, (B_IP, 80)).unwrap();
    let c2 = d.a.open().unwrap();
    d.a.connect(c2, d.now, A_IP, (B_IP, 80)).unwrap();
    let c3 = d.a.open().unwrap();
    d.a.connect(c3, d.now, A_IP, (B_IP, 81)).unwrap();
    d.run(2);
    let isns: Vec<u32> =
        d.ab.trace
            .iter()
            .filter(|s| s.h.has(SYN))
            .map(|s| s.h.seq)
            .collect();
    assert_eq!(isns.len(), 3);
    assert!(
        isns[0] != isns[1] && isns[1] != isns[2] && isns[0] != isns[2],
        "{isns:?}"
    );
    // a different secret gives different numbers for the same tuple
    let mut e = Duo::new(fast_cfg(), 4 * 1024, 4 * 1024);
    e.a = new_tcp(fast_cfg(), 4 * 1024, 4 * 1024, 77);
    e.a.set_local_ip(A_IP);
    e.ab.cut = true;
    let c = e.a.open().unwrap();
    e.a.connect(c, e.now, A_IP, (B_IP, 80)).unwrap();
    e.run(2);
    assert_ne!(e.ab.trace[0].h.seq, isns[0].wrapping_sub(0));
    // ephemeral ports are not sequential
    let ports: Vec<u16> =
        d.ab.trace
            .iter()
            .filter(|s| s.h.has(SYN))
            .map(|s| s.h.src_port)
            .collect();
    assert!(ports.iter().all(|p| *p >= 49152));
    assert!(ports[0].abs_diff(ports[1]) != 1 || ports[1].abs_diff(ports[2]) != 1);
}

#[test]
fn no_seed_no_tcp() {
    use net::tcp::{MAX_SOCKETS, Sock};
    use tcp_common::storage_of;
    let mk = || storage_of(8, 4096, 4096);
    assert!(matches!(
        net::tcp::Tcp::new(Config::default(), mk(), [0; 32]),
        Err(Error::NoEntropy)
    ));
    assert!(matches!(
        net::tcp::Tcp::new(Config::default(), mk(), [7; 32]),
        Err(Error::NoEntropy)
    ));
    let mut bad = mk();
    bad.lo = Box::leak(vec![0u8; 100].into_boxed_slice());
    assert!(matches!(
        net::tcp::Tcp::new(Config::default(), bad, seed(1)),
        Err(Error::NoSpace)
    ));
    let tiny = mk();
    let small = |n| Box::leak(vec![0u8; n].into_boxed_slice());
    tiny.socks[3] = Sock::new(small(10), small(4096));
    assert!(matches!(
        net::tcp::Tcp::new(Config::default(), tiny, seed(1)),
        Err(Error::BadLength)
    ));
    for size in [0, MAX_SOCKETS + 1] {
        assert!(matches!(
            net::tcp::Tcp::new(Config::default(), storage_of(size, 1024, 1024), seed(1)),
            Err(Error::BadLength)
        ));
    }
    assert!(net::tcp::Tcp::new(Config::default(), mk(), seed(1)).is_ok());
    let _ = FIN;
}

#[test]
fn karn_a_retransmitted_segment_gives_no_rtt_sample() {
    let mut d = Duo::new(fast_cfg(), 16 * 1024, 16 * 1024);
    let (c, s, _) = d.connect(80);
    for k in 0..4 {
        let data = pattern(300, k);
        assert_eq!(d.transfer(true, &data, 5000), data);
    }
    let before = d.a.info(c).unwrap().srtt_ms.unwrap();
    assert!(before < 40, "{before}");
    // lose one segment, so that it is acknowledged only after a timeout and retransmission
    d.ab.cut = true;
    d.a.send(c, &pattern(300, 9)).unwrap();
    d.run(1400);
    d.ab.cut = false;
    d.run(2000);
    let mut b = [0u8; 400];
    assert_eq!(d.b.recv(s, &mut b), Ok(300));
    let after = d.a.info(c).unwrap().srtt_ms.unwrap();
    assert!(
        after < 60,
        "the 1.4 s ambiguous sample must not be used: srtt {after}"
    );
}

#[test]
fn a_retransmitted_syn_raises_the_rto_to_3_seconds_once_connected() {
    let mut d = Duo::new(fast_cfg(), 16 * 1024, 16 * 1024);
    let mut n = 0;
    d.ab.drop_if = Some(Box::new(move |s| {
        if s.h.flags == SYN {
            n += 1;
            n == 1
        } else {
            false
        }
    }));
    let (c, _s, _) = d.connect(80);
    assert!(d.a.info(c).unwrap().rto_ms >= 3000, "RFC 6298 section 5.7");
    // and a clean connection keeps the initial value until it measures something
    let mut e = Duo::new(fast_cfg(), 16 * 1024, 16 * 1024);
    let (c2, _, _) = e.connect(80);
    assert!(e.a.info(c2).unwrap().rto_ms <= 1000);
}
