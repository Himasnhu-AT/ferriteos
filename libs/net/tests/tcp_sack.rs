//! Selective acknowledgements: negotiation, what the receiver reports, and loss recovery that repairs
//! several losses in one window without a timeout.
mod tcp_common;
use net::sack::{MAX_RANGES, Scoreboard};
use net::tcp::{Config, MAX_OOO, Stats};
use net::tcp_wire::{self, ACK, FIN, Header, SYN};
use tcp_common::*;

const SEG: usize = 1460;
/// Round trip of the links in these tests.
const RTT: u64 = 40;

fn cfg(sack: bool) -> Config {
    Config {
        msl_ms: 500,
        sack,
        ..Config::default()
    }
}

/// Two connected engines with a congestion window that has grown to at least 40 segments.
fn warmed_up(a: bool, b: bool) -> Duo {
    let mut d = Duo::of(
        new_tcp(cfg(a), 64 * 1024, 64 * 1024, 1),
        new_tcp(cfg(b), 64 * 1024, 64 * 1024, 2),
    );
    d.ab.delay = RTT / 2;
    d.ba.delay = RTT / 2;
    d.connect(80);
    let warm = pattern(120_000, 5);
    assert_eq!(d.transfer(true, &warm, 60_000), warm);
    d.run(200);
    d
}

/// Drops the segments with these numbers, counted from now on from 1, among those with data or FIN.
fn lose(d: &mut Duo, lost: &[usize]) {
    let lost = lost.to_vec();
    let mut n = 0;
    d.ab.drop_if = Some(Box::new(move |seen| {
        n += usize::from(seen.len > 0 || seen.h.has(FIN));
        (seen.len > 0 || seen.h.has(FIN)) && lost.contains(&n)
    }));
}

struct Outcome {
    ms: u64,
    timeouts: u32,
    recoveries: u32,
    /// How often each segment was sent.
    sent: Vec<usize>,
}

/// Sends `segments` in one window and loses some of them.
fn burst(d: &mut Duo, segments: usize, lost: &[usize]) -> Outcome {
    lose(d, lost);
    let (from, t0, before) = (d.ab.trace.len(), d.now, d.a.stats());
    let data = pattern(SEG * segments, 6);
    assert!(d.transfer(true, &data, 60_000) == data, "lost {lost:?}");
    let ms = d.now - t0;
    d.run(500);
    let after: Stats = d.a.stats();
    let seen = d.ab.trace[from..].iter().filter(|s| s.len > 0);
    let seqs: Vec<(u32, usize)> = seen.map(|s| (s.h.seq, s.len)).collect();
    let first = seqs[0].0;
    let mut sent = vec![0; segments];
    for (seq, len) in seqs {
        let at = seq.wrapping_sub(first) as usize;
        for n in &mut sent[at / SEG..(at + len).div_ceil(SEG)] {
            *n += 1;
        }
    }
    Outcome {
        ms,
        timeouts: after.rto_retx - before.rto_retx,
        recoveries: after.fast_retx - before.fast_retx,
        sent,
    }
}

#[test]
fn it_is_used_only_when_both_sides_offer_it() {
    for (a, b) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut d = warmed_up(a, b);
        assert_eq!(d.ab.trace[0].h.sack_permitted, a, "the SYN");
        assert_eq!(d.ba.trace[0].h.flags, SYN | ACK);
        assert_eq!(d.ba.trace[0].h.sack_permitted, a && b, "the SYN-ACK");
        let from = d.ba.trace.len();
        burst(&mut d, 20, &[2, 5]);
        let reported = |s: &Seen| !s.h.sacks.blocks().is_empty();
        assert_eq!(d.ba.trace[from..].iter().any(reported), a && b, "{a} {b}");
        assert_eq!(d.a.stats().sack_retx > 0, a && b, "{a} {b}");
    }
}

#[test]
fn several_losses_in_one_window_are_repaired_in_one_round_trip() {
    for lost in [
        &[2, 4][..],
        &[1, 2, 3],
        &[2, 3, 5, 8, 9],
        &[1, 4, 7, 10],
        &[3, 4, 5, 6, 7, 8, 9, 10],
        &[1, 2, 9, 10, 11, 17, 18, 25],
    ] {
        let o = burst(&mut warmed_up(true, true), 30, lost);
        assert_eq!(o.timeouts, 0, "lost {lost:?}");
        assert_eq!(o.recoveries, 1, "lost {lost:?}");
        // one way, the reports back, and the repairs
        assert!(o.ms <= 2 * RTT, "lost {lost:?}: {} ms", o.ms);
        // exactly what was lost was sent again
        let twice = (1..=30).filter(|n| o.sent[n - 1] == 2);
        assert_eq!(twice.collect::<Vec<_>>(), lost);
        assert!(o.sent.iter().all(|&n| n <= 2), "{:?}", o.sent);
    }
    // the same losses without it take a round trip each
    let o = burst(&mut warmed_up(false, false), 30, &[1, 4, 7, 10]);
    assert!(o.ms >= 4 * RTT, "{} ms", o.ms);
}

#[test]
fn no_pattern_of_losses_before_the_last_segments_needs_a_timeout() {
    let mut rng = Rng(0x5ac4);
    for round in 0..150 {
        let mut d = warmed_up(true, true);
        // up to four gaps of up to three segments, and at least three segments after them
        let mut lost = Vec::new();
        let mut at = 1 + rng.below(4) as usize;
        for _ in 0..=rng.below(4) {
            let len = 1 + rng.below(3) as usize;
            lost.extend(at..at + len);
            at += len + 1 + rng.below(3) as usize;
        }
        let o = burst(&mut d, 30, &lost);
        assert_eq!(o.timeouts, 0, "round {round}: lost {lost:?}");
        assert!(o.ms <= 3 * RTT, "round {round}: lost {lost:?}: {} ms", o.ms);
    }
}

#[test]
fn more_gaps_than_the_receiver_keeps_still_need_no_timeout() {
    // it stores what lies behind the first MAX_OOO gaps and throws the rest away, unreported
    let lost: Vec<usize> = (0..MAX_OOO + 3).map(|i| 1 + 2 * i).collect();
    let mut d = warmed_up(true, true);
    let o = burst(&mut d, 24, &lost);
    assert!(d.b.stats().ooo_dropped > 0);
    assert_eq!(o.timeouts, 0);
}

#[test]
fn a_loss_at_the_very_end_is_repaired_with_an_earlier_one() {
    // nothing arrives after the last segment, so no report shows that it is missing
    let o = burst(&mut warmed_up(true, true), 20, &[3, 20]);
    assert_eq!(o.timeouts, 0);
    // many of them: the last one is sent again too, and its report shows the others
    let lost = [3, 26, 27, 28, 29, 30];
    let o = burst(&mut warmed_up(true, true), 30, &lost);
    assert_eq!((o.timeouts, o.recoveries), (0, 1));
    assert!(o.ms <= 4 * RTT, "{} ms", o.ms);
    let twice = (1..=30).filter(|n| o.sent[n - 1] != 1);
    assert_eq!(twice.collect::<Vec<_>>(), lost);
    assert!(o.sent.iter().all(|&n| n <= 2), "{:?}", o.sent);
    // the same with a FIN
    let mut d = warmed_up(true, true);
    let (c, s) = d.pair.unwrap();
    lose(&mut d, &[3, 11]);
    let data = pattern(SEG * 10, 8);
    assert_eq!(d.a.send(c, &data), Ok(data.len()));
    d.a.shutdown_write(c).unwrap();
    d.run(4 * RTT);
    assert_eq!(d.ab.dropped, 2);
    let mut got = vec![0; data.len() + 1];
    assert_eq!(d.b.recv(s, &mut got), Ok(data.len()));
    assert!(got[..data.len()] == data);
    assert_eq!(d.b.recv(s, &mut got), Ok(0), "the FIN arrived");
    assert_eq!(d.a.stats().rto_retx, 0);
}

#[test]
fn the_receiver_reports_every_range_and_the_latest_first() {
    let mut d = warmed_up(true, true);
    let (c, _) = d.pair.unwrap();
    lose(&mut d, &[1, 3, 5]);
    let (from, back) = (d.ab.trace.len(), d.ba.trace.len());
    assert_eq!(d.a.send(c, &pattern(SEG * 6, 1)), Ok(SEG * 6));
    d.run(RTT - 5);
    let first = d.ab.trace[from].h.seq;
    let at = |n: u32| first.wrapping_add(n * SEG as u32);
    let r = |n: u32| (at(n), at(n + 1));
    let acks = &d.ba.trace[back..];
    assert!(acks.iter().all(|s| s.h.ack == first));
    let blocks: Vec<&[(u32, u32)]> = acks.iter().map(|s| s.h.sacks.blocks()).collect();
    assert_eq!(blocks, [&[r(1)][..], &[r(3), r(1)], &[r(5), r(1), r(3)]]);
}

#[test]
fn reports_arrive_also_while_data_flows_the_other_way() {
    let mut d = warmed_up(true, true);
    let (c, s) = d.pair.unwrap();
    let down = pattern(60_000, 2);
    assert_eq!(d.transfer(false, &down, 60_000), down);
    d.run(200);
    lose(&mut d, &[2, 4, 7]);
    let (up, down) = (pattern(SEG * 20, 3), pattern(SEG * 40, 4));
    assert_eq!(d.a.send(c, &up), Ok(up.len()));
    assert_eq!(d.b.send(s, &down), Ok(down.len()));
    let before = d.a.stats().rto_retx;
    let (mut at_b, mut at_a) = (Vec::new(), Vec::new());
    let done = d.run_until(4 * RTT, |d| {
        let mut buf = [0; 8192];
        if let Ok(n) = d.b.recv(s, &mut buf) {
            at_b.extend_from_slice(&buf[..n]);
        }
        if let Ok(n) = d.a.recv(c, &mut buf) {
            at_a.extend_from_slice(&buf[..n]);
        }
        at_a.len() >= down.len() && at_b.len() >= up.len()
    });
    assert!(done);
    assert!(at_b == up && at_a == down);
    assert_eq!(d.a.stats().rto_retx, before);
}

/// An acknowledgement as B would send it, with SACK blocks.
fn forged(d: &Duo, ack: u32, blocks: &[(u32, u32)]) -> Vec<u8> {
    let last = d.ba.trace.last().unwrap().h;
    let mut h = Header {
        flags: ACK,
        ack,
        seq: last.seq,
        window: last.window,
        src_port: last.src_port,
        dst_port: last.dst_port,
        ..Header::default()
    };
    for b in blocks {
        h.sacks.push(b.0, b.1);
    }
    let mut b = vec![0; 100];
    let n = tcp_wire::finish(&mut b, B_IP, A_IP, &h, 0).unwrap();
    b.truncate(n);
    b
}

fn give_to_a(d: &mut Duo, seg: &[u8]) {
    let ab = &mut d.ab;
    let now = d.now;
    let r = d.a.rx_segment(now, B_IP, A_IP, seg, &mut |s, t, b| {
        ab.push(now, s, t, b);
        Ok(())
    });
    r.unwrap();
}

#[test]
fn blocks_about_data_that_is_not_outstanding_are_ignored() {
    let mut d = warmed_up(true, true);
    let (c, _) = d.pair.unwrap();
    d.ab.cut = true;
    let from = d.ab.trace.len();
    assert_eq!(d.a.send(c, &pattern(SEG * 10, 1)), Ok(SEG * 10));
    d.run(1);
    let una = d.ab.trace[from].h.seq;
    let at = |n: i32| una.wrapping_add_signed(n * SEG as i32);
    let n = d.ab.trace.len();
    for block in [
        (at(-3), at(-1)),                       // acknowledged long ago
        (at(-1), at(2)),                        // begins before the first missing byte
        (at(0), at(3)),                         // is the first missing byte
        (at(5), at(5)),                         // empty
        (at(6), at(4)),                         // ends before it begins
        (at(9), at(11)),                        // beyond what was sent
        (at(20), at(30)),                       // all of it
        (una ^ 0x8000_0000, una ^ 0x8000_1000), // half the sequence space away
    ] {
        for _ in 0..5 {
            let seg = forged(&d, una, &[block]);
            give_to_a(&mut d, &seg);
        }
        assert_eq!(d.a.stats().fast_retx, 0, "{block:?}");
        assert_eq!(d.ab.trace.len(), n, "{block:?} made it send something");
    }
}

#[test]
fn a_peer_that_reports_data_and_throws_it_away_gets_it_again() {
    let mut d = warmed_up(true, true);
    let (c, s) = d.pair.unwrap();
    d.ab.cut = true;
    let from = d.ab.trace.len();
    let data = pattern(SEG * 10, 9);
    assert_eq!(d.a.send(c, &data), Ok(data.len()));
    d.run(1);
    let una = d.ab.trace[from].h.seq;
    let end = una.wrapping_add(data.len() as u32);
    // everything but the first segment, it says; B has nothing
    let seg = forged(&d, una, &[(una.wrapping_add(SEG as u32), end)]);
    d.ab.cut = false;
    give_to_a(&mut d, &seg);
    let mut got = Vec::new();
    let mut buf = [0; 4096];
    d.run_until(20_000, |d| {
        if let Ok(n) = d.b.recv(s, &mut buf) {
            got.extend_from_slice(&buf[..n]);
        }
        got.len() >= data.len()
    });
    assert!(got == data);
}

#[test]
fn random_reports_never_break_the_stream() {
    let mut rng = Rng(77);
    for round in 0..40 {
        let mut d = warmed_up(true, true);
        let (c, s) = d.pair.unwrap();
        d.ab.loss = 100;
        d.ab.dup = 50;
        d.ab.reorder = 100;
        d.ab.reorder_ms = 30;
        let data = pattern(100_000, round);
        let (mut sent, mut got) = (0, Vec::new());
        let mut buf = [0; 8192];
        let done = d.run_until(600_000, |d| {
            if let Ok(n) = d.a.send(c, &data[sent..]) {
                sent += n;
            }
            if let Ok(n) = d.b.recv(s, &mut buf) {
                got.extend_from_slice(&buf[..n]);
            }
            // while the first part is under way a liar reports what it likes
            if d.now % 7 == 0 && got.len() < data.len() / 2 {
                let ack = d.ba.trace.last().unwrap().h.ack;
                let mut any = || ack.wrapping_add(rng.below(70_000) as u32);
                let blocks = [(any(), any()), (any(), any()), (any(), any())];
                let seg = forged(d, ack, &blocks);
                give_to_a(d, &seg);
            }
            got.len() >= data.len()
        });
        assert!(done, "round {round}: {} of {}", got.len(), data.len());
        assert!(got == data, "round {round}");
    }
}

/// The scoreboard against a list of booleans, one per byte, across the wrap of the numbers.
#[test]
fn the_scoreboard_agrees_with_a_model() {
    const LEN: u32 = 400;
    const MSS: u32 = 10;
    let mut rng = Rng(4242);
    for _ in 0..300 {
        let base = u32::MAX - rng.below(u64::from(LEN)) as u32;
        let at = |n: u32| base.wrapping_add(n);
        let mut b = Scoreboard::new();
        let mut has = vec![false; LEN as usize];
        let mut una = 0;
        for _ in 0..60 {
            let first = una + 1 + rng.below(u64::from(LEN - una - 1)) as u32;
            let end = (first + 1 + rng.below(25) as u32).min(LEN);
            if first < end {
                let full = b.ranges().len() == MAX_RANGES;
                let part = &mut has[first as usize..end as usize];
                let news = part.contains(&false);
                let added = b.add(at(first), at(end));
                if added || !full {
                    assert_eq!(added, news);
                    part.fill(true);
                }
            }
            if rng.below(8) == 0 {
                una = (una + rng.below(20) as u32).min(LEN - 2);
                // the byte at una is missing: what was said about its range is void
                let gone = has[una as usize..].iter().take_while(|h| **h).count();
                has[..una as usize + gone].fill(false);
                b.trim(at(una));
            }
            let mut want = Vec::new();
            for i in 0..LEN {
                if has[i as usize] {
                    match want.last_mut() {
                        Some((_, e)) if *e == i => *e = i + 1,
                        _ => want.push((i, i + 1)),
                    }
                }
            }
            let ranges: Vec<_> = want.iter().map(|r| (at(r.0), at(r.1))).collect();
            assert_eq!(b.ranges(), ranges);
            assert_eq!(b.is_empty(), want.is_empty());
            // RFC 6675: lost with three ranges, or more than two segments, reported above
            let lost = |i: u32| {
                let above: Vec<_> = want.iter().filter(|r| r.0 > i).collect();
                above.len() >= 3 || above.iter().map(|r| r.1 - r.0).sum::<u32>() > 2 * MSS
            };
            let missing = |i: &u32| !has[*i as usize];
            assert_eq!(b.first_lost(MSS), lost(una));
            let nxt = una + rng.below(u64::from(LEN - una) + 1) as u32;
            let rxt = una + rng.below(u64::from(nxt - una) + 1) as u32;
            let arrived = (una..nxt).filter(|i| !missing(i)).count();
            assert_eq!(b.arrived(at(nxt)), arrived as u32);
            let on_the_way = (una..nxt).filter(missing);
            let pipe: u32 = on_the_way
                .map(|i| u32::from(!lost(i)) + u32::from(i < rxt))
                .sum();
            assert_eq!(b.pipe(at(una), at(nxt), at(rxt), MSS), pipe);
            let top = want.last().map_or(una, |r| r.1);
            assert_eq!(b.top(at(una)), at(top));
            for only_lost in [false, true] {
                let hole = |i: &u32| missing(i) && (!only_lost || lost(*i));
                let start = (rxt..top).find(hole);
                let gap = start.map(|s| (at(s), at((s..top).find(|i| !missing(i)).unwrap())));
                assert_eq!(b.gap(at(una), at(rxt), MSS, only_lost), gap);
            }
        }
    }
}
