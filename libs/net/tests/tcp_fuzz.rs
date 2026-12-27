//! Mutation fuzzing of the TCP engine: valid segments of live connections in many states are
//! corrupted (with and without a repaired checksum) and injected. Nothing may panic or hang, every
//! segment the engine answers with must be well-formed, the socket table stays bounded, and a
//! clean connection must still work afterwards.
mod tcp_common;
use net::tcp::{Config, State};
use net::tcp_wire;
use tcp_common::*;

fn mutate(r: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut f = seed.to_vec();
    for _ in 0..1 + r.below(4) {
        let n = f.len() as u64;
        match r.below(8) {
            0 if n > 0 => {
                let i = r.below(n) as usize;
                f[i] ^= 1 << r.below(8);
            }
            1 if n > 0 => {
                let i = r.below(n) as usize;
                f[i] = r.next() as u8;
            }
            2 if n > 0 => {
                let i = r.below(n) as usize;
                f[i] = [0, 0xff, 0x80, 0x7f, 1][r.below(5) as usize];
            }
            3 => f.truncate(r.below(n + 1) as usize),
            4 => {
                for _ in 0..r.below(40) {
                    f.push(r.next() as u8);
                }
            }
            5 if n > 24 => {
                // a sequence or ack number from the interesting set
                let at = [4usize, 8][r.below(2) as usize];
                let v = [0u32, 1, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0xffff_0000]
                    [r.below(6) as usize];
                f[at..at + 4].copy_from_slice(&v.to_be_bytes());
            }
            6 if n > 14 => {
                f[12] = (r.next() as u8) & 0xf0 | (f[12] & 0x0f);
            }
            _ if n > 14 => {
                f[13] = r.next() as u8;
            }
            _ => {}
        }
    }
    f
}

fn reseal(src: net::Ipv4, dst: net::Ipv4, f: &mut [u8]) {
    if f.len() >= 20 {
        f[16] = 0;
        f[17] = 0;
        let acc = net::checksum::pseudo_header(src, dst, 6, f.len() as u16);
        let c = net::checksum::finish(net::checksum::add(acc, f));
        f[16..18].copy_from_slice(&c.to_be_bytes());
    }
}

/// Connections in a spread of states, with the traffic that led there recorded.
fn scenario(sd: u64) -> Duo {
    let cfg = Config {
        msl_ms: 300,
        ..Config::default()
    };
    let mut d = Duo::new(cfg, 8 * 1024, 8 * 1024);
    let (c, s, l) = d.connect(80);
    d.a.send(c, &pattern(6000, sd as u8)).unwrap();
    d.b.send(s, &pattern(3000, 1)).unwrap();
    d.run(80);
    // a second connection half closed, a third half open, a fourth in TIME-WAIT
    let c2 = d.a.open().unwrap();
    d.a.connect(c2, d.now, A_IP, (B_IP, 80)).unwrap();
    d.run(60);
    d.a.shutdown_write(c2).unwrap();
    let c3 = d.a.open().unwrap();
    d.ab.cut = true;
    d.a.connect(c3, d.now, A_IP, (B_IP, 80)).unwrap();
    d.run(20);
    d.ab.cut = false;
    d.b.shutdown_write(s).unwrap();
    d.run(50);
    let _ = l;
    d
}

#[test]
fn mutated_segments_never_break_the_engine() {
    let mut injected = 0u64;
    let mut accepted = 0u64;
    for sd in 1..=6u64 {
        let mut d = scenario(sd);
        let corpus: Vec<_> = d.ab.raw.iter().chain(d.ba.raw.iter()).cloned().collect();
        assert!(corpus.len() > 20);
        let mut r = Rng(sd.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let (c, s) = d.pair.unwrap();
        for round in 0..6000u64 {
            let (src, dst, seed) = &corpus[r.below(corpus.len() as u64) as usize];
            let mut f = mutate(&mut r, seed);
            if r.below(4) != 0 {
                reseal(*src, *dst, &mut f);
            }
            let target_is_a = *dst == A_IP;
            let now = d.now + round;
            let mut outs = Vec::new();
            let mut sink = |s: net::Ipv4, dd: net::Ipv4, b: &[u8]| {
                outs.push((s, dd, b.to_vec()));
                Ok(())
            };
            let res = if target_is_a {
                d.a.rx_segment(now, *src, *dst, &f, &mut sink)
            } else {
                d.b.rx_segment(now, *src, *dst, &f, &mut sink)
            };
            injected += 1;
            if res.is_ok() {
                accepted += 1;
            }
            for (s, dd, b) in outs {
                tcp_wire::parse(&b, s, dd).expect("the engine emitted a malformed segment");
            }
            assert!(d.a.in_use() <= tcp_common::TABLE && d.b.in_use() <= tcp_common::TABLE);
            assert!(
                d.a.status(c).is_ok() && d.b.status(s).is_ok(),
                "the slot of a socket that nobody closed was given away"
            );
            if round % 50 == 0 {
                d.run(30);
            }
        }
        // whatever happened, the engines still work: a new connection transfers data
        d.run(200_000);
        let mut fresh = Duo::new(Config::default(), 8 * 1024, 8 * 1024);
        fresh.connect(81);
        let data = pattern(10_000, 3);
        assert_eq!(fresh.transfer(true, &data, 20_000), data);
        // the fuzzed engines themselves can still open and complete a connection once their
        // table has drained
        let l = d.b.open();
        let c = d.a.open();
        if let (Ok(l), Ok(c)) = (l, c)
            && d.b.bind(l, [0; 4], 9999).is_ok()
        {
            d.b.listen(l, 2).unwrap();
            d.a.connect(c, d.now, A_IP, (B_IP, 9999)).unwrap();
            d.ab.drop_if = None;
            d.ba.drop_if = None;
            let ok = d.run_until(30_000, |d| {
                d.a.status(c).map(|s| s.state) == Ok(State::Established)
            });
            assert!(ok, "seed {sd}: engine wedged after fuzzing");
        }
    }
    assert!(
        accepted > 1000,
        "the repaired segments must reach the state machine ({accepted}/{injected})"
    );
}

#[test]
fn random_buffers_are_rejected_without_panics() {
    let mut r = Rng(0xdead_beef_1234_5677);
    let mut d = Duo::new(Config::default(), 4096, 4096);
    d.connect(80);
    for _ in 0..30_000 {
        let n = r.below(80) as usize;
        let mut b: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
        if n >= 20 {
            b[12] = 0x50 | (b[12] & 0x0f); // plausible data offset
            reseal(B_IP, A_IP, &mut b);
        }
        let _ = d.a.rx_segment(d.now, B_IP, A_IP, &b, &mut |_, _, _| Ok(()));
    }
}
