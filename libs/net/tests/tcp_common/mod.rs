//! Test harness for the TCP engine: two engines joined by simulated links with delay, loss,
//! duplication and reordering, driven in 1 ms steps of virtual time.
#![allow(dead_code)]
use net::tcp::{Config, Sock, SockId, Storage, Tcp};
use net::tcp_wire::{self, Header};
use net::{Error, Ipv4};

pub const A_IP: Ipv4 = [10, 0, 0, 1];
pub const B_IP: Ipv4 = [10, 0, 0, 2];

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn leak(n: usize) -> &'static mut [u8] {
    Box::leak(vec![0u8; n].into_boxed_slice())
}

pub fn seed(b: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, x) in s.iter_mut().enumerate() {
        *x = b
            .wrapping_mul(31)
            .wrapping_add((i as u8).wrapping_mul(17))
            .wrapping_add(i as u8);
    }
    s
}

/// Sockets in the tables of these tests, unless they ask for another size.
pub const TABLE: usize = 8;

pub fn storage_of(sockets: usize, rx: usize, tx: usize) -> Storage {
    let socks: Vec<Sock> = (0..sockets)
        .map(|_| Sock::new(leak(rx), leak(tx)))
        .collect();
    Storage {
        socks: Box::leak(socks.into_boxed_slice()),
        lo: leak(net::tcp::LO_STORAGE),
    }
}

pub fn storage(rx: usize, tx: usize) -> Storage {
    storage_of(TABLE, rx, tx)
}

pub fn new_tcp(cfg: Config, rx: usize, tx: usize, sd: u8) -> Tcp {
    Tcp::new(cfg, storage(rx, tx), seed(sd)).unwrap()
}

#[derive(Clone)]
pub struct Pkt {
    pub at: u64,
    pub src: Ipv4,
    pub dst: Ipv4,
    pub bytes: Vec<u8>,
}

pub struct Seen {
    pub at: u64,
    pub h: Header,
    pub len: usize,
}

pub type DropFn = Box<dyn FnMut(&Seen) -> bool>;

pub struct Pipe {
    q: Vec<Pkt>,
    rng: Rng,
    /// Per mille.
    pub loss: u64,
    pub dup: u64,
    /// Per mille of segments that get an extra delay of up to `reorder_ms`.
    pub reorder: u64,
    pub reorder_ms: u64,
    pub delay: u64,
    pub drop_if: Option<DropFn>,
    pub sent: usize,
    pub dropped: usize,
    pub trace: Vec<Seen>,
    /// Every segment pushed, as bytes (for the fuzz tests).
    pub raw: Vec<(Ipv4, Ipv4, Vec<u8>)>,
    /// Hold back every segment (a cut cable) while true.
    pub cut: bool,
}

impl Pipe {
    pub fn new(seed: u64, delay: u64) -> Pipe {
        Pipe {
            q: Vec::new(),
            rng: Rng(seed | 1),
            loss: 0,
            dup: 0,
            reorder: 0,
            reorder_ms: 0,
            delay,
            drop_if: None,
            sent: 0,
            dropped: 0,
            trace: Vec::new(),
            raw: Vec::new(),
            cut: false,
        }
    }

    pub fn push(&mut self, now: u64, src: Ipv4, dst: Ipv4, seg: &[u8]) {
        self.sent += 1;
        let (h, data) = tcp_wire::parse(seg, src, dst).expect("engine emitted an invalid segment");
        let seen = Seen {
            at: now,
            h,
            len: data.len(),
        };
        let mut drop = self.cut || (self.loss > 0 && self.rng.below(1000) < self.loss);
        if let Some(f) = self.drop_if.as_mut() {
            drop |= f(&seen);
        }
        self.trace.push(seen);
        if self.raw.len() < 4000 {
            self.raw.push((src, dst, seg.to_vec()));
        }
        if drop {
            self.dropped += 1;
            return;
        }
        let mut at = now + self.delay;
        if self.reorder > 0 && self.rng.below(1000) < self.reorder {
            at += 1 + self.rng.below(self.reorder_ms.max(1));
        }
        self.q.push(Pkt {
            at,
            src,
            dst,
            bytes: seg.to_vec(),
        });
        if self.dup > 0 && self.rng.below(1000) < self.dup {
            self.q.push(Pkt {
                at: at + 1 + self.rng.below(5),
                src,
                dst,
                bytes: seg.to_vec(),
            });
        }
    }

    fn take_due(&mut self, now: u64) -> Vec<Pkt> {
        let mut due: Vec<Pkt> = Vec::new();
        let mut keep = Vec::new();
        for p in self.q.drain(..) {
            if p.at <= now {
                due.push(p);
            } else {
                keep.push(p);
            }
        }
        self.q = keep;
        due.sort_by_key(|p| p.at);
        due
    }

    pub fn in_flight(&self) -> usize {
        self.q.len()
    }

    pub fn data_segments(&self) -> usize {
        self.trace.iter().filter(|s| s.len > 0).count()
    }
}

pub struct Duo {
    pub now: u64,
    pub a: Tcp,
    pub b: Tcp,
    pub ab: Pipe,
    pub ba: Pipe,
    pub pair: Option<(SockId, SockId)>,
}

impl Duo {
    pub fn new(cfg: Config, rx: usize, tx: usize) -> Duo {
        Duo::with_buffers(cfg, (rx, tx), (rx, tx))
    }

    pub fn with_buffers(cfg: Config, a: (usize, usize), b: (usize, usize)) -> Duo {
        Duo::of(new_tcp(cfg, a.0, a.1, 1), new_tcp(cfg, b.0, b.1, 2))
    }

    pub fn of(mut ta: Tcp, mut tb: Tcp) -> Duo {
        ta.set_local_ip(A_IP);
        tb.set_local_ip(B_IP);
        Duo {
            now: 1000,
            a: ta,
            b: tb,
            ab: Pipe::new(11, 5),
            ba: Pipe::new(22, 5),
            pair: None,
        }
    }

    pub fn step(&mut self) {
        self.now += 1;
        let now = self.now;
        for p in self.ab.take_due(now) {
            let ba = &mut self.ba;
            let _ = self
                .b
                .rx_segment(now, p.src, p.dst, &p.bytes, &mut |s, d, seg| {
                    ba.push(now, s, d, seg);
                    Ok(())
                });
        }
        for p in self.ba.take_due(now) {
            let ab = &mut self.ab;
            let _ = self
                .a
                .rx_segment(now, p.src, p.dst, &p.bytes, &mut |s, d, seg| {
                    ab.push(now, s, d, seg);
                    Ok(())
                });
        }
        let ab = &mut self.ab;
        self.a.poll(now, &mut |s, d, seg| {
            ab.push(now, s, d, seg);
            Ok(())
        });
        let ba = &mut self.ba;
        self.b.poll(now, &mut |s, d, seg| {
            ba.push(now, s, d, seg);
            Ok(())
        });
    }

    pub fn run(&mut self, ms: u64) {
        for _ in 0..ms {
            self.step();
        }
    }

    pub fn run_until(&mut self, max_ms: u64, mut f: impl FnMut(&mut Duo) -> bool) -> bool {
        for _ in 0..max_ms {
            if f(self) {
                return true;
            }
            self.step();
        }
        f(self)
    }

    /// B listens on `port`, A connects; returns (A's socket, B's accepted socket, listener).
    pub fn connect(&mut self, port: u16) -> (SockId, SockId, SockId) {
        let l = self.b.open().unwrap();
        self.b.bind(l, [0; 4], port).unwrap();
        self.b.listen(l, 4).unwrap();
        let c = self.a.open().unwrap();
        self.a.connect(c, self.now, A_IP, (B_IP, port)).unwrap();
        let ok = self.run_until(20_000, |d| d.b.status(l).unwrap().acceptable);
        assert!(ok, "handshake did not finish");
        let (s, remote) = self.b.accept(l).unwrap();
        assert_eq!(remote.0, A_IP);
        self.run(50);
        assert_eq!(
            self.a.status(c).unwrap().state,
            net::tcp::State::Established
        );
        self.pair = Some((c, s));
        (c, s, l)
    }

    /// Moves `data` from one side to the other, reading eagerly; returns what arrived.
    pub fn transfer(&mut self, a_to_b: bool, data: &[u8], max_ms: u64) -> Vec<u8> {
        let (c, s) = self.pair.expect("call connect_pair first");
        let (tx_id, rx_id) = if a_to_b { (c, s) } else { (s, c) };
        let mut sent = 0;
        let mut got = Vec::new();
        let mut buf = vec![0u8; 4096];
        for _ in 0..max_ms {
            if sent < data.len() {
                let r = if a_to_b {
                    self.a.send(tx_id, &data[sent..])
                } else {
                    self.b.send(tx_id, &data[sent..])
                };
                match r {
                    Ok(n) => sent += n,
                    Err(Error::WouldBlock) => {}
                    Err(e) => panic!("send failed: {e:?}"),
                }
            }
            let r = if a_to_b {
                self.b.recv(rx_id, &mut buf)
            } else {
                self.a.recv(rx_id, &mut buf)
            };
            match r {
                Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                _ => {}
            }
            if got.len() >= data.len() {
                break;
            }
            self.step();
        }
        got
    }
}

/// A deterministic byte pattern that detects loss, duplication and reordering.
pub fn pattern(n: usize, salt: u8) -> Vec<u8> {
    (0..n)
        .map(|i| {
            (i as u8)
                .wrapping_mul(7)
                .wrapping_add((i >> 8) as u8)
                .wrapping_add(salt)
        })
        .collect()
}

pub fn count_flag(p: &Pipe, f: u8) -> usize {
    p.trace.iter().filter(|s| s.h.flags & f != 0).count()
}
