//! Argon2id v1.3 (RFC 9106), written against the RFC and checked against its test vector and
//! the reference crate's output. No allocation: the caller provides the block memory, so a
//! service with a small stack decides where the 1 KiB blocks live.
//!
//! Lanes are computed one after the other (no threads); the result is identical to a parallel run.

use crate::blake2b::Blake2b;

/// One 1 KiB Argon2 block.
pub type Block = [u64; 128];
pub const ZERO_BLOCK: Block = [0; 128];

pub const MAX_LANES: u32 = 8;
/// Upper bound on memory (KiB) accepted from a stored hash string: a corrupt or hostile database
/// entry must not make the service try to allocate gigabytes.
pub const MAX_MEMORY_KIB: u32 = 256 * 1024;
pub const MAX_PASSES: u32 = 16;
pub const MIN_SALT_LEN: usize = 8;
pub const MIN_OUT_LEN: usize = 4;
pub const MAX_OUT_LEN: usize = 1024;

const VERSION: u32 = 0x13;
const TYPE_ID: u64 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Params {
    /// Memory in KiB (rounded down to a multiple of 4 * lanes when used).
    pub m_kib: u32,
    /// Passes over the memory.
    pub t: u32,
    /// Lanes (degree of parallelism).
    pub p: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// lanes, passes or memory outside the supported range (memory must be at least 8 KiB per lane)
    BadParams,
    /// the scratch slice has fewer blocks than Params::blocks()
    ScratchTooSmall,
    SaltTooShort,
    /// longer than a stored hash can carry (only checked by PasswordHash::create)
    BadSaltLength,
    /// output length outside 4..=1024
    BadOutputLength,
    /// an input longer than 2^32-1 bytes
    InputTooLong,
}

impl Params {
    /// The production parameters: OWASP's minimum for Argon2id (19 MiB, 2 passes, 1 lane), the most
    /// a QEMU guest with a single-threaded service can reasonably afford per login, and still
    /// memory-hard.
    pub const DEFAULT: Params = Params {
        m_kib: 19 * 1024,
        t: 2,
        p: 1,
    };

    pub fn validate(&self) -> Result<(), Error> {
        if self.p == 0
            || self.p > MAX_LANES
            || self.t == 0
            || self.t > MAX_PASSES
            || self.m_kib > MAX_MEMORY_KIB
            || self.m_kib < 8 * self.p
        {
            return Err(Error::BadParams);
        }
        Ok(())
    }

    /// Number of 1 KiB blocks actually used (m' in the RFC). Only meaningful after validate().
    pub const fn blocks(&self) -> usize {
        (4 * self.p * (self.m_kib / (4 * self.p))) as usize
    }

    /// The work of one hash: KiB filled, all passes together. The time it takes is proportional to
    /// this (the lanes are computed one after the other).
    pub fn work(&self) -> u64 {
        u64::from(self.m_kib) * u64::from(self.t)
    }

    /// True if a hash with these parameters costs a guesser less than one with `wanted`: it needs
    /// less memory, or less work.
    pub fn weaker_than(&self, wanted: &Params) -> bool {
        self.m_kib < wanted.m_kib || self.work() < wanted.work()
    }
}

/// As in a stored hash: `m=<KiB>,t=<passes>,p=<lanes>`.
impl core::fmt::Display for Params {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "m={},t={},p={}", self.m_kib, self.t, self.p)
    }
}

fn blake2b_long(out: &mut [u8], parts: &[&[u8]]) {
    let t = (out.len() as u32).to_le_bytes();
    let feed = |b: &mut Blake2b| {
        b.update(&t);
        for p in parts {
            b.update(p);
        }
    };
    if out.len() <= 64 {
        let mut b = Blake2b::new(out.len());
        feed(&mut b);
        b.finalize(out);
        return;
    }
    let mut v = [0u8; 64];
    let mut b = Blake2b::new(64);
    feed(&mut b);
    b.finalize(&mut v);
    out[..32].copy_from_slice(&v[..32]);
    let mut pos = 32;
    while out.len() - pos > 64 {
        let mut nv = [0u8; 64];
        let mut b = Blake2b::new(64);
        b.update(&v);
        b.finalize(&mut nv);
        v = nv;
        out[pos..pos + 32].copy_from_slice(&v[..32]);
        pos += 32;
    }
    let rem = out.len() - pos;
    let mut b = Blake2b::new(rem);
    b.update(&v);
    b.finalize(&mut out[pos..]);
}

/// The BlaMka mixing step of the Argon2 permutation.
fn gb(v: &mut [u64; 128], a: usize, b: usize, c: usize, d: usize) {
    fn f(x: u64, y: u64) -> u64 {
        x.wrapping_add(y).wrapping_add(
            2u64.wrapping_mul(x & 0xffff_ffff)
                .wrapping_mul(y & 0xffff_ffff),
        )
    }
    v[a] = f(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = f(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = f(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = f(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

fn round(v: &mut [u64; 128], i: [usize; 16]) {
    gb(v, i[0], i[4], i[8], i[12]);
    gb(v, i[1], i[5], i[9], i[13]);
    gb(v, i[2], i[6], i[10], i[14]);
    gb(v, i[3], i[7], i[11], i[15]);
    gb(v, i[0], i[5], i[10], i[15]);
    gb(v, i[1], i[6], i[11], i[12]);
    gb(v, i[2], i[7], i[8], i[13]);
    gb(v, i[3], i[4], i[9], i[14]);
}

/// The compression function G applied to r (already x ^ y): returns r ^ P(r).
fn compress(r: &Block) -> Block {
    let mut z = *r;
    for i in 0..8 {
        let b = 16 * i;
        round(&mut z, core::array::from_fn(|k| b + k));
    }
    for i in 0..8 {
        round(
            &mut z,
            core::array::from_fn(|k| 2 * i + 16 * (k / 2) + (k % 2)),
        );
    }
    for (zi, ri) in z.iter_mut().zip(r.iter()) {
        *zi ^= ri;
    }
    z
}

#[cfg(test)]
std::thread_local! {
    /// KiB filled by the hashes this thread computed: the work a test sees being done.
    pub static FILLED: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

fn fill_block(mem: &mut [Block], prev: usize, refb: usize, cur: usize, xor: bool) {
    #[cfg(test)]
    FILLED.set(FILLED.get() + 1);
    let mut r = ZERO_BLOCK;
    for (i, w) in r.iter_mut().enumerate() {
        *w = mem[prev][i] ^ mem[refb][i];
    }
    let mut out = compress(&r);
    if xor {
        for (o, c) in out.iter_mut().zip(mem[cur].iter()) {
            *o ^= c;
        }
    }
    mem[cur] = out;
}

struct Pos {
    pass: u32,
    lane: u32,
    slice: u32,
}

fn next_addresses(input: &mut Block, addr: &mut Block) {
    input[6] += 1;
    *addr = compress(input);
    *addr = compress(addr);
}

/// RFC 9106 section 3.4.1.1: maps J1 to an index inside the reference area.
fn index_alpha(pos: &Pos, idx: usize, j1: u64, same_lane: bool, q: usize, seg: usize) -> usize {
    let slice = pos.slice as usize;
    let area = if pos.pass == 0 {
        if slice == 0 {
            idx - 1
        } else if same_lane {
            slice * seg + idx - 1
        } else {
            slice * seg - usize::from(idx == 0)
        }
    } else if same_lane {
        q - seg + idx - 1
    } else {
        q - seg - usize::from(idx == 0)
    } as u64;
    let x = (j1 * j1) >> 32;
    let rel = area - 1 - ((area * x) >> 32);
    let start = if pos.pass == 0 || slice == 3 {
        0
    } else {
        (slice + 1) * seg
    };
    (start + rel as usize) % q
}

fn fill_segment(mem: &mut [Block], pr: &Params, mprime: usize, pos: Pos) {
    let q = mprime / pr.p as usize;
    let seg = q / 4;
    let indep = pos.pass == 0 && pos.slice < 2;
    let mut input = ZERO_BLOCK;
    let mut addr = ZERO_BLOCK;
    if indep {
        input[0] = pos.pass as u64;
        input[1] = pos.lane as u64;
        input[2] = pos.slice as u64;
        input[3] = mprime as u64;
        input[4] = pr.t as u64;
        input[5] = TYPE_ID;
    }
    let mut start = 0;
    if pos.pass == 0 && pos.slice == 0 {
        start = 2;
        if indep {
            next_addresses(&mut input, &mut addr);
        }
    }
    let lane_base = pos.lane as usize * q;
    for i in start..seg {
        let cur = lane_base + pos.slice as usize * seg + i;
        let prev = if i == 0 && pos.slice == 0 {
            lane_base + q - 1
        } else {
            cur - 1
        };
        let rnd = if indep {
            if i % 128 == 0 {
                next_addresses(&mut input, &mut addr);
            }
            addr[i % 128]
        } else {
            mem[prev][0]
        };
        let (j1, j2) = (rnd & 0xffff_ffff, rnd >> 32);
        let ref_lane = if pos.pass == 0 && pos.slice == 0 {
            pos.lane as usize
        } else {
            (j2 % pr.p as u64) as usize
        };
        let ref_idx = index_alpha(&pos, i, j1, ref_lane == pos.lane as usize, q, seg);
        fill_block(mem, prev, ref_lane * q + ref_idx, cur, pos.pass != 0);
    }
}

fn len32(x: &[u8]) -> Result<[u8; 4], Error> {
    u32::try_from(x.len())
        .map(u32::to_le_bytes)
        .map_err(|_| Error::InputTooLong)
}

/// Argon2id: fills out with the tag. mem must have at least params.blocks() blocks; its previous
/// contents are irrelevant and are overwritten, then cleared before returning.
pub fn argon2id(
    params: &Params,
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    mem: &mut [Block],
    out: &mut [u8],
) -> Result<(), Error> {
    params.validate()?;
    if salt.len() < MIN_SALT_LEN {
        return Err(Error::SaltTooShort);
    }
    if !(MIN_OUT_LEN..=MAX_OUT_LEN).contains(&out.len()) {
        return Err(Error::BadOutputLength);
    }
    let mprime = params.blocks();
    if mem.len() < mprime {
        return Err(Error::ScratchTooSmall);
    }
    let mem = &mut mem[..mprime];

    let mut h0 = [0u8; 64];
    let mut b = Blake2b::new(64);
    for w in [
        params.p,
        out.len() as u32,
        params.m_kib,
        params.t,
        VERSION,
        2,
    ] {
        b.update(&w.to_le_bytes());
    }
    for part in [password, salt, secret, ad] {
        b.update(&len32(part)?);
        b.update(part);
    }
    b.finalize(&mut h0);

    let q = mprime / params.p as usize;
    let mut bytes = [0u8; 1024];
    for lane in 0..params.p {
        for j in 0..2u32 {
            blake2b_long(&mut bytes, &[&h0, &j.to_le_bytes(), &lane.to_le_bytes()]);
            #[cfg(test)]
            FILLED.set(FILLED.get() + 1);
            let blk = &mut mem[lane as usize * q + j as usize];
            for (w, c) in blk.iter_mut().zip(bytes.chunks_exact(8)) {
                let mut x = [0u8; 8];
                x.copy_from_slice(c);
                *w = u64::from_le_bytes(x);
            }
        }
    }
    bytes.fill(0);

    for pass in 0..params.t {
        for slice in 0..4 {
            for lane in 0..params.p {
                fill_segment(mem, params, mprime, Pos { pass, lane, slice });
            }
        }
    }

    let mut fin = ZERO_BLOCK;
    for lane in 0..params.p as usize {
        for (f, w) in fin.iter_mut().zip(mem[lane * q + q - 1].iter()) {
            *f ^= w;
        }
    }
    let mut fb = [0u8; 1024];
    for (c, w) in fb.chunks_exact_mut(8).zip(fin.iter()) {
        c.copy_from_slice(&w.to_le_bytes());
    }
    blake2b_long(out, &[&fb]);
    fb.fill(0);
    fin.fill(0);
    h0.fill(0);
    for blk in mem.iter_mut() {
        blk.fill(0);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (parameters, password, salt, tag length, expected tag hex)
    type RefVector = (Params, &'static [u8], &'static [u8], usize, &'static str);

    fn run(p: Params, pw: &[u8], salt: &[u8], secret: &[u8], ad: &[u8], n: usize) -> Vec<u8> {
        let mut mem = vec![ZERO_BLOCK; p.blocks()];
        let mut out = vec![0u8; n];
        argon2id(&p, pw, salt, secret, ad, &mut mem, &mut out).unwrap();
        out
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn rfc9106_argon2id_test_vector() {
        let tag = run(
            Params {
                m_kib: 32,
                t: 3,
                p: 4,
            },
            &[1; 32],
            &[2; 16],
            &[3; 8],
            &[4; 12],
            32,
        );
        assert_eq!(
            hex(&tag),
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
        );
    }

    #[test]
    fn reference_crate_vectors() {
        for (p, pw, salt, n, want) in REF_VECTORS {
            assert_eq!(&hex(&run(*p, pw, salt, &[], &[], *n)), want, "{p:?} {n}");
        }
    }

    #[test]
    fn deterministic_and_sensitive_to_every_input() {
        let p = Params {
            m_kib: 64,
            t: 2,
            p: 2,
        };
        let base = run(p, b"pw", b"saltsalt", b"", b"", 32);
        assert_eq!(base, run(p, b"pw", b"saltsalt", b"", b"", 32));
        assert_ne!(base, run(p, b"pX", b"saltsalt", b"", b"", 32));
        assert_ne!(base, run(p, b"pw", b"saltsal2", b"", b"", 32));
        assert_ne!(base, run(p, b"pw", b"saltsalt", b"k", b"", 32));
        assert_ne!(base, run(p, b"pw", b"saltsalt", b"", b"a", 32));
        assert_ne!(
            base,
            run(Params { t: 3, ..p }, b"pw", b"saltsalt", b"", b"", 32)
        );
        assert_ne!(
            base,
            run(Params { p: 1, ..p }, b"pw", b"saltsalt", b"", b"", 32)
        );
        assert_ne!(
            base,
            run(Params { m_kib: 72, ..p }, b"pw", b"saltsalt", b"", b"", 32)
        );
    }

    #[test]
    fn output_length_is_part_of_the_hash() {
        let p = Params {
            m_kib: 16,
            t: 1,
            p: 1,
        };
        let a = run(p, b"pw", b"saltsalt", b"", b"", 32);
        let b = run(p, b"pw", b"saltsalt", b"", b"", 33);
        assert_ne!(&b[..32], &a[..]);
        assert_eq!(run(p, b"", b"saltsalt", b"", b"", 4).len(), 4);
        assert_eq!(run(p, b"", b"saltsalt", b"", b"", 1024).len(), 1024);
    }

    #[test]
    fn memory_rounds_down_to_whole_segments() {
        // 33 KiB with p=4 uses 32 blocks, so equals m=32 except m itself is hashed into H0
        let p = Params {
            m_kib: 33,
            t: 1,
            p: 4,
        };
        assert_eq!(p.blocks(), 32);
        let p = Params {
            m_kib: 19 * 1024,
            t: 2,
            p: 1,
        };
        assert_eq!(p.blocks(), 19 * 1024);
    }

    #[test]
    fn rejects_bad_parameters() {
        let mut out = [0u8; 32];
        let mut mem = vec![ZERO_BLOCK; 64];
        let good = Params {
            m_kib: 32,
            t: 1,
            p: 1,
        };
        for bad in [
            Params { m_kib: 7, ..good },
            Params { p: 0, ..good },
            Params { t: 0, ..good },
            Params {
                p: 2,
                m_kib: 15,
                t: 1,
            },
            Params {
                p: MAX_LANES + 1,
                m_kib: 1024,
                t: 1,
            },
            Params {
                t: MAX_PASSES + 1,
                ..good
            },
            Params {
                m_kib: MAX_MEMORY_KIB + 1,
                ..good
            },
        ] {
            assert_eq!(
                argon2id(&bad, b"p", b"saltsalt", b"", b"", &mut mem, &mut out),
                Err(Error::BadParams),
                "{bad:?}"
            );
        }
        assert_eq!(
            argon2id(&good, b"p", b"short", b"", b"", &mut mem, &mut out),
            Err(Error::SaltTooShort)
        );
        assert_eq!(
            argon2id(&good, b"p", b"saltsalt", b"", b"", &mut mem, &mut out[..3]),
            Err(Error::BadOutputLength)
        );
        assert_eq!(
            argon2id(&good, b"p", b"saltsalt", b"", b"", &mut mem[..31], &mut out),
            Err(Error::ScratchTooSmall)
        );
    }

    #[test]
    fn scratch_is_cleared_afterwards() {
        let p = Params {
            m_kib: 16,
            t: 1,
            p: 1,
        };
        let mut mem = vec![[0xAAAA_AAAA_AAAA_AAAAu64; 128]; 20];
        let mut out = [0u8; 32];
        argon2id(&p, b"secret", b"saltsalt", b"", b"", &mut mem, &mut out).unwrap();
        assert!(mem[..16].iter().all(|b| b.iter().all(|w| *w == 0)));
        // blocks past the ones used are not touched
        assert!(mem[16].iter().all(|w| *w == 0xAAAA_AAAA_AAAA_AAAA));
    }

    #[test]
    fn previous_scratch_contents_do_not_matter() {
        let p = Params {
            m_kib: 24,
            t: 2,
            p: 1,
        };
        let mut a = vec![[7u64; 128]; 24];
        let mut b = vec![ZERO_BLOCK; 24];
        let (mut oa, mut ob) = ([0u8; 32], [0u8; 32]);
        argon2id(&p, b"pw", b"saltsalt", b"", b"", &mut a, &mut oa).unwrap();
        argon2id(&p, b"pw", b"saltsalt", b"", b"", &mut b, &mut ob).unwrap();
        assert_eq!(oa, ob);
    }

    const REF_VECTORS: &[RefVector] = &[
        (
            Params {
                m_kib: 8,
                t: 1,
                p: 1,
            },
            b"",
            b"saltsalt",
            32,
            "3701b5ccd9211d3d025397f7a17fc780a7a25138d0125853fafc74d4d0c6063a",
        ),
        (
            Params {
                m_kib: 16,
                t: 1,
                p: 1,
            },
            b"password",
            b"somesalt",
            32,
            "3fd1f4fd38592d783450391972abe3cc1c2f2b58f8d8cbfda86a857d81d25f8d",
        ),
        (
            Params {
                m_kib: 64,
                t: 3,
                p: 1,
            },
            b"correct horse",
            b"0123456789abcdef",
            32,
            "5de797640c71ce5e1dbe17ed17ba7d249adbc20db030460e84bd4c325101844e",
        ),
        (
            Params {
                m_kib: 64,
                t: 2,
                p: 2,
            },
            b"p",
            b"saltsalt",
            16,
            "9d2316328a6c797e481d82b95664eebc",
        ),
        (
            Params {
                m_kib: 256,
                t: 2,
                p: 4,
            },
            b"a longer password with spaces",
            b"0123456789abcdef",
            32,
            "0df86af7a73143c14133ac7f0f6055366523293ec025c1e1722d47abfa6ca6d0",
        ),
        (
            Params {
                m_kib: 1500,
                t: 2,
                p: 3,
            },
            b"x",
            b"saltsalt",
            64,
            "d494aebf9c35586341e06dc614d7edcf4b1b3e19967007351547c3f383a3ce00508cdadbb3b034529db4a1bf304c3239f8bd238cae70cf77c32b37fe1b7aa446",
        ),
        (
            Params {
                m_kib: 4096,
                t: 3,
                p: 1,
            },
            b"pw",
            b"saltsalt",
            100,
            "c8fbca9e47744868d745c2c3d1b8a69be215774b774858f0ce79fbf497dcb2200f94c9faa58446e25fd368dcf4bacc137bc1963f690d70efcdb919941e53c241ca6fc2c470876c2c443b83359519632d5f446cad042de9b2fa15242b12e66e13de14af49",
        ),
        (
            Params {
                m_kib: 19456,
                t: 2,
                p: 1,
            },
            b"hunter2",
            b"0123456789abcdef",
            32,
            "9d4c62adf54ad88fef393e9fda5cb6c12823c19d68ab04cb0a6adca43ca389c0",
        ),
    ];
}
