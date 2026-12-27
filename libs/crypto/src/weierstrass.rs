//! Short Weierstrass curves y^2 = x^3 - 3x + b of prime order (the NIST curves), generic over the
//! number of limbs.
//!
//! Points are projective (x = X/Z, y = Y/Z, infinity is (0 : 1 : 0)) and coordinates stay in
//! Montgomery form. Addition and doubling are the *complete* formulas of Renes, Costello and Batina
//! (EUROCRYPT 2016, algorithms 4 and 6): they are right for every pair of points, infinity and equal
//! points included, so there is no special case to branch on.

use crate::mont::{self, Modulus};

pub(crate) static P256: Curve<4> = Curve::new(
    [
        0xffff_ffff_ffff_ffff,
        0x0000_0000_ffff_ffff,
        0x0000_0000_0000_0000,
        0xffff_ffff_0000_0001,
    ],
    [
        0xf3b9_cac2_fc63_2551,
        0xbce6_faad_a717_9e84,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_0000_0000,
    ],
    [
        0x3bce_3c3e_27d2_604b,
        0x651d_06b0_cc53_b0f6,
        0xb3eb_bd55_7698_86bc,
        0x5ac6_35d8_aa3a_93e7,
    ],
    [
        0xf4a1_3945_d898_c296,
        0x7703_7d81_2deb_33a0,
        0xf8bc_e6e5_63a4_40f2,
        0x6b17_d1f2_e12c_4247,
    ],
    [
        0xcbb6_4068_37bf_51f5,
        0x2bce_3357_6b31_5ece,
        0x8ee7_eb4a_7c0f_9e16,
        0x4fe3_42e2_fe1a_7f9b,
    ],
);

pub(crate) static P384: Curve<6> = Curve::new(
    [
        0x0000_0000_ffff_ffff,
        0xffff_ffff_0000_0000,
        0xffff_ffff_ffff_fffe,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ],
    [
        0xecec_196a_ccc5_2973,
        0x581a_0db2_48b0_a77a,
        0xc763_4d81_f437_2ddf,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ],
    [
        0x2a85_c8ed_d3ec_2aef,
        0xc656_398d_8a2e_d19d,
        0x0314_088f_5013_875a,
        0x181d_9c6e_fe81_4112,
        0x988e_056b_e3f8_2d19,
        0xb331_2fa7_e23e_e7e4,
    ],
    [
        0x3a54_5e38_7276_0ab7,
        0x5502_f25d_bf55_296c,
        0x59f7_41e0_8254_2a38,
        0x6e1d_3b62_8ba7_9b98,
        0x8eb1_c71e_f320_ad74,
        0xaa87_ca22_be8b_0537,
    ],
    [
        0x7a43_1d7c_90ea_0e5f,
        0x0a60_b1ce_1d7e_819d,
        0xe9da_3113_b5f0_b8c0,
        0xf8f4_1dbd_289a_147c,
        0x5d9e_98bf_9292_dc29,
        0x3617_de4a_9626_2c6f,
    ],
);

pub(crate) struct Curve<const N: usize> {
    /// The field.
    pub(crate) p: Modulus<N>,
    /// The group order.
    pub(crate) n: Modulus<N>,
    /// b and the base point, in Montgomery form.
    b: [u64; N],
    g: Point<N>,
}

#[derive(Clone, Copy)]
pub(crate) struct Point<const N: usize> {
    x: [u64; N],
    y: [u64; N],
    z: [u64; N],
}

impl<const N: usize> Curve<N> {
    pub(crate) const fn new(
        p: [u64; N],
        n: [u64; N],
        b: [u64; N],
        gx: [u64; N],
        gy: [u64; N],
    ) -> Self {
        let p = Modulus::new(p);
        let g = Point {
            x: p.enter(&gx),
            y: p.enter(&gy),
            z: p.one,
        };
        Curve {
            b: p.enter(&b),
            g,
            n: Modulus::new(n),
            p,
        }
    }

    pub(crate) const fn generator(&self) -> &Point<N> {
        &self.g
    }

    const fn infinity(&self) -> Point<N> {
        Point {
            x: [0; N],
            y: self.p.one,
            z: [0; N],
        }
    }

    /// The point with these affine coordinates (big-endian, 8 N bytes each), or `None` when one is
    /// not below p or the point is not on the curve.
    fn point_at(&self, x: &[u8], y: &[u8]) -> Option<Point<N>> {
        let (x, y) = (mont::from_be_bytes(x)?, mont::from_be_bytes(y)?);
        if self.p.is_reduced(&x) & self.p.is_reduced(&y) == 0 {
            return None;
        }
        let f = &self.p;
        let (x, y) = (f.enter(&x), f.enter(&y));
        // x^3 - 3x + b = (x^2 - 3) x + b
        let three = f.add(&f.add(&f.one, &f.one), &f.one);
        let rhs = f.add(&f.mul(&f.sub(&f.mul(&x, &x), &three), &x), &self.b);
        (f.mul(&y, &y) == rhs).then_some(Point { x, y, z: f.one })
    }

    /// The point encoded as 04, x, y; `None` for anything else.
    pub(crate) fn decode(&self, b: &[u8]) -> Option<Point<N>> {
        if b.len() != 1 + 16 * N || b[0] != 4 {
            return None;
        }
        let (x, y) = b[1..].split_at(8 * N);
        self.point_at(x, y)
    }

    /// Writes the affine coordinates (big-endian, 8 N bytes each); false for infinity, which has none.
    pub(crate) fn to_affine(&self, a: &Point<N>, x: &mut [u8], y: &mut [u8]) -> bool {
        let f = &self.p;
        let zi = f.invert(&a.z);
        mont::to_be_bytes(&f.leave(&f.mul(&a.x, &zi)), x);
        mont::to_be_bytes(&f.leave(&f.mul(&a.y, &zi)), y);
        mont::is_zero(&a.z) == 0
    }

    pub(crate) fn add(&self, p: &Point<N>, q: &Point<N>) -> Point<N> {
        let f = &self.p;
        let t0 = f.mul(&p.x, &q.x);
        let t1 = f.mul(&p.y, &q.y);
        let t2 = f.mul(&p.z, &q.z);
        // The three cross terms: x1 y2 + x2 y1, y1 z2 + y2 z1, x1 z2 + x2 z1.
        let cross =
            |a1, b1, a2, b2, aa, bb| f.sub(&f.mul(&f.add(a1, b1), &f.add(a2, b2)), &f.add(aa, bb));
        let xy = cross(&p.x, &p.y, &q.x, &q.y, &t0, &t1);
        let yz = cross(&p.y, &p.z, &q.y, &q.z, &t1, &t2);
        let xz = cross(&p.x, &p.z, &q.x, &q.z, &t0, &t2);
        let u = self.triple(&f.sub(&xz, &f.mul(&self.b, &t2)));
        let z3 = f.sub(&t1, &u);
        let x3 = f.add(&t1, &u);
        let t2 = self.triple(&t2);
        let y3 = self.triple(&f.sub(&f.sub(&f.mul(&self.b, &xz), &t2), &t0));
        let t0 = f.sub(&self.triple(&t0), &t2);
        Point {
            x: f.sub(&f.mul(&xy, &x3), &f.mul(&yz, &y3)),
            y: f.add(&f.mul(&x3, &z3), &f.mul(&t0, &y3)),
            z: f.add(&f.mul(&yz, &z3), &f.mul(&xy, &t0)),
        }
    }

    pub(crate) fn double(&self, p: &Point<N>) -> Point<N> {
        let f = &self.p;
        let twice = |a: &[u64; N]| f.add(a, a);
        let t0 = f.mul(&p.x, &p.x);
        let t1 = f.mul(&p.y, &p.y);
        let t2 = f.mul(&p.z, &p.z);
        let xy = twice(&f.mul(&p.x, &p.y));
        let xz = twice(&f.mul(&p.x, &p.z));
        let yz = twice(&f.mul(&p.y, &p.z));
        let u = self.triple(&f.sub(&f.mul(&self.b, &t2), &xz));
        let x3 = f.sub(&t1, &u);
        let y3 = f.add(&t1, &u);
        let t2 = self.triple(&t2);
        let z3 = self.triple(&f.sub(&f.sub(&f.mul(&self.b, &xz), &t2), &t0));
        let t0 = f.sub(&self.triple(&t0), &t2);
        Point {
            x: f.sub(&f.mul(&x3, &xy), &f.mul(&yz, &z3)),
            y: f.add(&f.mul(&x3, &y3), &f.mul(&t0, &z3)),
            z: twice(&twice(&f.mul(&yz, &t1))),
        }
    }

    fn triple(&self, a: &[u64; N]) -> [u64; N] {
        self.p.add(&self.p.add(a, a), a)
    }

    /// 0 p, 1 p, ... 15 p.
    fn multiples(&self, p: &Point<N>) -> [Point<N>; 16] {
        let mut table = [self.infinity(); 16];
        for i in 1..16 {
            table[i] = self.add(&table[i - 1], p);
        }
        table
    }

    /// j * p + k * q for big-endian scalars of the same length. **Not** constant time: for signature
    /// verification, where everything is public.
    pub(crate) fn mul_two_public(
        &self,
        j: &[u8],
        p: &Point<N>,
        k: &[u8],
        q: &Point<N>,
    ) -> Point<N> {
        let (p, q) = (self.multiples(p), self.multiples(q));
        let mut r = self.infinity();
        for (&j, &k) in j.iter().zip(k) {
            for shift in [4, 0] {
                for _ in 0..4 {
                    r = self.double(&r);
                }
                r = self.add(&r, &p[usize::from(j >> shift & 15)]);
                r = self.add(&r, &q[usize::from(k >> shift & 15)]);
            }
        }
        r
    }

    /// k * p for a big-endian scalar, in constant time: four bits at a time, and every table entry is
    /// read for each of them.
    pub(crate) fn mul(&self, k: &[u8], p: &Point<N>) -> Point<N> {
        let table = self.multiples(p);
        let mut r = self.infinity();
        for &byte in k {
            for digit in [byte >> 4, byte & 15] {
                for _ in 0..4 {
                    r = self.double(&r);
                }
                r = self.add(&r, &lookup(&table, digit));
            }
        }
        r
    }
}

/// table[digit], reading the whole table.
fn lookup<const N: usize>(table: &[Point<N>; 16], digit: u8) -> Point<N> {
    let mut r = table[0];
    for (i, t) in table.iter().enumerate() {
        let mask = crate::ct::mask64(mont::is_zero(&[i as u64 ^ u64::from(digit)]));
        r.x = mont::select(&r.x, &t.x, mask);
        r.y = mont::select(&r.y, &t.y, mask);
        r.z = mont::select(&r.z, &t.z, mask);
    }
    r
}
