//! Short Weierstrass curves y^2 = x^3 - 3x + b of prime order (the NIST curves), generic over the
//! number of limbs.
//!
//! Points are projective (x = X/Z, y = Y/Z, infinity is (0 : 1 : 0)) and coordinates stay in
//! Montgomery form. Addition and doubling are the *complete* formulas of Renes, Costello and Batina
//! (EUROCRYPT 2016, algorithms 4 and 6): they are right for every pair of points, infinity and equal
//! points included, so there is no special case to branch on.

use crate::mont::{self, Modulus};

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
    pub(crate) fn point_at(&self, x: &[u8], y: &[u8]) -> Option<Point<N>> {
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

    /// k * p for a big-endian scalar, in constant time: four bits at a time, and every table entry is
    /// read for each of them.
    pub(crate) fn mul(&self, k: &[u8], p: &Point<N>) -> Point<N> {
        let mut table = [self.infinity(); 16];
        for i in 1..16 {
            table[i] = self.add(&table[i - 1], p);
        }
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
