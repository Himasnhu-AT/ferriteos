//! Montgomery arithmetic modulo a fixed odd number of N 64-bit limbs (little-endian).
//!
//! Straight-line code: no branch and no index depends on a value, so it is safe for secrets, with
//! one exception that says so ([`Modulus::pow`] and its public exponent). Every value handed in and
//! every result is fully reduced (below the modulus).

/// (sum, carry) of a + b + carry.
#[inline(always)]
const fn adc(a: u64, b: u64, c: u64) -> (u64, u64) {
    let t = a as u128 + b as u128 + c as u128;
    (t as u64, (t >> 64) as u64)
}

/// (difference, borrow) of a - b - borrow.
#[inline(always)]
const fn sbb(a: u64, b: u64, c: u64) -> (u64, u64) {
    let t = (a as u128).wrapping_sub(b as u128 + c as u128);
    (t as u64, (t >> 64) as u64 & 1)
}

/// (low, high) of a + b * c + carry, which always fits 128 bits.
#[inline(always)]
const fn mac(a: u64, b: u64, c: u64, carry: u64) -> (u64, u64) {
    let t = a as u128 + b as u128 * c as u128 + carry as u128;
    (t as u64, (t >> 64) as u64)
}

/// a - b and the final borrow (1 when a < b).
pub(crate) const fn sub_limbs<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], u64) {
    let mut r = [0; N];
    let mut c = 0;
    let mut i = 0;
    while i < N {
        (r[i], c) = sbb(a[i], b[i], c);
        i += 1;
    }
    (r, c)
}

/// `b` where `mask` is all ones, `a` where it is zero.
#[inline(always)]
pub(crate) const fn select<const N: usize>(a: &[u64; N], b: &[u64; N], mask: u64) -> [u64; N] {
    let mut r = [0; N];
    let mut i = 0;
    while i < N {
        r[i] = a[i] ^ (mask & (a[i] ^ b[i]));
        i += 1;
    }
    r
}

/// (hi * 2^(64 N) + a) mod m, for a value below 2 m.
#[inline(always)]
const fn reduce_once<const N: usize>(hi: u64, a: &[u64; N], m: &[u64; N]) -> [u64; N] {
    let (d, borrow) = sub_limbs(a, m);
    // The value is below m only when the subtraction borrows and there is no high bit to pay for it.
    let below = hi.wrapping_sub(borrow);
    select(&d, a, below)
}

/// Doubles modulo m and adds `bit` (0 or 1).
const fn double_plus<const N: usize>(a: &[u64; N], bit: u64, m: &[u64; N]) -> [u64; N] {
    let mut r = [0; N];
    let mut c = bit;
    let mut i = 0;
    while i < N {
        r[i] = (a[i] << 1) | c;
        c = a[i] >> 63;
        i += 1;
    }
    reduce_once(c, &r, m)
}

/// The big-endian number in `bytes` (any length) modulo m, bit by bit. Constant time.
pub(crate) fn reduce_be_bytes<const N: usize>(bytes: &[u8], m: &[u64; N]) -> [u64; N] {
    let mut r = [0; N];
    for &b in bytes {
        for i in (0..8).rev() {
            r = double_plus(&r, u64::from(b >> i) & 1, m);
        }
    }
    r
}

/// Loads exactly 8 N big-endian bytes; `None` for any other length.
pub(crate) fn from_be_bytes<const N: usize>(b: &[u8]) -> Option<[u64; N]> {
    if b.len() != 8 * N {
        return None;
    }
    let mut r = [0; N];
    for (limb, chunk) in r.iter_mut().rev().zip(b.chunks_exact(8)) {
        *limb = u64::from_be_bytes(chunk.try_into().ok()?);
    }
    Some(r)
}

/// Writes 8 N big-endian bytes; `out` must be exactly that long.
pub(crate) fn to_be_bytes<const N: usize>(a: &[u64; N], out: &mut [u8]) {
    debug_assert_eq!(out.len(), 8 * N);
    for (limb, chunk) in a.iter().rev().zip(out.chunks_exact_mut(8)) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
}

/// 1 when every limb is zero, else 0.
pub(crate) fn is_zero<const N: usize>(a: &[u64; N]) -> u64 {
    let acc = a.iter().fold(0, |acc, x| acc | x);
    // The top bit of x | -x is set exactly when x is not zero.
    ((acc | acc.wrapping_neg()) >> 63) ^ 1
}

/// An odd modulus above 2^(64 N - 1) and what Montgomery multiplication needs of it (R = 2^(64 N)).
pub(crate) struct Modulus<const N: usize> {
    pub(crate) m: [u64; N],
    /// -1/m mod 2^64.
    n0: u64,
    /// R mod m: the number one in Montgomery form.
    pub(crate) one: [u64; N],
    /// R^2 mod m.
    r2: [u64; N],
}

impl<const N: usize> Modulus<N> {
    pub(crate) const fn new(m: [u64; N]) -> Self {
        assert!(m[0] & 1 == 1 && m[N - 1] >> 63 == 1);
        // Newton's iteration for 1/m mod 2^64: every step doubles the number of correct bits.
        let mut inv = 1u64;
        let mut i = 0;
        while i < 6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(m[0].wrapping_mul(inv)));
            i += 1;
        }
        // m is above R/2, so R - m = R mod m.
        let (one, _) = sub_limbs(&[0; N], &m);
        let mut r2 = one;
        let mut i = 0;
        while i < 64 * N {
            r2 = double_plus(&r2, 0, &m);
            i += 1;
        }
        Modulus {
            m,
            n0: inv.wrapping_neg(),
            one,
            r2,
        }
    }

    pub(crate) const fn add(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut r = [0; N];
        let mut c = 0;
        let mut i = 0;
        while i < N {
            (r[i], c) = adc(a[i], b[i], c);
            i += 1;
        }
        reduce_once(c, &r, &self.m)
    }

    pub(crate) const fn sub(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let (d, borrow) = sub_limbs(a, b);
        let mask = 0u64.wrapping_sub(borrow);
        let mut r = [0; N];
        let mut c = 0;
        let mut i = 0;
        while i < N {
            (r[i], c) = adc(d[i], self.m[i] & mask, c);
            i += 1;
        }
        r
    }

    /// a * b / R mod m.
    pub(crate) const fn mul(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut t = [0u64; N];
        let mut hi = 0u64;
        let mut i = 0;
        while i < N {
            let mut c = 0;
            let mut j = 0;
            while j < N {
                (t[j], c) = mac(t[j], a[j], b[i], c);
                j += 1;
            }
            let (t_n, t_n1) = adc(hi, c, 0);
            // Add the multiple of m that clears the lowest limb, then shift down by one limb.
            let q = t[0].wrapping_mul(self.n0);
            (_, c) = mac(t[0], q, self.m[0], 0);
            let mut j = 1;
            while j < N {
                (t[j - 1], c) = mac(t[j], q, self.m[j], c);
                j += 1;
            }
            (t[N - 1], c) = adc(t_n, c, 0);
            hi = t_n1 + c;
            i += 1;
        }
        reduce_once(hi, &t, &self.m)
    }

    /// Into Montgomery form.
    pub(crate) const fn enter(&self, a: &[u64; N]) -> [u64; N] {
        self.mul(a, &self.r2)
    }

    /// Out of Montgomery form.
    pub(crate) const fn leave(&self, a: &[u64; N]) -> [u64; N] {
        let mut one = [0; N];
        one[0] = 1;
        self.mul(a, &one)
    }

    /// a^e in Montgomery form. The time depends on the exponent, which must be public.
    pub(crate) fn pow(&self, a: &[u64; N], e: &[u64; N]) -> [u64; N] {
        let mut r = self.one;
        for limb in e.iter().rev() {
            for i in (0..64).rev() {
                r = self.mul(&r, &r);
                if (limb >> i) & 1 == 1 {
                    r = self.mul(&r, a);
                }
            }
        }
        r
    }

    /// 1/a for a prime modulus (Fermat), and 0 for 0.
    pub(crate) fn invert(&self, a: &[u64; N]) -> [u64; N] {
        let mut two = [0; N];
        two[0] = 2;
        self.pow(a, &sub_limbs(&self.m, &two).0)
    }

    /// 1 when a is below the modulus, else 0.
    pub(crate) fn is_reduced(&self, a: &[u64; N]) -> u64 {
        sub_limbs(a, &self.m).1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2^64 - 59, the largest 64-bit prime: small enough to check against u128 arithmetic.
    const P: u64 = 0xffff_ffff_ffff_ffc5;
    const M: Modulus<1> = Modulus::new([P]);

    #[test]
    fn one_limb_against_u128() {
        let edge = [0, 1, 2, 58, 59, 60, P / 2, P / 2 + 1, P - 2, P - 1];
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut values = edge.to_vec();
        for _ in 0..200 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            values.push(x % P);
        }
        let big = |v: u128| [(v % u128::from(P)) as u64];
        for &a in &values {
            for &b in &values {
                let (wa, wb) = (u128::from(a), u128::from(b));
                assert_eq!(M.add(&[a], &[b]), big(wa + wb));
                assert_eq!(M.sub(&[a], &[b]), big(wa + u128::from(P) - wb));
                let r = M.mul(&M.enter(&[a]), &M.enter(&[b]));
                assert_eq!(M.leave(&r), big(wa * wb), "{a} * {b}");
            }
            let inv = M.invert(&M.enter(&[a]));
            let want = if a == 0 { [0] } else { M.one };
            assert_eq!(M.mul(&inv, &M.enter(&[a])), want);
        }
    }

    #[test]
    fn bytes_and_reduction() {
        assert_eq!(from_be_bytes::<1>(&[0, 0, 0, 0, 0, 0, 1, 2]), Some([0x102]));
        assert_eq!(from_be_bytes::<1>(&[0; 7]), None);
        assert_eq!(from_be_bytes::<1>(&[0; 9]), None);
        let v = 0x0123_4567_89ab_cdef_0011_2233_4455_6677_u128;
        assert_eq!(
            reduce_be_bytes(&v.to_be_bytes(), &[P]),
            [(v % u128::from(P)) as u64]
        );
        assert_eq!(M.is_reduced(&[P - 1]), 1);
        assert_eq!(M.is_reduced(&[P]), 0);
        assert_eq!(is_zero(&[0u64, 0]), 1);
        assert_eq!(is_zero(&[0, 1u64 << 63]), 0);
        assert_eq!(is_zero(&[1u64, 0]), 0);
    }
}
