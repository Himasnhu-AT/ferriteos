//! Strict DER reader (ITU-T X.690) for the X.509 subset this crate needs.
//!
//! Only single-byte tags, definite lengths in minimal form, and DER booleans are accepted; each
//! violation is a [`Error::BadCertificate`] with the rule that failed.

use crate::Error;

pub const TAG_BOOLEAN: u8 = 0x01;
pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_UTC_TIME: u8 = 0x17;
pub const TAG_GENERALIZED_TIME: u8 = 0x18;
pub const TAG_SEQUENCE: u8 = 0x30;

/// One decoded element.
#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    /// The element including its header (for byte-exact comparisons and signed regions).
    pub raw: &'a [u8],
}

/// Sequential reader over DER elements.
#[derive(Clone, Copy)]
pub struct Der<'a> {
    buf: &'a [u8],
}

fn bad(rule: &'static str) -> Error {
    Error::BadCertificate(rule)
}

impl<'a> Der<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Der { buf }
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Next element, whatever its tag. (Named like `Iterator::next` but fallible, so it is not
    /// the trait method.)
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Tlv<'a>, Error> {
        let b = self.buf;
        if b.len() < 2 {
            return Err(bad("truncated element"));
        }
        let tag = b[0];
        if tag & 0x1f == 0x1f {
            return Err(bad("multi-byte tag"));
        }
        let (len, hdr) = if b[1] < 0x80 {
            (b[1] as usize, 2)
        } else {
            let n = (b[1] & 0x7f) as usize;
            if n == 0 {
                return Err(bad("indefinite length"));
            }
            if n > 3 || b.len() < 2 + n {
                return Err(bad("length too long or truncated"));
            }
            if b[2] == 0 {
                return Err(bad("length not minimal"));
            }
            let mut l = 0usize;
            for &x in &b[2..2 + n] {
                l = (l << 8) | x as usize;
            }
            if l < 0x80 {
                return Err(bad("length not minimal"));
            }
            (l, 2 + n)
        };
        let end = hdr.checked_add(len).ok_or_else(|| bad("length overflow"))?;
        if b.len() < end {
            return Err(bad("element exceeds its container"));
        }
        self.buf = &b[end..];
        Ok(Tlv {
            tag,
            value: &b[hdr..end],
            raw: &b[..end],
        })
    }

    /// Next element, which must have `tag`.
    pub fn expect(&mut self, tag: u8, what: &'static str) -> Result<Tlv<'a>, Error> {
        let t = self.next()?;
        if t.tag != tag {
            return Err(bad(what));
        }
        Ok(t)
    }

    /// The tag of the next element without consuming it.
    pub fn peek_tag(&self) -> Option<u8> {
        self.buf.first().copied()
    }

    pub fn finish(&self, what: &'static str) -> Result<(), Error> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(bad(what))
        }
    }
}

/// DER BOOLEAN value.
pub fn boolean(t: Tlv) -> Result<bool, Error> {
    if t.tag != TAG_BOOLEAN || t.value.len() != 1 {
        return Err(bad("malformed BOOLEAN"));
    }
    match t.value[0] {
        0x00 => Ok(false),
        0xff => Ok(true),
        _ => Err(bad("BOOLEAN not 0x00 or 0xff")),
    }
}

/// A small non-negative INTEGER (at most four bytes after minimal encoding).
pub fn small_uint(t: Tlv) -> Result<u32, Error> {
    let v = integer_bytes(t)?;
    if v[0] & 0x80 != 0 {
        return Err(bad("negative INTEGER"));
    }
    let v = if v[0] == 0 && v.len() > 1 { &v[1..] } else { v };
    if v.len() > 4 {
        return Err(bad("INTEGER too large"));
    }
    Ok(v.iter().fold(0u32, |a, &b| (a << 8) | b as u32))
}

/// Content bytes of a minimally encoded INTEGER.
pub fn integer_bytes(t: Tlv<'_>) -> Result<&[u8], Error> {
    if t.tag != TAG_INTEGER {
        return Err(bad("expected INTEGER"));
    }
    let v = t.value;
    if v.is_empty() {
        return Err(bad("empty INTEGER"));
    }
    if v.len() > 1 && ((v[0] == 0 && v[1] & 0x80 == 0) || (v[0] == 0xff && v[1] & 0x80 != 0)) {
        return Err(bad("INTEGER not minimal"));
    }
    Ok(v)
}

/// A BIT STRING with zero unused bits; returns the content bytes.
pub fn bit_string_whole_bytes(t: Tlv<'_>) -> Result<&[u8], Error> {
    if t.tag != TAG_BIT_STRING || t.value.is_empty() {
        return Err(bad("malformed BIT STRING"));
    }
    if t.value[0] != 0 {
        return Err(bad("BIT STRING with unused bits"));
    }
    Ok(&t.value[1..])
}

/// Converts a civil date to days since 1970-01-01 (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn digits(b: &[u8]) -> Result<i64, Error> {
    let mut v = 0i64;
    for &c in b {
        if !c.is_ascii_digit() {
            return Err(bad("non-digit in time"));
        }
        v = v * 10 + (c - b'0') as i64;
    }
    Ok(v)
}

/// UTCTime (YYMMDDHHMMSSZ, years 1950..2049) or GeneralizedTime (YYYYMMDDHHMMSSZ) as Unix seconds.
/// Fractions, offsets and omitted seconds are rejected (RFC 5280 section 4.1.2.5).
pub fn time(t: Tlv) -> Result<i64, Error> {
    let (year, rest) = match t.tag {
        TAG_UTC_TIME => {
            if t.value.len() != 13 {
                return Err(bad("UTCTime length"));
            }
            let yy = digits(&t.value[..2])?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &t.value[2..])
        }
        TAG_GENERALIZED_TIME => {
            if t.value.len() != 15 {
                return Err(bad("GeneralizedTime length"));
            }
            (digits(&t.value[..4])?, &t.value[4..])
        }
        _ => return Err(bad("expected a time")),
    };
    if rest[10] != b'Z' {
        return Err(bad("time not in Zulu"));
    }
    let mo = digits(&rest[0..2])?;
    let d = digits(&rest[2..4])?;
    let h = digits(&rest[4..6])?;
    let mi = digits(&rest[6..8])?;
    let s = digits(&rest[8..10])?;
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let dim = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return Err(bad("month out of range")),
    };
    if d < 1 || d > dim || h > 23 || mi > 59 || s > 59 {
        return Err(bad("time field out of range"));
    }
    Ok(days_from_civil(year, mo, d) * 86400 + h * 3600 + mi * 60 + s)
}
