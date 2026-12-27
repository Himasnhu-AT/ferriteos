//! UDP over IPv4.
use crate::{Error, Ipv4, checksum, ipv4};

pub const HEADER_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub src_port: u16,
    pub dst_port: u16,
}

/// Parses a UDP datagram carried in an IPv4 packet from `src` to `dst`. The length field must be at
/// least 8 and at most the data present (extra bytes are ignored); the destination port must be
/// non-zero; a non-zero checksum must verify against the pseudo-header (zero means "none" in IPv4).
pub fn parse(seg: &[u8], src: Ipv4, dst: Ipv4) -> Result<(Header, &[u8]), Error> {
    if seg.len() < HEADER_LEN {
        return Err(Error::Truncated);
    }
    let len = usize::from(u16::from_be_bytes([seg[4], seg[5]]));
    if len < HEADER_LEN {
        return Err(Error::BadLength);
    }
    if len > seg.len() {
        return Err(Error::Truncated);
    }
    let seg = &seg[..len];
    let sum = u16::from_be_bytes([seg[6], seg[7]]);
    if sum != 0 {
        let acc = checksum::pseudo_header(src, dst, ipv4::PROTO_UDP, len as u16);
        if checksum::finish(checksum::add(acc, seg)) != 0 {
            return Err(Error::BadChecksum);
        }
    }
    let h = Header {
        src_port: u16::from_be_bytes([seg[0], seg[1]]),
        dst_port: u16::from_be_bytes([seg[2], seg[3]]),
    };
    if h.dst_port == 0 {
        return Err(Error::BadAddress);
    }
    Ok((h, &seg[HEADER_LEN..]))
}

/// Writes a datagram with a checksum into `buf`. The payload is first copied after the header; use
/// [`finish`] instead when the payload is already in place.
pub fn emit(buf: &mut [u8], src: Ipv4, dst: Ipv4, h: &Header, data: &[u8]) -> Result<usize, Error> {
    let n = HEADER_LEN + data.len();
    let out = buf.get_mut(..n).ok_or(Error::NoSpace)?;
    out[HEADER_LEN..].copy_from_slice(data);
    finish(out, src, dst, h)?;
    Ok(n)
}

/// The header, with its checksum, of a datagram whose data may be longer than one packet carries.
pub fn header(src: Ipv4, dst: Ipv4, h: &Header, data: &[u8]) -> Result<[u8; HEADER_LEN], Error> {
    let len = HEADER_LEN + data.len();
    if len > ipv4::MAX_PAYLOAD {
        return Err(Error::BadLength);
    }
    let mut b = [0u8; HEADER_LEN];
    b[0..2].copy_from_slice(&h.src_port.to_be_bytes());
    b[2..4].copy_from_slice(&h.dst_port.to_be_bytes());
    b[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    let acc = checksum::pseudo_header(src, dst, ipv4::PROTO_UDP, len as u16);
    let mut c = checksum::finish(checksum::add(checksum::add(acc, &b), data));
    if c == 0 {
        c = 0xffff; // 0 would mean "no checksum"
    }
    b[6..8].copy_from_slice(&c.to_be_bytes());
    Ok(b)
}

/// Fills in the UDP header of `seg` (header + payload already laid out) and its checksum.
pub fn finish(seg: &mut [u8], src: Ipv4, dst: Ipv4, h: &Header) -> Result<(), Error> {
    if seg.len() < HEADER_LEN || seg.len() > ipv4::MTU - ipv4::HEADER_LEN {
        return Err(Error::BadLength);
    }
    seg[0..2].copy_from_slice(&h.src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&h.dst_port.to_be_bytes());
    let len = seg.len() as u16;
    seg[4..6].copy_from_slice(&len.to_be_bytes());
    seg[6..8].copy_from_slice(&[0, 0]);
    let acc = checksum::pseudo_header(src, dst, ipv4::PROTO_UDP, seg.len() as u16);
    let mut c = checksum::finish(checksum::add(acc, seg));
    if c == 0 {
        c = 0xffff; // 0 would mean "no checksum"
    }
    seg[6..8].copy_from_slice(&c.to_be_bytes());
    Ok(())
}
