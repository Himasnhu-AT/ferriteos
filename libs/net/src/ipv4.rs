//! IPv4 header parsing and building. No options. Fragments are parsed as such ([`parse_part`]) and put
//! together by [`crate::reassembly`].
use crate::{Error, Ipv4, checksum};

pub const HEADER_LEN: usize = 20;
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const DEFAULT_TTL: u8 = 64;
pub const MTU: usize = 1500;
/// The most a packet can carry, whole or in fragments.
pub const MAX_PAYLOAD: usize = 65535 - HEADER_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub src: Ipv4,
    pub dst: Ipv4,
    pub proto: u8,
    pub ttl: u8,
    pub id: u16,
}

/// Which part of a packet's payload is in a fragment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Part {
    /// In bytes, a multiple of 8.
    pub offset: usize,
    /// There is more after this part.
    pub more: bool,
}

impl Part {
    /// The packet is not a fragment.
    pub fn is_whole(&self) -> bool {
        *self == Part::default()
    }
}

pub fn is_multicast(a: Ipv4) -> bool {
    a[0] >> 4 == 0xe
}

/// [`parse_part`] for a packet that must be whole: a fragment (MF flag or offset != 0) is an error.
pub fn parse(pkt: &[u8]) -> Result<(Header, &[u8]), Error> {
    let (h, part, payload) = parse_part(pkt)?;
    if !part.is_whole() {
        return Err(Error::Fragmented);
    }
    Ok((h, payload))
}

/// Parses a packet and returns the header and the payload, trimmed to the IP total length (so
/// Ethernet padding is not part of the payload). Rejects, each with its own error: truncation,
/// version != 4, header length < 20 or > 20 (options), a total length that is below the header or
/// above the data present, a bad header checksum, the reserved flag bit, TTL 0, and
/// sources that are multicast, broadcast or 0.0.0.0. What the fragment fields say is returned as it
/// is: that the parts fit together is checked where they are put together.
pub fn parse_part(pkt: &[u8]) -> Result<(Header, Part, &[u8]), Error> {
    if pkt.len() < HEADER_LEN {
        return Err(Error::Truncated);
    }
    if pkt[0] >> 4 != 4 {
        return Err(Error::BadVersion);
    }
    let ihl = usize::from(pkt[0] & 0xf) * 4;
    if ihl < HEADER_LEN {
        return Err(Error::BadHeaderLen);
    }
    if ihl > HEADER_LEN {
        return Err(Error::Options);
    }
    let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if total < HEADER_LEN {
        return Err(Error::BadLength);
    }
    if total > pkt.len() {
        return Err(Error::Truncated);
    }
    if checksum::checksum(&pkt[..HEADER_LEN]) != 0 {
        return Err(Error::BadChecksum);
    }
    let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    if frag & 0x8000 != 0 {
        return Err(Error::BadField);
    }
    let part = Part {
        offset: usize::from(frag & 0x1fff) * 8,
        more: frag & 0x2000 != 0,
    };
    let ttl = pkt[8];
    if ttl == 0 {
        return Err(Error::TtlExpired);
    }
    let src: Ipv4 = [pkt[12], pkt[13], pkt[14], pkt[15]];
    let dst: Ipv4 = [pkt[16], pkt[17], pkt[18], pkt[19]];
    if is_multicast(src) || src == crate::IP_BROADCAST || src == crate::IP_ANY {
        return Err(Error::BadAddress);
    }
    Ok((
        Header {
            src,
            dst,
            proto: pkt[9],
            ttl,
            id: u16::from_be_bytes([pkt[4], pkt[5]]),
        },
        part,
        &pkt[HEADER_LEN..total],
    ))
}

/// Writes a 20-byte header (DF set, no options) for a payload of `payload_len` bytes.
pub fn emit(buf: &mut [u8], h: &Header, payload_len: usize) -> Result<(), Error> {
    emit_flags(buf, h, 0x4000, payload_len)
}

/// Writes the header of one fragment with `payload_len` bytes.
pub fn emit_part(buf: &mut [u8], h: &Header, part: Part, payload_len: usize) -> Result<(), Error> {
    if !part.offset.is_multiple_of(8)
        || (part.more && !payload_len.is_multiple_of(8))
        || part.offset + payload_len > MAX_PAYLOAD
    {
        return Err(Error::BadLength);
    }
    let more = if part.more { 0x2000 } else { 0 };
    emit_flags(buf, h, more | (part.offset / 8) as u16, payload_len)
}

fn emit_flags(buf: &mut [u8], h: &Header, flags: u16, payload_len: usize) -> Result<(), Error> {
    let total = HEADER_LEN + payload_len;
    if total > MTU {
        return Err(Error::BadLength);
    }
    let b = buf.get_mut(..HEADER_LEN).ok_or(Error::NoSpace)?;
    b[0] = 0x45;
    b[1] = 0;
    b[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    b[4..6].copy_from_slice(&h.id.to_be_bytes());
    b[6..8].copy_from_slice(&flags.to_be_bytes());
    b[8] = h.ttl;
    b[9] = h.proto;
    b[10..12].copy_from_slice(&[0, 0]);
    b[12..16].copy_from_slice(&h.src);
    b[16..20].copy_from_slice(&h.dst);
    let c = checksum::checksum(b);
    b[10..12].copy_from_slice(&c.to_be_bytes());
    Ok(())
}
