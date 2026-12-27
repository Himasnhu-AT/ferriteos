//! Record layer framing (RFC 8446 section 5): header parsing, inner plaintext, nonces.
//!
//! The AEAD itself lives in [`crate::client`]; everything here is pure and needs no key.

use crate::{Error, IV_LEN, TAG_LEN};

pub const CT_CHANGE_CIPHER_SPEC: u8 = 20;
pub const CT_ALERT: u8 = 21;
pub const CT_HANDSHAKE: u8 = 22;
pub const CT_APPLICATION_DATA: u8 = 23;

/// Record header length.
pub const HEADER_LEN: usize = 5;
/// Maximum plaintext (TLSInnerPlaintext content) length: 2^14.
pub const MAX_PLAINTEXT: usize = 16384;
/// Maximum protected record body: 2^14 + 256 (content, type byte, padding, tag).
pub const MAX_CIPHERTEXT: usize = MAX_PLAINTEXT + 256;
/// Largest whole record on the wire.
pub const MAX_RECORD: usize = HEADER_LEN + MAX_CIPHERTEXT;

/// A parsed record header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub content_type: u8,
    /// Length of the record body that follows the header.
    pub len: usize,
}

/// Parses a header. Returns `Ok(None)` while fewer than five bytes are available. The legacy
/// version must be 0x0303, the type one of the four TLS 1.3 types and the length within bounds
/// (plaintext types are limited to 2^14, application_data to 2^14 + 256).
pub fn parse_header(buf: &[u8]) -> Result<Option<Header>, Error> {
    if buf.len() < HEADER_LEN {
        return Ok(None);
    }
    let content_type = buf[0];
    match content_type {
        CT_CHANGE_CIPHER_SPEC | CT_ALERT | CT_HANDSHAKE | CT_APPLICATION_DATA => {}
        _ => return Err(Error::UnexpectedRecordType),
    }
    if buf[1] != 3 || buf[2] != 3 {
        return Err(Error::BadRecordVersion);
    }
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let max = if content_type == CT_APPLICATION_DATA {
        MAX_CIPHERTEXT
    } else {
        MAX_PLAINTEXT
    };
    if len > max {
        return Err(Error::RecordOverflow);
    }
    Ok(Some(Header { content_type, len }))
}

/// Writes a record header into `out[..5]`.
pub fn write_header(out: &mut [u8], content_type: u8, len: usize) -> Result<(), Error> {
    let head = out.get_mut(..HEADER_LEN).ok_or(Error::OutputTooSmall)?;
    let len = u16::try_from(len).map_err(|_| Error::RecordOverflow)?;
    head[0] = content_type;
    head[1] = 3;
    head[2] = 3;
    head[3..5].copy_from_slice(&len.to_be_bytes());
    Ok(())
}

/// Puts the `n` message bytes at `buf[HEADER_LEN..]` into plaintext records, moving them apart where
/// one record cannot hold them all. Returns the total length on the wire.
pub fn split_plaintext(buf: &mut [u8], content_type: u8, n: usize) -> Result<usize, Error> {
    let records = n.div_ceil(MAX_PLAINTEXT);
    let total = n + records * HEADER_LEN;
    if buf.len() < total {
        return Err(Error::OutputTooSmall);
    }
    // Last record first, so that nothing is overwritten before it has moved.
    for i in (0..records).rev() {
        let len = (n - i * MAX_PLAINTEXT).min(MAX_PLAINTEXT);
        let from = HEADER_LEN + i * MAX_PLAINTEXT;
        let at = i * (HEADER_LEN + MAX_PLAINTEXT);
        buf.copy_within(from..from + len, at + HEADER_LEN);
        write_header(&mut buf[at..], content_type, len)?;
    }
    Ok(total)
}

/// Per-record nonce: the IV XOR the 64-bit sequence number, left-padded with zeros (section 5.3).
pub fn nonce(iv: &[u8; IV_LEN], seq: u64) -> [u8; IV_LEN] {
    let mut n = *iv;
    let s = seq.to_be_bytes();
    for i in 0..8 {
        n[IV_LEN - 8 + i] ^= s[i];
    }
    n
}

/// Splits decrypted TLSInnerPlaintext into (content length, content type): the type is the last
/// non-zero byte, everything after it is padding. All-zero (or empty) plaintext is an error.
pub fn split_inner(plain: &[u8]) -> Result<(usize, u8), Error> {
    let mut i = plain.len();
    while i > 0 {
        i -= 1;
        if plain[i] != 0 {
            return Ok((i, plain[i]));
        }
    }
    Err(Error::EmptyInnerPlaintext)
}

/// Overhead a protected record adds to its content: type byte plus tag.
pub const PROTECTED_OVERHEAD: usize = 1 + TAG_LEN;
