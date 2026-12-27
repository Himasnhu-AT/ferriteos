//! Handshake message parsers (RFC 8446 section 4).
//!
//! Every parser takes the message *body* (after the four-byte header) and rejects anything
//! malformed, duplicated, unoffered or left over.

use crate::client_hello::{
    EXT_COOKIE, EXT_KEY_SHARE, EXT_SERVER_NAME, EXT_SUPPORTED_GROUPS, EXT_SUPPORTED_VERSIONS,
    GROUP_SECP256R1, GROUP_X25519, GROUPS, VERSION_TLS12, VERSION_TLS13,
};
use crate::reader::Reader;
use crate::{CipherSuite, Error};

pub const HS_SERVER_HELLO: u8 = 2;
pub const HS_NEW_SESSION_TICKET: u8 = 4;
pub const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
pub const HS_CERTIFICATE: u8 = 11;
pub const HS_CERTIFICATE_REQUEST: u8 = 13;
pub const HS_CERTIFICATE_VERIFY: u8 = 15;
pub const HS_FINISHED: u8 = 20;
pub const HS_KEY_UPDATE: u8 = 24;
pub const HS_MESSAGE_HASH: u8 = 254;

/// SHA-256("HelloRetryRequest"), the ServerHello.random that marks a HelloRetryRequest.
pub const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
/// Last eight bytes of a downgrading server's random: "DOWNGRD" then 0x01 (TLS 1.2) or 0x00 (1.1).
const DOWNGRADE_PREFIX: [u8; 7] = *b"DOWNGRD";

/// One handshake message: (type, body, total length including the header).
pub type Split<'a> = (u8, &'a [u8], usize);

/// Splits the first handshake message off `buf`: returns (type, body, total length consumed), or
/// `Ok(None)` while the message is incomplete. `max_body` bounds the body length so that a hostile
/// 24-bit length cannot ask for more than the caller's buffer.
pub fn split_message(buf: &[u8], max_body: usize) -> Result<Option<Split<'_>>, Error> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]) as usize;
    if len > max_body {
        return Err(Error::HandshakeTooLarge);
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    Ok(Some((buf[0], &buf[4..4 + len], 4 + len)))
}

/// The peer's key share. Only the length is checked here: whether a P-256 point is on the curve is
/// for the key exchange to say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyShare {
    X25519([u8; 32]),
    Secp256r1([u8; 65]),
}

impl KeyShare {
    pub fn group(&self) -> u16 {
        match self {
            KeyShare::X25519(_) => GROUP_X25519,
            KeyShare::Secp256r1(_) => GROUP_SECP256R1,
        }
    }

    /// Parses a KeyShareEntry of a group we offered.
    pub(crate) fn parse(data: &mut Reader) -> Result<KeyShare, Error> {
        let group = data.u16()?;
        if !GROUPS.contains(&group) {
            return Err(Error::UnsupportedGroup);
        }
        let key = data.vec16()?.rest();
        if group == GROUP_X25519 {
            key.try_into().map(KeyShare::X25519)
        } else {
            key.try_into().map(KeyShare::Secp256r1)
        }
        .map_err(|_| Error::IllegalParameter)
    }
}

/// Result of parsing a ServerHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerHello {
    pub suite: CipherSuite,
    pub share: KeyShare,
}

/// Result of parsing a HelloRetryRequest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelloRetryRequest<'a> {
    pub suite: CipherSuite,
    /// The group the server wants a key share for: one of [`GROUPS`].
    pub group: Option<u16>,
    /// To be sent back in the second ClientHello; never empty.
    pub cookie: Option<&'a [u8]>,
}

/// The two messages that share the ServerHello type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerReply<'a> {
    Hello(ServerHello),
    Retry(HelloRetryRequest<'a>),
}

/// Extensions accepted in one message. Real ones have about twenty at most; the limit keeps the search
/// for duplicates short.
pub const MAX_EXTENSIONS: usize = 64;

/// Iterates the extensions of an extension block, rejecting truncation and duplicate types.
/// `f` is called with (type, data); it returns an error for types that are not allowed.
pub(crate) fn for_each_extension<'a>(
    mut block: Reader<'a>,
    mut f: impl FnMut(u16, Reader<'a>) -> Result<(), Error>,
) -> Result<(), Error> {
    let all = block;
    let mut walked = 0usize;
    while !block.is_empty() {
        let ty = block.u16()?;
        let data = block.vec16()?;
        // Duplicate check: re-walk the extensions before this one.
        if walked == MAX_EXTENSIONS {
            return Err(Error::TooManyExtensions);
        }
        let mut seen = all;
        for _ in 0..walked {
            let t = seen.u16()?;
            seen.vec16()?;
            if t == ty {
                return Err(Error::DuplicateExtension);
            }
        }
        walked += 1;
        f(ty, data)?;
    }
    Ok(())
}

/// Parses the body of a ServerHello or of a HelloRetryRequest, which is a ServerHello with a fixed
/// random value. `session_id` is the legacy id we sent; `offered` the suites we offered. A downgrade
/// sentinel, a version other than 1.3, an unoffered suite or group, and any extension other than
/// supported_versions, key_share and (HelloRetryRequest only) cookie are errors. Whether the message
/// fits the state of the handshake is for the caller to check.
pub fn parse_server_hello<'a>(
    body: &'a [u8],
    session_id: &[u8],
    offered: &[CipherSuite],
) -> Result<ServerReply<'a>, Error> {
    let mut r = Reader::new(body);
    if r.u16()? != VERSION_TLS12 {
        return Err(Error::IllegalParameter);
    }
    let random = r.take(32)?;
    let echoed = r.vec8()?;
    let suite_id = r.u16()?;
    if r.u8()? != 0 {
        return Err(Error::IllegalParameter); // compression must be null
    }
    let exts = r.vec16()?;
    r.finish()?;

    let retry = random == HRR_RANDOM.as_slice();
    if random[24..31] == DOWNGRADE_PREFIX && (random[31] == 0 || random[31] == 1) {
        return Err(Error::DowngradeDetected);
    }
    let mut version = None;
    let mut share = None;
    let mut group = None;
    let mut cookie = None;
    for_each_extension(exts, |ty, mut data| {
        match ty {
            EXT_SUPPORTED_VERSIONS => {
                version = Some(data.u16()?);
                data.finish()
            }
            EXT_KEY_SHARE if retry => {
                // only the group the server wants
                let g = data.u16()?;
                if !GROUPS.contains(&g) {
                    return Err(Error::UnsupportedGroup);
                }
                group = Some(g);
                data.finish()
            }
            EXT_KEY_SHARE => {
                share = Some(KeyShare::parse(&mut data)?);
                data.finish()
            }
            EXT_COOKIE if retry => {
                let c = data.vec16()?.rest();
                if c.is_empty() {
                    return Err(Error::BadLength);
                }
                cookie = Some(c);
                data.finish()
            }
            _ => Err(Error::UnsupportedExtension),
        }
    })?;
    match version {
        Some(VERSION_TLS13) => {}
        Some(_) | None => return Err(Error::VersionNotTls13),
    }
    let mut echoed = echoed;
    if echoed.rest() != session_id {
        return Err(Error::SessionIdMismatch);
    }
    let suite = CipherSuite::from_id(suite_id)
        .filter(|s| offered.contains(s))
        .ok_or(Error::UnsupportedCipherSuite)?;
    if retry {
        return Ok(ServerReply::Retry(HelloRetryRequest {
            suite,
            group,
            cookie,
        }));
    }
    let share = share.ok_or(Error::MissingExtension)?;
    Ok(ServerReply::Hello(ServerHello { suite, share }))
}

/// What EncryptedExtensions told us.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptedExtensions {
    /// The server acknowledged SNI with an empty server_name extension.
    pub server_name_ack: bool,
}

/// Parses EncryptedExtensions. Only server_name (empty) and supported_groups are accepted: we offer
/// no ALPN, max_fragment_length, record_size_limit, early_data or other extension that could be
/// answered here.
pub fn parse_encrypted_extensions(body: &[u8]) -> Result<EncryptedExtensions, Error> {
    let mut r = Reader::new(body);
    let exts = r.vec16()?;
    r.finish()?;
    let mut ack = false;
    for_each_extension(exts, |ty, data| match ty {
        EXT_SERVER_NAME => {
            if !data.is_empty() {
                return Err(Error::IllegalParameter);
            }
            ack = true;
            Ok(())
        }
        EXT_SUPPORTED_GROUPS => {
            let mut d = data;
            let mut list = d.vec16()?;
            d.finish()?;
            if list.is_empty() || list.remaining() % 2 != 0 {
                return Err(Error::IllegalParameter);
            }
            while !list.is_empty() {
                list.u16()?;
            }
            Ok(())
        }
        _ => Err(Error::UnsupportedExtension),
    })?;
    Ok(EncryptedExtensions {
        server_name_ack: ack,
    })
}

/// Maximum certificates in the server's chain that we accept.
pub const MAX_CHAIN: usize = 8;

/// A validated Certificate message: its entries are walked with [`CertList::iter`].
#[derive(Debug, Clone, Copy)]
pub struct CertList<'a> {
    list: &'a [u8],
    count: usize,
}

impl<'a> CertList<'a> {
    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The DER certificates, leaf first.
    pub fn iter(&self) -> CertIter<'a> {
        CertIter {
            r: Reader::new(self.list),
        }
    }
}

pub struct CertIter<'a> {
    r: Reader<'a>,
}

impl<'a> Iterator for CertIter<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<&'a [u8]> {
        if self.r.is_empty() {
            return None;
        }
        // The list was validated by `parse_certificate`, so these reads cannot fail.
        let der = self.r.vec24().ok()?;
        let _ext = self.r.vec16().ok()?;
        let mut d = der;
        Some(d.rest())
    }
}

/// Parses a Certificate body as sent by a server: empty request context, then a list of
/// (certificate, extensions) entries. Per-certificate extensions (status_request, SCT) were not
/// offered and are rejected. At least one and at most [`MAX_CHAIN`] entries.
pub fn parse_certificate(body: &[u8]) -> Result<CertList<'_>, Error> {
    let mut r = Reader::new(body);
    if r.vec8()?.remaining() != 0 {
        return Err(Error::IllegalParameter); // certificate_request_context must be empty
    }
    let mut list = r.vec24()?;
    r.finish()?;
    let raw = list;
    let mut count = 0;
    while !list.is_empty() {
        let der = list.vec24()?;
        if der.is_empty() {
            return Err(Error::BadLength);
        }
        let ext = list.vec16()?;
        if !ext.is_empty() {
            return Err(Error::UnsupportedExtension);
        }
        count += 1;
        if count > MAX_CHAIN {
            return Err(Error::ChainTooLong);
        }
    }
    if count == 0 {
        return Err(Error::NoCertificate);
    }
    let mut raw = raw;
    Ok(CertList {
        list: raw.rest(),
        count,
    })
}

/// A parsed CertificateVerify.
#[derive(Debug, Clone, Copy)]
pub struct CertificateVerify<'a> {
    pub scheme: u16,
    pub signature: &'a [u8],
}

pub fn parse_certificate_verify(body: &[u8]) -> Result<CertificateVerify<'_>, Error> {
    let mut r = Reader::new(body);
    let scheme = r.u16()?;
    let mut sig = r.vec16()?;
    r.finish()?;
    Ok(CertificateVerify {
        scheme,
        signature: sig.rest(),
    })
}

/// Parses a Finished body: exactly `hash_len` bytes of verify_data.
pub fn parse_finished(body: &[u8], hash_len: usize) -> Result<&[u8], Error> {
    if body.len() != hash_len {
        return Err(Error::BadLength);
    }
    Ok(body)
}

/// Validates a NewSessionTicket body (RFC 8446 section 4.6.1) and discards it: tickets are not
/// used because the client does not implement PSK resumption.
pub fn parse_new_session_ticket(body: &[u8]) -> Result<(), Error> {
    let mut r = Reader::new(body);
    let _lifetime = r.u32()?;
    let _age_add = r.u32()?;
    let _nonce = r.vec8()?;
    let ticket = r.vec16()?;
    if ticket.is_empty() {
        return Err(Error::BadLength);
    }
    let exts = r.vec16()?;
    r.finish()?;
    for_each_extension(exts, |_, _| Ok(()))
}

/// Parses a KeyUpdate body; returns true when the peer asks us to update our keys too.
pub fn parse_key_update(body: &[u8]) -> Result<bool, Error> {
    if body.len() != 1 {
        return Err(Error::BadLength);
    }
    match body[0] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::IllegalParameter),
    }
}
