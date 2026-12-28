//! ClientHello builder (RFC 8446 section 4.1.2).

use crate::reader::Writer;
use crate::{CipherSuite, Error};

pub const HS_CLIENT_HELLO: u8 = 1;

pub const EXT_SERVER_NAME: u16 = 0;
pub const EXT_SUPPORTED_GROUPS: u16 = 10;
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
pub const EXT_SUPPORTED_VERSIONS: u16 = 43;
pub const EXT_COOKIE: u16 = 44;
pub const EXT_KEY_SHARE: u16 = 51;

pub const GROUP_SECP256R1: u16 = 0x0017;
pub const GROUP_X25519: u16 = 0x001d;
/// The groups we can do, in preference order. The first ClientHello carries a share for the first
/// one only; a server that wants the other asks for it with a HelloRetryRequest.
pub const GROUPS: [u16; 2] = [GROUP_X25519, GROUP_SECP256R1];
pub const VERSION_TLS13: u16 = 0x0304;
pub const VERSION_TLS12: u16 = 0x0303;

/// Everything the ClientHello contains.
pub struct Params<'a> {
    pub random: &'a [u8; 32],
    /// Random legacy session id (middlebox compatibility mode, section D.4); the server must echo it.
    pub session_id: &'a [u8; 32],
    pub server_name: &'a str,
    /// The one key share: its group and the public key in the group's wire form.
    pub share: (u16, &'a [u8]),
    /// The cookie of a HelloRetryRequest, sent back unchanged.
    pub cookie: Option<&'a [u8]>,
    pub suites: &'a [CipherSuite],
    pub sig_algs: &'a [u16],
}

/// Checks that `name` is a plausible DNS host name: 1..=253 bytes, labels of 1..=63 letters, digits
/// and hyphens (not at either end), no trailing dot, not an IPv4 literal.
pub fn validate_hostname(name: &str) -> Result<(), Error> {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 253 {
        return Err(Error::BadHostname);
    }
    let mut all_numeric = true;
    for label in b.split(|&c| c == b'.') {
        if label.is_empty()
            || label.len() > 63
            || label[0] == b'-'
            || label[label.len() - 1] == b'-'
        {
            return Err(Error::BadHostname);
        }
        for &c in label {
            if !(c.is_ascii_alphanumeric() || c == b'-') {
                return Err(Error::BadHostname);
            }
        }
        if !label.iter().all(|c| c.is_ascii_digit()) {
            all_numeric = false;
        }
    }
    if all_numeric {
        // An IP literal is not a DNS name (SNI must not carry one, RFC 6066 section 3).
        return Err(Error::BadHostname);
    }
    Ok(())
}

/// Builds the handshake message (type, 24-bit length, body) into `out` and returns its length.
pub fn build(p: &Params, out: &mut [u8]) -> Result<usize, Error> {
    validate_hostname(p.server_name)?;
    if p.suites.is_empty() || p.sig_algs.is_empty() {
        return Err(Error::IllegalParameter);
    }
    let mut w = Writer::new(out);
    w.u8(HS_CLIENT_HELLO)?;
    let hs_len = w.reserve24()?;
    w.u16(VERSION_TLS12)?; // legacy_version
    w.bytes(p.random)?;
    w.u8(32)?;
    w.bytes(p.session_id)?;
    let cs = w.reserve16()?;
    for s in p.suites {
        w.u16(s.id())?;
    }
    w.patch16(cs)?;
    w.u8(1)?; // compression methods: null only
    w.u8(0)?;
    let ext = w.reserve16()?;

    // server_name
    w.u16(EXT_SERVER_NAME)?;
    let e = w.reserve16()?;
    let list = w.reserve16()?;
    w.u8(0)?; // host_name
    let hn = w.reserve16()?;
    w.bytes(p.server_name.as_bytes())?;
    w.patch16(hn)?;
    w.patch16(list)?;
    w.patch16(e)?;

    // supported_versions: TLS 1.3 only
    w.u16(EXT_SUPPORTED_VERSIONS)?;
    let e = w.reserve16()?;
    let l = w.reserve8()?;
    w.u16(VERSION_TLS13)?;
    w.patch8(l)?;
    w.patch16(e)?;

    // supported_groups
    w.u16(EXT_SUPPORTED_GROUPS)?;
    let e = w.reserve16()?;
    let l = w.reserve16()?;
    for g in GROUPS {
        w.u16(g)?;
    }
    w.patch16(l)?;
    w.patch16(e)?;

    // signature_algorithms
    w.u16(EXT_SIGNATURE_ALGORITHMS)?;
    let e = w.reserve16()?;
    let l = w.reserve16()?;
    for &s in p.sig_algs {
        w.u16(s)?;
    }
    w.patch16(l)?;
    w.patch16(e)?;

    if let Some(cookie) = p.cookie {
        w.u16(EXT_COOKIE)?;
        let e = w.reserve16()?;
        let l = w.reserve16()?;
        w.bytes(cookie)?;
        w.patch16(l)?;
        w.patch16(e)?;
    }

    // key_share: one share
    w.u16(EXT_KEY_SHARE)?;
    let e = w.reserve16()?;
    let l = w.reserve16()?;
    let (group, public) = p.share;
    w.u16(group)?;
    let k = w.reserve16()?;
    w.bytes(public)?;
    w.patch16(k)?;
    w.patch16(l)?;
    w.patch16(e)?;

    w.patch16(ext)?;
    w.patch24(hs_len)?;
    Ok(w.len())
}
