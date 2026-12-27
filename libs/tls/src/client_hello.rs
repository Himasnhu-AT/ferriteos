//! ClientHello (RFC 8446 section 4.1.2): the builder for our client, the parser for our server.

use crate::handshake::{KeyShare, for_each_extension};
use crate::reader::{Reader, Writer};
use crate::{CipherSuite, Error};

pub const HS_CLIENT_HELLO: u8 = 1;

pub const EXT_SERVER_NAME: u16 = 0;
pub const EXT_SUPPORTED_GROUPS: u16 = 10;
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
pub const EXT_PRE_SHARED_KEY: u16 = 41;
pub const EXT_EARLY_DATA: u16 = 42;
pub const EXT_SUPPORTED_VERSIONS: u16 = 43;
pub const EXT_COOKIE: u16 = 44;
pub const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 45;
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

/// A list of 16-bit code points out of a ClientHello: not empty, and of an even length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Codes<'a>(&'a [u8]);

impl<'a> Codes<'a> {
    fn parse(mut list: Reader<'a>) -> Result<Codes<'a>, Error> {
        if list.is_empty() || !list.remaining().is_multiple_of(2) {
            return Err(Error::BadLength);
        }
        Ok(Codes(list.rest()))
    }

    pub fn contains(&self, code: u16) -> bool {
        self.0.chunks_exact(2).any(|c| c == code.to_be_bytes())
    }
}

/// What a server needs from a ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientHello<'a> {
    pub random: &'a [u8],
    /// At most 32 bytes; to be echoed.
    pub session_id: &'a [u8],
    pub suites: Codes<'a>,
    pub sig_algs: Codes<'a>,
    pub groups: Codes<'a>,
    /// The key shares of the groups we can do.
    pub x25519: Option<KeyShare>,
    pub p256: Option<KeyShare>,
    /// The number of key shares, whatever their groups.
    pub shares: usize,
    /// The client sends application data without waiting for us.
    pub early_data: bool,
}

impl ClientHello<'_> {
    pub fn share(&self, group: u16) -> Option<KeyShare> {
        match group {
            GROUP_X25519 => self.x25519,
            GROUP_SECP256R1 => self.p256,
            _ => None,
        }
    }
}

/// Parses the body of a ClientHello that offers TLS 1.3; one that does not is
/// [`Error::VersionNotTls13`]. Extensions we have no use for are skipped, as RFC 8446 section 4.2 asks.
/// That includes server_name, because our server has one certificate, and
/// signature_algorithms_cert, because it would send that one certificate in any case (section 4.4.2.2).
pub fn parse(body: &[u8]) -> Result<ClientHello<'_>, Error> {
    let mut r = Reader::new(body);
    let legacy_version = r.u16()?;
    let random = r.take(32)?;
    let session_id = r.vec8()?.rest();
    let suites = r.vec16()?;
    let compression = r.vec8()?.rest();
    if r.is_empty() {
        // the form of TLS 1.2 and before, without extensions
        return Err(Error::VersionNotTls13);
    }
    let exts = r.vec16()?;
    r.finish()?;

    let mut versions = None;
    let mut sig_algs = None;
    let mut groups = None;
    let mut key_share = None;
    let mut early_data = false;
    let mut cookie = false;
    let mut psk = false;
    let mut psk_modes = false;
    for_each_extension(exts, |ty, mut data| {
        if psk {
            return Err(Error::IllegalParameter); // pre_shared_key must be the last one
        }
        match ty {
            EXT_SUPPORTED_VERSIONS => {
                versions = Some(Codes::parse(data.vec8()?)?);
                data.finish()
            }
            EXT_SIGNATURE_ALGORITHMS => {
                sig_algs = Some(Codes::parse(data.vec16()?)?);
                data.finish()
            }
            EXT_SUPPORTED_GROUPS => {
                groups = Some(Codes::parse(data.vec16()?)?);
                data.finish()
            }
            EXT_KEY_SHARE => {
                key_share = Some(data.vec16()?);
                data.finish()
            }
            EXT_EARLY_DATA => {
                early_data = true;
                data.finish()
            }
            EXT_COOKIE => {
                cookie = true;
                Ok(())
            }
            EXT_PSK_KEY_EXCHANGE_MODES => {
                psk_modes = true;
                Ok(())
            }
            EXT_PRE_SHARED_KEY => {
                psk = true;
                Ok(())
            }
            _ => Ok(()),
        }
    })?;
    if !versions.is_some_and(|v: Codes| v.contains(VERSION_TLS13)) {
        return Err(Error::VersionNotTls13);
    }
    // A cookie would be the answer to one that we sent, which we never do.
    if legacy_version != VERSION_TLS12 || compression != [0] || session_id.len() > 32 || cookie {
        return Err(Error::IllegalParameter);
    }
    if early_data && !psk {
        return Err(Error::IllegalParameter);
    }
    if psk && !psk_modes {
        return Err(Error::MissingExtension);
    }
    let groups = groups.ok_or(Error::MissingExtension)?;
    let mut hello = ClientHello {
        random,
        session_id,
        suites: Codes::parse(suites)?,
        sig_algs: sig_algs.ok_or(Error::MissingExtension)?,
        groups,
        x25519: None,
        p256: None,
        shares: 0,
        early_data,
    };
    let mut list = key_share.ok_or(Error::MissingExtension)?;
    while !list.is_empty() {
        hello.shares += 1;
        let entry = list;
        let group = list.u16()?;
        if list.vec16()?.is_empty() {
            return Err(Error::BadLength);
        }
        let slot = match group {
            GROUP_X25519 => &mut hello.x25519,
            GROUP_SECP256R1 => &mut hello.p256,
            _ => continue,
        };
        // One share for each group, and only for groups it says it supports.
        if slot.is_some() || !groups.contains(group) {
            return Err(Error::IllegalParameter);
        }
        *slot = Some(KeyShare::parse(&mut { entry })?);
    }
    Ok(hello)
}
