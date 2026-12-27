//! Command line of the `wget` tool, parsed without a process around it so every rule is tested.
//!
//!   wget [-p] [--sni NAME] [--insecure | --pin SHA256HEX | --ca CERTHEX] URL
//!
//! Without a trust option an `https://` server is verified against the roots shipped with the system.
//! At most one of the three options takes the place of that; none of them is ever chosen silently.
//! They are refused on `http://` URLs, and `--sni` is allowed only with https; these checks need the
//! URL's scheme and are done by [`Options::check_scheme`].
use crate::hex::{self, HexError};
use crate::http::Scheme;

/// How the server is to be authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust<'a> {
    /// `--insecure`: nobody is authenticated.
    Insecure,
    /// `--pin HEX`: SHA-256 of the server's leaf certificate (DER).
    Pin([u8; 32]),
    /// `--ca HEX`: the only trust anchor, a certificate (DER, hex encoded, still undecoded).
    CaHex(&'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options<'a> {
    pub show_body: bool,
    /// `None`: verified against the system's roots.
    pub trust: Option<Trust<'a>>,
    pub sni: Option<&'a str>,
    pub url: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptError {
    /// No URL, or the arguments end after an option.
    NoUrl,
    /// More than one URL.
    ExtraArgument,
    /// An option wants a value and the arguments ended.
    MissingValue,
    /// An option starting with `-` that is not known.
    UnknownOption,
    /// An option given twice, or two trust options.
    Conflict,
    /// `--pin` is not exactly 64 hex digits.
    BadPin(HexError),
    /// `--ca` is not a hex string (the certificate itself is checked when it is used).
    BadCa(HexError),
    /// A TLS option on an `http://` URL.
    TlsOptionOnHttp,
}

pub fn parse<'a>(mut args: impl Iterator<Item = &'a str>) -> Result<Options<'a>, OptError> {
    let mut o = Options {
        show_body: false,
        trust: None,
        sni: None,
        url: "",
    };
    let mut url = None;
    while let Some(a) = args.next() {
        let mut set_trust = |t: Trust<'a>| {
            if o.trust.is_some() {
                return Err(OptError::Conflict);
            }
            o.trust = Some(t);
            Ok(())
        };
        match a {
            "-p" => {
                if o.show_body {
                    return Err(OptError::Conflict);
                }
                o.show_body = true;
            }
            "--insecure" => set_trust(Trust::Insecure)?,
            "--pin" => {
                let v = args.next().ok_or(OptError::MissingValue)?;
                set_trust(Trust::Pin(hex::decode32(v).map_err(OptError::BadPin)?))?;
            }
            "--ca" => {
                let v = args.next().ok_or(OptError::MissingValue)?;
                if v.is_empty() {
                    return Err(OptError::BadCa(HexError::BadDigit));
                }
                if !v.len().is_multiple_of(2) {
                    return Err(OptError::BadCa(HexError::OddLength));
                }
                if !v.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err(OptError::BadCa(HexError::BadDigit));
                }
                set_trust(Trust::CaHex(v))?;
            }
            "--sni" => {
                let v = args.next().ok_or(OptError::MissingValue)?;
                if o.sni.is_some() {
                    return Err(OptError::Conflict);
                }
                o.sni = Some(v);
            }
            _ if a.starts_with('-') => return Err(OptError::UnknownOption),
            _ => {
                if url.replace(a).is_some() {
                    return Err(OptError::ExtraArgument);
                }
            }
        }
    }
    o.url = url.ok_or(OptError::NoUrl)?;
    Ok(o)
}

impl Options<'_> {
    /// Cross-checks the options against the URL's scheme.
    pub fn check_scheme(&self, scheme: Scheme) -> Result<(), OptError> {
        if scheme == Scheme::Http && (self.trust.is_some() || self.sni.is_some()) {
            return Err(OptError::TlsOptionOnHttp);
        }
        Ok(())
    }
}
