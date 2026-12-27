//! Command line of the `wget` tool, parsed without a process around it so every rule is tested.
//!
//!   wget [-p] [--sni NAME] [--insecure | --pin SHA256HEX | --ca-ed25519 CERTHEX] URL
//!
//! For `https://` exactly one of the three trust options is required: there is no default policy,
//! because the only policy that would work with most servers (no authentication) must never be
//! chosen silently, and certificate verification exists for Ed25519 only (no ECDSA or RSA verifier).
//! The three options are refused on `http://` URLs, and `--sni` is allowed only with https; these
//! checks need the URL's scheme and are done by [`Options::check_scheme`].
use crate::hex::{self, HexError};
use crate::http::{FieldError, Scheme};

/// How the server is to be authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust<'a> {
    /// `--insecure`: nobody is authenticated.
    Insecure,
    /// `--pin HEX`: SHA-256 of the server's leaf certificate (DER).
    Pin([u8; 32]),
    /// `--ca-ed25519 HEX`: a trust-anchor certificate (DER, hex encoded, still undecoded).
    CaHex(&'a str),
}

/// The options about TLS, which `wget` and `curl` have in common.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TlsOptions<'a> {
    pub trust: Option<Trust<'a>>,
    pub sni: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options<'a> {
    pub show_body: bool,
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
    /// `--ca-ed25519` is not a hex string (the certificate itself is checked when it is used).
    BadCa(HexError),
    /// A TLS option on an `http://` URL.
    TlsOptionOnHttp,
    /// `https://` without `--insecure`, `--pin` or `--ca-ed25519`.
    HttpsNeedsPolicy,
    /// `curl -X` with something that is not a method, or with CONNECT.
    BadMethod,
    /// `curl -H` with something that is not a header, or with one that is not the caller's.
    BadHeader(FieldError),
    /// `curl -d @FILE`: the tool cannot open files. `--data-raw` sends a value that begins with `@`.
    DataFromFile,
    /// More headers or pieces of data than are kept.
    TooMany,
}

impl<'a> TlsOptions<'a> {
    /// Takes the option `a`, with its value from `args`, if it is one of these. False if it is not.
    pub fn take(
        &mut self,
        a: &str,
        args: &mut impl Iterator<Item = &'a str>,
    ) -> Result<bool, OptError> {
        let trust = match a {
            "--insecure" => Trust::Insecure,
            "--pin" => {
                let v = args.next().ok_or(OptError::MissingValue)?;
                Trust::Pin(hex::decode32(v).map_err(OptError::BadPin)?)
            }
            "--ca-ed25519" => {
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
                Trust::CaHex(v)
            }
            "--sni" => {
                let v = args.next().ok_or(OptError::MissingValue)?;
                if self.sni.replace(v).is_some() {
                    return Err(OptError::Conflict);
                }
                return Ok(true);
            }
            _ => return Ok(false),
        };
        if self.trust.replace(trust).is_some() {
            return Err(OptError::Conflict);
        }
        Ok(true)
    }

    /// Cross-checks the options against the URL's scheme.
    pub fn check_scheme(&self, scheme: Scheme) -> Result<(), OptError> {
        match scheme {
            Scheme::Http if self.trust.is_some() || self.sni.is_some() => {
                Err(OptError::TlsOptionOnHttp)
            }
            Scheme::Https if self.trust.is_none() => Err(OptError::HttpsNeedsPolicy),
            _ => Ok(()),
        }
    }
}

pub fn parse<'a>(mut args: impl Iterator<Item = &'a str>) -> Result<Options<'a>, OptError> {
    let mut show_body = false;
    let mut tls = TlsOptions::default();
    let mut url = None;
    while let Some(a) = args.next() {
        if tls.take(a, &mut args)? {
            continue;
        }
        match a {
            "-p" if show_body => return Err(OptError::Conflict),
            "-p" => show_body = true,
            _ if a.starts_with('-') => return Err(OptError::UnknownOption),
            _ => {
                if url.replace(a).is_some() {
                    return Err(OptError::ExtraArgument);
                }
            }
        }
    }
    Ok(Options {
        show_body,
        trust: tls.trust,
        sni: tls.sni,
        url: url.ok_or(OptError::NoUrl)?,
    })
}

impl<'a> Options<'a> {
    pub fn tls(&self) -> TlsOptions<'a> {
        TlsOptions {
            trust: self.trust,
            sni: self.sni,
        }
    }

    /// Cross-checks the options against the URL's scheme.
    pub fn check_scheme(&self, scheme: Scheme) -> Result<(), OptError> {
        self.tls().check_scheme(scheme)
    }
}
