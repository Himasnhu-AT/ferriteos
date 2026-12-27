//! Command line of the `curl` tool, parsed without a process around it so every rule is tested.
//!
//!   curl [-i | -I] [-f] [--raw] [-X METHOD] [-H 'NAME: VALUE']... [-d DATA]... [TLS OPTIONS] URL
//!
//! The options mean what they mean to the well-known tool of that name, except `--raw`; what is not
//! known is refused.
//! `-X`, `-H` and `-d` may have their value attached (`-XPOST`). The TLS options are those of `wget`
//! ([`TlsOptions`]).
use crate::http::{self, ReqBody};
use crate::wget_opts::{OptError, TlsOptions};

/// Headers, and pieces of data, one command line can have.
pub const MAX_REPEAT: usize = 16;

/// The values of an option that can be repeated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct List<T> {
    items: [T; MAX_REPEAT],
    n: usize,
}

impl<T: Copy> List<T> {
    fn new(empty: T) -> List<T> {
        List {
            items: [empty; MAX_REPEAT],
            n: 0,
        }
    }

    fn push(&mut self, v: T) -> Result<(), OptError> {
        *self.items.get_mut(self.n).ok_or(OptError::TooMany)? = v;
        self.n += 1;
        Ok(())
    }

    pub fn get(&self) -> &[T] {
        &self.items[..self.n]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options<'a> {
    /// `-X`, or HEAD with `-I`, POST with data, GET otherwise.
    pub method: &'a str,
    /// `-i` or `-I`: print the response head.
    pub show_head: bool,
    /// `-f`: a status of 400 or more is a failure.
    pub fail: bool,
    /// `--raw`: print what comes as it is, control characters too.
    pub raw: bool,
    pub headers: List<(&'a str, &'a str)>,
    /// The pieces of the body, which are sent with `&` between them.
    pub data: List<&'a str>,
    pub tls: TlsOptions<'a>,
    pub url: &'a str,
}

impl<'a> Options<'a> {
    /// What the head of the request says about its body. The methods that ask for one say so also when
    /// it is empty.
    pub fn body(&self) -> Option<ReqBody<'static>> {
        let data = self.data.get();
        if data.is_empty() {
            let empty = ReqBody {
                len: 0,
                content_type: None,
            };
            return matches!(self.method, "POST" | "PUT" | "PATCH").then_some(empty);
        }
        let len: usize = data.iter().map(|d| d.len()).sum();
        Some(ReqBody {
            len: (len + data.len() - 1) as u64,
            content_type: Some("application/x-www-form-urlencoded"),
        })
    }

    /// The body in pieces, in the order they are sent.
    pub fn body_parts(&self) -> impl Iterator<Item = &'a str> {
        let data = self.data;
        (0..data.n).flat_map(move |i| [if i > 0 { "&" } else { "" }, data.items[i]])
    }
}

/// Sets a switch that may be given once.
fn once(flag: &mut bool) -> Result<(), OptError> {
    if core::mem::replace(flag, true) {
        return Err(OptError::Conflict);
    }
    Ok(())
}

pub fn parse<'a>(mut args: impl Iterator<Item = &'a str>) -> Result<Options<'a>, OptError> {
    let (mut include, mut head, mut fail, mut raw) = (false, false, false, false);
    let mut method = None;
    let mut headers = List::new(("", ""));
    let mut data = List::new("");
    let mut tls = TlsOptions::default();
    let mut url = None;
    while let Some(a) = args.next() {
        if tls.take(a, &mut args)? {
            continue;
        }
        // "-XPOST" is "-X POST"
        let (name, attached) = match a.as_bytes() {
            [b'-', b'X' | b'H' | b'd', _, ..] if a.is_char_boundary(2) => (&a[..2], Some(&a[2..])),
            _ => (a, None),
        };
        let mut value = || {
            attached
                .or_else(|| args.next())
                .ok_or(OptError::MissingValue)
        };
        match name {
            "-i" | "--include" => once(&mut include)?,
            "-I" | "--head" => once(&mut head)?,
            "-f" | "--fail" => once(&mut fail)?,
            "--raw" => once(&mut raw)?,
            "-X" | "--request" => {
                let v = value()?;
                if !http::valid_method(v) {
                    return Err(OptError::BadMethod);
                }
                if method.replace(v).is_some() {
                    return Err(OptError::Conflict);
                }
            }
            "-H" | "--header" => {
                headers.push(http::parse_field(value()?).map_err(OptError::BadHeader)?)?;
            }
            "-d" | "--data" => {
                let v = value()?;
                if v.starts_with('@') {
                    return Err(OptError::DataFromFile);
                }
                data.push(v)?;
            }
            "--data-raw" => data.push(value()?)?,
            _ if a.starts_with('-') => return Err(OptError::UnknownOption),
            _ => {
                if url.replace(a).is_some() {
                    return Err(OptError::ExtraArgument);
                }
            }
        }
    }
    if head && (method.is_some() || data.n > 0) {
        return Err(OptError::Conflict);
    }
    let default = match (head, data.n) {
        (true, _) => "HEAD",
        (false, 0) => "GET",
        (false, _) => "POST",
    };
    Ok(Options {
        method: method.unwrap_or(default),
        show_head: include || head,
        fail,
        raw,
        headers,
        data,
        tls,
        url: url.ok_or(OptError::NoUrl)?,
    })
}
