//! One http:// or https:// connection, for the tools that fetch something (`wget`, `curl`). What goes
//! wrong is reported and ends the program: these are functions for a command-line tool.
use crate::*;
use core::sync::atomic::{AtomicBool, Ordering};
use net::http::{Head, Host, MAX_HEAD, Scheme, Url};
use net::printable::{self, Printable};
use net::wget_opts::{OptError, TlsOptions, Trust};
use tls::CipherSuite;
use tls::client::{Buffers, Client, Event, Seed};
use tls::config::{Config, TimeSource, VerifyPolicy};

const TIMEOUT_MS: u64 = 15_000;
/// The kernel's entropy call refuses more than this per request.
const SEED_LEN: usize = 96;
const HS_LEN: usize = 16 * 1024;
const OUT_LEN: usize = 17 * 1024;
const PLAIN_LEN: usize = 16 * 1024;

/// Largest trust anchor, a DER certificate.
const ANCHOR_LEN: usize = 512;

static mut CLIENT_MEM: ClientMem = ClientMem {
    rx: [0; tls::record::MAX_RECORD],
    hs: [0; HS_LEN],
    anchor: [0; ANCHOR_LEN],
    anchors: [&[]],
};
static mut IO_MEM: IoMem = IoMem {
    out: [0; OUT_LEN],
    plain: [0; PLAIN_LEN],
    net: [0; 4096],
};
/// Set by the one https connection a process can make: it has the two statics above for good.
static TAKEN: AtomicBool = AtomicBool::new(false);

struct ClientMem {
    rx: [u8; tls::record::MAX_RECORD],
    hs: [u8; HS_LEN],
    anchor: [u8; ANCHOR_LEN],
    /// The part of `anchor` that is in use, as the engine wants it.
    anchors: [&'static [u8]; 1],
}

struct IoMem {
    /// Records the engine wants sent.
    out: [u8; OUT_LEN],
    /// The last decrypted record, drained by `recv`.
    plain: [u8; PLAIN_LEN],
    /// Bytes read from the socket and not yet handed to the engine.
    net: [u8; 4096],
}

#[derive(Debug)]
pub enum ConnError {
    Net(i64),
    Tls(tls::Error),
    /// The TCP stream ended without the TLS close_notify: the data may have been cut off.
    EofWithoutCloseNotify,
}

struct TlsConn<'a> {
    c: Client<'a>,
    h: u64,
    io: &'static mut IoMem,
    plain: (usize, usize),
    net: (usize, usize),
}

enum Drive {
    Progress,
    App(usize),
    Closed,
}

impl TlsConn<'_> {
    fn send_wire(&mut self, n: usize) -> Result<(), ConnError> {
        let r = sock_send_all(self.h, &self.io.out[..n], TIMEOUT_MS);
        if r < 0 {
            Err(ConnError::Net(r))
        } else {
            Ok(())
        }
    }

    fn drive(&mut self) -> Result<Drive, ConnError> {
        match self.c.poll(&mut self.io.out) {
            Ok(Event::NeedInput) => {
                if self.net.0 == self.net.1 {
                    let n = sock_recv(self.h, &mut self.io.net, TIMEOUT_MS);
                    if n < 0 {
                        return Err(ConnError::Net(n));
                    }
                    if n == 0 {
                        return Err(ConnError::EofWithoutCloseNotify);
                    }
                    self.net = (0, n as usize);
                }
                let taken = self.c.feed(&self.io.net[self.net.0..self.net.1]);
                if taken == 0 {
                    return Err(ConnError::Tls(tls::Error::BufferFull));
                }
                self.net.0 += taken;
                Ok(Drive::Progress)
            }
            Ok(Event::Send(n)) => {
                self.send_wire(n)?;
                Ok(Drive::Progress)
            }
            Ok(Event::AppData(d)) => {
                let n = d.len();
                self.io.plain[..n].copy_from_slice(d);
                Ok(Drive::App(n))
            }
            Ok(Event::Closed) => Ok(Drive::Closed),
            Err(e) => {
                // best effort: tell the peer why, then report
                if let Ok(n) = self.c.take_alert(&mut self.io.out)
                    && n > 0
                {
                    let _ = self.send_wire(n);
                }
                Err(ConnError::Tls(e))
            }
        }
    }

    fn handshake(&mut self) -> Result<(), ConnError> {
        while !self.c.is_connected() {
            if let Drive::Closed = self.drive()? {
                return Err(ConnError::Tls(tls::Error::Closed));
            }
        }
        Ok(())
    }

    fn send_all(&mut self, mut data: &[u8]) -> Result<(), ConnError> {
        while !data.is_empty() {
            let (used, wrote) = self
                .c
                .send(data, &mut self.io.out)
                .map_err(ConnError::Tls)?;
            self.send_wire(wrote)?;
            data = &data[used..];
        }
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, ConnError> {
        if buf.is_empty() {
            return Err(ConnError::Net(errno::EINVAL));
        }
        loop {
            if self.plain.0 < self.plain.1 {
                let n = buf.len().min(self.plain.1 - self.plain.0);
                buf[..n].copy_from_slice(&self.io.plain[self.plain.0..self.plain.0 + n]);
                self.plain.0 += n;
                return Ok(n);
            }
            match self.drive()? {
                Drive::Progress | Drive::App(0) => {}
                Drive::App(n) => self.plain = (0, n),
                Drive::Closed => return Ok(0),
            }
        }
    }

    fn close(&mut self) {
        if let Ok(n) = self.c.close(&mut self.io.out) {
            let _ = self.send_wire(n);
        }
    }
}

/// The socket, with the TLS engine on top of it for https.
pub struct Conn<'a> {
    h: u64,
    tls: Option<TlsConn<'a>>,
}

impl Conn<'_> {
    pub fn send_all(&mut self, data: &[u8]) -> Result<(), ConnError> {
        if let Some(t) = &mut self.tls {
            return t.send_all(data);
        }
        let r = sock_send_all(self.h, data, TIMEOUT_MS);
        if r < 0 {
            Err(ConnError::Net(r))
        } else {
            Ok(())
        }
    }

    /// 0 at the end.
    pub fn recv(&mut self, buf: &mut [u8]) -> Result<usize, ConnError> {
        if let Some(t) = &mut self.tls {
            return t.recv(buf);
        }
        let n = sock_recv(self.h, buf, TIMEOUT_MS);
        if n < 0 {
            Err(ConnError::Net(n))
        } else {
            Ok(n as usize)
        }
    }

    /// Tells a TLS peer that nothing more comes.
    pub fn close(&mut self) {
        if let Some(t) = &mut self.tls {
            t.close();
        }
    }
}

/// Prints what a server sent. Unless it is to be shown as it came, characters that a terminal would obey
/// are replaced ([`net::printable`]).
pub struct Output {
    tool: Tool,
    filter: Option<Printable>,
}

impl Output {
    fn write(&self, data: &[u8]) {
        if let Err(e) = printable::write_all(data, errno::EIO, |d| write(1, d)) {
            self.tool.fail("cannot write the output", e)
        }
    }

    pub fn print(&mut self, mut data: &[u8]) {
        let mut out = [0u8; 1024];
        while !data.is_empty() {
            let Some(f) = &mut self.filter else {
                return self.write(data);
            };
            let (taken, n) = f.feed(data, &mut out);
            self.write(&out[..n]);
            data = &data[taken..];
        }
    }

    /// Nothing more comes.
    pub fn end(&mut self) {
        if let Some(f) = &mut self.filter {
            let rest = f.end();
            self.write(rest);
        }
    }
}

/// The program, by the name it puts in front of its messages.
#[derive(Clone, Copy)]
pub struct Tool(pub &'static str);

impl Tool {
    pub fn fail(self, what: &str, code: i64) -> ! {
        uprintln!("{}: {what} (error {code})", self.0);
        exit(1)
    }

    /// For what the server sends; `raw`: as it comes.
    pub fn output(self, raw: bool) -> Output {
        Output {
            tool: self,
            filter: (!raw).then(Printable::default),
        }
    }

    pub fn fail_conn(self, what: &str, e: ConnError) -> ! {
        match e {
            ConnError::Net(code) => self.fail(what, code),
            ConnError::Tls(e) => uprintln!("{}: {what}: TLS error {e:?}", self.0),
            ConnError::EofWithoutCloseNotify => uprintln!(
                "{}: {what}: the connection ended without a TLS close_notify (possible truncation attack)",
                self.0
            ),
        }
        exit(1)
    }

    pub fn bad_option(self, e: OptError) -> ! {
        let t = self.0;
        match e {
            OptError::HttpsNeedsPolicy => uprintln!(
                "{t}: https needs one of --pin SHA256HEX, --ca-ed25519 CERTHEX or --insecure.\n\
                 {t}: there is no default: certificate signatures are verified for Ed25519 only (no\n\
                 {t}: ECDSA or RSA verifier exists), so most public sites cannot be verified, and\n\
                 {t}: --insecure means nobody is authenticated."
            ),
            OptError::TlsOptionOnHttp => uprintln!(
                "{t}: --insecure, --pin, --ca-ed25519 and --sni apply to https:// URLs only"
            ),
            e => uprintln!("{t}: bad arguments: {e:?}"),
        }
        exit(2)
    }

    pub fn url(self, text: &str) -> Url<'_> {
        Url::parse(text).unwrap_or_else(|e| {
            uprintln!("{}: bad URL: {e:?}", self.0);
            exit(2)
        })
    }

    /// Connects to the server of `url` and, for https, authenticates it as `opts` say, which must fit
    /// the scheme. One https connection per process.
    pub fn connect<'a>(self, url: &Url<'a>, opts: &TlsOptions<'a>) -> Conn<'a> {
        let t = self.0;
        if let Err(e) = opts.check_scheme(url.scheme) {
            self.bad_option(e)
        }
        let sni = match (opts.sni, url.host) {
            (Some(n), _) | (None, Host::Name(n)) => n,
            (None, Host::Addr(_)) if url.scheme == Scheme::Http => "",
            (None, Host::Addr(_)) => {
                uprintln!(
                    "{t}: an https URL with an IP address needs --sni NAME (SNI and certificate matching use a DNS name)"
                );
                exit(2)
            }
        };
        let ip = match url.host {
            Host::Addr(ip) => ip,
            Host::Name(n) => match net_resolve(n, TIMEOUT_MS) {
                Ok(ip) => ip,
                Err(e) => self.fail("name lookup failed", e),
            },
        };
        let h = net_socket();
        if h < 0 {
            self.fail("socket", h);
        }
        let h = h as u64;
        let trust = match (url.scheme, opts.trust) {
            (Scheme::Http, _) => None,
            (Scheme::Https, None) => self.bad_option(OptError::HttpsNeedsPolicy),
            (Scheme::Https, trust) => trust,
        };
        let tls = trust.map(|trust| self.tls_client(trust, sni));
        let r = sock_connect(h, ip, url.port, TIMEOUT_MS);
        if r < 0 {
            self.fail("connect failed", r);
        }
        let Some((c, io)) = tls else {
            return Conn { h, tls: None };
        };
        let mut conn = TlsConn {
            c,
            h,
            io,
            plain: (0, 0),
            net: (0, 0),
        };
        if let Err(e) = conn.handshake() {
            self.fail_conn("TLS handshake failed", e);
        }
        let Some(suite) = conn.c.cipher_suite() else {
            uprintln!("{t}: internal error: connected without a cipher suite");
            exit(1)
        };
        uprintln!(
            "{t}: TLS 1.3 {suite:?}, server authentication: {:?}",
            conn.c.authentication()
        );
        Conn { h, tls: Some(conn) }
    }

    fn tls_client<'a>(self, trust: Trust<'a>, sni: &'a str) -> (Client<'a>, &'static mut IoMem) {
        let t = self.0;
        if TAKEN.swap(true, Ordering::AcqRel) {
            self.fail("a second https connection", errno::EMFILE);
        }
        // SAFETY: TAKEN lets one call per process get here, and nothing else touches the statics.
        let (cm, io) = unsafe {
            (
                &mut *core::ptr::addr_of_mut!(CLIENT_MEM),
                &mut *core::ptr::addr_of_mut!(IO_MEM),
            )
        };
        let ClientMem {
            rx,
            hs,
            anchor,
            anchors,
        } = cm;
        let policy = match trust {
            Trust::Insecure => {
                uprintln!(
                    "{t}: WARNING: --insecure: the server is NOT authenticated. Anyone on the path can read\n\
                     {t}: and change this connection; only passive eavesdroppers are kept out."
                );
                VerifyPolicy::InsecureNoAuthentication
            }
            Trust::Pin(fingerprint) => {
                uprintln!(
                    "{t}: pinned: the server is identified by its certificate hash only; host name and validity are not checked"
                );
                VerifyPolicy::PinSha256 { fingerprint }
            }
            Trust::CaHex(h) => {
                let n = net::hex::decode(h, anchor).unwrap_or_else(|e| {
                    uprintln!(
                        "{t}: --ca-ed25519: {e:?} (a certificate over {ANCHOR_LEN} bytes does not fit)"
                    );
                    exit(2)
                });
                uprintln!(
                    "{t}: no trusted clock: certificate validity periods are NOT checked (expired certificates are accepted)"
                );
                *anchors = [&anchor[..n]];
                VerifyPolicy::Verify {
                    anchors,
                    time: TimeSource::NoTrustedClockSkipValidity,
                }
            }
        };
        let mut seed_bytes = [0u8; SEED_LEN];
        if let Err(e) = getrandom(&mut seed_bytes) {
            if e == errno::ENOTSUP {
                uprintln!(
                    "{t}: https refused: the kernel has no entropy source (attach virtio-rng); there is no fallback"
                );
            } else {
                uprintln!("{t}: entropy request failed (error {e})");
            }
            exit(1)
        }
        let mut seed = Seed {
            random: [0; 32],
            session_id: [0; 32],
            x25519_secret: [0; 32],
        };
        seed.random.copy_from_slice(&seed_bytes[..32]);
        seed.session_id.copy_from_slice(&seed_bytes[32..64]);
        seed.x25519_secret.copy_from_slice(&seed_bytes[64..]);
        seed_bytes.fill(0);
        core::hint::black_box(&seed_bytes);
        let cfg = Config {
            server_name: sni,
            suites: &[
                CipherSuite::Chacha20Poly1305Sha256,
                CipherSuite::Aes128GcmSha256,
                CipherSuite::Aes256GcmSha384,
            ],
            policy,
        };
        match Client::new(cfg, seed, Buffers { rx, hs }) {
            Ok(c) => (c, io),
            Err(e) => {
                uprintln!("{t}: TLS setup refused: {e:?}");
                exit(2)
            }
        }
    }

    /// Reads the head of the response into `buf`. Returns it and how much of `buf` is filled: what
    /// follows the head is the beginning of the body.
    pub fn read_head(self, conn: &mut Conn<'_>, buf: &mut [u8; MAX_HEAD]) -> (Head, usize) {
        let mut filled = 0;
        loop {
            let n = match conn.recv(&mut buf[filled..]) {
                Ok(n) => n,
                Err(e) => self.fail_conn("receive failed", e),
            };
            if n == 0 {
                uprintln!(
                    "{}: connection closed before the response head ended",
                    self.0
                );
                exit(1)
            }
            filled += n;
            match Head::parse(&buf[..filled]) {
                Ok(Some(hd)) => return (hd, filled),
                Ok(None) => {}
                Err(e) => {
                    uprintln!("{}: bad response: {e:?}", self.0);
                    exit(1)
                }
            }
        }
    }
}
