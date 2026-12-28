#![no_std]
#![no_main]

use net::http::{Body, BodyError, Head, Host, MAX_HEAD, Scheme, Url};
use net::wget_opts::{self, OptError, Trust};
use tls::CipherSuite;
use tls::client::{Buffers, Client, Event, Seed};
use tls::config::{Config, TimeSource, VerifyPolicy};
use userland::*;

/// wget: fetches one http:// or https:// URL (no redirects followed) and reports what arrived.
///   wget [-p] [--sni NAME] [--insecure | --pin SHA256HEX | --ca-ed25519 CERTHEX] URL
///   -p                 also prints the body
///   --pin HEX          https: the server's leaf certificate must have this SHA-256 (DER) and be Ed25519
///   --ca-ed25519 HEX   https: trust anchor, a DER certificate in hex; the chain must be Ed25519 only
///   --insecure         https: no authentication at all (prints a warning)
///   --sni NAME         https: the DNS name for SNI and certificate matching (required for an IP URL)
/// https needs exactly one of the three trust options: there is no default and no silent fallback.
/// ECDSA and RSA certificates cannot be verified (no such verifier exists), so most public sites
/// work only with --insecure. The kernel has no trusted wall clock, so with --ca-ed25519 the validity
/// period of the certificates is NOT checked (said on every run).
/// Prints "wget: HTTP <status>, <n> bytes, crc32 <hex>". Exit 0 for a complete 2xx response, 1 for
/// anything else (a redirect shows its Location), 2 for bad usage.
const TIMEOUT_MS: u64 = 15_000;
/// Random bytes for one handshake: hello random, session id, x25519 secret, P-256 key material.
const SEED_LEN: usize = 32 + 32 + 32 + 48;
const HS_LEN: usize = 16 * 1024;
const OUT_LEN: usize = 17 * 1024;
const PLAIN_LEN: usize = 16 * 1024;

fn usage() -> ! {
    print(
        "usage: wget [-p] [--sni NAME] [--insecure | --pin SHA256HEX | --ca-ed25519 CERTHEX] URL\n",
    );
    exit(2)
}

fn fail(what: &str, code: i64) -> ! {
    uprintln!("wget: {what} (error {code})");
    exit(1)
}

fn crc32(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc
}

// SAFETY (both statics): wget is a single-threaded process; each static is borrowed exactly once,
// in `_start`, through a raw pointer, and the borrow lives for the rest of the process.
static mut CLIENT_MEM: ClientMem = ClientMem {
    rx: [0; tls::record::MAX_RECORD],
    hs: [0; HS_LEN],
};
static mut IO_MEM: IoMem = IoMem {
    out: [0; OUT_LEN],
    plain: [0; PLAIN_LEN],
    net: [0; 4096],
};

struct ClientMem {
    rx: [u8; tls::record::MAX_RECORD],
    hs: [u8; HS_LEN],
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
enum ConnError {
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
struct Conn<'a> {
    h: u64,
    tls: Option<TlsConn<'a>>,
}

impl Conn<'_> {
    fn send_all(&mut self, data: &[u8]) -> Result<(), ConnError> {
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

    fn recv(&mut self, buf: &mut [u8]) -> Result<usize, ConnError> {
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
}

fn fail_conn(what: &str, e: ConnError) -> ! {
    match e {
        ConnError::Net(code) => fail(what, code),
        ConnError::Tls(e) => {
            uprintln!("wget: {what}: TLS error {e:?}");
            exit(1)
        }
        ConnError::EofWithoutCloseNotify => {
            uprintln!(
                "wget: {what}: the connection ended without a TLS close_notify (possible truncation attack)"
            );
            exit(1)
        }
    }
}

fn opt_error(e: OptError) -> ! {
    match e {
        OptError::HttpsNeedsPolicy => print(
            "wget: https needs one of --pin SHA256HEX, --ca-ed25519 CERTHEX or --insecure.\n\
             wget: there is no default: certificate signatures are verified for Ed25519 only (no\n\
             wget: ECDSA or RSA verifier exists), so most public sites cannot be verified, and\n\
             wget: --insecure means nobody is authenticated.\n",
        ),
        OptError::TlsOptionOnHttp => {
            print("wget: --insecure, --pin, --ca-ed25519 and --sni apply to https:// URLs only\n")
        }
        e => uprintln!("wget: bad arguments: {e:?}"),
    }
    exit(2)
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    stdio::attach();
    let Ok(a) = args(ptr, len) else { usage() };
    let opts = match wget_opts::parse(a.iter()) {
        Ok(o) => o,
        Err(OptError::NoUrl) => usage(),
        Err(e) => opt_error(e),
    };
    let show = opts.show_body;
    let url = match Url::parse(opts.url) {
        Ok(u) => u,
        Err(e) => {
            uprintln!("wget: bad URL: {e:?}");
            exit(2)
        }
    };
    if let Err(e) = opts.check_scheme(url.scheme) {
        opt_error(e)
    }
    let ip = match url.host {
        Host::Addr(ip) => ip,
        Host::Name(n) => match net_resolve(n, TIMEOUT_MS) {
            Ok(ip) => ip,
            Err(e) => fail("name lookup failed", e),
        },
    };
    let mut anchor = [0u8; 512];
    let mut anchor_len = 0;
    let mut sni = "";
    if url.scheme == Scheme::Https {
        sni = match (opts.sni, url.host) {
            (Some(n), _) => n,
            (None, Host::Name(n)) => n,
            (None, Host::Addr(_)) => {
                print(
                    "wget: an https URL with an IP address needs --sni NAME (SNI and certificate matching use a DNS name)\n",
                );
                exit(2)
            }
        };
        match opts.trust {
            Some(Trust::Insecure) => print(
                "wget: WARNING: --insecure: the server is NOT authenticated. Anyone on the path can read\n\
                 wget: and change this connection; only passive eavesdroppers are kept out.\n",
            ),
            Some(Trust::Pin(_)) => print(
                "wget: pinned: the server is identified by its certificate hash only; host name and validity are not checked\n",
            ),
            Some(Trust::CaHex(h)) => {
                anchor_len = match net::hex::decode(h, &mut anchor) {
                    Ok(n) => n,
                    Err(e) => {
                        uprintln!(
                            "wget: --ca-ed25519: {e:?} (a certificate over {} bytes does not fit)",
                            anchor.len()
                        );
                        exit(2)
                    }
                };
                print(
                    "wget: no trusted clock: certificate validity periods are NOT checked (expired certificates are accepted)\n",
                );
            }
            None => opt_error(OptError::HttpsNeedsPolicy),
        }
    }
    let h = net_socket();
    if h < 0 {
        fail("socket", h);
    }
    let h = h as u64;
    let r = sock_connect(h, ip, url.port, TIMEOUT_MS);
    if r < 0 {
        fail("connect failed", r);
    }
    let anchors = [&anchor[..anchor_len]];
    let mut conn = if url.scheme == Scheme::Https {
        let mut seed_bytes = [0u8; SEED_LEN];
        if let Err(e) = getrandom(&mut seed_bytes) {
            if e == errno::ENOTSUP {
                print(
                    "wget: https refused: the kernel has no entropy source (attach virtio-rng); there is no fallback\n",
                );
            } else {
                uprintln!("wget: entropy request failed (error {e})");
            }
            exit(1)
        }
        let mut seed = Seed {
            random: [0; 32],
            session_id: [0; 32],
            x25519_secret: [0; 32],
            p256_random: [0; 48],
        };
        seed.random.copy_from_slice(&seed_bytes[..32]);
        seed.session_id.copy_from_slice(&seed_bytes[32..64]);
        seed.x25519_secret.copy_from_slice(&seed_bytes[64..96]);
        seed.p256_random.copy_from_slice(&seed_bytes[96..]);
        seed_bytes.fill(0);
        core::hint::black_box(&seed_bytes);
        let policy = match opts.trust {
            Some(Trust::Insecure) => VerifyPolicy::InsecureNoAuthentication,
            Some(Trust::Pin(fingerprint)) => VerifyPolicy::PinSha256 { fingerprint },
            Some(Trust::CaHex(_)) => VerifyPolicy::Verify {
                anchors: &anchors,
                time: TimeSource::NoTrustedClockSkipValidity,
            },
            None => opt_error(OptError::HttpsNeedsPolicy),
        };
        let cfg = Config {
            server_name: sni,
            suites: &[
                CipherSuite::Chacha20Poly1305Sha256,
                CipherSuite::Aes128GcmSha256,
                CipherSuite::Aes256GcmSha384,
            ],
            policy,
        };
        // SAFETY: see the note above the statics: single-threaded, each borrowed once, here.
        let (cm, io) = unsafe {
            (
                &mut *core::ptr::addr_of_mut!(CLIENT_MEM),
                &mut *core::ptr::addr_of_mut!(IO_MEM),
            )
        };
        let c = match Client::new(
            cfg,
            seed,
            Buffers {
                rx: &mut cm.rx,
                hs: &mut cm.hs,
            },
        ) {
            Ok(c) => c,
            Err(e) => {
                uprintln!("wget: TLS setup refused: {e:?}");
                exit(2)
            }
        };
        let mut t = TlsConn {
            c,
            h,
            io,
            plain: (0, 0),
            net: (0, 0),
        };
        if let Err(e) = t.handshake() {
            fail_conn("TLS handshake failed", e);
        }
        let Some(suite) = t.c.cipher_suite() else {
            print("wget: internal error: connected without a cipher suite\n");
            exit(1)
        };
        uprintln!(
            "wget: TLS 1.3 {suite:?}, server authentication: {:?}",
            t.c.authentication()
        );
        Conn { h, tls: Some(t) }
    } else {
        Conn { h, tls: None }
    };
    let mut req = [0u8; 1400];
    let Some(n) = url.request("ferrite-wget", &mut req) else {
        print("wget: request too long\n");
        exit(2)
    };
    if let Err(e) = conn.send_all(&req[..n]) {
        fail_conn("send failed", e);
    }
    // the response head
    let mut head = [0u8; MAX_HEAD];
    let mut filled = 0;
    let hd = loop {
        let n = match conn.recv(&mut head[filled..]) {
            Ok(n) => n,
            Err(e) => fail_conn("receive failed", e),
        };
        if n == 0 {
            print("wget: connection closed before the response head ended\n");
            exit(1)
        }
        filled += n;
        match Head::parse(&head[..filled]) {
            Ok(Some(hd)) => break hd,
            Ok(None) => {}
            Err(e) => {
                uprintln!("wget: bad response: {e:?}");
                exit(1)
            }
        }
    };
    if let Some((a, b)) = hd.location
        && let Ok(l) = core::str::from_utf8(&head[a..b])
    {
        uprintln!("wget: Location: {l}");
    }
    let mut body = Body::new(&hd);
    let mut crc = !0u32;
    let mut done = false;
    let account = |chunk: &[u8], body: &mut Body, crc: &mut u32| -> bool {
        if show {
            print_bytes(chunk);
        }
        *crc = crc32(*crc, chunk);
        match body.feed(chunk.len()) {
            Ok(d) => d,
            Err(BodyError::TooMuch) => {
                print("wget: the server sent more than its Content-Length\n");
                exit(1)
            }
            Err(BodyError::Truncated) => exit(1),
        }
    };
    if filled > hd.len {
        done = account(&head[hd.len..filled], &mut body, &mut crc);
    }
    let mut buf = [0u8; 4096];
    while !done {
        let n = match conn.recv(&mut buf) {
            Ok(n) => n,
            Err(e) => fail_conn("receive failed", e),
        };
        if n == 0 {
            break;
        }
        done = account(&buf[..n], &mut body, &mut crc);
    }
    if let Some(t) = &mut conn.tls {
        t.close();
    }
    if body.finish().is_err() {
        uprintln!(
            "wget: connection closed after {} bytes: the body is incomplete",
            body.received
        );
        exit(1)
    }
    uprintln!(
        "wget: HTTP {}, {} bytes, crc32 {:08x}",
        hd.status,
        body.received,
        !crc
    );
    exit(if (200..300).contains(&hd.status) {
        0
    } else {
        1
    })
}
