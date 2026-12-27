#![no_std]
#![no_main]

use tls::CipherSuite;
use tls::client::{Buffers, Event};
use tls::server::{Server, ServerConfig, ServerSeed, flight_len};
use userland::errno::*;
use userland::*;

/// nc: a minimal netcat for TCP. Arguments only (it does not read the console).
///   nc [--tls] -l PORT [WORD...]   accept one connection, send the words joined by spaces, print what
///                                  arrives until it closes
///   nc HOST PORT [WORD...]         connect, send the words, print the reply until it closes
/// With --tls the connection is TLS 1.3 only. nc makes an Ed25519 key for this one run and prints the
/// SHA-256 of its self-signed certificate: a client that compares it (wget --pin) knows whom it talks to.
/// HOST is a dotted IPv4 address or a name. A refused connection is retried for 2 s (the peer may
/// still be starting). Exit 0 on success, 1 on a network error, 2 on bad usage.
const TIMEOUT_MS: u64 = 10_000;
/// The name in the certificate of --tls.
const TLS_NAME: &str = "ferrite";
/// Random bytes for --tls: the signing key, the hello's random, and the two key exchange secrets.
const RANDOM_LEN: usize = 32 + 32 + 32 + 48;
/// Longest handshake message taken from a client.
const HS_LEN: usize = 8 * 1024;

/// Working memory of --tls: 31 KiB of the 128 KiB stack.
struct TlsMem {
    rx: [u8; tls::record::MAX_RECORD],
    hs: [u8; HS_LEN],
    out: [u8; 2048],
    net: [u8; 4096],
}

fn usage() -> ! {
    print("usage: nc [--tls] -l PORT [WORD...] | nc HOST PORT [WORD...]\n");
    exit(2)
}

fn fail(what: &str, code: i64) -> ! {
    uprintln!("nc: {what} failed (error {code})");
    exit(1)
}

fn dump(h: u64) -> u64 {
    let mut buf = [0u8; 1024];
    let mut total = 0u64;
    loop {
        let n = sock_recv(h, &mut buf, TIMEOUT_MS);
        if n < 0 {
            fail("receive", n);
        }
        if n == 0 {
            return total;
        }
        write(1, &buf[..n as usize]);
        total += n as u64;
    }
}

/// The words from argument `from` on, joined by spaces, in `buf`.
fn message<'b>(a: &spawnargs::Args, from: usize, buf: &'b mut [u8; 256]) -> &'b [u8] {
    let mut n = 0;
    for i in from..a.len() {
        let w = a.get(i).unwrap_or("").as_bytes();
        if n + w.len() + 1 > buf.len() {
            usage();
        }
        if i > from {
            buf[n] = b' ';
            n += 1;
        }
        buf[n..n + w.len()].copy_from_slice(w);
        n += w.len();
    }
    &buf[..n]
}

fn send(h: u64, data: &[u8]) {
    let r = sock_send_all(h, data, TIMEOUT_MS);
    if r < 0 {
        fail("send", r);
    }
}

fn listen(port: u16) -> u64 {
    let s = net_socket();
    if s < 0 {
        fail("socket", s);
    }
    let r = sock_bind(s as u64, [0; 4], port);
    if r < 0 {
        fail("bind", r);
    }
    let r = sock_listen(s as u64, 1);
    if r < 0 {
        fail("listen", r);
    }
    s as u64
}

fn accept(s: u64) -> u64 {
    let (c, ip, p) = sock_accept(s, TIMEOUT_MS);
    if c < 0 {
        fail("accept", c);
    }
    uprintln!(
        "nc: connection from {}.{}.{}.{}:{}",
        ip[0],
        ip[1],
        ip[2],
        ip[3],
        p
    );
    c as u64
}

fn fail_tls(e: tls::Error) -> ! {
    uprintln!("nc: TLS error {e:?}");
    exit(1)
}

/// Serves one TLS connection on `port`: sends `msg`, prints what arrives, returns the number of bytes
/// once the client has closed its side with a close_notify.
fn serve_tls(port: u16, msg: &[u8]) -> u64 {
    let mut random = [0u8; RANDOM_LEN];
    if let Err(e) = getrandom(&mut random) {
        fail("entropy request", e);
    }
    let mut key = [0u8; 32];
    let mut seed = ServerSeed {
        random: [0; 32],
        x25519_secret: [0; 32],
        p256_random: [0; 48],
    };
    key.copy_from_slice(&random[..32]);
    seed.random.copy_from_slice(&random[32..64]);
    seed.x25519_secret.copy_from_slice(&random[64..96]);
    seed.p256_random.copy_from_slice(&random[96..]);
    let mut cert = [0u8; tls::self_signed::MAX_LEN];
    let cert = match tls::self_signed::build(TLS_NAME, &key, &mut cert) {
        Ok(n) => &cert[..n],
        Err(e) => fail_tls(e),
    };
    let chain = [cert];
    let mut mem = TlsMem {
        rx: [0; tls::record::MAX_RECORD],
        hs: [0; HS_LEN],
        out: [0; 2048],
        net: [0; 4096],
    };
    if flight_len(&chain) > mem.out.len() {
        fail_tls(tls::Error::OutputTooSmall);
    }
    let cfg = ServerConfig {
        chain: &chain,
        key: &key,
        suites: &[
            CipherSuite::Chacha20Poly1305Sha256,
            CipherSuite::Aes128GcmSha256,
            CipherSuite::Aes256GcmSha384,
        ],
    };
    let bufs = Buffers {
        rx: &mut mem.rx,
        hs: &mut mem.hs,
    };
    let mut tls = match Server::new(cfg, seed, bufs) {
        Ok(s) => s,
        Err(e) => fail_tls(e),
    };
    let s = listen(port);
    print("nc: TLS certificate sha256 ");
    for b in tls::x509::fingerprint(cert) {
        uprint!("{b:02x}");
    }
    print("\n");
    let h = accept(s);
    let mut greeted = false;
    let mut total = 0;
    // what of mem.net the engine has not taken yet
    let mut unread = 0..0;
    loop {
        if tls.is_connected() && !greeted {
            greeted = true;
            if let Some(suite) = tls.cipher_suite() {
                uprintln!("nc: TLS 1.3 {suite:?}");
            }
            let mut rest = msg;
            while !rest.is_empty() {
                match tls.send(rest, &mut mem.out) {
                    Ok((used, n)) => {
                        send(h, &mem.out[..n]);
                        rest = &rest[used..];
                    }
                    Err(e) => fail_tls(e),
                }
            }
        }
        match tls.poll(&mut mem.out) {
            Ok(Event::Send(n)) => send(h, &mem.out[..n]),
            Ok(Event::AppData(d)) => {
                write(1, d);
                total += d.len() as u64;
            }
            Ok(Event::NeedInput) => {
                if unread.is_empty() {
                    let n = sock_recv(h, &mut mem.net, TIMEOUT_MS);
                    if n < 0 {
                        fail("receive", n);
                    }
                    if n == 0 {
                        print("nc: the connection ended without a TLS close_notify\n");
                        exit(1)
                    }
                    unread = 0..n as usize;
                }
                let taken = tls.feed(&mem.net[unread.clone()]);
                if taken == 0 {
                    fail_tls(tls::Error::BufferFull);
                }
                unread.start += taken;
            }
            Ok(Event::Closed) => {
                if !greeted {
                    print("nc: the client closed the connection before it was served\n");
                    exit(1)
                }
                // the client may be gone already, which is no error of this session
                if let Ok(n) = tls.close(&mut mem.out) {
                    let _ = sock_send_all(h, &mem.out[..n], TIMEOUT_MS);
                }
                return total;
            }
            Err(e) => {
                // best effort: tell the client why, then report
                if let Ok(n) = tls.take_alert(&mut mem.out)
                    && n > 0
                {
                    let _ = sock_send_all(h, &mem.out[..n], TIMEOUT_MS);
                }
                fail_tls(e)
            }
        }
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else { usage() };
    let mut buf = [0u8; 256];
    let over_tls = a.get(0) == Some("--tls");
    let first = usize::from(over_tls);
    if a.get(first) == Some("-l") {
        let Some(port) = a.get(first + 1).and_then(parse_port) else {
            usage()
        };
        let msg = message(&a, first + 2, &mut buf);
        let total = if over_tls {
            serve_tls(port, msg)
        } else {
            let c = accept(listen(port));
            send(c, msg);
            dump(c)
        };
        uprintln!("\nnc: received {total} bytes");
        exit(0)
    }
    if over_tls {
        usage()
    }
    let (Some(host), Some(port)) = (a.get(0), a.get(1).and_then(parse_port)) else {
        usage()
    };
    let ip = match parse_ipv4(host) {
        Some(ip) => ip,
        None => match net_resolve(host, TIMEOUT_MS) {
            Ok(ip) => ip,
            Err(e) => fail("name lookup", e),
        },
    };
    let msg = message(&a, 2, &mut buf);
    let start = uptime_ms();
    let h = loop {
        let s = net_socket();
        if s < 0 {
            fail("socket", s);
        }
        let r = sock_connect(s as u64, ip, port, TIMEOUT_MS);
        if r == 0 {
            break s as u64;
        }
        cap_close(s as u64);
        if r != ECONNREFUSED || uptime_ms() > start + 2000 {
            fail("connect", r);
        }
        sleep_ms(100);
    };
    send(h, msg);
    let r = sock_shutdown(h);
    if r < 0 {
        fail("shutdown", r);
    }
    dump(h);
    exit(0)
}
