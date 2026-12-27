//! Interoperability with a real, independent TLS implementation: `openssl s_server` for our client,
//! `openssl s_client` for our server.
//!
//! Skipped explicitly (printed, test passes) when no `openssl` binary supports TLS 1.3 with
//! Ed25519, except in CI (the `CI` variable is set), where that is a failure. Certificates are created
//! fresh for each run in the cargo tmp directory.

mod common;
use common::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use tls::client::{Authentication, Client, Event};
use tls::config::{Anchors, Config, TimeSource, VerifyPolicy};
use tls::server::{self, ServerConfig, ServerSeed};
use tls::{CipherSuite, Error};

fn sh(dir: &Path, args: &[&str]) -> bool {
    Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

struct Pki {
    dir: PathBuf,
    ca_der: Vec<u8>,
    leaf_der: Vec<u8>,
}

/// The test PKI, or `None` (after saying so) when this machine cannot make one.
fn make_pki(tag: &str) -> Option<Pki> {
    let pki = try_make_pki(tag);
    if pki.is_none() {
        assert!(
            std::env::var_os("CI").is_none(),
            "CI must run the OpenSSL tests: no openssl with Ed25519"
        );
        println!("SKIPPED: openssl with Ed25519 is not available");
    }
    pki
}

fn try_make_pki(tag: &str) -> Option<Pki> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("tls-interop-{tag}"));
    std::fs::create_dir_all(&dir).ok()?;
    let ok = sh(&dir, &["genpkey", "-algorithm", "ed25519", "-out", "ca.key"])
        && sh(&dir, &["req", "-x509", "-new", "-key", "ca.key", "-subj", "/CN=Interop CA", "-days", "30",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
            "-out", "ca.pem"])
        && sh(&dir, &["genpkey", "-algorithm", "ed25519", "-out", "leaf.key"])
        && sh(&dir, &["req", "-new", "-key", "leaf.key", "-subj", "/CN=example.test", "-out", "leaf.csr"])
        && std::fs::write(dir.join("ext.cnf"), "subjectAltName=DNS:example.test\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n").is_ok()
        && sh(&dir, &["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-days", "30", "-extfile", "ext.cnf", "-out", "leaf.pem"])
        && sh(&dir, &["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"])
        && sh(&dir, &["x509", "-in", "leaf.pem", "-outform", "DER", "-out", "leaf.der"]);
    if !ok {
        return None;
    }
    Some(Pki {
        ca_der: std::fs::read(dir.join("ca.der")).ok()?,
        leaf_der: std::fs::read(dir.join("leaf.der")).ok()?,
        dir,
    })
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_server(pki: &Pki, cert: &str, key: &str, suite: &str) -> Child {
    start_server_with(pki, cert, key, suite, &[])
}

fn start_server_with(pki: &Pki, cert: &str, key: &str, suite: &str, more: &[&str]) -> Child {
    let port = free_port();
    let mut child = Command::new("openssl")
        .args([
            "s_server",
            "-accept",
            &format!("127.0.0.1:{port}"),
            "-tls1_3",
            "-cert",
            cert,
            "-key",
            key,
            "-ciphersuites",
            suite,
            "-www",
        ])
        .args(more)
        .current_dir(&pki.dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn openssl s_server");
    // s_server prints ACCEPT on stdout once it listens: read until then (no polling, no sleeping).
    let out = child.stdout.take().unwrap();
    let mut lines = BufReader::new(out);
    let mut line = String::new();
    loop {
        line.clear();
        if lines.read_line(&mut line).unwrap() == 0 {
            panic!("s_server exited before listening");
        }
        if line.starts_with("ACCEPT") {
            break;
        }
    }
    std::fs::write(pki.dir.join("port"), port.to_string()).unwrap();
    // Keep the pipe alive and drained by a thread so the server never blocks on stdout.
    std::thread::spawn(move || {
        let mut sink = vec![];
        let _ = lines.read_to_end(&mut sink);
    });
    child
}

fn port_of(pki: &Pki) -> u16 {
    std::fs::read_to_string(pki.dir.join("port"))
        .unwrap()
        .parse()
        .unwrap()
}

/// Runs a complete session: handshake, GET, read until the server closes. Returns the response.
fn session(
    cfg: Config,
    port: u16,
) -> Result<(Vec<u8>, Authentication, Option<CipherSuite>), Error> {
    let mut mem = Mem::new();
    let mut c = new_client(cfg, &mut mem);
    let response = session_on(&mut c, port)?;
    Ok((response, c.authentication(), c.cipher_suite()))
}

fn session_on(c: &mut Client, port: u16) -> Result<Vec<u8>, Error> {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut out = vec![0u8; 20000];
    let mut inbuf = vec![0u8; 20000];
    let mut response = vec![];
    let mut requested = false;
    loop {
        // Drain the engine.
        loop {
            let ev = match c.poll(&mut out) {
                Ok(ev) => ev,
                Err(e) => {
                    let n = c.take_alert(&mut out).unwrap_or(0);
                    let _ = sock.write_all(&out[..n]);
                    return Err(e);
                }
            };
            match ev {
                Event::NeedInput => break,
                Event::Send(n) => sock.write_all(&out[..n]).unwrap(),
                Event::AppData(d) => response.extend_from_slice(d),
                Event::Closed => return Ok(response),
            }
        }
        if c.is_connected() && !requested {
            requested = true;
            let req = b"GET / HTTP/1.0\r\n\r\n";
            let (used, n) = c.send(req, &mut out).unwrap();
            assert_eq!(used, req.len());
            sock.write_all(&out[..n]).unwrap();
            continue;
        }
        let n = sock.read(&mut inbuf).unwrap();
        if n == 0 {
            // The server closed the TCP connection without close_notify after sending the page.
            return Ok(response);
        }
        let mut data = &inbuf[..n];
        while !data.is_empty() {
            let k = c.feed(data);
            data = &data[k..];
            loop {
                match c.poll(&mut out) {
                    Ok(Event::NeedInput) => break,
                    Ok(Event::Send(n)) => sock.write_all(&out[..n]).unwrap(),
                    Ok(Event::AppData(d)) => response.extend_from_slice(d),
                    Ok(Event::Closed) => {
                        return Ok(response);
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

const SUITES: [(&str, CipherSuite); 3] = [
    (
        "TLS_CHACHA20_POLY1305_SHA256",
        CipherSuite::Chacha20Poly1305Sha256,
    ),
    ("TLS_AES_128_GCM_SHA256", CipherSuite::Aes128GcmSha256),
    ("TLS_AES_256_GCM_SHA384", CipherSuite::Aes256GcmSha384),
];

#[test]
fn openssl_s_server_every_suite_and_policy() {
    let Some(pki) = make_pki("main") else {
        return;
    };
    let anchors = [pki.ca_der.as_slice()];
    let pin = { crypto::sha2::Sha256::digest(&pki.leaf_der) };
    for (name, suite) in SUITES {
        let mut srv = start_server(&pki, "leaf.pem", "leaf.key", name);
        let port = port_of(&pki);
        let only = [suite];
        let policies = [
            VerifyPolicy::Verify {
                anchors: Anchors::Certificates(&anchors),
                time: TimeSource::Unix(unix_now()),
            },
            VerifyPolicy::PinSha256 { fingerprint: pin },
            VerifyPolicy::InsecureNoAuthentication,
        ];
        for p in policies {
            let cfg = Config {
                server_name: HOST,
                suites: &only,
                policy: p,
            };
            let (resp, auth, got) =
                session(cfg, port).unwrap_or_else(|e| panic!("{name} {p:?}: {e:?}"));
            assert_eq!(got, Some(suite));
            assert!(
                resp.starts_with(b"HTTP/1.0 200 ok"),
                "{name}: {:?}",
                String::from_utf8_lossy(&resp[..resp.len().min(60)])
            );
            assert!(resp.len() > 100);
            let want = match p {
                VerifyPolicy::Verify { .. } => Authentication::CertificateChain,
                VerifyPolicy::PinSha256 { .. } => Authentication::Pinned,
                VerifyPolicy::InsecureNoAuthentication => Authentication::Unauthenticated,
            };
            assert_eq!(auth, want);
        }
        // A host name that is not in the certificate.
        let cfg = Config {
            server_name: "other.test",
            suites: &only,
            policy: VerifyPolicy::Verify {
                anchors: Anchors::Certificates(&anchors),
                time: TimeSource::Unix(unix_now()),
            },
        };
        assert_eq!(session(cfg, port).err(), Some(Error::HostnameMismatch));
        // A clock in the far future.
        let cfg = Config {
            server_name: HOST,
            suites: &only,
            policy: VerifyPolicy::Verify {
                anchors: Anchors::Certificates(&anchors),
                time: TimeSource::Unix(unix_now() + 400 * 86400),
            },
        };
        assert_eq!(session(cfg, port).err(), Some(Error::CertificateExpired));
        // Wrong pin.
        let cfg = Config {
            server_name: HOST,
            suites: &only,
            policy: VerifyPolicy::PinSha256 {
                fingerprint: [1; 32],
            },
        };
        assert_eq!(session(cfg, port).err(), Some(Error::PinMismatch));
        srv.kill().unwrap();
        srv.wait().unwrap();
    }
}

#[test]
fn openssl_with_every_kind_of_key() {
    let Some(pki) = make_pki("keys") else {
        return;
    };
    let suites = [CipherSuite::Aes128GcmSha256];
    let kinds = [
        ("ed25519", vec!["ed25519"]),
        ("P-256", vec!["ec", "-pkeyopt", "ec_paramgen_curve:P-256"]),
        ("P-384", vec!["ec", "-pkeyopt", "ec_paramgen_curve:P-384"]),
        ("RSA 2048", vec!["rsa:2048"]),
        ("RSA 3072", vec!["rsa:3072"]),
        ("RSA 4096", vec!["rsa:4096"]),
    ];
    for (kind, key) in kinds {
        let more = [
            "-nodes",
            "-keyout",
            "any.key",
            "-subj",
            "/CN=example.test",
            "-days",
            "30",
        ];
        let san = [
            "-addext",
            "subjectAltName=DNS:example.test",
            "-out",
            "any.crt",
        ];
        let args = [&["req", "-x509", "-newkey"], &key[..], &more, &san].concat();
        assert!(sh(&pki.dir, &args), "{kind}");
        let args = [
            "x509", "-in", "any.crt", "-outform", "DER", "-out", "any.der",
        ];
        assert!(sh(&pki.dir, &args), "{kind}");
        let der = std::fs::read(pki.dir.join("any.der")).unwrap();
        // RSA servers sign with PSS and the hash we prefer; ask for each in turn.
        let schemes: &[&str] = if kind.starts_with("RSA") {
            &[
                "rsa_pss_rsae_sha256",
                "rsa_pss_rsae_sha384",
                "rsa_pss_rsae_sha512",
            ]
        } else {
            &[""]
        };
        for scheme in schemes {
            let mut args = vec![];
            if !scheme.is_empty() {
                args.extend(["-sigalgs", scheme]);
            }
            let suite = "TLS_AES_128_GCM_SHA256";
            let mut srv = start_server_with(&pki, "any.crt", "any.key", suite, &args);
            let port = port_of(&pki);
            let run = |policy| {
                let cfg = Config {
                    server_name: HOST,
                    suites: &suites,
                    policy,
                };
                session(cfg, port).map(|(page, auth, _)| {
                    assert!(page.starts_with(b"HTTP/1.0 200 ok"), "{kind} {scheme}");
                    auth
                })
            };
            let trust = |anchor| VerifyPolicy::Verify {
                anchors: Anchors::Certificates(anchor),
                time: TimeSource::Unix(unix_now()),
            };
            let pin = |der| VerifyPolicy::PinSha256 {
                fingerprint: crypto::sha2::Sha256::digest(der),
            };
            let what = format!("{kind} {scheme}");
            let chain = Ok(Authentication::CertificateChain);
            let (own, another): ([&[u8]; 1], [&[u8]; 1]) = ([&der], [&pki.ca_der]);
            assert_eq!(run(trust(&own)), chain, "{what}");
            assert_eq!(run(pin(&der)), Ok(Authentication::Pinned), "{what}");
            let none = Ok(Authentication::Unauthenticated);
            assert_eq!(run(VerifyPolicy::InsecureNoAuthentication), none, "{what}");
            // The policy is never lowered: another anchor and another pin are refused.
            let other = Err(Error::UntrustedIssuer);
            assert_eq!(run(trust(&another)), other, "{what}");
            assert_eq!(run(pin(&pki.ca_der)), Err(Error::PinMismatch), "{what}");
            srv.kill().unwrap();
            srv.wait().unwrap();
        }
    }
}

/// OpenSSL asks for a retry when it has no key share for a group it takes: we send x25519 only at
/// first. (Its cookies, s_server -stateless, cannot be tested this way: that command gives up on the
/// change_cipher_spec before the second ClientHello, also when openssl s_client sends it.)
#[test]
fn openssl_forces_a_hello_retry() {
    let Some(pki) = make_pki("retry") else {
        return;
    };
    let anchors = [pki.ca_der.as_slice()];
    for (name, suite) in SUITES {
        for (group, retried) in [("X25519", false), ("P-256", true)] {
            let args = ["-groups", group];
            let mut srv = start_server_with(&pki, "leaf.pem", "leaf.key", name, &args);
            let only = [suite];
            let cfg = Config {
                server_name: HOST,
                suites: &only,
                policy: VerifyPolicy::Verify {
                    anchors: Anchors::Certificates(&anchors),
                    time: TimeSource::Unix(unix_now()),
                },
            };
            let mut mem = Mem::new();
            let mut c = new_client(cfg, &mut mem);
            let page = session_on(&mut c, port_of(&pki))
                .unwrap_or_else(|e| panic!("{name} {group}: {e:?}"));
            assert!(page.starts_with(b"HTTP/1.0 200 ok"), "{name} {group}");
            assert_eq!(c.was_retried(), retried, "{name} {group}");
            assert_eq!(c.authentication(), Authentication::CertificateChain);
            srv.kill().unwrap();
            srv.wait().unwrap();
        }
    }
}

/// How a connection to our server ended.
#[derive(Debug, PartialEq, Eq)]
struct Served {
    request: Vec<u8>,
    suite: CipherSuite,
    retried: bool,
}

/// Accepts one connection with our server, answers its first line and closes.
fn serve_one(
    listener: &std::net::TcpListener,
    chain: &[&[u8]],
    key: &[u8; 32],
) -> Result<Served, Error> {
    let (mut sock, _) = listener.accept().unwrap();
    let mut mem = Mem::new();
    let cfg = ServerConfig {
        chain,
        key,
        suites: &ALL_SUITES,
    };
    let seed = ServerSeed {
        random: [1; 32],
        x25519_secret: [2; 32],
        p256_random: [3; 48],
    };
    let bufs = tls::client::Buffers {
        rx: &mut mem.rx,
        hs: &mut mem.hs,
    };
    let mut s = server::Server::new(cfg, seed, bufs).unwrap();
    let mut out = vec![0; 20000];
    let mut inbuf = vec![0; 20000];
    let mut request = vec![];
    while !request.ends_with(b"\n") {
        match s.poll(&mut out) {
            Ok(Event::Send(n)) => sock.write_all(&out[..n]).unwrap(),
            Ok(Event::AppData(d)) => {
                request.extend(d);
                assert!(s.is_connected());
            }
            Ok(Event::NeedInput) => {
                let n = sock.read(&mut inbuf).unwrap();
                assert!(n > 0, "s_client went away without a word");
                assert_eq!(s.feed(&inbuf[..n]), n);
            }
            Ok(Event::Closed) => return Err(Error::Closed),
            Err(e) => {
                let n = s.take_alert(&mut out).unwrap();
                let _ = sock.write_all(&out[..n]);
                return Err(e);
            }
        }
    }
    let answer = [b"you said ", &request[..]].concat();
    let (used, n) = s.send(&answer, &mut out).unwrap();
    assert_eq!(used, answer.len());
    sock.write_all(&out[..n]).unwrap();
    let n = s.close(&mut out).unwrap();
    sock.write_all(&out[..n]).unwrap();
    Ok(Served {
        request,
        suite: s.cipher_suite().unwrap(),
        retried: s.was_retried(),
    })
}

/// The certificate's private key, out of its PKCS#8 form: a fixed prefix and the 32 bytes.
fn ed25519_key(pki: &Pki) -> [u8; 32] {
    let args = [
        "pkey", "-in", "leaf.key", "-outform", "DER", "-out", "leaf.p8",
    ];
    assert!(sh(&pki.dir, &args));
    let der = std::fs::read(pki.dir.join("leaf.p8")).unwrap();
    assert_eq!(der.len(), 48);
    der[16..].try_into().unwrap()
}

/// Runs `openssl s_client` against our server, with a line to send. Returns what became of the
/// connection, whether s_client succeeded, and all it printed.
fn s_client(pki: &Pki, args: &[&str]) -> (Result<Served, Error>, bool, String) {
    let key = ed25519_key(pki);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut child = Command::new("openssl")
        .args(["s_client", "-connect", &format!("127.0.0.1:{port}")])
        .args(["-CAfile", "ca.pem", "-verify_return_error"])
        .args(["-servername", HOST, "-verify_hostname", HOST, "-ign_eof"])
        .args(args)
        .current_dir(&pki.dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn openssl s_client");
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b"a line\n").unwrap();
    let served = serve_one(&listener, &[&pki.leaf_der], &key);
    let out = child.wait_with_output().unwrap();
    drop(stdin);
    let text = [out.stdout, out.stderr].concat();
    let text = String::from_utf8_lossy(&text).into_owned();
    (served, out.status.success(), text)
}

#[test]
fn openssl_s_client_against_our_server() {
    let Some(pki) = make_pki("client") else {
        return;
    };
    for (name, suite) in SUITES {
        // The last two have no key share that we can use, so we ask for another.
        for (groups, retried) in [
            ("X25519", false),
            ("P-256", false),
            ("X448:P-256", true),
            ("P-384:X25519", true),
        ] {
            let args = ["-tls1_3", "-ciphersuites", name, "-groups", groups];
            let (served, ok, text) = s_client(&pki, &args);
            let want = Served {
                request: b"a line\n".to_vec(),
                suite,
                retried,
            };
            assert_eq!(served, Ok(want), "{name} {groups}: {text}");
            assert!(ok, "{name} {groups}: {text}");
            assert!(
                text.contains("you said a line\n"),
                "{name} {groups}: {text}"
            );
            assert!(text.contains("Verify return code: 0 (ok)"), "{text}");
        }
    }
}

#[test]
fn openssl_s_client_is_refused_or_refuses() {
    let Some(pki) = make_pki("refused") else {
        return;
    };
    let cases = [
        (
            ["-tls1_2"].as_slice(),
            Error::VersionNotTls13,
            "alert protocol version",
        ),
        (
            &["-sigalgs", "ECDSA+SHA256:RSA-PSS+SHA256"],
            Error::NoCommonSignatureScheme,
            "alert handshake failure",
        ),
        (
            &["-groups", "P-384"],
            Error::NoCommonGroup,
            "alert handshake failure",
        ),
        // It checks our certificate: 42 is bad_certificate.
        (
            &["-verify_hostname", "other.test"],
            Error::PeerAlert(42),
            "hostname mismatch",
        ),
    ];
    for (args, error, said) in cases {
        let (served, ok, text) = s_client(&pki, args);
        assert_eq!(served, Err(error), "{args:?}: {text}");
        assert!(!ok, "{args:?}: {text}");
        assert!(text.contains(said), "{args:?}: {text}");
    }
}

/// A client may come with a ticket of another server that had our name, and send its data along with
/// the hello. We skip that data, and the client falls back to a full handshake.
#[test]
fn openssl_early_data_meant_for_another_server() {
    let Some(pki) = make_pki("early") else {
        return;
    };
    let suite = "TLS_AES_128_GCM_SHA256";
    let more = ["-early_data"];
    let mut srv = start_server_with(&pki, "leaf.pem", "leaf.key", suite, &more);
    let port = port_of(&pki);
    std::fs::write(pki.dir.join("request"), "GET / HTTP/1.0\r\n\r\n").unwrap();
    let got_ticket = Command::new("openssl")
        .args(["s_client", "-connect", &format!("127.0.0.1:{port}")])
        .args(["-servername", HOST, "-sess_out", "ticket", "-ign_eof"])
        .current_dir(&pki.dir)
        .stdin(std::fs::File::open(pki.dir.join("request")).unwrap())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success();
    srv.kill().unwrap();
    srv.wait().unwrap();
    assert!(got_ticket);

    std::fs::write(pki.dir.join("early"), "meant for the other server\n").unwrap();
    let args = ["-sess_in", "ticket", "-early_data", "early"];
    let (served, ok, text) = s_client(&pki, &args);
    assert_eq!(
        served.map(|s| s.request),
        Ok(b"a line\n".to_vec()),
        "{text}"
    );
    assert!(ok, "{text}");
    assert!(text.contains("Early data was rejected"), "{text}");
}

#[test]
fn openssl_reads_our_self_signed_certificate() {
    let Some(pki) = make_pki("self-signed") else {
        return;
    };
    let mut der = [0; tls::self_signed::MAX_LEN];
    let long = format!("{}.test", "a".repeat(59));
    // not a name of one letter: OpenSSL takes none
    for name in ["ab", HOST, &long] {
        let n = tls::self_signed::build(name, &[9; 32], &mut der).unwrap();
        std::fs::write(pki.dir.join("self.der"), &der[..n]).unwrap();
        let args = [
            "x509", "-inform", "DER", "-in", "self.der", "-out", "self.crt",
        ];
        assert!(sh(&pki.dir, &args), "{name}");
        let verify = ["verify", "-check_ss_sig", "-CAfile", "self.crt"];
        let host = ["-verify_hostname", name, "self.crt"];
        assert!(sh(&pki.dir, &[&verify[..], &host].concat()), "{name}");
        let host = ["-verify_hostname", "other.test", "self.crt"];
        assert!(!sh(&pki.dir, &[&verify[..], &host].concat()), "{name}");
    }
}
