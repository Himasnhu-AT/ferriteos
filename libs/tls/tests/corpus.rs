//! Replays the checked-in fuzz seed corpora (fuzz/corpus/tls_*) on every stable `cargo hosttest`.
//! Files named `ok-*` must be accepted and `err-*` must be rejected; any panic fails the test. This
//! also keeps the seeds useful: the record seed has to get all the way past the handshake.
mod common;
use common::*;
use std::{fs, path::PathBuf};
use tls::client::Event;
use tls::config::{Config, VerifyPolicy};
use tls::handshake;
use tls::server::{self, ServerConfig, ServerSeed};
use tls::x509::Certificate;

fn corpus(target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target);
    let mut v: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("corpus dir {}: {e}", dir.display()))
        .map(|e| {
            let p = e.expect("dir entry").path();
            (
                p.file_name().expect("name").to_string_lossy().into_owned(),
                fs::read(&p).expect("read"),
            )
        })
        // libFuzzer adds its own finds (named by hash) to these directories; only the seeds are checked
        .filter(|(n, _)| n.starts_with("ok-") || n.starts_with("err-"))
        .collect();
    v.sort();
    assert!(
        v.iter().any(|(n, _)| n.starts_with("ok-")),
        "{target} corpus needs an accepted seed"
    );
    assert!(
        v.iter().any(|(n, _)| n.starts_with("err-")),
        "{target} corpus needs a rejected seed"
    );
    v
}

#[test]
fn replays_x509_corpus() {
    for (name, data) in corpus("tls_x509") {
        let r = Certificate::parse(&data);
        assert_eq!(r.is_ok(), name.starts_with("ok-"), "{name}: {r:?}");
    }
}

#[test]
fn replays_handshake_corpus() {
    let offered = ALL_SUITES;
    for (name, d) in corpus("tls_handshake") {
        let ok = match name.as_str() {
            "ok-server-hello" => handshake::parse_server_hello(&d, &[2; 32], &offered).is_ok(),
            "ok-hello-retry-request" => matches!(
                handshake::parse_server_hello(&d, &[2; 32], &offered),
                Ok(handshake::ServerReply::Retry(_))
            ),
            "ok-encrypted-extensions" => handshake::parse_encrypted_extensions(&d).is_ok(),
            "ok-certificate" => handshake::parse_certificate(&d).is_ok(),
            "ok-certificate-verify" => handshake::parse_certificate_verify(&d).is_ok(),
            "ok-finished" => handshake::parse_finished(&d, 32).is_ok(),
            "ok-new-session-ticket" => handshake::parse_new_session_ticket(&d).is_ok(),
            "ok-key-update" => handshake::parse_key_update(&d).is_ok(),
            "ok-alert" => tls::alert::parse(&d).is_ok(),
            "err-truncated-certificate" => {
                assert!(handshake::parse_certificate(&d).is_err(), "{name}");
                continue;
            }
            _ => panic!("{name}: seed without an assertion"),
        };
        assert!(ok, "{name} was rejected");
    }
}

/// Rewrites the record seed. It is bound to the exact ClientHello (the transcript is part of the key
/// schedule), so run this after an intended change to the hello:
/// `cargo test -p tls --test corpus regenerate_record_seed -- --ignored`
#[test]
#[ignore = "writes fuzz/corpus/tls_record"]
fn regenerate_record_seed() {
    let cfg = Config {
        server_name: "example.test",
        suites: &ALL_SUITES,
        policy: VerifyPolicy::InsecureNoAuthentication,
    };
    let mut mem = Mem::new();
    let mut c = new_client(cfg, &mut mem);
    let mut srv = default_server(Suite::Chacha);
    let hello = pump(&mut c, &[]).unwrap().sent;
    let flight = srv.on_client_hello(&hello);
    let p = pump(&mut c, &flight).unwrap();
    srv.on_client_finished(&p.sent).unwrap();
    let mut seed = vec![0u8]; // mode 0: insecure policy
    seed.extend(&flight);
    seed.extend(srv.app_record(b"hello"));
    seed.extend(srv.post_handshake(&hs_msg(24, &[0])));
    srv.write.as_mut().unwrap().rekey();
    seed.extend(srv.app_record(b"after key update"));
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/tls_record");
    fs::write(dir.join("ok-handshake-data-keyupdate"), seed).unwrap();
}

#[test]
fn replays_record_corpus() {
    for (name, data) in corpus("tls_record") {
        // As in the fuzz target: the first byte is the mode (0 = insecure policy), the rest is the
        // server's byte stream.
        let (&mode, stream) = data.split_first().expect("mode byte");
        assert_eq!(mode, 0, "{name}");
        let cfg = Config {
            server_name: "example.test",
            suites: &ALL_SUITES,
            policy: VerifyPolicy::InsecureNoAuthentication,
        };
        let mut mem = Mem::new();
        let mut c = new_client(cfg, &mut mem);
        let mut out = vec![0u8; 20000];
        let mut app = Vec::new();
        let mut rest = stream;
        let res = loop {
            match c.poll(&mut out) {
                Ok(Event::NeedInput) if rest.is_empty() => break Ok(()),
                Ok(Event::NeedInput) => {
                    let n = c.feed(rest);
                    rest = &rest[n..];
                }
                Ok(Event::AppData(d)) => app.extend_from_slice(d),
                Ok(_) => {}
                Err(e) => break Err(e),
            }
        };
        if name.starts_with("ok-") {
            res.unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert!(c.is_connected(), "{name}");
            assert_eq!(app, b"helloafter key update", "{name}");
        } else {
            assert!(res.is_err(), "{name} was accepted");
        }
    }
}

/// Runs `f` with the server of the fuzz target `tls_server`.
fn with_server<R>(f: impl FnOnce(&mut server::Server) -> R) -> R {
    let mut der = [0; tls::self_signed::MAX_LEN];
    let n = tls::self_signed::build(HOST, &LEAF_SEED, &mut der).unwrap();
    let chain = [&der[..n]];
    let cfg = ServerConfig {
        chain: &chain,
        key: &LEAF_SEED,
        suites: &ALL_SUITES,
    };
    let seed = ServerSeed {
        random: [1; 32],
        x25519_secret: [3; 32],
        p256_random: [4; 48],
    };
    let mut mem = Mem::new();
    let bufs = tls::client::Buffers {
        rx: &mut mem.rx,
        hs: &mut mem.hs,
    };
    f(&mut server::Server::new(cfg, seed, bufs).unwrap())
}

/// Feeds `data` to the server; returns what it sent and the application data it received.
fn serve(s: &mut server::Server, mut data: &[u8]) -> Result<(Vec<u8>, Vec<u8>), tls::Error> {
    let mut out = vec![0u8; 20000];
    let (mut sent, mut app) = (vec![], vec![]);
    loop {
        match s.poll(&mut out)? {
            Event::NeedInput if data.is_empty() => return Ok((sent, app)),
            Event::NeedInput => {
                let n = s.feed(data);
                data = &data[n..];
            }
            Event::Send(n) => sent.extend(&out[..n]),
            Event::AppData(d) => app.extend(d),
            Event::Closed => return Ok((sent, app)),
        }
    }
}

/// Rewrites the seeds of `tls_server`, which are bound to the exact messages of our client, once
/// for every suite:
/// `cargo test -p tls --test corpus regenerate_server_seeds -- --ignored`
#[test]
#[ignore = "writes fuzz/corpus/tls_server"]
fn regenerate_server_seeds() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/tls_server");
    fs::create_dir_all(&dir).unwrap();
    for suite in ALL_SUITES {
        let only = [suite];
        let cfg = Config {
            server_name: HOST,
            suites: &only,
            policy: VerifyPolicy::InsecureNoAuthentication,
        };
        let mut mem = Mem::new();
        let mut c = new_client(cfg, &mut mem);
        let mut stream = pump(&mut c, &[]).unwrap().sent;
        let (flight, _) = with_server(|s| serve(s, &stream)).unwrap();
        stream.extend(pump(&mut c, &flight).unwrap().sent);
        let mut out = [0; 100];
        let (_, n) = c.send(b"hello", &mut out).unwrap();
        stream.extend(&out[..n]);
        let n = c.close(&mut out).unwrap();
        stream.extend(&out[..n]);
        fs::write(dir.join(format!("ok-{suite:?}").to_lowercase()), &stream).unwrap();
        // The last byte of the hello's x25519 share: the client's Finished is then not readable.
        if suite == ALL_SUITES[0] {
            let end = 5 + u16::from_be_bytes([stream[3], stream[4]]) as usize;
            stream[end - 1] ^= 1;
            fs::write(dir.join("err-other-share"), &stream).unwrap();
        }
    }
}

#[test]
fn replays_server_corpus() {
    for (name, data) in corpus("tls_server") {
        let result = with_server(|s| serve(s, &data).map(|(_, app)| app));
        if name.starts_with("ok-") {
            assert_eq!(result, Ok(b"hello".to_vec()), "{name}");
        } else {
            assert_eq!(result, Err(tls::Error::BadRecordMac), "{name}");
        }
    }
}
