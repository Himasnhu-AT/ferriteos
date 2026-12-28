//! Replays the checked-in fuzz seed corpora (fuzz/corpus/tls_*) on every stable `cargo hosttest`.
//! Files named `ok-*` must be accepted and `err-*` must be rejected; any panic fails the test. This
//! also keeps the seeds useful: the record seed has to get all the way past the handshake.
mod common;
use common::*;
use std::{fs, path::PathBuf};
use tls::client::Event;
use tls::config::{Config, VerifyPolicy};
use tls::handshake;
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
