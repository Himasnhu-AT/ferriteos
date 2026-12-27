#![no_main]
//! The server engine against arbitrary client bytes: must never panic, and an error must leave the
//! connection failed. The seeds are whole sessions of our own client, so that the fuzzer starts from
//! hellos that are answered.
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;
use tls::client::{Buffers, Event};
use tls::server::{Server, ServerConfig, ServerSeed};
use tls::{CipherSuite, client_hello, self_signed};

const KEY: [u8; 32] = [0x11; 32];
static CERT: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut der = vec![0; self_signed::MAX_LEN];
    let n = self_signed::build("example.test", &KEY, &mut der).unwrap();
    der.truncate(n);
    der
});

fuzz_target!(|data: &[u8]| {
    let _ = client_hello::parse(data);

    let chain = [&CERT[..]];
    let cfg = ServerConfig {
        chain: &chain,
        key: &KEY,
        suites: &[
            CipherSuite::Chacha20Poly1305Sha256,
            CipherSuite::Aes128GcmSha256,
            CipherSuite::Aes256GcmSha384,
        ],
    };
    let seed = ServerSeed { random: [1; 32], x25519_secret: [3; 32], p256_random: [4; 48] };
    let mut rx = [0u8; 2048];
    let mut hs = [0u8; 4096];
    let mut s = Server::new(cfg, seed, Buffers { rx: &mut rx, hs: &mut hs }).unwrap();
    let mut out = [0u8; 4096];
    let mut rest = data;
    loop {
        match s.poll(&mut out) {
            Ok(Event::NeedInput) if rest.is_empty() => return,
            Ok(Event::NeedInput) => {
                let n = s.feed(rest);
                assert!(n > 0);
                rest = &rest[n..];
            }
            Ok(Event::Closed) => return,
            Ok(_) => {}
            Err(_) => {
                let _ = s.take_alert(&mut out);
                assert!(!s.is_connected());
                assert!(s.poll(&mut out).is_err());
                return;
            }
        }
    }
});
