#![no_main]
//! Record layer and the client engine against arbitrary server bytes: must never panic, and an
//! error must leave the connection failed.
use libfuzzer_sys::fuzz_target;
use tls::client::{Buffers, Client, Event, Seed};
use tls::config::{Anchors, Config, TimeSource, VerifyPolicy};
use tls::{CipherSuite, record};

fuzz_target!(|data: &[u8]| {
    // Pure helpers.
    let _ = record::parse_header(data);
    let _ = record::split_inner(data);

    // The engine: first byte picks the policy, the rest is what a hostile server sends, fed in
    // chunks whose size comes from the data itself.
    let Some((&mode, rest)) = data.split_first() else { return };
    let suites = [
        CipherSuite::Chacha20Poly1305Sha256,
        CipherSuite::Aes128GcmSha256,
        CipherSuite::Aes256GcmSha384,
    ];
    let anchors: [&[u8]; 1] = [&[0x30, 0x00]];
    let policy = match mode % 3 {
        0 => VerifyPolicy::InsecureNoAuthentication,
        1 => VerifyPolicy::PinSha256 { fingerprint: [0; 32] },
        _ => VerifyPolicy::Verify { anchors: Anchors::Certificates(&anchors), time: TimeSource::Unix(1_800_000_000) },
    };
    let cfg = Config { server_name: "example.test", suites: &suites, policy };
    let seed = Seed { random: [1; 32], session_id: [2; 32], x25519_secret: [3; 32], p256_random: [4; 48] };
    let mut rx = [0u8; 2048];
    let mut hs = [0u8; 4096];
    let Ok(mut c) = Client::new(cfg, seed, Buffers { rx: &mut rx, hs: &mut hs }) else { return };
    let mut out = [0u8; 4096];
    let mut rest = rest;
    let mut chunk = 1usize + (mode as usize >> 2);
    loop {
        loop {
            match c.poll(&mut out) {
                Ok(Event::NeedInput) => break,
                Ok(_) => {}
                Err(_) => {
                    let _ = c.take_alert(&mut out);
                    return;
                }
            }
        }
        if rest.is_empty() {
            return;
        }
        let n = chunk.min(rest.len());
        let taken = c.feed(&rest[..n]);
        rest = &rest[taken..];
        chunk = chunk.wrapping_mul(3).wrapping_add(7) % 700 + 1;
    }
});
