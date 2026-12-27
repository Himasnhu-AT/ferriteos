//! RFC 8448 section 3 ("Simple 1-RTT Handshake", TLS_AES_128_GCM_SHA256): the key schedule, the
//! transcript hashes, the Finished values, the record protection and our parsers, checked against
//! values copied from the RFC text by a script (see rfc8448_data.rs).
//!
//! What this does not cover: our own ClientHello differs from the RFC's, so the client engine
//! cannot replay this trace end to end; and the server's key is RSA with 1024 bits, which this crate
//! refuses, so its CertificateVerify is not checked.

mod common;
mod rfc8448_data;
use common::*;
use rfc8448_data as d;
use tls::schedule::{self, Secret, Transcript};
use tls::sig::{Key, SigAlg};
use tls::{CipherSuite, Error, handshake};

fn h(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

const S: CipherSuite = CipherSuite::Aes128GcmSha256;

#[test]
fn key_exchange_and_secrets() {
    let cpriv: [u8; 32] = h(d::CLIENT_PRIV).try_into().unwrap();
    let spriv: [u8; 32] = h(d::SERVER_PRIV).try_into().unwrap();
    let cpub: [u8; 32] = h(d::CLIENT_PUB).try_into().unwrap();
    let spub: [u8; 32] = h(d::SERVER_PUB).try_into().unwrap();
    assert_eq!(crypto::x25519::x25519_base(&cpriv), cpub);
    assert_eq!(crypto::x25519::x25519_base(&spriv), spub);
    let shared = crypto::x25519::x25519(&cpriv, &spub).unwrap();
    assert_eq!(shared.to_vec(), h(d::SHARED));
    assert_eq!(crypto::x25519::x25519(&spriv, &cpub).unwrap(), shared);

    let early = schedule::early_secret(S);
    assert_eq!(early.as_slice(), &h(d::EARLY_SECRET)[..]);
    let empty = Secret::from_slice(&crypto::sha2::Sha256::digest(&[]));
    assert_eq!(
        schedule::derive_secret(S, &early, b"derived", &empty)
            .unwrap()
            .as_slice(),
        &h(d::DERIVED)[..]
    );
    let hs = schedule::handshake_secret(S, &shared).unwrap();
    assert_eq!(hs.as_slice(), &h(d::HANDSHAKE_SECRET)[..]);
    assert_eq!(
        schedule::master_secret(S, &hs).unwrap().as_slice(),
        &h(d::MASTER_SECRET)[..]
    );
}

#[test]
fn transcript_traffic_secrets_keys_and_finished() {
    let ch = h(d::CLIENT_HELLO);
    let sh = h(d::SERVER_HELLO);
    let ee = h(d::ENCRYPTED_EXTENSIONS);
    let cert = h(d::CERTIFICATE);
    let cv = h(d::CERTIFICATE_VERIFY);
    let sfin = h(d::SERVER_FINISHED);
    let cfin = h(d::CLIENT_FINISHED);

    let mut t = Transcript::new();
    t.update(&ch);
    t.select(S);
    t.update(&sh);
    let th1 = t.hash().unwrap();
    assert_eq!(th1.as_slice(), &h(d::HASH_CH_SH)[..]);

    let shared = h(d::SHARED).try_into().unwrap();
    let hs = schedule::handshake_secret(S, &shared).unwrap();
    let c_hs = schedule::derive_secret(S, &hs, b"c hs traffic", &th1).unwrap();
    let s_hs = schedule::derive_secret(S, &hs, b"s hs traffic", &th1).unwrap();
    assert_eq!(c_hs.as_slice(), &h(d::C_HS_TRAFFIC)[..]);
    assert_eq!(s_hs.as_slice(), &h(d::S_HS_TRAFFIC)[..]);
    let k = schedule::traffic_keys(S, &s_hs).unwrap();
    assert_eq!(&k.key[..k.key_len], &h(d::S_HS_KEY)[..]);
    assert_eq!(k.iv.to_vec(), h(d::S_HS_IV));
    let k = schedule::traffic_keys(S, &c_hs).unwrap();
    assert_eq!(&k.key[..k.key_len], &h(d::C_HS_KEY)[..]);
    assert_eq!(k.iv.to_vec(), h(d::C_HS_IV));

    // Server Finished covers everything up to and including CertificateVerify.
    for m in [&ee, &cert, &cv] {
        t.update(m);
    }
    let vd = schedule::finished_verify_data(S, &s_hs, &t.hash().unwrap()).unwrap();
    assert_eq!(vd.as_slice(), &h(d::SERVER_FINISHED_VERIFY)[..]);
    assert_eq!(sfin, [&[20u8, 0, 0, 32][..], vd.as_slice()].concat());

    t.update(&sfin);
    let th2 = t.hash().unwrap();
    assert_eq!(th2.as_slice(), &h(d::HASH_THROUGH_SERVER_FINISHED)[..]);
    let master = schedule::master_secret(S, &hs).unwrap();
    let c_ap = schedule::derive_secret(S, &master, b"c ap traffic", &th2).unwrap();
    let s_ap = schedule::derive_secret(S, &master, b"s ap traffic", &th2).unwrap();
    assert_eq!(c_ap.as_slice(), &h(d::C_AP_TRAFFIC)[..]);
    assert_eq!(s_ap.as_slice(), &h(d::S_AP_TRAFFIC)[..]);
    let k = schedule::traffic_keys(S, &s_ap).unwrap();
    assert_eq!(&k.key[..k.key_len], &h(d::S_AP_KEY)[..]);
    assert_eq!(k.iv.to_vec(), h(d::S_AP_IV));
    let k = schedule::traffic_keys(S, &c_ap).unwrap();
    assert_eq!(&k.key[..k.key_len], &h(d::C_AP_KEY)[..]);
    assert_eq!(k.iv.to_vec(), h(d::C_AP_IV));

    // Client Finished uses the same transcript (no client certificate).
    let cvd = schedule::finished_verify_data(S, &c_hs, &th2).unwrap();
    assert_eq!(cvd.as_slice(), &h(d::CLIENT_FINISHED_VERIFY)[..]);
    assert_eq!(cfin, [&[20u8, 0, 0, 32][..], cvd.as_slice()].concat());
}

#[test]
fn record_protection_matches_the_trace() {
    let s_hs = h(d::S_HS_TRAFFIC);
    let c_hs = h(d::C_HS_TRAFFIC);
    let mut server_out = Dir::new(Suite::Aes128, &s_hs);
    let (ty, payload) = server_out.open(&h(d::SERVER_FLIGHT_RECORD)).unwrap();
    assert_eq!(ty, 22);
    assert_eq!(payload, h(d::SERVER_FLIGHT_PAYLOAD));
    let all = [
        h(d::ENCRYPTED_EXTENSIONS),
        h(d::CERTIFICATE),
        h(d::CERTIFICATE_VERIFY),
        h(d::SERVER_FINISHED),
    ]
    .concat();
    assert_eq!(payload, all);
    // Sealing is deterministic: our record equals the RFC's bytes.
    let mut server_seal = Dir::new(Suite::Aes128, &s_hs);
    assert_eq!(
        server_seal.seal(22, &h(d::SERVER_FLIGHT_PAYLOAD), 0),
        h(d::SERVER_FLIGHT_RECORD)
    );
    let mut client_seal = Dir::new(Suite::Aes128, &c_hs);
    assert_eq!(
        client_seal.seal(22, &h(d::CLIENT_FINISHED), 0),
        h(d::CLIENT_FINISHED_RECORD)
    );
}

#[test]
fn parsers_on_the_rfc_messages() {
    // ServerHello: the RFC's ClientHello has an empty legacy session id.
    let sh = h(d::SERVER_HELLO);
    let (ty, body, total) = handshake::split_message(&sh, 1000).unwrap().unwrap();
    assert_eq!((ty, total), (2, sh.len()));
    let all_suites = [
        CipherSuite::Aes128GcmSha256,
        CipherSuite::Chacha20Poly1305Sha256,
        CipherSuite::Aes256GcmSha384,
    ];
    let want = handshake::ServerHello {
        suite: S,
        share: handshake::KeyShare::X25519(h(d::SERVER_PUB).try_into().unwrap()),
    };
    assert_eq!(
        handshake::parse_server_hello(body, &[], &all_suites),
        Ok(handshake::ServerReply::Hello(want))
    );
    // Our client sends a 32-byte session id: the same message must be refused.
    assert_eq!(
        handshake::parse_server_hello(body, &[7; 32], &all_suites),
        Err(Error::SessionIdMismatch)
    );

    // The flight splits into the four messages in order.
    let mut rest = h(d::SERVER_FLIGHT_PAYLOAD);
    let mut types = vec![];
    let mut bodies = vec![];
    while !rest.is_empty() {
        let (ty, body, total) = handshake::split_message(&rest, 1 << 14).unwrap().unwrap();
        types.push(ty);
        bodies.push(body.to_vec());
        rest.drain(..total);
    }
    assert_eq!(types, vec![8, 11, 15, 20]);

    // EncryptedExtensions carries record_size_limit and others that we never offered.
    assert_eq!(
        handshake::parse_encrypted_extensions(&bodies[0]),
        Err(Error::UnsupportedExtension)
    );
    let certs = handshake::parse_certificate(&bodies[1]).unwrap();
    assert_eq!(certs.len(), 1);
    let der = certs.iter().next().unwrap();
    let c = tls::x509::Certificate::parse(der).unwrap();
    // An RSA certificate signed with RSA, but with 1024 bits: parsed, and refused where it is used.
    assert_eq!(c.sig_alg, SigAlg::RsaPkcs1(crypto::HashAlg::Sha256));
    assert!(matches!(c.key, Key::Unsupported(why) if why.contains("2048")));
    assert!(matches!(
        c.verify_signed_by(&c.key),
        Err(Error::UnsupportedCertificateAlgorithm(_))
    ));
    let cv = handshake::parse_certificate_verify(&bodies[2]).unwrap();
    assert_eq!(cv.scheme, 0x0804); // rsa_pss_rsae_sha256
    assert_eq!(cv.signature.len(), 128);
    assert!(handshake::parse_finished(&bodies[3], 32).is_ok());
}
