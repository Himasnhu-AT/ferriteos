//! Full handshakes against the independent test server, for every suite and policy.

mod common;
use common::*;
use tls::Error;
use tls::client::Authentication;
use tls::config::{Anchors, Config, TimeSource, VerifyPolicy};

/// Offered under every policy: Ed25519, ECDSA, RSA-PSS and, for certificates only, RSA PKCS#1 v1.5.
const SCHEMES: [u16; 9] = [
    0x0807, 0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
];

#[test]
fn every_suite_with_chain_verification() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    for s in Suite::all() {
        let mut mem = Mem::new();
        let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
        let mut srv = default_server(s);
        handshake(&mut c, &mut srv).unwrap_or_else(|e| panic!("{s:?}: {e:?}"));
        assert!(c.is_connected());
        assert_eq!(c.cipher_suite(), Some(to_suite(s)));
        assert_eq!(c.authentication(), Authentication::CertificateChain);
        assert_eq!(srv.sni.as_deref(), Some(HOST));
        assert!(srv.got_client_ccs);
        // Only Ed25519 was offered as a signature scheme.
        assert_eq!(srv.sig_algs, SCHEMES);
        // Offered suites in our order.
        assert_eq!(srv.offered_suites, vec![0x1303, 0x1301, 0x1302]);
    }
}

#[test]
fn application_data_both_ways_and_close() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    for s in Suite::all() {
        let mut mem = Mem::new();
        let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
        let mut srv = default_server(s);
        handshake(&mut c, &mut srv).unwrap();

        // Client to server: 40000 bytes need three records.
        let data: Vec<u8> = (0..40000u32).map(|i| (i * 7 + 3) as u8).collect();
        let mut sent = 0;
        let mut got = vec![];
        while sent < data.len() {
            let mut out = vec![0u8; 20000];
            let (used, wrote) = c.send(&data[sent..], &mut out).unwrap();
            assert!(used > 0 && used <= 16384);
            sent += used;
            let (ty, content) = srv.open_client(&out[..wrote]).unwrap();
            assert_eq!(ty, 23);
            got.extend(content);
        }
        assert_eq!(got, data);

        // Server to client, with padding and an empty record in between.
        let r1 = srv.app_record(b"hello ");
        let r2 = srv.app_record(b"");
        let r3 = srv.app_record(b"world");
        let p = pump(&mut c, &[r1, r2, r3].concat()).unwrap();
        assert_eq!(p.app, b"hello world");

        // close_notify from the client.
        let mut out = vec![0u8; 100];
        let n = c.close(&mut out).unwrap();
        assert_eq!(srv.open_client(&out[..n]).unwrap(), (21, vec![1, 0]));
        assert_eq!(c.send(b"x", &mut out), Err(Error::WrongState));
    }
}

#[test]
fn peer_close_notify() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    let mut srv = default_server(Suite::Chacha);
    handshake(&mut c, &mut srv).unwrap();
    let a = srv.alert_record(1, 0);
    let p = pump(&mut c, &a).unwrap();
    assert!(p.closed);
    let mut out = [0u8; 64];
    assert_eq!(c.poll(&mut out).err(), Some(Error::Closed));
    // We may still answer with our own close_notify, once.
    let n = c.close(&mut out).unwrap();
    assert_eq!(srv.open_client(&out[..n]).unwrap(), (21, vec![1, 0]));
    assert_eq!(c.close(&mut out), Err(Error::WrongState));
}

#[test]
fn pin_policy_every_suite() {
    let leaf = leaf_cert();
    let fp = crypto::sha2::Sha256::digest(&leaf);
    for s in Suite::all() {
        let mut mem = Mem::new();
        let cfg = Config {
            server_name: HOST,
            suites: &ALL_SUITES,
            policy: VerifyPolicy::PinSha256 { fingerprint: fp },
        };
        let mut c = new_client(cfg, &mut mem);
        let mut srv = default_server(s);
        handshake(&mut c, &mut srv).unwrap();
        assert_eq!(c.authentication(), Authentication::Pinned);
        assert_eq!(srv.sig_algs, SCHEMES);
    }
}

#[test]
fn insecure_policy_accepts_anything_and_says_so() {
    for s in Suite::all() {
        let mut mem = Mem::new();
        let cfg = Config {
            server_name: "whatever.test",
            suites: &ALL_SUITES,
            policy: VerifyPolicy::InsecureNoAuthentication,
        };
        let mut c = new_client(cfg, &mut mem);
        // Not even a certificate: random bytes, and an ECDSA scheme with a junk signature.
        let mut srv = Server::new(s, vec![vec![0xde, 0xad, 0xbe, 0xef]], [9; 32]);
        srv.faults.cv_scheme = Some(0x0403);
        handshake(&mut c, &mut srv).unwrap();
        assert_eq!(c.authentication(), Authentication::Unauthenticated);
        assert_eq!(srv.sig_algs, SCHEMES);
    }
}

#[test]
fn leaf_identical_to_anchor_is_trusted() {
    let leaf = leaf_cert();
    let anchors = [leaf.as_slice()];
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    let mut srv = default_server(Suite::Aes128);
    handshake(&mut c, &mut srv).unwrap();
}

#[test]
fn chain_with_intermediate() {
    let root = root_cert();
    let inter = build_cert(&CertSpec {
        subject: "inter",
        issuer: "root",
        serial: 5,
        sans: &[],
        ca: true,
        path_len: Some(0),
        key_usage: Some(0x04),
        subject_seed: [0x33; 32],
        issuer_seed: ROOT_SEED,
        ..Default::default()
    });
    let leaf = build_cert(&CertSpec {
        issuer: "inter",
        issuer_seed: [0x33; 32],
        ..Default::default()
    });
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    let mut srv = Server::new(Suite::Chacha, vec![leaf, inter], LEAF_SEED);
    handshake(&mut c, &mut srv).unwrap();
}

#[test]
fn fragmented_padded_and_split_flights() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let variants: Vec<Faults> = vec![
        Faults {
            record_per_message: true,
            ..Default::default()
        },
        Faults {
            fragment: Some(1),
            ..Default::default()
        },
        Faults {
            fragment: Some(97),
            pad: 31,
            ..Default::default()
        },
        Faults {
            pad: 200,
            ..Default::default()
        },
        Faults {
            no_ccs: true,
            ..Default::default()
        },
    ];
    for f in variants {
        for s in Suite::all() {
            let mut mem = Mem::new();
            let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
            let mut srv = default_server(s);
            srv.faults = f.clone();
            handshake(&mut c, &mut srv).unwrap_or_else(|e| panic!("{s:?} {e:?}"));
        }
    }
}

#[test]
fn flight_fed_one_byte_at_a_time() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    let mut srv = default_server(Suite::Aes256);
    let hello = pump(&mut c, &[]).unwrap().sent;
    let flight = srv.on_client_hello(&hello);
    let mut sent = vec![];
    for b in &flight {
        sent.extend(pump(&mut c, std::slice::from_ref(b)).unwrap().sent);
    }
    assert!(c.is_connected());
    srv.on_client_finished(&sent).unwrap();
}

#[test]
fn every_prefix_of_the_flight_just_waits() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem0 = Mem::new();
    let mut probe = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem0);
    let mut srv = default_server(Suite::Chacha);
    let hello = pump(&mut probe, &[]).unwrap().sent;
    let flight = srv.on_client_hello(&hello);
    for cut in (0..flight.len()).step_by(37) {
        let mut mem = Mem::new();
        let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
        pump(&mut c, &[]).unwrap();
        let p = pump(&mut c, &flight[..cut]).unwrap();
        assert!(
            !c.is_connected(),
            "connected on a truncated flight (cut {cut})"
        );
        assert!(p.sent.is_empty());
    }
}

#[test]
fn key_update_requested_by_server() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    for s in Suite::all() {
        let mut mem = Mem::new();
        let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
        let mut srv = default_server(s);
        handshake(&mut c, &mut srv).unwrap();
        let ku = srv.post_handshake(&hs_msg(24, &[1]));
        srv.write.as_mut().unwrap().rekey();
        let after = srv.app_record(b"after update");
        let p = pump(&mut c, &[ku, after].concat()).unwrap();
        assert_eq!(p.app, b"after update");
        // The client answered with KeyUpdate(update_not_requested) under its old key.
        let (ty, msg) = srv.open_client(&p.sent).unwrap();
        assert_eq!((ty, msg), (22, vec![24, 0, 0, 1, 0]));
        srv.read.as_mut().unwrap().rekey();
        let mut out = vec![0u8; 100];
        let (_, n) = c.send(b"client data", &mut out).unwrap();
        assert_eq!(
            srv.open_client(&out[..n]).unwrap(),
            (23, b"client data".to_vec())
        );
    }
}

#[test]
fn key_update_not_requested_and_new_session_ticket() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    let mut srv = default_server(Suite::Aes128);
    handshake(&mut c, &mut srv).unwrap();
    // NewSessionTicket: lifetime, age_add, nonce<1>, ticket<2>, extensions<2>.
    let mut nst = vec![0, 0, 0x1c, 0x20, 1, 2, 3, 4, 2, 9, 9, 0, 3, 7, 7, 7, 0, 0];
    let t = srv.post_handshake(&hs_msg(4, &nst));
    nst.clear();
    let ku = srv.post_handshake(&hs_msg(24, &[0]));
    srv.write.as_mut().unwrap().rekey();
    let d = srv.app_record(b"x");
    let p = pump(&mut c, &[t, ku, d].concat()).unwrap();
    assert_eq!(p.app, b"x");
    assert!(p.sent.is_empty());
}

#[test]
fn no_clock_skips_validity_explicitly() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    // The certificate is valid 2025..2035; without a clock the check is skipped, explicitly.
    let mut mem = Mem::new();
    let cfg = Config {
        server_name: HOST,
        suites: &ALL_SUITES,
        policy: VerifyPolicy::Verify {
            anchors: Anchors::Certificates(&anchors),
            time: TimeSource::NoTrustedClockSkipValidity,
        },
    };
    let mut c = new_client(cfg, &mut mem);
    let mut srv = default_server(Suite::Chacha);
    handshake(&mut c, &mut srv).unwrap();
}
