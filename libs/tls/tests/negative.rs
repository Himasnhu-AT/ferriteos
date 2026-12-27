//! Every way a handshake or a record can be wrong must end in the specific error.

mod common;
use common::*;
use tls::Error;
use tls::client::Event;
use tls::config::{Anchors, Config, TimeSource, VerifyPolicy};

fn run(faults: Faults) -> Result<(), Error> {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    let mut srv = default_server(Suite::Chacha);
    srv.faults = faults;
    handshake(&mut c, &mut srv)
}

fn run_with(
    faults: Faults,
    srv_chain: Vec<Vec<u8>>,
    seed: [u8; 32],
    cfg_time: TimeSource,
    host: &str,
) -> Result<(), Error> {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let cfg = Config {
        server_name: host,
        suites: &ALL_SUITES,
        policy: VerifyPolicy::Verify {
            anchors: Anchors::Certificates(&anchors),
            time: cfg_time,
        },
    };
    let mut c = new_client(cfg, &mut mem);
    let mut srv = Server::new(Suite::Aes128, srv_chain, seed);
    srv.faults = faults;
    handshake(&mut c, &mut srv)
}

#[test]
fn bad_finished() {
    assert_eq!(
        run(Faults {
            bad_finished: true,
            ..Default::default()
        }),
        Err(Error::BadFinished)
    );
}

#[test]
fn bad_certificate_verify() {
    assert_eq!(
        run(Faults {
            bad_cv: true,
            ..Default::default()
        }),
        Err(Error::BadCertificateVerify)
    );
}

#[test]
fn certificate_verify_with_unsupported_scheme() {
    assert_eq!(
        run(Faults {
            cv_scheme: Some(0x0403),
            ..Default::default()
        }),
        Err(Error::UnsupportedSignatureScheme)
    );
}

#[test]
fn certificate_verify_signed_by_the_wrong_key() {
    // The chain is fine, but the server holds a different private key than the leaf certificate.
    let r = run_with(
        Faults::default(),
        vec![leaf_cert()],
        [0x99; 32],
        TimeSource::Unix(NOW),
        HOST,
    );
    assert_eq!(r, Err(Error::BadCertificateVerify));
}

#[test]
fn wrong_hostname() {
    let r = run_with(
        Faults::default(),
        vec![leaf_cert()],
        LEAF_SEED,
        TimeSource::Unix(NOW),
        "other.test",
    );
    assert_eq!(r, Err(Error::HostnameMismatch));
}

#[test]
fn expired_and_not_yet_valid() {
    let after = 2_100_000_000; // 2036
    let before = 1_600_000_000; // 2020
    for t in [after, before] {
        let r = run_with(
            Faults::default(),
            vec![leaf_cert()],
            LEAF_SEED,
            TimeSource::Unix(t),
            HOST,
        );
        assert_eq!(r, Err(Error::CertificateExpired), "t={t}");
    }
}

#[test]
fn untrusted_issuer() {
    let rogue_root = build_cert(&CertSpec {
        subject: "root",
        issuer: "root",
        sans: &[],
        ca: true,
        subject_seed: [0x55; 32],
        issuer_seed: [0x55; 32],
        ..Default::default()
    });
    let leaf = build_cert(&CertSpec {
        issuer_seed: [0x55; 32],
        ..Default::default()
    });
    // Same issuer name as ours, but signed by another key: the signature check must catch it.
    let r = run_with(
        Faults::default(),
        vec![leaf.clone(), rogue_root],
        LEAF_SEED,
        TimeSource::Unix(NOW),
        HOST,
    );
    assert_eq!(r, Err(Error::BadCertificateSignature));
    // Different issuer name, no anchor: untrusted.
    let leaf2 = build_cert(&CertSpec {
        issuer: "nobody",
        issuer_seed: [0x55; 32],
        ..Default::default()
    });
    let r = run_with(
        Faults::default(),
        vec![leaf2],
        LEAF_SEED,
        TimeSource::Unix(NOW),
        HOST,
    );
    assert_eq!(r, Err(Error::UntrustedIssuer));
}

#[test]
fn intermediate_that_is_not_a_ca() {
    let inter = build_cert(&CertSpec {
        subject: "inter",
        issuer: "root",
        sans: &[],
        ca: false,
        subject_seed: [0x33; 32],
        issuer_seed: ROOT_SEED,
        ..Default::default()
    });
    let leaf = build_cert(&CertSpec {
        issuer: "inter",
        issuer_seed: [0x33; 32],
        ..Default::default()
    });
    let r = run_with(
        Faults::default(),
        vec![leaf, inter],
        LEAF_SEED,
        TimeSource::Unix(NOW),
        HOST,
    );
    assert_eq!(r, Err(Error::BadChainConstraints));
}

#[test]
fn path_length_violated() {
    let inter = |name: &'static str, issuer: &'static str, seed: u8, iseed: [u8; 32], pl| {
        build_cert(&CertSpec {
            subject: name,
            issuer,
            sans: &[],
            ca: true,
            path_len: Some(pl),
            subject_seed: [seed; 32],
            issuer_seed: iseed,
            ..Default::default()
        })
    };
    let i1 = inter("i1", "root", 0x31, ROOT_SEED, 0); // pathLen 0: no intermediates below
    let i2 = inter("i2", "i1", 0x32, [0x31; 32], 5);
    let leaf = build_cert(&CertSpec {
        issuer: "i2",
        issuer_seed: [0x32; 32],
        ..Default::default()
    });
    let r = run_with(
        Faults::default(),
        vec![leaf, i2, i1],
        LEAF_SEED,
        TimeSource::Unix(NOW),
        HOST,
    );
    assert_eq!(r, Err(Error::BadChainConstraints));
}

#[test]
fn name_constraints_are_refused_whatever_their_criticality() {
    // Name constraints are not enforced, so a certificate that carries them must not be accepted:
    // the leaf here is for example.test, outside the CA's permitted subtree (allowed.test).
    let chain = |nc: Option<bool>| {
        let inter = build_cert(&CertSpec {
            subject: "inter",
            issuer: "root",
            sans: &[],
            ca: true,
            name_constraints: nc,
            subject_seed: [0x33; 32],
            issuer_seed: ROOT_SEED,
            ..Default::default()
        });
        let leaf = build_cert(&CertSpec {
            issuer: "inter",
            issuer_seed: [0x33; 32],
            ..Default::default()
        });
        vec![leaf, inter]
    };
    let run = |nc| {
        run_with(
            Faults::default(),
            chain(nc),
            LEAF_SEED,
            TimeSource::Unix(NOW),
            HOST,
        )
    };
    assert_eq!(run(None), Ok(()), "control: the same chain without them");
    for critical in [false, true] {
        assert!(
            matches!(run(Some(critical)), Err(Error::BadCertificate(_))),
            "critical={critical}"
        );
    }
    // The same for a trust anchor.
    let root = build_cert(&CertSpec {
        subject: "root",
        issuer: "root",
        sans: &[],
        ca: true,
        key_usage: Some(0x04),
        name_constraints: Some(false),
        subject_seed: ROOT_SEED,
        issuer_seed: ROOT_SEED,
        ..Default::default()
    });
    let leaf = leaf_cert();
    let r = tls::x509::verify_chain(
        [leaf.as_slice()].into_iter(),
        Anchors::Certificates(&[root.as_slice()]),
        TimeSource::Unix(NOW),
    );
    assert!(matches!(r, Err(Error::BadCertificate(_))));
}

#[test]
fn unknown_critical_extension() {
    let leaf = build_cert(&CertSpec {
        unknown_critical: true,
        ..Default::default()
    });
    let r = run_with(
        Faults::default(),
        vec![leaf],
        LEAF_SEED,
        TimeSource::Unix(NOW),
        HOST,
    );
    assert!(
        matches!(r, Err(Error::BadCertificate(m)) if m.contains("critical")),
        "{r:?}"
    );
}

#[test]
fn leaf_without_san_never_matches_on_common_name() {
    let leaf = build_cert(&CertSpec {
        sans: &[],
        ..Default::default()
    });
    let r = run_with(
        Faults::default(),
        vec![leaf],
        LEAF_SEED,
        TimeSource::Unix(NOW),
        HOST,
    );
    assert_eq!(r, Err(Error::HostnameMismatch));
}

#[test]
fn pin_mismatch() {
    let mut mem = Mem::new();
    let cfg = Config {
        server_name: HOST,
        suites: &ALL_SUITES,
        policy: VerifyPolicy::PinSha256 {
            fingerprint: [0; 32],
        },
    };
    let mut c = new_client(cfg, &mut mem);
    let mut srv = default_server(Suite::Chacha);
    assert_eq!(handshake(&mut c, &mut srv), Err(Error::PinMismatch));
}

#[test]
fn pin_with_wrong_signing_key_fails_certificate_verify() {
    // An attacker who has the (public) pinned certificate but not its key cannot finish.
    let fp = crypto::sha2::Sha256::digest(&leaf_cert());
    let mut mem = Mem::new();
    let cfg = Config {
        server_name: HOST,
        suites: &ALL_SUITES,
        policy: VerifyPolicy::PinSha256 { fingerprint: fp },
    };
    let mut c = new_client(cfg, &mut mem);
    let mut srv = Server::new(Suite::Chacha, vec![leaf_cert()], [0x99; 32]);
    assert_eq!(
        handshake(&mut c, &mut srv),
        Err(Error::BadCertificateVerify)
    );
}

#[test]
fn downgrade_sentinel() {
    assert_eq!(
        run(Faults {
            downgrade: true,
            ..Default::default()
        }),
        Err(Error::DowngradeDetected)
    );
}

#[test]
fn server_selects_tls12() {
    assert_eq!(
        run(Faults {
            tls12: true,
            ..Default::default()
        }),
        Err(Error::VersionNotTls13)
    );
}

#[test]
fn session_id_not_echoed() {
    assert_eq!(
        run(Faults {
            wrong_session_id: true,
            ..Default::default()
        }),
        Err(Error::SessionIdMismatch)
    );
}

#[test]
fn suite_we_did_not_offer() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let suites = [tls::CipherSuite::Aes128GcmSha256];
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&suites, &anchors), &mut mem);
    let mut srv = default_server(Suite::Chacha);
    srv.faults.select_suite = Some(0x1303);
    assert_eq!(
        handshake(&mut c, &mut srv),
        Err(Error::UnsupportedCipherSuite)
    );
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&suites, &anchors), &mut mem);
    let mut srv = default_server(Suite::Chacha);
    srv.faults.select_suite = Some(0x00ff);
    assert_eq!(
        handshake(&mut c, &mut srv),
        Err(Error::UnsupportedCipherSuite)
    );
}

#[test]
fn duplicate_extension_in_server_hello() {
    assert_eq!(
        run(Faults {
            dup_ext: true,
            ..Default::default()
        }),
        Err(Error::DuplicateExtension)
    );
}

#[test]
fn unexpected_message_order() {
    assert_eq!(
        run(Faults {
            cert_before_ee: true,
            ..Default::default()
        }),
        Err(Error::UnexpectedMessage)
    );
    assert_eq!(
        run(Faults {
            skip_cv: true,
            ..Default::default()
        }),
        Err(Error::UnexpectedMessage)
    );
}

#[test]
fn certificate_request_is_refused() {
    assert_eq!(
        run(Faults {
            cert_request: true,
            ..Default::default()
        }),
        Err(Error::ClientCertificateRequested)
    );
}

#[test]
fn unoffered_extension_in_encrypted_extensions() {
    assert_eq!(
        run(Faults {
            ee_unknown_ext: true,
            ..Default::default()
        }),
        Err(Error::UnsupportedExtension)
    );
}

#[test]
fn empty_certificate_list() {
    assert_eq!(
        run(Faults {
            no_cert: true,
            ..Default::default()
        }),
        Err(Error::NoCertificate)
    );
}

#[test]
fn data_after_finished_in_the_same_record() {
    assert_eq!(
        run(Faults {
            trailing: true,
            ..Default::default()
        }),
        Err(Error::FragmentedAcrossKeys)
    );
}

#[test]
fn handshake_message_larger_than_buffer() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    mem.hs = vec![0; 200]; // the Certificate message is bigger
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    let mut srv = default_server(Suite::Chacha);
    assert_eq!(handshake(&mut c, &mut srv), Err(Error::HandshakeTooLarge));
}

// ----- record layer

fn connected<'a>(mem: &'a mut Mem, anchors: &'a [&'a [u8]]) -> (tls::client::Client<'a>, Server) {
    let mut c = new_client(verify_cfg(&ALL_SUITES, anchors), mem);
    let mut srv = default_server(Suite::Aes128);
    handshake(&mut c, &mut srv).unwrap();
    (c, srv)
}

#[test]
fn tampered_ciphertext_everywhere() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    // Flip each bit position class in the application record, header excluded.
    let probe = {
        let mut mem = Mem::new();
        let (_, mut srv) = connected(&mut mem, &anchors);
        srv.app_record(b"secret data!").len()
    };
    for i in 5..probe {
        for bit in [0u8, 7] {
            let mut mem = Mem::new();
            let (mut c, mut srv) = connected(&mut mem, &anchors);
            let mut rec = srv.app_record(b"secret data!");
            rec[i] ^= 1 << bit;
            assert_eq!(
                pump(&mut c, &rec).err(),
                Some(Error::BadRecordMac),
                "byte {i} bit {bit}"
            );
        }
    }
}

#[test]
fn tampered_header_length_and_type() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let (mut c, mut srv) = connected(&mut mem, &anchors);
    let mut rec = srv.app_record(b"abc");
    rec[4] ^= 1; // length changes: the AAD no longer matches (or the record is cut short)
    let r = pump(&mut c, &rec);
    assert!(matches!(r.err(), None | Some(Error::BadRecordMac)));
    // When it is merely incomplete the client is still waiting: not connected-and-corrupt.
}

#[test]
fn replayed_and_reordered_records_fail() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let (mut c, mut srv) = connected(&mut mem, &anchors);
    let r1 = srv.app_record(b"one");
    let r2 = srv.app_record(b"two");
    assert_eq!(
        pump(&mut c, &[r2.clone(), r1.clone()].concat()).err(),
        Some(Error::BadRecordMac)
    );
    let mut mem = Mem::new();
    let (mut c, mut srv) = connected(&mut mem, &anchors);
    let r1 = srv.app_record(b"one");
    assert_eq!(pump(&mut c, &r1).unwrap().app, b"one");
    assert_eq!(pump(&mut c, &r1).err(), Some(Error::BadRecordMac));
}

#[test]
fn record_overflow() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    // Protected record longer than 2^14 + 256.
    let mut mem = Mem::new();
    let (mut c, _) = connected(&mut mem, &anchors);
    let hdr = [23u8, 3, 3, 0x41, 0x01]; // 16641
    assert_eq!(pump(&mut c, &hdr).err(), Some(Error::RecordOverflow));
    // Plaintext handshake record longer than 2^14 before the handshake.
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    pump(&mut c, &[]).unwrap();
    assert_eq!(
        pump(&mut c, &[22, 3, 3, 0x40, 0x01]).err(),
        Some(Error::RecordOverflow)
    );
}

#[test]
fn maximal_record_is_accepted() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let (mut c, mut srv) = connected(&mut mem, &anchors);
    let data = vec![0xabu8; 16384];
    let rec = srv.app_record(&data);
    assert_eq!(pump(&mut c, &rec).unwrap().app, data);
    // A protected record whose decrypted content is 2^14 + 1 bytes is an overflow even though the
    // ciphertext is short enough: 16385 content bytes.
    let big = srv.app_record(&vec![1u8; 16385]);
    // The header says 16385 + 1 + 16 = 16402 which is allowed on the wire; the inner check fires.
    assert_eq!(pump(&mut c, &big).err(), Some(Error::RecordOverflow));
}

#[test]
fn record_bigger_than_the_receive_buffer() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    mem.rx = vec![0; 200];
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    let mut srv = default_server(Suite::Chacha);
    srv.faults.pad = 0;
    let hello = pump(&mut c, &[]).unwrap().sent;
    let flight = srv.on_client_hello(&hello);
    assert_eq!(pump(&mut c, &flight).err(), Some(Error::BufferFull));
}

#[test]
fn bad_record_headers() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let cases: [(&[u8], Error); 3] = [
        (&[99, 3, 3, 0, 1], Error::UnexpectedRecordType),
        (&[22, 3, 1, 0, 1], Error::BadRecordVersion),
        (&[22, 2, 0, 0, 1], Error::BadRecordVersion),
    ];
    for (hdr, e) in cases {
        let mut mem = Mem::new();
        let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
        pump(&mut c, &[]).unwrap();
        assert_eq!(pump(&mut c, hdr).err(), Some(e));
    }
}

#[test]
fn application_data_before_the_handshake_is_over() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    pump(&mut c, &[]).unwrap();
    assert_eq!(
        pump(
            &mut c,
            &[
                23, 3, 3, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]
        )
        .err(),
        Some(Error::UnexpectedRecord)
    );
}

#[test]
fn plaintext_alert_and_protected_alert() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    pump(&mut c, &[]).unwrap();
    assert_eq!(
        pump(&mut c, &[21, 3, 3, 0, 2, 2, 40]).err(),
        Some(Error::PeerAlert(40))
    );
    let mut out = [0u8; 64];
    assert_eq!(
        c.take_alert(&mut out),
        Ok(0),
        "we do not answer an alert with an alert"
    );
    assert_eq!(c.poll(&mut out).err(), Some(Error::Failed));

    let mut mem = Mem::new();
    let (mut c, mut srv) = connected(&mut mem, &anchors);
    let a = srv.alert_record(2, 80);
    assert_eq!(pump(&mut c, &a).err(), Some(Error::PeerAlert(80)));
    // Malformed alerts.
    let mut mem = Mem::new();
    let (mut c, mut srv) = connected(&mut mem, &anchors);
    let bad = srv.write.as_mut().unwrap().seal(21, &[2], 0);
    assert_eq!(pump(&mut c, &bad).err(), Some(Error::BadLength));
}

#[test]
fn all_zero_inner_plaintext() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let (mut c, mut srv) = connected(&mut mem, &anchors);
    // seal() appends the type byte; type 0 makes the whole inner plaintext zero.
    let rec = srv.write.as_mut().unwrap().seal(0, &[], 5);
    assert_eq!(pump(&mut c, &rec).err(), Some(Error::EmptyInnerPlaintext));
}

#[test]
fn change_cipher_spec_rules() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    // Before ServerHello.
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    pump(&mut c, &[]).unwrap();
    assert_eq!(
        pump(&mut c, &[20, 3, 3, 0, 1, 1]).err(),
        Some(Error::UnexpectedRecord)
    );
    // Wrong body after the ServerHello.
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    let mut srv = default_server(Suite::Chacha);
    let hello = pump(&mut c, &[]).unwrap().sent;
    let flight = srv.on_client_hello(&hello);
    let recs = split_records(&flight);
    pump(&mut c, &recs[0]).unwrap();
    assert_eq!(
        pump(&mut c, &[20, 3, 3, 0, 1, 2]).err(),
        Some(Error::IllegalParameter)
    );
    // Two of them.
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    let mut srv = default_server(Suite::Chacha);
    let hello = pump(&mut c, &[]).unwrap().sent;
    let flight = srv.on_client_hello(&hello);
    let recs = split_records(&flight);
    pump(&mut c, &recs[0]).unwrap();
    pump(&mut c, &recs[1]).unwrap();
    assert_eq!(pump(&mut c, &recs[1]).err(), Some(Error::UnexpectedRecord));
}

#[test]
fn plaintext_handshake_record_after_keys() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let (mut c, _) = connected(&mut mem, &anchors);
    assert_eq!(
        pump(&mut c, &[22, 3, 3, 0, 4, 20, 0, 0, 0]).err(),
        Some(Error::UnexpectedRecord)
    );
}

#[test]
fn key_update_abuse() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let (mut c, mut srv) = connected(&mut mem, &anchors);
    let r = srv.post_handshake(&hs_msg(24, &[2]));
    assert_eq!(pump(&mut c, &r).err(), Some(Error::IllegalParameter));
    // A flood of KeyUpdate(not requested) with no data in between.
    let mut mem = Mem::new();
    let (mut c, mut srv) = connected(&mut mem, &anchors);
    let mut err = None;
    for _ in 0..20 {
        let r = srv.post_handshake(&hs_msg(24, &[0]));
        srv.write.as_mut().unwrap().rekey();
        if let Err(e) = pump(&mut c, &r) {
            err = Some(e);
            break;
        }
    }
    assert_eq!(err, Some(Error::KeyUpdateFlood));
}

#[test]
fn empty_records_do_not_reset_the_key_update_limit() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let (mut c, mut srv) = connected(&mut mem, &anchors);
    let mut err = None;
    for _ in 0..20 {
        let mut r = srv.post_handshake(&hs_msg(24, &[0]));
        let w = srv.write.as_mut().unwrap();
        w.rekey();
        r.extend(w.seal(23, &[], 0));
        if let Err(e) = pump(&mut c, &r) {
            err = Some(e);
            break;
        }
    }
    assert_eq!(err, Some(Error::KeyUpdateFlood));
    // One byte of real data between KeyUpdates does reset it.
    let mut mem = Mem::new();
    let (mut c, mut srv) = connected(&mut mem, &anchors);
    for _ in 0..20 {
        let mut r = srv.post_handshake(&hs_msg(24, &[0]));
        let w = srv.write.as_mut().unwrap();
        w.rekey();
        r.extend(w.seal(23, b"x", 0));
        pump(&mut c, &r).unwrap();
    }
}

#[test]
fn empty_records_are_limited() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let (mut c, mut srv) = connected(&mut mem, &anchors);
    let w = srv.write.as_mut().unwrap();
    // A run of the allowed length, then data, then another run: the data starts a new count.
    for _ in 0..3 {
        for _ in 0..tls::client::MAX_EMPTY_RECORDS_IN_A_ROW {
            pump(&mut c, &w.seal(23, &[], 0)).unwrap();
        }
        pump(&mut c, &w.seal(23, b"x", 0)).unwrap();
    }
    for _ in 0..tls::client::MAX_EMPTY_RECORDS_IN_A_ROW {
        pump(&mut c, &w.seal(23, &[], 0)).unwrap();
    }
    assert_eq!(
        pump(&mut c, &w.seal(23, &[], 0)).err(),
        Some(Error::EmptyRecordFlood)
    );
}

#[test]
fn unexpected_post_handshake_message() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let (mut c, mut srv) = connected(&mut mem, &anchors);
    let r = srv.post_handshake(&hs_msg(11, &[0, 0, 0, 0]));
    assert_eq!(pump(&mut c, &r).err(), Some(Error::UnexpectedMessage));
}

#[test]
fn failure_produces_the_matching_alert_and_kills_the_connection() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    let mut srv = default_server(Suite::Chacha);
    srv.faults.bad_finished = true;
    assert_eq!(handshake(&mut c, &mut srv), Err(Error::BadFinished));
    let mut out = vec![0u8; 100];
    let n = c.take_alert(&mut out).unwrap();
    assert!(n > 0);
    // Protected under the client handshake keys: the test server holds them.
    // (Plain check of the outer record type here; the content is covered by the unit tests.)
    assert_eq!(out[0], 23);
    assert_eq!(c.take_alert(&mut out), Ok(0));
    assert_eq!(c.poll(&mut out).err(), Some(Error::Failed));
    assert_eq!(c.send(b"x", &mut out), Err(Error::WrongState));
    assert!(!c.is_connected());
    let _ = Event::NeedInput;
}

#[test]
fn bad_configuration_is_refused_up_front() {
    let mut mem = Mem::new();
    let anchors: [&[u8]; 0] = [];
    let mk = |name: &'static str, mem: &mut Mem, anchors: &[&[u8]], suites: &[tls::CipherSuite]| {
        let cfg = Config {
            server_name: name,
            suites,
            policy: VerifyPolicy::Verify {
                anchors: Anchors::Certificates(anchors),
                time: TimeSource::Unix(NOW),
            },
        };
        tls::client::Client::new(
            cfg,
            seed(),
            tls::client::Buffers {
                rx: &mut mem.rx,
                hs: &mut mem.hs,
            },
        )
        .err()
    };
    let root = root_cert();
    let one = [root.as_slice()];
    assert_eq!(
        mk("example.test", &mut mem, &anchors, &ALL_SUITES),
        Some(Error::IllegalParameter)
    );
    assert_eq!(
        mk("example.test", &mut mem, &one, &[]),
        Some(Error::IllegalParameter)
    );
    for bad in [
        "",
        "1.2.3.4",
        "a..b",
        "-a.test",
        "a-.test",
        "exa mple.test",
        "example.test.",
        "ü.test",
    ] {
        assert_eq!(
            mk(bad, &mut mem, &one, &ALL_SUITES),
            Some(Error::BadHostname),
            "{bad:?}"
        );
    }
}
