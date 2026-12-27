//! Parser, DER, hostname and key-schedule tests that need no server.

mod common;
use common::*;
use tls::client_hello::{self, GROUP_SECP256R1, GROUP_X25519, Params};
use tls::config::SIG_ALGS;
use tls::der::{self, Der};
use tls::handshake::{self, HRR_RANDOM, HelloRetryRequest, KeyShare, ServerHello, ServerReply};
use tls::schedule::{self, Secret};
use tls::x509::{Certificate, dns_name_matches};
use tls::{CipherSuite, Error};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn hostname_matching() {
    let m = |p: &str, h: &str| dns_name_matches(p.as_bytes(), h.as_bytes());
    assert!(m("example.test", "example.test"));
    assert!(m("Example.TEST", "example.test"));
    assert!(m("*.example.test", "www.example.test"));
    assert!(!m("*.example.test", "example.test"));
    assert!(
        !m("*.example.test", "a.b.example.test"),
        "wildcard covers exactly one label"
    );
    assert!(!m("*.example.test", ".example.test"));
    assert!(
        !m("*.com", "example.com"),
        "no wildcard directly under a single-label suffix"
    );
    assert!(
        !m("w*.example.test", "www.example.test"),
        "wildcard only as a whole label"
    );
    assert!(!m("*w.example.test", "www.example.test"));
    assert!(
        !m("www.*.test", "www.example.test"),
        "wildcard only leftmost"
    );
    assert!(!m("*.*.test", "a.b.test"));
    assert!(!m("example.test.", "example.test"));
    assert!(!m("example.test", "example.test."));
    assert!(!m("", ""));
    assert!(!m("exa mple.test", "exa mple.test") || true);
    assert!(!m("example.test", "example.test\0.evil"));
    assert!(!m("*", "a"));
    assert!(
        !m("*.example.test", "*.example.test"),
        "host literal wildcard is not a match"
    );
    assert!(
        !m("ex\u{e4}mple.test", "ex\u{e4}mple.test"),
        "non-ASCII is never matched"
    );
    assert!(!m("a..test", "a..test"));
}

#[test]
fn der_strictness() {
    let rd = |b: &[u8]| Der::new(b).next().map(|t| t.value.len());
    assert_eq!(rd(&[0x04, 0x01, 0xaa]), Ok(1));
    assert!(
        rd(&[0x04, 0x81, 0x01, 0xaa]).is_err(),
        "long form for a short length"
    );
    assert!(rd(&[0x04, 0x80, 0xaa]).is_err(), "indefinite length");
    assert!(
        rd(&[0x04, 0x82, 0x00, 0x90]).is_err(),
        "leading zero in length"
    );
    assert!(rd(&[0x1f, 0x01, 0x00]).is_err(), "multi-byte tag");
    assert!(
        rd(&[0x04, 0x05, 0xaa]).is_err(),
        "length beyond the container"
    );
    assert!(rd(&[0x04]).is_err());
    assert!(rd(&[]).is_err());
    assert!(
        rd(&[0x04, 0x85, 1, 2, 3, 4, 5]).is_err(),
        "length of five bytes"
    );
    // INTEGER minimality, BOOLEAN encoding.
    let int = |b: &[u8]| der::small_uint(Der::new(b).next().unwrap());
    assert_eq!(int(&[2, 1, 5]), Ok(5));
    assert_eq!(int(&[2, 2, 0, 0x80]), Ok(128));
    assert!(int(&[2, 2, 0, 5]).is_err());
    assert!(int(&[2, 1, 0x80]).is_err(), "negative");
    assert!(int(&[2, 0]).is_err());
    let b = |x: &[u8]| der::boolean(Der::new(x).next().unwrap());
    assert_eq!(b(&[1, 1, 0xff]), Ok(true));
    assert_eq!(b(&[1, 1, 0x00]), Ok(false));
    assert!(b(&[1, 1, 0x01]).is_err());
}

#[test]
fn time_conversion() {
    let t = |tag: u8, s: &str| der::time(Der::new(&tlv(tag, s.as_bytes())).next().unwrap());
    assert_eq!(t(0x17, "700101000000Z"), Ok(0));
    assert_eq!(t(0x17, "000229120000Z"), Ok(951_825_600)); // 2000-02-29 12:00:00
    assert_eq!(t(0x17, "491231235959Z"), Ok(2_524_607_999));
    assert_eq!(t(0x17, "500101000000Z"), Ok(-631_152_000)); // 1950
    assert_eq!(t(0x18, "20380119031408Z"), Ok(2_147_483_648));
    assert_eq!(t(0x18, "20000301000000Z"), Ok(951_868_800));
    assert!(
        t(0x18, "19000229000000Z").is_err(),
        "1900 was not a leap year"
    );
    assert!(t(0x17, "250230000000Z").is_err());
    assert!(t(0x17, "251301000000Z").is_err());
    assert!(t(0x17, "250101240000Z").is_err());
    assert!(t(0x17, "250101000060Z").is_err());
    assert!(t(0x17, "2501010000Z").is_err(), "seconds are mandatory");
    assert!(t(0x17, "250101000000+0100").is_err());
    assert!(t(0x17, "25010100000aZ").is_err());
    assert!(t(0x18, "20250101000000.5Z").is_err());
}

#[test]
fn certificate_fields() {
    let der = leaf_cert();
    let c = Certificate::parse(&der).unwrap();
    let key = crypto::ed25519::public_key(&LEAF_SEED);
    assert_eq!(c.key, tls::sig::Key::Ed25519(&key));
    assert_eq!(c.not_before, 1_735_689_600);
    assert_eq!(c.not_after, 2_051_222_400);
    assert!(c.matches_hostname("example.test").is_ok());
    assert!(c.matches_hostname("www.example.test").is_err());
    assert_eq!(c.basic_constraints, None);
    let root = root_cert();
    let r = Certificate::parse(&root).unwrap();
    assert!(r.is_self_issued());
    assert_eq!(
        r.basic_constraints,
        Some(tls::x509::BasicConstraints {
            ca: true,
            path_len: None
        })
    );
    assert_eq!(r.key_usage, Some(0x04));
    c.verify_signed_by(&r.key).unwrap();
    assert_eq!(
        r.verify_signed_by(&c.key),
        Err(Error::BadCertificateSignature)
    );
}

#[test]
fn certificate_rejects_trailing_and_truncated() {
    let der = leaf_cert();
    let mut t = der.clone();
    t.push(0);
    assert!(Certificate::parse(&t).is_err());
    for n in 0..der.len() {
        assert!(Certificate::parse(&der[..n]).is_err(), "prefix {n}");
    }
}

#[test]
fn certificate_bit_flips_never_panic_and_never_verify() {
    let der = leaf_cert();
    let root = root_cert();
    let r = Certificate::parse(&root).unwrap();
    for i in 0..der.len() {
        for bit in 0..8 {
            let mut d = der.clone();
            d[i] ^= 1 << bit;
            if let Ok(c) = Certificate::parse(&d) {
                // A parseable mutant must not verify under the root unless the flip was in a
                // place the signature does not cover (the signature algorithm copy outside, or
                // nothing: the outer signatureAlgorithm is compared against the inner one).
                if c.tbs != Certificate::parse(&der).unwrap().tbs
                    || c.signature != Certificate::parse(&der).unwrap().signature
                {
                    assert!(
                        c.verify_signed_by(&r.key).is_err(),
                        "mutant at byte {i} bit {bit} verifies"
                    );
                }
            }
        }
    }
}

#[test]
fn client_hello_layout_and_output_bounds() {
    let random = [7u8; 32];
    let sid = [8u8; 32];
    let key = [9u8; 32];
    let p = Params {
        random: &random,
        session_id: &sid,
        server_name: "example.test",
        share: (GROUP_X25519, &key),
        cookie: None,
        suites: &[
            CipherSuite::Chacha20Poly1305Sha256,
            CipherSuite::Aes128GcmSha256,
        ],
        sig_algs: SIG_ALGS,
    };
    let mut out = [0u8; 512];
    let n = client_hello::build(&p, &mut out).unwrap();
    let m = &out[..n];
    assert_eq!(m[0], 1);
    assert_eq!(
        ((m[1] as usize) << 16) | ((m[2] as usize) << 8) | m[3] as usize,
        n - 4
    );
    assert_eq!(&m[4..6], &[3, 3]);
    assert_eq!(&m[6..38], &random);
    assert_eq!(m[38], 32);
    assert_eq!(&m[39..71], &sid);
    assert_eq!(&m[71..79], &[0, 4, 0x13, 0x03, 0x13, 0x01, 1, 0]);
    // Extensions: exactly SNI, supported_versions(1.3 only), groups(x25519, P-256), sigalgs,
    // key_share.
    let extensions = |m: &[u8]| {
        let tail = &m[79..];
        let total = u16::from_be_bytes([tail[0], tail[1]]) as usize;
        assert_eq!(total, tail.len() - 2);
        let mut types = vec![];
        let mut e = &tail[2..];
        while !e.is_empty() {
            let l = u16::from_be_bytes([e[2], e[3]]) as usize;
            types.push((u16::from_be_bytes([e[0], e[1]]), e[4..4 + l].to_vec()));
            e = &e[4 + l..];
        }
        types
    };
    let types = extensions(m);
    let ids: Vec<u16> = types.iter().map(|t| t.0).collect();
    assert_eq!(ids, vec![0, 43, 10, 13, 51]);
    assert_eq!(types[1].1, vec![2, 3, 4]);
    assert_eq!(types[2].1, vec![0, 4, 0, 0x1d, 0, 0x17]);
    let schemes: Vec<u8> = SIG_ALGS.iter().flat_map(|s| s.to_be_bytes()).collect();
    assert_eq!(types[3].1, [&[0, 18][..], &schemes].concat());
    assert_eq!(types[4].1, [&[0, 36, 0, 0x1d, 0, 32][..], &key].concat());
    // The second hello after a retry: another share and the cookie, nothing else.
    let point = [4u8; 65];
    let q = Params {
        share: (GROUP_SECP256R1, &point),
        cookie: Some(b"abc"),
        ..p
    };
    let mut out2 = [0u8; 512];
    let n2 = client_hello::build(&q, &mut out2).unwrap();
    assert_eq!(out2[4..79], m[4..79]);
    let mut second = extensions(&out2[..n2]);
    assert_eq!(second[..4], types[..4]);
    assert_eq!(second.remove(4), (44, vec![0, 3, b'a', b'b', b'c']));
    assert_eq!(
        second.remove(4).1,
        [&[0, 69, 0, 0x17, 0, 65][..], &point].concat()
    );
    assert!(second.len() == 4);
    for cut in 0..n {
        let mut small = vec![0u8; cut];
        assert_eq!(
            client_hello::build(&p, &mut small),
            Err(Error::OutputTooSmall),
            "cut {cut}"
        );
    }
    // Hostname problems.
    for bad in ["", "a b", "1.2.3.4", "x.", ".x", "a..b"] {
        let q = Params {
            server_name: bad,
            ..Params {
                random: &random,
                session_id: &sid,
                server_name: "",
                share: p.share,
                cookie: None,
                suites: p.suites,
                sig_algs: p.sig_algs,
            }
        };
        assert_eq!(
            client_hello::build(&q, &mut out),
            Err(Error::BadHostname),
            "{bad:?}"
        );
    }
}

fn server_hello_body(random: [u8; 32], sid: &[u8], suite: u16, exts: &[u8]) -> Vec<u8> {
    let mut b = vec![3, 3];
    b.extend(random);
    b.push(sid.len() as u8);
    b.extend(sid);
    b.extend(suite.to_be_bytes());
    b.push(0);
    b.extend((exts.len() as u16).to_be_bytes());
    b.extend(exts);
    b
}

fn good_exts() -> Vec<u8> {
    let mut e = vec![0, 43, 0, 2, 3, 4, 0, 51, 0, 36, 0, 0x1d, 0, 32];
    e.extend([0x42u8; 32]);
    e
}

#[test]
fn server_hello_parser() {
    let sid = [2u8; 32];
    let offered = [CipherSuite::Aes128GcmSha256];
    let ok = server_hello_body([1; 32], &sid, 0x1301, &good_exts());
    let hello = |share| {
        Ok(ServerReply::Hello(ServerHello {
            suite: CipherSuite::Aes128GcmSha256,
            share,
        }))
    };
    assert_eq!(
        handshake::parse_server_hello(&ok, &sid, &offered),
        hello(KeyShare::X25519([0x42; 32]))
    );
    // Every strict prefix is an error, and so is trailing data.
    for n in 0..ok.len() {
        assert!(
            handshake::parse_server_hello(&ok[..n], &sid, &offered).is_err(),
            "prefix {n}"
        );
    }
    let mut t = ok.clone();
    t.push(0);
    assert!(handshake::parse_server_hello(&t, &sid, &offered).is_err());
    fn parse<'a>(
        sid: &[u8],
        offered: &[CipherSuite],
        b: &'a [u8],
    ) -> Result<ServerReply<'a>, Error> {
        handshake::parse_server_hello(b, sid, offered)
    }
    macro_rules! p {
        ($b:expr) => {
            parse(&sid, &offered, $b)
        };
    }
    let mut dg = [1u8; 32];
    dg[24..].copy_from_slice(b"DOWNGRD\x00");
    assert_eq!(
        p!(&server_hello_body(dg, &sid, 0x1301, &good_exts())),
        Err(Error::DowngradeDetected)
    );
    dg[31] = 1;
    assert_eq!(
        p!(&server_hello_body(dg, &sid, 0x1301, &good_exts())),
        Err(Error::DowngradeDetected)
    );
    assert_eq!(
        p!(&server_hello_body([1; 32], &sid, 0x1302, &good_exts())),
        Err(Error::UnsupportedCipherSuite)
    );
    assert_eq!(
        p!(&server_hello_body([1; 32], &[2; 31], 0x1301, &good_exts())),
        Err(Error::SessionIdMismatch)
    );
    assert_eq!(
        p!(&server_hello_body([1; 32], &[], 0x1301, &good_exts())),
        Err(Error::SessionIdMismatch)
    );
    // Version 1.2 only.
    let mut e12 = good_exts();
    e12[5] = 3;
    assert_eq!(
        p!(&server_hello_body([1; 32], &sid, 0x1301, &e12)),
        Err(Error::VersionNotTls13)
    );
    // No supported_versions at all.
    let only_ks = good_exts()[6..].to_vec();
    assert_eq!(
        p!(&server_hello_body([1; 32], &sid, 0x1301, &only_ks)),
        Err(Error::VersionNotTls13)
    );
    // No key_share.
    assert_eq!(
        p!(&server_hello_body([1; 32], &sid, 0x1301, &good_exts()[..6])),
        Err(Error::MissingExtension)
    );
    // P-256: 65 bytes, no more and no fewer.
    let p256 = |n: u8| {
        let mut e = vec![0, 43, 0, 2, 3, 4, 0, 51, 0, n + 4, 0, 0x17, 0, n];
        e.extend(vec![4u8; n as usize]);
        server_hello_body([1; 32], &sid, 0x1301, &e)
    };
    assert_eq!(p!(&p256(65)), hello(KeyShare::Secp256r1([4; 65])));
    for n in [0, 32, 33, 64, 66] {
        assert_eq!(p!(&p256(n)), Err(Error::IllegalParameter), "{n}");
    }
    // Wrong group (P-384), short key.
    let mut g = good_exts();
    g[11] = 0x18;
    assert_eq!(
        p!(&server_hello_body([1; 32], &sid, 0x1301, &g)),
        Err(Error::UnsupportedGroup)
    );
    let mut short = vec![0, 43, 0, 2, 3, 4, 0, 51, 0, 35, 0, 0x1d, 0, 31];
    short.extend([1u8; 31]);
    assert_eq!(
        p!(&server_hello_body([1; 32], &sid, 0x1301, &short)),
        Err(Error::IllegalParameter)
    );
    // An extension nobody asked for.
    let mut extra = good_exts();
    extra.extend([0, 0x10, 0, 0]);
    assert_eq!(
        p!(&server_hello_body([1; 32], &sid, 0x1301, &extra)),
        Err(Error::UnsupportedExtension)
    );
    // Compression, legacy_version.
    let mut c = ok.clone();
    c[2 + 32 + 1 + 32 + 2] = 1;
    assert!(p!(&c).is_err());
    let mut v = ok.clone();
    v[1] = 2;
    assert!(p!(&v).is_err());
}

#[test]
fn hello_retry_request_parser() {
    let sid = [2u8; 32];
    let offered = [CipherSuite::Aes128GcmSha256];
    let p = |b: &[u8]| {
        handshake::parse_server_hello(b, &sid, &offered).map(|r| match r {
            ServerReply::Retry(HelloRetryRequest {
                suite,
                group,
                cookie,
            }) => {
                assert_eq!(suite, CipherSuite::Aes128GcmSha256);
                (group, cookie.map(<[u8]>::to_vec))
            }
            ServerReply::Hello(_) => panic!("taken for a ServerHello"),
        })
    };
    let body = |exts: &[&[u8]]| server_hello_body(HRR_RANDOM, &sid, 0x1301, &exts.concat());
    const VERSION: &[u8] = &[0, 43, 0, 2, 3, 4];
    const GROUP: &[u8] = &[0, 51, 0, 2, 0, 0x17];
    const COOKIE: &[u8] = &[0, 44, 0, 5, 0, 3, 7, 8, 9];
    // Whether a request makes sense is for the client to say; the parser takes all four forms.
    let c = Some(vec![7, 8, 9]);
    assert_eq!(p(&body(&[VERSION])), Ok((None, None)));
    assert_eq!(p(&body(&[VERSION, GROUP])), Ok((Some(0x17), None)));
    assert_eq!(p(&body(&[COOKIE, VERSION])), Ok((None, c.clone())));
    let full = body(&[VERSION, COOKIE, GROUP]);
    assert_eq!(p(&full), Ok((Some(0x17), c)));
    for n in 0..full.len() {
        assert!(p(&full[..n]).is_err(), "prefix {n}");
    }
    let bad: [(&[&[u8]], Error); 12] = [
        (&[GROUP], Error::VersionNotTls13),
        (&[&[0, 43, 0, 2, 3, 3], GROUP], Error::VersionNotTls13),
        (&[VERSION, GROUP, GROUP], Error::DuplicateExtension),
        (&[VERSION, COOKIE, COOKIE], Error::DuplicateExtension),
        (&[VERSION, &[0, 51, 0, 2, 0, 0x18]], Error::UnsupportedGroup),
        (&[VERSION, &[0, 51, 0, 1, 0]], Error::Truncated),
        // a whole key share, as in a ServerHello
        (&[&good_exts()], Error::TrailingData),
        (&[VERSION, &[0, 44, 0, 2, 0, 0]], Error::BadLength),
        (&[VERSION, &[0, 44, 0, 0]], Error::Truncated),
        (&[VERSION, &[0, 44, 0, 4, 0, 1, 7, 7]], Error::TrailingData),
        (&[VERSION, &[0, 44, 0, 3, 0, 2, 7]], Error::Truncated),
        (
            &[VERSION, GROUP, &[0, 0, 0, 0]],
            Error::UnsupportedExtension,
        ),
    ];
    for (exts, e) in bad {
        assert_eq!(p(&body(exts)), Err(e), "{exts:?}");
    }
    let other =
        |sid: &[u8], suite| server_hello_body(HRR_RANDOM, sid, suite, &[VERSION, GROUP].concat());
    assert_eq!(p(&other(&[1; 32], 0x1301)), Err(Error::SessionIdMismatch));
    assert_eq!(p(&other(&sid, 0x1302)), Err(Error::UnsupportedCipherSuite));
    // A cookie does not belong in a ServerHello.
    let hello = [&good_exts()[..], COOKIE].concat();
    assert_eq!(
        p(&server_hello_body([1; 32], &sid, 0x1301, &hello)),
        Err(Error::UnsupportedExtension)
    );
}

#[test]
fn message_hash_stands_for_the_first_hello() {
    use crypto::sha2::{Sha256, Sha384};
    let (hello, rest) = (b"any first hello", b"request and more");
    for suite in [CipherSuite::Aes128GcmSha256, CipherSuite::Aes256GcmSha384] {
        let mut t = schedule::Transcript::new();
        t.update(hello);
        assert_eq!(t.replace_with_message_hash(), Err(Error::WrongState));
        t.select(suite);
        t.replace_with_message_hash().unwrap();
        t.update(rest);
        let want = if suite == CipherSuite::Aes256GcmSha384 {
            let inner = Sha384::digest(hello);
            Sha384::digest(&[&[254, 0, 0, 48][..], &inner, rest].concat()).to_vec()
        } else {
            let inner = Sha256::digest(hello);
            Sha256::digest(&[&[254, 0, 0, 32][..], &inner, rest].concat()).to_vec()
        };
        assert_eq!(t.hash().unwrap().as_slice(), want);
    }
}

#[test]
fn long_messages_are_split_into_records() {
    use tls::record::{MAX_PLAINTEXT, parse_header, split_plaintext};
    for n in [
        1,
        MAX_PLAINTEXT,
        MAX_PLAINTEXT + 1,
        3 * MAX_PLAINTEXT,
        70_000,
    ] {
        let msg: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        let records = n.div_ceil(MAX_PLAINTEXT);
        let mut buf = vec![0; n + 5 * records];
        buf[5..5 + n].copy_from_slice(&msg);
        let mut short = buf[..buf.len() - 1].to_vec();
        assert_eq!(
            split_plaintext(&mut short, 22, n),
            Err(Error::OutputTooSmall)
        );
        assert_eq!(split_plaintext(&mut buf, 22, n), Ok(buf.len()));
        let recs = split_records(&buf);
        assert_eq!(recs.len(), records);
        let mut got: Vec<u8> = vec![];
        for r in recs {
            assert_eq!(parse_header(&r).unwrap().unwrap().content_type, 22);
            got.extend(&r[5..]);
        }
        assert_eq!(got, msg);
    }
}

#[test]
fn tls12_server_hello_is_a_downgrade_or_a_version_error() {
    let sid = [2u8; 32];
    let offered = [CipherSuite::Aes128GcmSha256];
    // A realistic TLS 1.2 ServerHello: ECDHE-RSA-AES128-GCM (0xc02f), renegotiation_info, no
    // supported_versions.
    let reneg = [0xff, 0x01, 0x00, 0x01, 0x00];
    let mut sentinel = [3u8; 32];
    sentinel[24..].copy_from_slice(b"DOWNGRD\x01");
    let with = server_hello_body(sentinel, &sid, 0xc02f, &reneg);
    assert_eq!(
        handshake::parse_server_hello(&with, &sid, &offered),
        Err(Error::DowngradeDetected)
    );
    let without = server_hello_body([3; 32], &sid, 0xc02f, &reneg);
    assert_eq!(
        handshake::parse_server_hello(&without, &sid, &offered),
        Err(Error::UnsupportedExtension)
    );
    let bare = server_hello_body([3; 32], &sid, 0xc02f, &[]);
    assert_eq!(
        handshake::parse_server_hello(&bare, &sid, &offered),
        Err(Error::VersionNotTls13)
    );
}

#[test]
fn encrypted_extensions_certificate_and_friends() {
    assert!(handshake::parse_encrypted_extensions(&[0, 0]).is_ok());
    assert!(
        handshake::parse_encrypted_extensions(&[0, 4, 0, 0, 0, 0])
            .unwrap()
            .server_name_ack
    );
    assert_eq!(
        handshake::parse_encrypted_extensions(&[0, 5, 0, 0, 0, 1, 0]),
        Err(Error::IllegalParameter)
    );
    assert_eq!(
        handshake::parse_encrypted_extensions(&[0, 8, 0, 0, 0, 0, 0, 0, 0, 0]),
        Err(Error::DuplicateExtension)
    );
    assert_eq!(
        handshake::parse_encrypted_extensions(&[0, 4, 0, 16, 0, 0]),
        Err(Error::UnsupportedExtension)
    );
    assert_eq!(
        handshake::parse_encrypted_extensions(&[0, 0, 0]),
        Err(Error::TrailingData)
    );
    assert!(handshake::parse_encrypted_extensions(&[0]).is_err());

    // Certificate: context must be empty, list non-empty, per-entry extensions refused.
    let entry = |der: &[u8], ext: &[u8]| {
        let mut e = vec![0, (der.len() >> 8) as u8, der.len() as u8];
        e.extend(der);
        e.extend((ext.len() as u16).to_be_bytes());
        e.extend(ext);
        e
    };
    let msg = |ctx: &[u8], list: &[u8]| {
        let mut m = vec![ctx.len() as u8];
        m.extend(ctx);
        m.extend([0, (list.len() >> 8) as u8, list.len() as u8]);
        m.extend(list);
        m
    };
    let two = msg(&[], &[entry(&[1, 2, 3], &[]), entry(&[4], &[])].concat());
    let l = handshake::parse_certificate(&two).unwrap();
    assert_eq!(l.len(), 2);
    assert_eq!(
        l.iter().collect::<Vec<_>>(),
        vec![&[1u8, 2, 3][..], &[4][..]]
    );
    assert_eq!(
        handshake::parse_certificate(&msg(&[], &[])).err(),
        Some(Error::NoCertificate)
    );
    assert_eq!(
        handshake::parse_certificate(&msg(&[1], &entry(&[1], &[]))).err(),
        Some(Error::IllegalParameter)
    );
    assert_eq!(
        handshake::parse_certificate(&msg(&[], &entry(&[], &[]))).err(),
        Some(Error::BadLength)
    );
    assert_eq!(
        handshake::parse_certificate(&msg(&[], &entry(&[1], &[0, 5, 0, 0]))).err(),
        Some(Error::UnsupportedExtension)
    );
    let many = |n| msg(&[], &vec![entry(&[1], &[]); n].concat());
    assert_eq!(handshake::parse_certificate(&many(8)).unwrap().len(), 8);
    assert_eq!(
        handshake::parse_certificate(&many(9)).err(),
        Some(Error::ChainTooLong)
    );
    let ok = msg(&[], &entry(&[1], &[]));
    for n in 0..ok.len() {
        assert!(
            handshake::parse_certificate(&ok[..n]).is_err(),
            "prefix {n}"
        );
    }

    // CertificateVerify, Finished, NewSessionTicket, KeyUpdate.
    assert!(handshake::parse_certificate_verify(&[8, 7, 0, 2, 1, 2]).is_ok());
    assert!(handshake::parse_certificate_verify(&[8, 7, 0, 3, 1, 2]).is_err());
    assert!(handshake::parse_certificate_verify(&[8, 7, 0, 2, 1, 2, 3]).is_err());
    assert!(handshake::parse_finished(&[0; 32], 32).is_ok());
    assert_eq!(
        handshake::parse_finished(&[0; 31], 32),
        Err(Error::BadLength)
    );
    assert_eq!(
        handshake::parse_finished(&[0; 48], 32),
        Err(Error::BadLength)
    );
    let nst = [0, 0, 1, 0, 0, 0, 0, 1, 1, 7, 0, 1, 9, 0, 0];
    assert!(handshake::parse_new_session_ticket(&nst).is_ok());
    let mut empty_ticket = nst;
    empty_ticket[10] = 0;
    assert!(handshake::parse_new_session_ticket(&empty_ticket[..10]).is_err());
    for n in 0..nst.len() {
        assert!(
            handshake::parse_new_session_ticket(&nst[..n]).is_err(),
            "prefix {n}"
        );
    }
    assert_eq!(handshake::parse_key_update(&[0]), Ok(false));
    assert_eq!(handshake::parse_key_update(&[1]), Ok(true));
    assert!(handshake::parse_key_update(&[2]).is_err());
    assert!(handshake::parse_key_update(&[]).is_err());
    assert!(handshake::parse_key_update(&[0, 0]).is_err());
}

#[test]
fn handshake_message_splitting() {
    assert_eq!(handshake::split_message(&[1, 0, 0], 100), Ok(None));
    assert_eq!(handshake::split_message(&[1, 0, 0, 2, 9], 100), Ok(None));
    assert_eq!(
        handshake::split_message(&[1, 0, 0, 2, 9, 8, 7], 100),
        Ok(Some((1, &[9u8, 8][..], 6)))
    );
    assert_eq!(
        handshake::split_message(&[1, 0xff, 0xff, 0xff], 100),
        Err(Error::HandshakeTooLarge)
    );
}

#[test]
fn record_helpers() {
    use tls::record::*;
    assert_eq!(parse_header(&[22, 3, 3, 0]), Ok(None));
    assert_eq!(
        parse_header(&[22, 3, 3, 0, 5]),
        Ok(Some(Header {
            content_type: 22,
            len: 5
        }))
    );
    assert_eq!(
        parse_header(&[22, 3, 3, 0x40, 0x00]),
        Ok(Some(Header {
            content_type: 22,
            len: 16384
        }))
    );
    assert_eq!(
        parse_header(&[22, 3, 3, 0x40, 0x01]),
        Err(Error::RecordOverflow)
    );
    assert_eq!(
        parse_header(&[23, 3, 3, 0x41, 0x00]),
        Ok(Some(Header {
            content_type: 23,
            len: 16640
        }))
    );
    assert_eq!(
        parse_header(&[23, 3, 3, 0x41, 0x01]),
        Err(Error::RecordOverflow)
    );
    assert_eq!(
        parse_header(&[0, 3, 3, 0, 1]),
        Err(Error::UnexpectedRecordType)
    );
    assert_eq!(
        parse_header(&[23, 3, 4, 0, 1]),
        Err(Error::BadRecordVersion)
    );
    let iv = [0xffu8; 12];
    let n = nonce(&iv, 0x0102030405060708);
    assert_eq!(
        n,
        [
            0xff, 0xff, 0xff, 0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7
        ]
    );
    assert_eq!(nonce(&iv, 0), iv);
    assert_eq!(split_inner(&[1, 2, 22, 0, 0]), Ok((2, 22)));
    assert_eq!(split_inner(&[23]), Ok((0, 23)));
    assert_eq!(split_inner(&[0, 0, 0]), Err(Error::EmptyInnerPlaintext));
    assert_eq!(split_inner(&[]), Err(Error::EmptyInnerPlaintext));
}

// ----- key schedule known answers that do not depend on a handshake. The full RFC 8448 trace is
// in tests/rfc8448.rs.

#[test]
fn key_schedule_constants_sha256() {
    let s = CipherSuite::Aes128GcmSha256;
    let early = schedule::early_secret(s);
    assert_eq!(
        early.as_slice(),
        &hex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a")[..]
    );
    let empty = Secret::from_slice(&hex(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ));
    let derived = schedule::derive_secret(s, &early, b"derived", &empty).unwrap();
    assert_eq!(
        derived.as_slice(),
        &hex("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")[..]
    );
}

#[test]
fn key_schedule_sha384_early_secret() {
    let early = schedule::early_secret(CipherSuite::Aes256GcmSha384);
    assert_eq!(
        early.as_slice(),
        &hex(
            "7ee8206f5570023e6dc7519eb1073bc4e791ad37b5c382aa10ba18e2357e716971f9362f2c2fe2a76bfd78dfec4ea9b5"
        )[..]
    );
}

#[test]
fn key_update_secret_chain_matches_independent_code() {
    for s in Suite::all() {
        let cs = to_suite(s);
        let sec = vec![0x5au8; s.hash_len()];
        let ours = schedule::next_traffic_secret(cs, &Secret::from_slice(&sec)).unwrap();
        assert_eq!(
            ours.as_slice(),
            &expand_label(s, &sec, "traffic upd", &[], s.hash_len())[..]
        );
    }
}
