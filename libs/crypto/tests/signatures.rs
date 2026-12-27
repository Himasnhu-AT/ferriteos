//! ECDSA and RSA verification: signatures made by OpenSSL, constructed edge cases, every flipped bit,
//! refused keys, and a live comparison with OpenSSL's verdict on random mutations.
mod common;
use common::hex;
use common::sig::{ECDSA_CASES, ECDSA_OPENSSL, Ecdsa, RSA_CASES, RSA_KEYS, RSA_OPENSSL, Rsa};
use crypto::ecdsa::{self, EcCurve};
use crypto::rsa::PublicKey;
use crypto::{Error, HashAlg};
use std::path::{Path, PathBuf};
use std::process::Command;

fn check_ecdsa(&(curve, hash, public, msg, r, s): &Ecdsa) -> Result<(), Error> {
    ecdsa::verify(curve, hash, &hex(public), &hex(msg), &hex(r), &hex(s))
}

fn check_rsa(&(key, hash, pss, msg, sig): &Rsa) -> Result<(), Error> {
    let (n, e) = RSA_KEYS[key];
    let (n, e) = (hex(n), hex(e));
    verify_rsa(
        &PublicKey::new(&n, &e).unwrap(),
        hash,
        pss,
        &hex(msg),
        &hex(sig),
    )
}

fn verify_rsa(
    key: &PublicKey,
    hash: HashAlg,
    pss: bool,
    msg: &[u8],
    sig: &[u8],
) -> Result<(), Error> {
    if pss {
        key.verify_pss(hash, msg, sig)
    } else {
        key.verify_pkcs1(hash, msg, sig)
    }
}

#[test]
fn ecdsa_signatures_from_openssl() {
    for v in ECDSA_OPENSSL {
        assert_eq!(check_ecdsa(v), Ok(()), "{v:?}");
    }
}

#[test]
fn ecdsa_constructed_cases() {
    for (what, valid, v) in ECDSA_CASES {
        let want = if *valid {
            Ok(())
        } else {
            Err(Error::BadSignature)
        };
        assert_eq!(check_ecdsa(v), want, "{what}: {v:?}");
    }
}

#[test]
fn ecdsa_every_flipped_bit() {
    for curve in [EcCurve::P256, EcCurve::P384] {
        let v = ECDSA_OPENSSL
            .iter()
            .find(|v| v.0 == curve && !v.3.is_empty());
        let &(_, hash, public, msg, r, s) = v.unwrap();
        let good = [hex(public), hex(msg), hex(r), hex(s)];
        for part in 0..4 {
            for bit in 0..good[part].len() * 8 {
                let mut p = good.clone();
                p[part][bit / 8] ^= 1 << (bit % 8);
                let got = ecdsa::verify(curve, hash, &p[0], &p[1], &p[2], &p[3]);
                // A changed coordinate leaves the curve.
                let want = if part == 0 {
                    Error::InvalidEncoding
                } else {
                    Error::BadSignature
                };
                assert_eq!(got, Err(want), "{curve:?} part {part} bit {bit}");
            }
        }
    }
}

#[test]
fn ecdsa_wrong_lengths_and_keys() {
    for curve in [EcCurve::P256, EcCurve::P384] {
        let &(_, hash, public, msg, r, s) = ECDSA_OPENSSL.iter().find(|v| v.0 == curve).unwrap();
        let (public, msg, r, s) = (hex(public), hex(msg), hex(r), hex(s));
        let long = |v: &[u8]| [&[0], v].concat();
        for (r, s) in [
            (&r[1..], &s[..]),
            (&r, &s[1..]),
            (&long(&r), &s),
            (&r, &long(&s)),
            (&[], &[]),
        ] {
            let got = ecdsa::verify(curve, hash, &public, &msg, r, s);
            assert_eq!(got, Err(Error::BadLength));
        }
        assert!(ecdsa::is_public_key(curve, &public));
        let other = match curve {
            EcCurve::P256 => EcCurve::P384,
            EcCurve::P384 => EcCurve::P256,
        };
        let compressed = [&[2 + (public[public.len() - 1] & 1)], &public[1..=r.len()]].concat();
        let hybrid = [&[6 + (public[public.len() - 1] & 1)], &public[1..]].concat();
        for (c, bad) in [
            (other, &public[..]),
            (curve, &public[1..]),
            (curve, &long(&public)),
            (curve, &compressed),
            (curve, &hybrid),
            (curve, &[0]),
            (curve, &[]),
        ] {
            assert!(!ecdsa::is_public_key(c, bad));
            let got = ecdsa::verify(c, hash, bad, &msg, &r, &s);
            assert_eq!(got, Err(Error::InvalidEncoding));
        }
    }
}

#[test]
fn rsa_signatures_from_openssl() {
    for v in RSA_OPENSSL {
        assert_eq!(check_rsa(v), Ok(()), "{v:?}");
        // The other padding, another hash and another key never fit.
        let mut w = *v;
        w.2 = !v.2;
        assert_eq!(check_rsa(&w), Err(Error::BadSignature));
        for h in [HashAlg::Sha256, HashAlg::Sha384, HashAlg::Sha512] {
            let mut w = *v;
            w.1 = h;
            assert_eq!(check_rsa(&w).is_ok(), h == v.1);
        }
        for key in 0..RSA_KEYS.len() {
            let mut w = *v;
            w.0 = key;
            assert_eq!(check_rsa(&w).is_ok(), key == v.0);
        }
    }
}

#[test]
fn rsa_constructed_cases() {
    for (what, valid, v) in RSA_CASES {
        let want = if *valid {
            Ok(())
        } else {
            Err(Error::BadSignature)
        };
        assert_eq!(check_rsa(v), want, "{what}: {v:?}");
    }
}

#[test]
fn rsa_every_flipped_bit() {
    for pss in [false, true] {
        let v = RSA_OPENSSL.iter().find(|v| v.0 == 3 && v.2 == pss).unwrap();
        let (n, e) = (hex(RSA_KEYS[3].0), hex(RSA_KEYS[3].1));
        let (msg, sig) = (hex(v.3), hex(v.4));
        for bit in 0..sig.len() * 8 {
            let mut s = sig.clone();
            s[bit / 8] ^= 1 << (bit % 8);
            let key = PublicKey::new(&n, &e).unwrap();
            let got = verify_rsa(&key, v.1, pss, &msg, &s);
            assert_eq!(got, Err(Error::BadSignature), "signature bit {bit}");
            let mut n = n.clone();
            n[bit / 8] ^= 1 << (bit % 8);
            match PublicKey::new(&n, &e) {
                Ok(key) => assert!(verify_rsa(&key, v.1, pss, &msg, &sig).is_err()),
                // the top and the bottom bit
                Err(err) => assert_eq!(
                    (err, bit == 7 || bit == 2040),
                    (Error::InvalidEncoding, true)
                ),
            }
        }
    }
}

#[test]
fn rsa_keys_that_are_refused() {
    let n = hex(RSA_KEYS[0].0);
    let new = |n: &[u8], e: &[u8]| PublicKey::new(n, e).map(|k| k.modulus_len());
    assert_eq!(new(&n, &[1, 0, 1]), Ok(256));
    assert_eq!(new(&n, &[3]), Ok(256));
    assert_eq!(new(&n, &[0xff; 4]), Ok(256));
    for e in [&[][..], &[1, 0, 0, 0, 1]] {
        assert_eq!(new(&n, e), Err(Error::BadLength), "{e:?}");
    }
    for e in [&[0][..], &[1], &[2], &[0, 3], &[1, 0, 0], &[0, 1, 0, 1]] {
        assert_eq!(new(&n, e), Err(Error::InvalidEncoding), "{e:?}");
    }
    let odd = |len: usize| [&[0x80][..], &vec![1; len - 1]].concat();
    for len in [384, 512] {
        assert_eq!(new(&odd(len), &[3]), Ok(len));
    }
    // 512, 1024, 2040, 2056 and 8192 bits
    for len in [64, 128, 255, 257, 1024] {
        assert_eq!(new(&odd(len), &[3]), Err(Error::BadLength), "{len}");
    }
    let mut even = n.clone();
    even[255] &= 0xfe;
    let mut small = n.clone();
    small[0] &= 0x7f;
    for n in [even, small, [&[0], &n[..255]].concat()] {
        assert_eq!(new(&n, &[1, 0, 1]), Err(Error::InvalidEncoding));
    }
}

// ---------------------------------------------------------------- live comparison with OpenSSL

fn openssl(dir: &Path, args: &[&str]) -> bool {
    let out = Command::new("openssl").args(args).current_dir(dir).output();
    out.is_ok_and(|o| o.status.success())
}

fn read(dir: &Path, name: &str) -> Vec<u8> {
    std::fs::read(dir.join(name)).unwrap()
}

/// A directory for this test's files, or `None` (after saying so) on a machine without OpenSSL. CI
/// must have it.
fn workdir(name: &str) -> Option<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&dir).unwrap();
    if openssl(&dir, &["version"]) {
        return Some(dir);
    }
    assert!(std::env::var_os("CI").is_none(), "CI needs openssl");
    println!("SKIPPED: no openssl");
    None
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % n
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.below(256) as u8).collect()
    }

    /// Changes 1 to 3 bytes.
    fn mutate(&mut self, v: &mut [u8]) {
        for _ in 0..=self.below(3) {
            let at = self.below(v.len());
            v[at] ^= 1 + self.below(255) as u8;
        }
    }
}

const HASHES: [(HashAlg, &str); 3] = [
    (HashAlg::Sha256, "-sha256"),
    (HashAlg::Sha384, "-sha384"),
    (HashAlg::Sha512, "-sha512"),
];

/// Reads one DER element: (contents, rest).
fn der(b: &[u8]) -> (&[u8], &[u8]) {
    let (len, at) = match b[1] {
        0x82 => (usize::from(b[2]) << 8 | usize::from(b[3]), 4),
        0x81 => (usize::from(b[2]), 3),
        n => (usize::from(n), 2),
    };
    (&b[at..at + len], &b[at + len..])
}

/// A DER INTEGER for a big-endian number.
fn integer(v: &[u8]) -> Vec<u8> {
    let zeros = v.iter().take_while(|&&b| b == 0).count().min(v.len() - 1);
    let mut body = v[zeros..].to_vec();
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    [&[2, body.len() as u8], &body[..]].concat()
}

/// The contents of a DER INTEGER as `len` bytes.
fn fixed(v: &[u8], len: usize) -> Vec<u8> {
    let v = &v[v.iter().take_while(|&&b| b == 0).count()..];
    [&vec![0; len - v.len()][..], v].concat()
}

/// A SubjectPublicKeyInfo: `algorithm` is the hex of the AlgorithmIdentifier.
fn spki(algorithm: &str, key: &[u8]) -> Vec<u8> {
    let bits = element(3, &[&[0], key].concat());
    element(0x30, &[hex(algorithm), bits].concat())
}

fn element(tag: u8, body: &[u8]) -> Vec<u8> {
    let n = (body.len() as u16).to_be_bytes();
    let head: &[u8] = match body.len() {
        0..=127 => &[tag, n[1]],
        128..=255 => &[tag, 0x81, n[1]],
        _ => &[tag, 0x82, n[0], n[1]],
    };
    [head, body].concat()
}

#[test]
fn openssl_agrees_on_the_constructed_cases() {
    let Some(dir) = workdir("constructed-live") else {
        return;
    };
    let flag = |hash| HASHES.iter().find(|h| h.0 == hash).unwrap().1;
    let check = |hash, key: Vec<u8>, msg: &str, sig: Vec<u8>, opts: &[&str]| {
        std::fs::write(dir.join("pub.der"), key).unwrap();
        std::fs::write(dir.join("msg"), hex(msg)).unwrap();
        std::fs::write(dir.join("sig"), sig).unwrap();
        assert!(openssl(
            &dir,
            &[
                "pkey", "-pubin", "-inform", "DER", "-in", "pub.der", "-out", "pub"
            ]
        ));
        let verify = ["dgst", flag(hash), "-verify", "pub", "-signature", "sig"];
        openssl(&dir, &[&verify[..], opts, &["msg"]].concat())
    };
    for (what, valid, (curve, hash, public, msg, r, s)) in ECDSA_CASES {
        let algorithm = match curve {
            EcCurve::P256 => "301306072a8648ce3d020106082a8648ce3d030107",
            EcCurve::P384 => "301006072a8648ce3d020106052b81040022",
        };
        let sig = element(0x30, &[integer(&hex(r)), integer(&hex(s))].concat());
        let got = check(*hash, spki(algorithm, &hex(public)), msg, sig, &[]);
        assert_eq!(got, *valid, "{what}");
    }
    for (what, valid, (key, hash, pss, msg, sig)) in RSA_CASES {
        let (n, e) = RSA_KEYS[*key];
        let n = element(2, &[&[0][..], &hex(n)].concat());
        let public = element(0x30, &[n, integer(&hex(e))].concat());
        let key = spki("300d06092a864886f70d0101010500", &public);
        let opts: &[&str] = if *pss {
            &[
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_pss_saltlen:digest",
            ]
        } else {
            &[]
        };
        assert_eq!(check(*hash, key, msg, hex(sig), opts), *valid, "{what}");
    }
}

#[test]
fn ecdsa_agrees_with_openssl_on_mutations() {
    let Some(dir) = workdir("ecdsa-live") else {
        return;
    };
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for (curve, name) in [(EcCurve::P256, "P-256"), (EcCurve::P384, "P-384")] {
        let len = curve.scalar_len();
        let param = format!("ec_paramgen_curve:{name}");
        assert!(openssl(
            &dir,
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                &param,
                "-out",
                "key"
            ]
        ));
        assert!(openssl(
            &dir,
            &["pkey", "-in", "key", "-pubout", "-out", "pub"]
        ));
        assert!(openssl(
            &dir,
            &[
                "pkey", "-in", "key", "-pubout", "-outform", "DER", "-out", "pub.der"
            ]
        ));
        let spki = read(&dir, "pub.der");
        let public = &spki[spki.len() - curve.public_len()..];
        let mut accepted = 0;
        for (hash, flag) in HASHES {
            for round in 0..12 {
                let n = rng.below(200) + 1;
                let mut msg = rng.bytes(n);
                std::fs::write(dir.join("msg"), &msg).unwrap();
                assert!(openssl(
                    &dir,
                    &["dgst", flag, "-sign", "key", "-out", "sig", "msg"]
                ));
                let sig = read(&dir, "sig");
                let (r, rest) = der(der(&sig).0);
                let (mut r, mut s) = (fixed(r, len), fixed(der(rest).0, len));
                match round % 4 {
                    0 => {}
                    1 => rng.mutate(&mut r),
                    2 => rng.mutate(&mut s),
                    _ => rng.mutate(&mut msg),
                }
                let body = [integer(&r), integer(&s)].concat();
                std::fs::write(dir.join("msg"), &msg).unwrap();
                std::fs::write(
                    dir.join("sig"),
                    [&[0x30, body.len() as u8], &body[..]].concat(),
                )
                .unwrap();
                let theirs = openssl(
                    &dir,
                    &["dgst", flag, "-verify", "pub", "-signature", "sig", "msg"],
                );
                let ours = ecdsa::verify(curve, hash, public, &msg, &r, &s).is_ok();
                assert_eq!(ours, theirs, "{name} {hash:?} round {round}");
                accepted += usize::from(ours);
            }
        }
        assert_eq!(accepted, 9, "every unchanged signature and no other");
    }
}

#[test]
fn rsa_agrees_with_openssl_on_mutations() {
    let Some(dir) = workdir("rsa-live") else {
        return;
    };
    let mut rng = Rng(0xfeed_beef_1234_5677);
    for bits in ["2048", "3072", "4096"] {
        let param = format!("rsa_keygen_bits:{bits}");
        assert!(openssl(
            &dir,
            &[
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                &param,
                "-out",
                "key"
            ]
        ));
        assert!(openssl(
            &dir,
            &["pkey", "-in", "key", "-pubout", "-out", "pub"]
        ));
        assert!(openssl(
            &dir,
            &[
                "rsa",
                "-in",
                "key",
                "-RSAPublicKey_out",
                "-outform",
                "DER",
                "-out",
                "pub.der"
            ]
        ));
        let public = read(&dir, "pub.der");
        let (n, rest) = der(der(&public).0);
        let key = PublicKey::new(&n[1..], der(rest).0).unwrap();
        let mut accepted = 0;
        for (hash, flag) in HASHES {
            for pss in [false, true] {
                // OpenSSL's verdict for a salt of exactly the digest's length, as in TLS 1.3.
                let opts: &[&str] = if pss {
                    &[
                        "-sigopt",
                        "rsa_padding_mode:pss",
                        "-sigopt",
                        "rsa_pss_saltlen:digest",
                    ]
                } else {
                    &[]
                };
                for round in 0..6 {
                    let len = rng.below(200) + 1;
                    let mut msg = rng.bytes(len);
                    std::fs::write(dir.join("msg"), &msg).unwrap();
                    let sign = ["dgst", flag, "-sign", "key", "-out", "sig"];
                    assert!(openssl(&dir, &[&sign[..], opts, &["msg"]].concat()));
                    let mut sig = read(&dir, "sig");
                    match round % 3 {
                        0 => {}
                        1 => rng.mutate(&mut sig),
                        _ => rng.mutate(&mut msg),
                    }
                    std::fs::write(dir.join("msg"), &msg).unwrap();
                    std::fs::write(dir.join("sig"), &sig).unwrap();
                    let verify = ["dgst", flag, "-verify", "pub", "-signature", "sig"];
                    let theirs = openssl(&dir, &[&verify[..], opts, &["msg"]].concat());
                    let ours = verify_rsa(&key, hash, pss, &msg, &sig).is_ok();
                    assert_eq!(ours, theirs, "{bits} {hash:?} pss {pss} round {round}");
                    accepted += usize::from(ours);
                }
            }
        }
        assert_eq!(accepted, 12, "every unchanged signature and no other");
    }
}
