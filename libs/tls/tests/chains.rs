//! Certificate chains made by OpenSSL, with every kind of key, judged by us and by `openssl verify`.
//!
//! Skipped explicitly without an `openssl` binary, except in CI, where that is a failure.
mod common;
use common::HOST;
use std::path::{Path, PathBuf};
use std::process::Command;
use tls::Error;
use tls::config::{Anchors, TimeSource};
use tls::x509::{self, Certificate};

const DAY: i64 = 86400;

fn openssl(dir: &Path, args: &[&str]) -> bool {
    let out = Command::new("openssl").args(args).current_dir(dir).output();
    out.is_ok_and(|o| o.status.success())
}

/// (name, arguments of genpkey)
const KEYS: [(&str, &[&str]); 9] = [
    ("ed25519", &["ed25519"]),
    ("p256", &["EC", "-pkeyopt", "ec_paramgen_curve:P-256"]),
    ("p384", &["EC", "-pkeyopt", "ec_paramgen_curve:P-384"]),
    ("p521", &["EC", "-pkeyopt", "ec_paramgen_curve:P-521"]),
    ("rsa1024", &["RSA", "-pkeyopt", "rsa_keygen_bits:1024"]),
    ("rsa2048", &["RSA", "-pkeyopt", "rsa_keygen_bits:2048"]),
    ("rsa3072", &["RSA", "-pkeyopt", "rsa_keygen_bits:3072"]),
    ("rsa4096", &["RSA", "-pkeyopt", "rsa_keygen_bits:4096"]),
    ("other", &["EC", "-pkeyopt", "ec_paramgen_curve:P-256"]),
];

const CA: &str = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n";
const LEAF: &str = "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n\
                    extendedKeyUsage=serverAuth\nsubjectAltName=DNS:example.test\n";

struct Pki(PathBuf);

impl Pki {
    fn new(tag: &str) -> Option<Pki> {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("tls-chains-{tag}"));
        std::fs::create_dir_all(&dir).unwrap();
        if !openssl(&dir, &["version"]) {
            assert!(std::env::var_os("CI").is_none(), "CI needs openssl");
            println!("SKIPPED: no openssl");
            return None;
        }
        for (name, args) in KEYS {
            let file = format!("{name}.key");
            let all = [&["genpkey", "-out", &file, "-algorithm"], args].concat();
            assert!(openssl(&dir, &all), "{name}");
        }
        Some(Pki(dir))
    }

    /// Makes the certificate `file` for the key `key`, signed by `issuer` (a certificate and its key),
    /// valid from now on for `days`. `more` goes to `openssl x509`.
    fn cert(
        &self,
        file: &str,
        (subject, key): (&str, &str),
        issuer: Option<(&str, &str)>,
        extensions: &str,
        days: &str,
        more: &[&str],
    ) {
        std::fs::write(self.0.join("ext"), extensions).unwrap();
        let (key, crt) = (format!("{key}.key"), format!("{file}.crt"));
        let subject = format!("/CN={subject}");
        let req = [
            "req", "-new", "-key", &key, "-subj", &subject, "-out", "csr",
        ];
        assert!(openssl(&self.0, &req), "{file}");
        let mut args = vec![
            "x509", "-req", "-in", "csr", "-extfile", "ext", "-days", days, "-out",
        ];
        args.push(&crt);
        let up = issuer.map(|(c, k)| (format!("{c}.crt"), format!("{k}.key")));
        match &up {
            Some((c, k)) => args.extend(["-CA", c, "-CAkey", k, "-set_serial", "77"]),
            None => args.extend(["-signkey", &key]),
        }
        args.extend(more);
        assert!(openssl(&self.0, &args), "{file}");
        let der = format!("{file}.der");
        let args = ["x509", "-in", &crt, "-outform", "DER", "-out", &der];
        assert!(openssl(&self.0, &args), "{file}");
    }

    fn der(&self, file: &str) -> Vec<u8> {
        std::fs::read(self.0.join(format!("{file}.der"))).unwrap()
    }

    /// OpenSSL's verdict on the leaf certificate in the file `leaf`.
    fn verdict(&self, leaf: &str, others: &[&str], anchors: &[&str], time: i64) -> bool {
        let bundle = |name: &str, files: &[&str]| {
            let read = |f| std::fs::read_to_string(self.0.join(format!("{f}.crt"))).unwrap();
            let text: String = files.iter().map(read).collect();
            std::fs::write(self.0.join(name), text).unwrap();
        };
        bundle("anchors", anchors);
        bundle("others", others);
        let time = time.to_string();
        let mut args = vec!["verify", "-purpose", "sslserver", "-verify_hostname", HOST];
        args.extend([
            "-partial_chain",
            "-no-CApath",
            "-no-CAstore",
            "-attime",
            &time,
        ]);
        args.extend(["-CAfile", "anchors"]);
        if !others.is_empty() {
            args.extend(["-untrusted", "others"]);
        }
        args.push(leaf);
        openssl(&self.0, &args)
    }
}

fn now() -> i64 {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    t.unwrap().as_secs() as i64
}

fn ours(chain: &[Vec<u8>], anchors: &[Vec<u8>], time: i64) -> Result<(), Error> {
    let anchors: Vec<&[u8]> = anchors.iter().map(|a| &a[..]).collect();
    let leaf = x509::verify_chain(
        chain.iter().map(|c| &c[..]),
        Anchors::Certificates(&anchors),
        TimeSource::Unix(time as u64),
    )?;
    leaf.matches_hostname(HOST)
}

#[test]
fn every_kind_of_key_and_hash() {
    let Some(pki) = Pki::new("keys") else { return };
    let good = ["ed25519", "p256", "p384", "rsa2048", "rsa3072", "rsa4096"];
    let mut rng = 0x0123_4567_89ab_cdefu64;
    let mut below = |n: usize| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        (rng >> 20) as usize % n
    };
    let time = now() + 60;
    let mut accepted = 0;
    for (i, root) in good.iter().enumerate() {
        for hash in ["-sha256", "-sha384", "-sha512"] {
            // Ed25519 has its own hash and takes no other
            let flags: &[&str] = if *root == "ed25519" { &[] } else { &[hash] };
            if flags.is_empty() && hash != "-sha256" {
                continue;
            }
            let leaf_key = good[(i + 1) % good.len()];
            let what = format!("{leaf_key} by {root} {hash}");
            pki.cert("root", ("Root", root), None, CA, "30", flags);
            pki.cert(
                "leaf",
                ("leaf", leaf_key),
                Some(("root", root)),
                LEAF,
                "30",
                flags,
            );
            let (leaf, anchor) = (pki.der("leaf"), [pki.der("root")]);
            assert_eq!(
                ours(std::slice::from_ref(&leaf), &anchor, time),
                Ok(()),
                "{what}"
            );
            assert!(pki.verdict("leaf.crt", &[], &["root"], time), "{what}");
            // Changed bytes: what we accept, OpenSSL accepts. Half of them are aimed at the few bytes
            // between the signed part and the signature, where a lax parser could be fooled.
            let gap = leaf.len() - Certificate::parse(&leaf).unwrap().signature.len();
            for round in 0..12 {
                let mut m = leaf.clone();
                let at = if round % 2 == 0 {
                    gap - 20 + below(24)
                } else {
                    below(m.len())
                };
                m[at] ^= 1 << below(8);
                if ours(&[m.clone()], &anchor, time).is_ok() {
                    accepted += 1;
                    std::fs::write(pki.0.join("mutant.der"), &m).unwrap();
                    assert!(
                        pki.verdict("mutant.der", &[], &["root"], time),
                        "{what} {at}"
                    );
                }
            }
        }
    }
    assert_eq!(accepted, 0, "a certificate has no byte that may change");
}

#[test]
fn constraints_and_paths() {
    let Some(pki) = Pki::new("paths") else { return };
    let ca = |file, who: (&str, &str), by, extra: &str| {
        pki.cert(file, who, by, extra, "60", &["-sha256"]);
    };
    let leaf = |file, by, ext: &str| {
        pki.cert(file, ("leaf", "p256"), Some(by), ext, "30", &["-sha256"]);
    };
    let path0 = CA.replace("CA:TRUE", "CA:TRUE,pathlen:0");
    let r = Some(("root", "rsa4096"));
    ca("root", ("Root", "rsa4096"), None, CA);
    ca("root-p0", ("Root", "rsa4096"), None, &path0);
    ca("same-name", ("Root", "other"), None, CA);
    ca("mid", ("Mid", "rsa2048"), r, CA);
    ca("mid-self", ("Mid", "rsa2048"), None, CA);
    ca("mid-p0", ("Mid", "rsa2048"), r, &path0);
    ca(
        "mid-not-ca",
        ("Mid", "rsa2048"),
        r,
        "basicConstraints=critical,CA:FALSE\n",
    );
    ca("mid-no-bc", ("Mid", "rsa2048"), r, "keyUsage=keyCertSign\n");
    ca(
        "mid-ku",
        ("Mid", "rsa2048"),
        r,
        "basicConstraints=critical,CA:TRUE\nkeyUsage=cRLSign\n",
    );
    ca(
        "mid-client",
        ("Mid", "rsa2048"),
        r,
        &format!("{CA}extendedKeyUsage=clientAuth\n"),
    );
    ca(
        "mid-server",
        ("Mid", "rsa2048"),
        r,
        &format!("{CA}extendedKeyUsage=clientAuth,serverAuth\n"),
    );
    pki.cert("mid-short", ("Mid", "rsa2048"), r, CA, "10", &["-sha256"]);
    ca("mid-wrong", ("Mid", "other"), r, CA);
    ca("low", ("Low", "p384"), Some(("mid", "rsa2048")), CA);
    ca("elder", ("Elder", "p384"), None, CA);
    ca("cross", ("Root", "rsa4096"), Some(("elder", "p384")), CA);
    leaf("by-root", ("root", "rsa4096"), LEAF);
    leaf("by-mid", ("mid", "rsa2048"), LEAF);
    leaf("by-low", ("low", "p384"), LEAF);
    leaf(
        "wrong-host",
        ("root", "rsa4096"),
        &LEAF.replace("example.test", "example.org"),
    );
    leaf(
        "client",
        ("root", "rsa4096"),
        &LEAF.replace("serverAuth", "clientAuth"),
    );
    leaf(
        "signs",
        ("root", "rsa4096"),
        &LEAF.replace("digitalSignature", "keyCertSign"),
    );
    leaf(
        "critical",
        ("root", "rsa4096"),
        &format!("{LEAF}1.2.3.4=critical,ASN1:NULL\n"),
    );
    leaf(
        "no-eku",
        ("root", "rsa4096"),
        &LEAF.replace("extendedKeyUsage=serverAuth\n", ""),
    );

    // (what, chain, anchors, days from now, whether it is valid)
    type Case = (
        &'static str,
        &'static [&'static str],
        &'static [&'static str],
        i64,
        bool,
    );
    let cases: &[Case] = &[
        ("leaf by the root", &["by-root"], &["root"], 0, true),
        ("no extended key usage", &["no-eku"], &["root"], 0, true),
        ("root sent too", &["by-root", "root"], &["root"], 0, true),
        ("one intermediate", &["by-mid", "mid"], &["root"], 0, true),
        (
            "two intermediates",
            &["by-low", "low", "mid"],
            &["root"],
            0,
            true,
        ),
        ("wrong order", &["by-low", "mid", "low"], &["root"], 0, true),
        (
            "others in between",
            &["by-low", "root", "mid-wrong", "mid", "low"],
            &["root"],
            0,
            true,
        ),
        (
            "intermediate missing",
            &["by-low", "mid"],
            &["root"],
            0,
            false,
        ),
        ("no intermediate", &["by-mid"], &["root"], 0, false),
        ("intermediate as the anchor", &["by-mid"], &["mid"], 0, true),
        (
            "the leaf as the anchor",
            &["by-root"],
            &["by-root"],
            0,
            true,
        ),
        ("another root", &["by-root"], &["mid"], 0, false),
        (
            "another root of that name",
            &["by-root"],
            &["same-name"],
            0,
            false,
        ),
        (
            "two roots of one name",
            &["by-root"],
            &["same-name", "root"],
            0,
            true,
        ),
        (
            "their root is not ours",
            &["by-root", "root"],
            &["same-name"],
            0,
            false,
        ),
        (
            "cross-signed root",
            &["by-root", "cross"],
            &["elder"],
            0,
            true,
        ),
        (
            "cross-signed root not needed",
            &["by-root", "cross"],
            &["root"],
            0,
            true,
        ),
        (
            "key of another intermediate",
            &["by-mid", "mid-wrong"],
            &["root"],
            0,
            false,
        ),
        (
            "issuer is not a CA",
            &["by-mid", "mid-not-ca"],
            &["root"],
            0,
            false,
        ),
        (
            "issuer may not sign",
            &["by-mid", "mid-ku"],
            &["root"],
            0,
            false,
        ),
        (
            "issuer for clients only",
            &["by-mid", "mid-client"],
            &["root"],
            0,
            false,
        ),
        (
            "issuer for servers too",
            &["by-mid", "mid-server"],
            &["root"],
            0,
            true,
        ),
        (
            "path length 0 and none",
            &["by-mid", "mid-p0"],
            &["root"],
            0,
            true,
        ),
        (
            "path length 0 and one",
            &["by-low", "low", "mid-p0"],
            &["root"],
            0,
            false,
        ),
        (
            "path length of the root",
            &["by-mid", "mid"],
            &["root-p0"],
            0,
            false,
        ),
        ("not yet valid", &["by-root"], &["root"], -2, false),
        ("last days", &["by-root"], &["root"], 29, true),
        ("leaf expired", &["by-root"], &["root"], 31, false),
        (
            "intermediate expired",
            &["by-mid", "mid-short"],
            &["root"],
            11,
            false,
        ),
        (
            "a valid one next to it",
            &["by-mid", "mid-short", "mid"],
            &["root"],
            11,
            true,
        ),
        ("wrong host", &["wrong-host"], &["root"], 0, false),
        ("for clients only", &["client"], &["root"], 0, false),
        ("no digital signatures", &["signs"], &["root"], 0, false),
        (
            "unknown critical extension",
            &["critical"],
            &["root"],
            0,
            false,
        ),
    ];
    for &(what, chain, anchors, days, valid) in cases {
        let time = now() + 60 + days * DAY;
        let ders = |names: &[&str]| names.iter().map(|n| pki.der(n)).collect::<Vec<_>>();
        let got = ours(&ders(chain), &ders(anchors), time);
        assert_eq!(got.is_ok(), valid, "{what}: {got:?}");
        let leaf = format!("{}.crt", chain[0]);
        let theirs = pki.verdict(&leaf, &chain[1..], anchors, time);
        assert_eq!(theirs, valid, "OpenSSL on: {what}");
    }

    // No basicConstraints: OpenSSL takes keyCertSign as a sign of a CA, RFC 5280 does not.
    let time = now() + 60;
    let got = ours(
        &[pki.der("by-mid"), pki.der("mid-no-bc")],
        &[pki.der("root")],
        time,
    );
    assert_eq!(got, Err(Error::BadChainConstraints));

    // An intermediate that signs itself in a circle, and copies of it, end the search.
    let loops = [vec![pki.der("by-mid")], vec![pki.der("mid-self"); 7]].concat();
    let got = ours(&loops, &[pki.der("root")], time);
    assert_eq!(got, Err(Error::TooManySignatureChecks));
}

/// The store that ships with the system, and one that scripts/make-root-store.py makes from our roots.
#[test]
fn chains_to_a_root_store() {
    let Some(pki) = Pki::new("store") else { return };
    let scripts = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts");
    let make = |bundle: &str| {
        std::fs::write(pki.0.join("bundle"), bundle).unwrap();
        let mut c = Command::new("python3");
        c.arg(scripts.join("make-root-store.py"));
        c.args(["bundle", "."]).current_dir(&pki.0);
        let out = c.output().expect("python3 runs the script");
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        out.status.success().then_some(()).ok_or(said)
    };
    let pem = |f: &str| std::fs::read_to_string(pki.0.join(format!("{f}.crt"))).unwrap();
    let verify = |chain: &[&str], store: &[u8], time: i64| {
        let ders: Vec<_> = chain.iter().map(|c| pki.der(c)).collect();
        let chain = ders.iter().map(|c| &c[..]);
        x509::verify_chain(chain, Anchors::Store(store), TimeSource::Unix(time as u64)).map(|_| ())
    };
    let path0 = CA.replace("CA:TRUE", "CA:TRUE,pathlen:0");
    let kinds = [
        "ed25519", "p256", "p384", "rsa2048", "rsa3072", "rsa4096", "p521",
    ];
    let as_of = "## Certificate data from Mozilla as of: Tue Mar  3 04:12:05 2026 GMT\n";
    let mut bundle = String::from(as_of);
    for k in kinds {
        let hash: &[&str] = if k == "ed25519" { &[] } else { &["-sha384"] };
        let ext = if k == "p384" { &path0 } else { CA };
        pki.cert(k, (k, k), None, ext, "30", hash);
        pki.cert(
            &format!("by-{k}"),
            ("leaf", "p256"),
            Some((k, k)),
            LEAF,
            "60",
            hash,
        );
        bundle += &pem(k);
    }
    pki.cert(
        "mid",
        ("Mid", "other"),
        Some(("p384", "p384")),
        CA,
        "30",
        &[],
    );
    pki.cert(
        "by-mid",
        ("leaf", "p256"),
        Some(("mid", "other")),
        LEAF,
        "30",
        &[],
    );
    make(&bundle).unwrap();
    let store = std::fs::read(pki.0.join("roots.der")).unwrap();
    let list = std::fs::read_to_string(pki.0.join("roots.txt")).unwrap();
    assert!(
        list.contains("[in the store: 6]") && list.contains("the key: 1]"),
        "{list}"
    );
    let shipped = include_bytes!("../../roots/roots.der");
    let time = now() + 60;
    for k in kinds {
        let leaf = format!("by-{k}");
        let want = if k == "p521" {
            Err(Error::UntrustedIssuer)
        } else {
            Ok(())
        };
        assert_eq!(verify(&[&leaf], &store, time), want, "{k}");
        // the root expires before the certificate it signed
        assert!(verify(&[&leaf], &store, time + 31 * DAY).is_err(), "{k}");
        // nobody in the shipped store knows our test roots
        match verify(&[&leaf, k], shipped, time) {
            Err(Error::UntrustedIssuer) => assert_ne!(k, "p521"),
            // the one that was sent is of no use to us, which is the first thing that is wrong
            Err(Error::UnsupportedCertificateAlgorithm(_)) => assert_eq!(k, "p521"),
            got => panic!("{k}: {got:?}"),
        }
    }
    // The path length of a root counts.
    let got = verify(&["by-mid", "mid"], &store, time);
    assert_eq!(got, Err(Error::BadChainConstraints));
    // A damaged store is an error, not a smaller store.
    let got = verify(&["by-rsa4096"], &store[..store.len() - 1], time);
    assert!(matches!(got, Err(Error::BadCertificate(_))), "{got:?}");

    // The same bundle gives the same store, and it says of which day it is.
    make(&bundle).unwrap();
    assert_eq!(std::fs::read(pki.0.join("roots.der")).unwrap(), store);
    assert_eq!(
        std::fs::read_to_string(pki.0.join("roots.day")).unwrap(),
        "20515\n"
    );
    let said = make(&pem("p256")).expect_err("no date");
    assert!(said.contains("does not name its date"), "{said}");
    let twice = bundle.clone() + &pem("p256");
    let said = make(&twice).expect_err("a root twice");
    assert!(said.contains("the same root twice"), "{said}");

    // What the store cannot express stops the script.
    for (what, ext) in [
        ("not a CA", "basicConstraints=critical,CA:FALSE\n"),
        (
            "may not sign",
            "basicConstraints=critical,CA:TRUE\nkeyUsage=cRLSign\n",
        ),
        (
            "not for servers",
            &format!("{CA}extendedKeyUsage=emailProtection\n"),
        ),
        (
            "name constraints",
            &format!("{CA}nameConstraints=permitted;DNS:example.test\n"),
        ),
        (
            "unknown critical",
            &format!("{CA}1.2.3.4=critical,ASN1:NULL\n"),
        ),
    ] {
        pki.cert("odd", ("Odd", "p256"), None, ext, "30", &[]);
        let said = make(&format!("{as_of}{}", pem("odd"))).expect_err(what);
        assert!(said.contains(what), "{what}: {said}");
    }
}

#[test]
fn algorithms_we_do_not_verify_are_named() {
    let Some(pki) = Pki::new("refused") else {
        return;
    };
    let time = now() + 60;
    let pss = ["-sha256", "-sigopt", "rsa_padding_mode:pss"];
    let cases: [(&str, &str, &[&str], &str); 5] = [
        ("p521", "p256", &["-sha512"], "curve other"),
        ("rsa1024", "p256", &["-sha256"], "2048"),
        ("rsa2048", "p256", &["-sha1"], "SHA-1"),
        ("rsa2048", "p256", &pss, "PSS"),
        ("p256", "p256", &["-sha224"], "unknown signature"),
    ];
    for (root, leaf, flags, reason) in cases {
        pki.cert("root", ("Root", root), None, CA, "30", flags);
        pki.cert(
            "leaf",
            ("leaf", leaf),
            Some(("root", root)),
            LEAF,
            "30",
            flags,
        );
        match ours(&[pki.der("leaf")], &[pki.der("root")], time) {
            Err(Error::UnsupportedCertificateAlgorithm(why)) => {
                assert!(why.contains(reason), "{root} {flags:?}: {why}");
            }
            r => panic!("{root} {flags:?}: {r:?}"),
        }
    }
}
