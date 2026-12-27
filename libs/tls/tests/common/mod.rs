//! Host-side test fixtures: a DER/X.509 builder and a TLS 1.3 server built only on the crypto crate
//! (it shares no code with the client under test except the crypto primitives).
#![allow(dead_code)]

use crypto::hmac::Hmac;
use crypto::sha2::{Sha256, Sha384};

// ---------------------------------------------------------------- DER builder

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = content.len();
    if n < 128 {
        v.push(n as u8);
    } else if n < 256 {
        v.extend([0x81, n as u8]);
    } else {
        v.extend([0x82, (n >> 8) as u8, n as u8]);
    }
    v.extend(content);
    v
}

pub fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

pub fn oid(bytes: &[u8]) -> Vec<u8> {
    tlv(0x06, bytes)
}

pub fn dn(cn: &str) -> Vec<u8> {
    seq(&[tlv(
        0x31,
        &seq(&[oid(&[0x55, 0x04, 0x03]), tlv(0x0c, cn.as_bytes())]),
    )])
}

pub fn ed25519_alg() -> Vec<u8> {
    seq(&[oid(&[0x2b, 0x65, 0x70])])
}

pub struct CertSpec<'a> {
    pub subject: &'a str,
    pub issuer: &'a str,
    pub serial: u8,
    pub not_before: &'a str, // UTCTime YYMMDDHHMMSSZ
    pub not_after: &'a str,
    pub sans: &'a [&'a str],
    pub ca: bool,
    pub path_len: Option<u8>,
    pub key_usage: Option<u8>,
    /// Add an unknown critical extension.
    pub unknown_critical: bool,
    /// Add a nameConstraints extension (permitted: dNSName allowed.test); the value is its critical flag.
    pub name_constraints: Option<bool>,
    pub subject_seed: [u8; 32],
    pub issuer_seed: [u8; 32],
}

impl Default for CertSpec<'_> {
    fn default() -> Self {
        CertSpec {
            subject: "leaf",
            issuer: "root",
            serial: 1,
            not_before: "250101000000Z",
            not_after: "350101000000Z",
            sans: &["example.test"],
            ca: false,
            path_len: None,
            key_usage: None,
            unknown_critical: false,
            name_constraints: None,
            subject_seed: [0x11; 32],
            issuer_seed: [0x22; 32],
        }
    }
}

pub fn build_cert(s: &CertSpec) -> Vec<u8> {
    let mut exts: Vec<Vec<u8>> = vec![];
    if s.ca || s.path_len.is_some() {
        let mut bc = vec![];
        if s.ca {
            bc.push(tlv(0x01, &[0xff]));
        }
        if let Some(p) = s.path_len {
            bc.push(tlv(0x02, &[p]));
        }
        exts.push(seq(&[
            oid(&[0x55, 0x1d, 0x13]),
            tlv(0x01, &[0xff]),
            tlv(0x04, &seq(&bc)),
        ]));
    }
    if let Some(ku) = s.key_usage {
        exts.push(seq(&[
            oid(&[0x55, 0x1d, 0x0f]),
            tlv(0x04, &tlv(0x03, &[0, ku])),
        ]));
    }
    if !s.sans.is_empty() {
        let names: Vec<Vec<u8>> = s.sans.iter().map(|n| tlv(0x82, n.as_bytes())).collect();
        exts.push(seq(&[oid(&[0x55, 0x1d, 0x11]), tlv(0x04, &seq(&names))]));
    }
    if s.unknown_critical {
        exts.push(seq(&[
            oid(&[0x2a, 0x03, 0x04]),
            tlv(0x01, &[0xff]),
            tlv(0x04, &tlv(0x05, &[])),
        ]));
    }
    if let Some(critical) = s.name_constraints {
        let permitted = tlv(0xa0, &seq(&[tlv(0x82, b"allowed.test")]));
        let mut e = vec![oid(&[0x55, 0x1d, 0x1e])];
        if critical {
            e.push(tlv(0x01, &[0xff]));
        }
        e.push(tlv(0x04, &seq(&[permitted])));
        exts.push(seq(&e));
    }
    let pk = crypto::ed25519::public_key(&s.subject_seed);
    let tbs = seq(&[
        tlv(0xa0, &tlv(0x02, &[2])),
        tlv(0x02, &[s.serial]),
        ed25519_alg(),
        dn(s.issuer),
        seq(&[
            tlv(0x17, s.not_before.as_bytes()),
            tlv(0x17, s.not_after.as_bytes()),
        ]),
        dn(s.subject),
        seq(&[ed25519_alg(), tlv(0x03, &[&[0u8][..], &pk[..]].concat())]),
    ]
    .into_iter()
    .chain((!exts.is_empty()).then(|| tlv(0xa3, &seq(&exts))))
    .collect::<Vec<_>>());
    let sig = crypto::ed25519::sign(&s.issuer_seed, &tbs);
    seq(&[
        tbs,
        ed25519_alg(),
        tlv(0x03, &[&[0u8][..], &sig[..]].concat()),
    ])
}

// ---------------------------------------------------------------- hashing helpers

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Suite {
    Aes128,
    Aes256,
    Chacha,
}

impl Suite {
    pub fn id(self) -> u16 {
        match self {
            Suite::Aes128 => 0x1301,
            Suite::Aes256 => 0x1302,
            Suite::Chacha => 0x1303,
        }
    }
    pub fn hash_len(self) -> usize {
        if self == Suite::Aes256 { 48 } else { 32 }
    }
    pub fn key_len(self) -> usize {
        if self == Suite::Aes128 { 16 } else { 32 }
    }
    pub fn all() -> [Suite; 3] {
        [Suite::Aes128, Suite::Aes256, Suite::Chacha]
    }
}

pub fn hash(s: Suite, d: &[u8]) -> Vec<u8> {
    if s == Suite::Aes256 {
        Sha384::digest(d).to_vec()
    } else {
        Sha256::digest(d).to_vec()
    }
}

pub fn hmac(s: Suite, key: &[u8], d: &[u8]) -> Vec<u8> {
    if s == Suite::Aes256 {
        Hmac::<Sha384>::mac(key, d).to_vec()
    } else {
        Hmac::<Sha256>::mac(key, d).to_vec()
    }
}

pub fn extract(s: Suite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    if s == Suite::Aes256 {
        crypto::hkdf::extract::<Sha384>(salt, ikm).to_vec()
    } else {
        crypto::hkdf::extract::<Sha256>(salt, ikm).to_vec()
    }
}

pub fn expand_label(s: Suite, secret: &[u8], label: &str, ctx: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    if s == Suite::Aes256 {
        crypto::hkdf::expand_label::<Sha384>(secret, label.as_bytes(), ctx, &mut out).unwrap();
    } else {
        crypto::hkdf::expand_label::<Sha256>(secret, label.as_bytes(), ctx, &mut out).unwrap();
    }
    out
}

// ---------------------------------------------------------------- record layer

pub enum Aead {
    Aes(Box<crypto::aes_gcm::AesGcm>),
    Chacha(crypto::chacha20poly1305::ChaCha20Poly1305),
}

pub struct Dir {
    pub aead: Aead,
    pub iv: [u8; 12],
    pub seq: u64,
    pub secret: Vec<u8>,
    pub suite: Suite,
}

impl Dir {
    pub fn new(suite: Suite, secret: &[u8]) -> Dir {
        let key = expand_label(suite, secret, "key", &[], suite.key_len());
        let iv: [u8; 12] = expand_label(suite, secret, "iv", &[], 12)
            .try_into()
            .unwrap();
        let aead = match suite {
            Suite::Aes128 => Aead::Aes(Box::new(crypto::aes_gcm::AesGcm::new_128(
                key.as_slice().try_into().unwrap(),
            ))),
            Suite::Aes256 => Aead::Aes(Box::new(crypto::aes_gcm::AesGcm::new_256(
                key.as_slice().try_into().unwrap(),
            ))),
            Suite::Chacha => Aead::Chacha(crypto::chacha20poly1305::ChaCha20Poly1305::new(
                key.as_slice().try_into().unwrap(),
            )),
        };
        Dir {
            aead,
            iv,
            seq: 0,
            secret: secret.to_vec(),
            suite,
        }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut n = self.iv;
        for (i, b) in self.seq.to_be_bytes().iter().enumerate() {
            n[4 + i] ^= b;
        }
        n
    }

    pub fn rekey(&mut self) {
        let next = expand_label(
            self.suite,
            &self.secret,
            "traffic upd",
            &[],
            self.suite.hash_len(),
        );
        *self = Dir::new(self.suite, &next);
    }

    /// Protected record carrying `content` of inner type `ty`, with `pad` zero bytes of padding.
    pub fn seal(&mut self, ty: u8, content: &[u8], pad: usize) -> Vec<u8> {
        let mut inner = content.to_vec();
        inner.push(ty);
        inner.extend(std::iter::repeat_n(0, pad));
        let len = inner.len() + 16;
        let hdr = [23u8, 3, 3, (len >> 8) as u8, len as u8];
        let nonce = self.nonce();
        let tag = match &self.aead {
            Aead::Aes(c) => c.seal(&nonce, &hdr, &mut inner).unwrap(),
            Aead::Chacha(c) => c.seal(&nonce, &hdr, &mut inner).unwrap(),
        };
        self.seq += 1;
        let mut rec = hdr.to_vec();
        rec.extend(inner);
        rec.extend(tag);
        rec
    }

    /// Opens one record; returns (inner type, content).
    pub fn open(&mut self, rec: &[u8]) -> Result<(u8, Vec<u8>), String> {
        if rec.len() < 5 + 17 || rec[0] != 23 {
            return Err("not a protected record".into());
        }
        let hdr: [u8; 5] = rec[..5].try_into().unwrap();
        let mut body = rec[5..rec.len() - 16].to_vec();
        let tag: [u8; 16] = rec[rec.len() - 16..].try_into().unwrap();
        let nonce = self.nonce();
        let r = match &self.aead {
            Aead::Aes(c) => c.open(&nonce, &hdr, &mut body, &tag),
            Aead::Chacha(c) => c.open(&nonce, &hdr, &mut body, &tag),
        };
        r.map_err(|e| format!("{e:?}"))?;
        self.seq += 1;
        while body.last() == Some(&0) {
            body.pop();
        }
        let ty = body.pop().ok_or("empty inner")?;
        Ok((ty, body))
    }
}

pub fn plain_record(ty: u8, content: &[u8]) -> Vec<u8> {
    let mut r = vec![ty, 3, 3, (content.len() >> 8) as u8, content.len() as u8];
    r.extend(content);
    r
}

pub fn hs_msg(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![
        ty,
        (body.len() >> 16) as u8,
        (body.len() >> 8) as u8,
        body.len() as u8,
    ];
    m.extend(body);
    m
}

/// Splits a byte stream into records.
pub fn split_records(mut b: &[u8]) -> Vec<Vec<u8>> {
    let mut v = vec![];
    while b.len() >= 5 {
        let n = 5 + u16::from_be_bytes([b[3], b[4]]) as usize;
        assert!(b.len() >= n, "truncated record in test stream");
        v.push(b[..n].to_vec());
        b = &b[n..];
    }
    assert!(b.is_empty());
    v
}

// ---------------------------------------------------------------- the test server

#[derive(Clone, Default)]
pub struct Faults {
    pub bad_finished: bool,
    pub bad_cv: bool,
    /// ServerHello.random ends with "DOWNGRD\x01".
    pub downgrade: bool,
    /// ServerHello has a key share of this group instead of the one the client sent a share for.
    pub share_group: Option<u16>,
    /// The P-256 key share is off the curve.
    pub bad_point: bool,
    /// Keep the first ClientHello itself in the transcript instead of its message_hash.
    pub raw_hello_in_transcript: bool,
    /// Send Certificate before EncryptedExtensions.
    pub cert_before_ee: bool,
    pub cert_request: bool,
    pub ee_unknown_ext: bool,
    pub wrong_session_id: bool,
    pub select_suite: Option<u16>,
    /// Put every handshake message in its own record (default: the whole flight in one record).
    pub record_per_message: bool,
    /// Split the encrypted flight into records of at most this many plaintext bytes.
    pub fragment: Option<usize>,
    /// Padding bytes added to each protected record.
    pub pad: usize,
    /// ServerHello selects TLS 1.2 in supported_versions.
    pub tls12: bool,
    /// Omit the CCS compatibility record.
    pub no_ccs: bool,
    /// CertificateVerify uses this scheme instead of Ed25519.
    pub cv_scheme: Option<u16>,
    /// Empty certificate list.
    pub no_cert: bool,
    /// Skip CertificateVerify.
    pub skip_cv: bool,
    /// Send a duplicate key_share extension in ServerHello.
    pub dup_ext: bool,
    /// Append a NewSessionTicket-looking message after Finished in the same record.
    pub trailing: bool,
}

/// What the server's HelloRetryRequest says.
#[derive(Clone, Default)]
pub struct Retry {
    pub group: Option<u16>,
    pub cookie: Option<Vec<u8>>,
    /// Suite of the request, when not the server's own.
    pub suite: Option<u16>,
    /// Bytes put after the request in the same record.
    pub trailing: Vec<u8>,
    /// Split the request into records of at most this many bytes (default: one record). Trailing bytes
    /// go into the last one.
    pub split: Option<usize>,
}

pub const X25519: u16 = 0x001d;
pub const P256: u16 = 0x0017;

/// The fields of a ClientHello, parsed without the client's code.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct Hello {
    pub random: Vec<u8>,
    pub session_id: Vec<u8>,
    pub suites: Vec<u16>,
    pub groups: Vec<u16>,
    pub shares: Vec<(u16, Vec<u8>)>,
    pub cookie: Option<Vec<u8>>,
    /// Every extension except key_share and cookie: (type, data).
    pub other: Vec<(u16, Vec<u8>)>,
}

pub fn parse_hello(ch: &[u8]) -> Hello {
    let mut h = Hello::default();
    assert_eq!(ch[0], 1);
    assert_eq!(u16_at(ch, 2) + ((ch[1] as usize) << 16), ch.len() - 4);
    h.random = ch[6..38].to_vec();
    let mut p = 38;
    let sid_len = ch[p] as usize;
    h.session_id = ch[p + 1..p + 1 + sid_len].to_vec();
    p += 1 + sid_len;
    let cs_len = u16_at(ch, p);
    let list = |d: &[u8]| -> Vec<u16> { d.chunks(2).map(|c| u16_at(c, 0) as u16).collect() };
    h.suites = list(&ch[p + 2..p + 2 + cs_len]);
    p += 2 + cs_len;
    p += 1 + ch[p] as usize;
    assert_eq!(p + 2 + u16_at(ch, p), ch.len());
    p += 2;
    while p < ch.len() {
        let ty = u16_at(ch, p) as u16;
        let l = u16_at(ch, p + 2);
        let d = &ch[p + 4..p + 4 + l];
        match ty {
            44 => {
                assert_eq!(u16_at(d, 0), d.len() - 2);
                h.cookie = Some(d[2..].to_vec());
            }
            51 => {
                assert_eq!(u16_at(d, 0), d.len() - 2);
                let mut q = 2;
                while q < d.len() {
                    let n = u16_at(d, q + 2);
                    let key = d[q + 4..q + 4 + n].to_vec();
                    h.shares.push((u16_at(d, q) as u16, key));
                    q += 4 + n;
                }
            }
            _ => {
                if ty == 10 {
                    h.groups = list(&d[2..]);
                }
                h.other.push((ty, d.to_vec()));
            }
        }
        p += 4 + l;
    }
    assert_eq!(p, ch.len());
    h
}

pub struct Server {
    pub suite: Suite,
    pub chain: Vec<Vec<u8>>,
    pub cert_seed: [u8; 32],
    pub faults: Faults,
    /// Answer the first ClientHellos with these instead of a ServerHello, one each.
    pub retry: Vec<Retry>,
    retries: usize,
    /// Every ClientHello received.
    pub hellos: Vec<Hello>,
    pub x_secret: [u8; 32],
    pub p256_secret: [u8; 32],
    transcript: Vec<u8>,
    pub sni: Option<String>,
    pub sig_algs: Vec<u16>,
    pub offered_suites: Vec<u16>,
    hs_secret: Vec<u8>,
    c_hs: Vec<u8>,
    pub write: Option<Dir>,
    pub read: Option<Dir>,
    s_ap: Vec<u8>,
    c_ap: Vec<u8>,
    c_hs_keys: Option<Dir>,
    pub got_client_ccs: bool,
}

fn u16_at(b: &[u8], i: usize) -> usize {
    u16::from_be_bytes([b[i], b[i + 1]]) as usize
}

impl Server {
    pub fn new(suite: Suite, chain: Vec<Vec<u8>>, cert_seed: [u8; 32]) -> Server {
        Server {
            suite,
            chain,
            cert_seed,
            faults: Faults::default(),
            retry: vec![],
            retries: 0,
            hellos: vec![],
            x_secret: [0x77; 32],
            p256_secret: [0x55; 32],
            transcript: vec![],
            sni: None,
            sig_algs: vec![],
            offered_suites: vec![],
            hs_secret: vec![],
            c_hs: vec![],
            write: None,
            read: None,
            s_ap: vec![],
            c_ap: vec![],
            c_hs_keys: None,
            got_client_ccs: false,
        }
    }

    /// Consumes a flight with a ClientHello. Returns the server's whole flight, or while
    /// [`Server::expects_hello`] says so a HelloRetryRequest.
    pub fn on_client_hello(&mut self, flight: &[u8]) -> Vec<u8> {
        let mut recs = split_records(flight);
        if self.retries > 0 {
            // Middlebox compatibility: the client's change_cipher_spec opens its second flight.
            assert_eq!(recs.remove(0), vec![20, 3, 3, 0, 1, 1]);
            self.got_client_ccs = true;
        }
        let mut ch = vec![];
        for r in &recs {
            assert_eq!(r[0], 22);
            ch.extend(&r[5..]);
        }
        let hello = parse_hello(&ch);
        if let Some(first) = self.hellos.first() {
            let retry = &self.retry[self.retries - 1];
            // RFC 8446 section 4.1.2: the same hello but for the key share and the cookie.
            let mut want = first.clone();
            want.cookie = retry.cookie.clone();
            want.shares = hello.shares.clone();
            assert_eq!(hello, want);
            let group = retry.group.unwrap_or(X25519);
            assert_eq!(hello.shares.len(), 1);
            assert_eq!(hello.shares[0].0, group);
            if group == X25519 {
                assert_eq!(hello.shares, first.shares);
            }
        } else {
            assert_eq!(hello.cookie, None);
            assert_eq!(hello.groups, [X25519, P256]);
            assert_eq!(hello.shares.len(), 1);
            assert_eq!(hello.shares[0].0, X25519);
        }
        self.transcript.extend(&ch);
        self.offered_suites = hello.suites.clone();
        for (ty, d) in &hello.other {
            match ty {
                0 => self.sni = Some(String::from_utf8(d[5..].to_vec()).unwrap()),
                13 => self.sig_algs = d[2..].chunks(2).map(|c| u16_at(c, 0) as u16).collect(),
                43 => assert_eq!(d[..], [2, 3, 4], "client must offer exactly TLS 1.3"),
                _ => {}
            }
        }
        self.hellos.push(hello);
        if self.expects_hello() {
            return self.hello_retry_request();
        }
        self.server_flight()
    }

    /// True while the server still has a HelloRetryRequest to send.
    pub fn expects_hello(&self) -> bool {
        self.retries < self.retry.len()
    }

    fn hello_retry_request(&mut self) -> Vec<u8> {
        let retry = self.retry[self.retries].clone();
        if self.retries == 0 && !self.faults.raw_hello_in_transcript {
            let hash = hash(self.suite, &self.transcript);
            self.transcript = hs_msg(254, &hash);
        }
        self.retries += 1;
        let mut exts = vec![0, 43, 0, 2, 3, 4];
        if let Some(c) = &retry.cookie {
            exts.extend([0, 44]);
            exts.extend((c.len() as u16 + 2).to_be_bytes());
            exts.extend((c.len() as u16).to_be_bytes());
            exts.extend(c);
        }
        if let Some(g) = retry.group {
            exts.extend([0, 51, 0, 2]);
            exts.extend(g.to_be_bytes());
        }
        let random = crypto::sha2::Sha256::digest(b"HelloRetryRequest");
        let suite = retry.suite.unwrap_or(self.suite.id());
        let msg = self.hello_message(&random, suite, &exts);
        self.transcript.extend(&msg);
        let mut parts: Vec<Vec<u8>> = match retry.split {
            Some(n) => msg.chunks(n).map(<[u8]>::to_vec).collect(),
            None => vec![msg],
        };
        parts.last_mut().unwrap().extend(retry.trailing);
        let mut out: Vec<u8> = parts.iter().flat_map(|p| plain_record(22, p)).collect();
        if !self.faults.no_ccs {
            out.extend(plain_record(20, &[1]));
        }
        out
    }

    /// A ServerHello message (or HelloRetryRequest, which has the same form).
    fn hello_message(&self, random: &[u8], suite: u16, exts: &[u8]) -> Vec<u8> {
        let mut sh = vec![3, 3];
        sh.extend(random);
        sh.push(32);
        let mut echoed = self.hellos[0].session_id.clone();
        if self.faults.wrong_session_id {
            echoed[0] ^= 1;
        }
        sh.extend(&echoed);
        sh.extend(suite.to_be_bytes());
        sh.push(0);
        sh.extend((exts.len() as u16).to_be_bytes());
        sh.extend(exts);
        hs_msg(2, &sh)
    }

    fn server_flight(&mut self) -> Vec<u8> {
        let suite_id = self.faults.select_suite.unwrap_or(self.suite.id());
        let mut random = [0x5au8; 32];
        if self.faults.downgrade {
            random[24..].copy_from_slice(b"DOWNGRD\x01");
        }
        let mut exts = vec![0, 43, 0, 2];
        exts.extend(if self.faults.tls12 { [3u8, 3] } else { [3, 4] });
        let (client_group, client_share) = self.hellos.last().unwrap().shares[0].clone();
        let group = self.faults.share_group.unwrap_or(client_group);
        let public = if group == P256 {
            let mut p = crypto::p256::public_key(&self.p256_secret)
                .unwrap()
                .to_vec();
            p[64] ^= self.faults.bad_point as u8;
            p
        } else {
            crypto::x25519::x25519_base(&self.x_secret).to_vec()
        };
        let mut ks = vec![0, 51, 0, public.len() as u8 + 4];
        ks.extend(group.to_be_bytes());
        ks.extend([0, public.len() as u8]);
        ks.extend(public);
        exts.extend(&ks);
        if self.faults.dup_ext {
            exts.extend(&ks);
        }
        let sh_msg = self.hello_message(&random, suite_id, &exts);
        self.transcript.extend(&sh_msg);
        let mut out = plain_record(22, &sh_msg);
        if !self.faults.no_ccs {
            out.extend(plain_record(20, &[1]));
        }

        // Key schedule (independent implementation over the crypto crate).
        let s = self.suite;
        let shared = if client_group == P256 {
            crypto::p256::ecdh(&self.p256_secret, client_share[..].try_into().unwrap())
        } else {
            crypto::x25519::x25519(&self.x_secret, client_share[..].try_into().unwrap())
        }
        .unwrap();
        let zeros = vec![0u8; s.hash_len()];
        let early = extract(s, &[], &zeros);
        let derived = expand_label(s, &early, "derived", &hash(s, b""), s.hash_len());
        self.hs_secret = extract(s, &derived, &shared);
        let th = hash(s, &self.transcript);
        let s_hs = expand_label(s, &self.hs_secret, "s hs traffic", &th, s.hash_len());
        self.c_hs = expand_label(s, &self.hs_secret, "c hs traffic", &th, s.hash_len());
        self.write = Some(Dir::new(s, &s_hs));
        self.c_hs_keys = Some(Dir::new(s, &self.c_hs));

        // Encrypted flight.
        let mut msgs: Vec<Vec<u8>> = vec![];
        let mut ee_ext = vec![];
        if self.sni.is_some() {
            ee_ext.extend([0u8, 0, 0, 0]);
        }
        if self.faults.ee_unknown_ext {
            ee_ext.extend([0x00u8, 0x10, 0, 0]);
        }
        let mut ee_body = (ee_ext.len() as u16).to_be_bytes().to_vec();
        ee_body.extend(ee_ext);
        let ee = hs_msg(8, &ee_body);
        let mut cert_body = vec![0u8];
        let mut list = vec![];
        if !self.faults.no_cert {
            for c in &self.chain {
                list.extend([(c.len() >> 16) as u8, (c.len() >> 8) as u8, c.len() as u8]);
                list.extend(c);
                list.extend([0, 0]);
            }
        }
        cert_body.extend([
            (list.len() >> 16) as u8,
            (list.len() >> 8) as u8,
            list.len() as u8,
        ]);
        cert_body.extend(list);
        let cert = hs_msg(11, &cert_body);
        if self.faults.cert_before_ee {
            msgs.push(cert.clone());
            msgs.push(ee.clone());
        } else {
            msgs.push(ee.clone());
            if self.faults.cert_request {
                msgs.push(hs_msg(13, &[0, 0, 0]));
            }
            msgs.push(cert.clone());
        }
        let mut all = ee.clone();
        let _ = &mut all;
        // Transcript order follows what we send.
        for m in &msgs {
            self.transcript.extend(m);
        }
        if !self.faults.skip_cv {
            let th = hash(s, &self.transcript);
            let mut content = vec![0x20u8; 64];
            content.extend(b"TLS 1.3, server CertificateVerify\0");
            content.extend(&th);
            let mut sig = crypto::ed25519::sign(&self.cert_seed, &content).to_vec();
            if self.faults.bad_cv {
                sig[3] ^= 0x40;
            }
            let scheme = self.faults.cv_scheme.unwrap_or(0x0807);
            let mut body = scheme.to_be_bytes().to_vec();
            body.extend((sig.len() as u16).to_be_bytes());
            body.extend(sig);
            let cv = hs_msg(15, &body);
            self.transcript.extend(&cv);
            msgs.push(cv);
        }
        let th = hash(s, &self.transcript);
        let fk = expand_label(s, &s_hs, "finished", &[], s.hash_len());
        let mut vd = hmac(s, &fk, &th);
        if self.faults.bad_finished {
            vd[0] ^= 1;
        }
        let fin = hs_msg(20, &vd);
        self.transcript.extend(&fin);
        msgs.push(fin);
        if self.faults.trailing {
            msgs.push(hs_msg(4, &[0; 12]));
        }

        // Application secrets (transcript through server Finished).
        let th_fin = hash(s, &self.transcript);
        let derived = expand_label(s, &self.hs_secret, "derived", &hash(s, b""), s.hash_len());
        let master = extract(s, &derived, &zeros);
        self.s_ap = expand_label(s, &master, "s ap traffic", &th_fin, s.hash_len());
        self.c_ap = expand_label(s, &master, "c ap traffic", &th_fin, s.hash_len());

        let w = self.write.as_mut().unwrap();
        let pad = self.faults.pad;
        if self.faults.record_per_message {
            for m in &msgs {
                out.extend(w.seal(22, m, pad));
            }
        } else {
            let all: Vec<u8> = msgs.concat();
            let chunk = self.faults.fragment.unwrap_or(all.len());
            for c in all.chunks(chunk) {
                out.extend(w.seal(22, c, pad));
            }
        }
        out
    }

    /// Consumes the client's second flight (CCS, Finished) and switches to application keys.
    /// Returns Err with the reason when the client's Finished is wrong.
    pub fn on_client_finished(&mut self, bytes: &[u8]) -> Result<(), String> {
        let s = self.suite;
        let mut recs = split_records(bytes);
        if recs.first().map(|r| r[0]) == Some(20) {
            let r = recs.remove(0);
            assert_eq!(r, vec![20, 3, 3, 0, 1, 1]);
            assert!(!self.got_client_ccs, "change_cipher_spec sent twice");
            self.got_client_ccs = true;
        }
        assert_eq!(recs.len(), 1, "exactly one record after the CCS");
        let (ty, msg) = self.c_hs_keys.as_mut().unwrap().open(&recs[0])?;
        if ty != 22 {
            return Err(format!("inner type {ty}"));
        }
        let fk = expand_label(s, &self.c_hs, "finished", &[], s.hash_len());
        let expect = hmac(s, &fk, &hash(s, &self.transcript));
        if msg[..4] != [20, 0, 0, s.hash_len() as u8] || msg[4..] != expect[..] {
            return Err("bad client Finished".into());
        }
        self.transcript.extend(&msg);
        self.write = Some(Dir::new(s, &self.s_ap));
        self.read = Some(Dir::new(s, &self.c_ap));
        Ok(())
    }

    pub fn app_record(&mut self, data: &[u8]) -> Vec<u8> {
        self.write.as_mut().unwrap().seal(23, data, 0)
    }

    pub fn post_handshake(&mut self, msg: &[u8]) -> Vec<u8> {
        self.write.as_mut().unwrap().seal(22, msg, 0)
    }

    pub fn alert_record(&mut self, level: u8, desc: u8) -> Vec<u8> {
        self.write.as_mut().unwrap().seal(21, &[level, desc], 0)
    }

    /// Opens a client record; returns (type, content).
    pub fn open_client(&mut self, rec: &[u8]) -> Result<(u8, Vec<u8>), String> {
        self.read.as_mut().unwrap().open(rec)
    }
}

// ---------------------------------------------------------------- harness

use tls::client::{Authentication, Buffers, Client, Event, Seed};
use tls::config::{Anchors, Config, TimeSource, VerifyPolicy};
use tls::{CipherSuite, Error};

pub const NOW: u64 = 1_800_000_000;
pub const HOST: &str = "example.test";
pub const ROOT_SEED: [u8; 32] = [0x22; 32];
pub const LEAF_SEED: [u8; 32] = [0x11; 32];

pub fn root_cert() -> Vec<u8> {
    build_cert(&CertSpec {
        subject: "root",
        issuer: "root",
        sans: &[],
        ca: true,
        key_usage: Some(0x04),
        subject_seed: ROOT_SEED,
        issuer_seed: ROOT_SEED,
        ..Default::default()
    })
}

pub fn leaf_cert() -> Vec<u8> {
    build_cert(&CertSpec::default())
}

pub fn to_suite(s: Suite) -> CipherSuite {
    match s {
        Suite::Aes128 => CipherSuite::Aes128GcmSha256,
        Suite::Aes256 => CipherSuite::Aes256GcmSha384,
        Suite::Chacha => CipherSuite::Chacha20Poly1305Sha256,
    }
}

pub fn seed() -> Seed {
    Seed {
        random: [1; 32],
        session_id: [2; 32],
        x25519_secret: [3; 32],
        p256_random: [4; 48],
    }
}

pub const ALL_SUITES: [CipherSuite; 3] = [
    CipherSuite::Chacha20Poly1305Sha256,
    CipherSuite::Aes128GcmSha256,
    CipherSuite::Aes256GcmSha384,
];

pub struct Mem {
    pub rx: Vec<u8>,
    pub hs: Vec<u8>,
}

impl Mem {
    pub fn new() -> Mem {
        Mem {
            rx: vec![0; tls::record::MAX_RECORD],
            hs: vec![0; 16384],
        }
    }
}

pub fn new_client<'a>(cfg: Config<'a>, mem: &'a mut Mem) -> Client<'a> {
    Client::new(
        cfg,
        seed(),
        Buffers {
            rx: &mut mem.rx,
            hs: &mut mem.hs,
        },
    )
    .unwrap()
}

#[derive(Default, Debug)]
pub struct Pumped {
    pub sent: Vec<u8>,
    pub app: Vec<u8>,
    pub closed: bool,
}

/// Feeds `data` to the client and polls until it wants more input, collecting what it sends.
pub fn pump(c: &mut Client, mut data: &[u8]) -> Result<Pumped, Error> {
    let mut p = Pumped::default();
    let mut out = vec![0u8; 20000];
    loop {
        loop {
            match c.poll(&mut out)? {
                Event::NeedInput => break,
                Event::Send(n) => p.sent.extend(&out[..n]),
                Event::AppData(d) => p.app.extend(d),
                Event::Closed => {
                    p.closed = true;
                    return Ok(p);
                }
            }
        }
        if data.is_empty() {
            return Ok(p);
        }
        let n = c.feed(data);
        assert!(n > 0, "client accepted no input although it wants more");
        data = &data[n..];
    }
}

/// Runs the whole handshake between `c` and `s`.
pub fn handshake(c: &mut Client, s: &mut Server) -> Result<(), Error> {
    let hello = pump(c, &[])?.sent;
    let flight = s.on_client_hello(&hello);
    let mut p = pump(c, &flight)?;
    while s.hellos.len() <= s.retry.len() {
        p = pump(c, &s.on_client_hello(&p.sent))?;
    }
    assert!(c.is_connected() || p.sent.is_empty());
    s.on_client_finished(&p.sent)
        .map_err(|_| Error::BadFinished)?;
    Ok(())
}

pub fn verify_cfg<'a>(suites: &'a [CipherSuite], anchors: &'a [&'a [u8]]) -> Config<'a> {
    Config {
        server_name: HOST,
        suites,
        policy: VerifyPolicy::Verify {
            anchors: Anchors::Certificates(anchors),
            time: TimeSource::Unix(NOW),
        },
    }
}

pub fn default_server(suite: Suite) -> Server {
    Server::new(suite, vec![leaf_cert()], LEAF_SEED)
}

pub fn auth(c: &Client) -> Authentication {
    c.authentication()
}
