//! The server engine: against our own client, and against a client written here on the crypto crate
//! alone, which looks at every byte and can break any rule. The third peer, OpenSSL's s_client, is in
//! `interop.rs`.

mod common;
use common::*;
use tls::client::{Buffers, Event};
use tls::handshake::MAX_EXTENSIONS;
use tls::server::{self, MAX_SKIPPED_EARLY_DATA, ServerConfig, ServerSeed, flight_len};
use tls::{CipherSuite, Error};

const RANDOM: [u8; 32] = [0x5a; 32];

fn server_seed() -> ServerSeed {
    ServerSeed {
        random: RANDOM,
        x25519_secret: [0x77; 32],
        p256_random: [0x55; 48],
    }
}

fn new_server<'a>(
    chain: &'a [&'a [u8]],
    suites: &'a [CipherSuite],
    mem: &'a mut Mem,
) -> server::Server<'a> {
    let cfg = ServerConfig {
        chain,
        key: &LEAF_SEED,
        suites,
    };
    let bufs = Buffers {
        rx: &mut mem.rx,
        hs: &mut mem.hs,
    };
    server::Server::new(cfg, server_seed(), bufs).unwrap()
}

/// Feeds `data` to the server and polls until it wants more input, collecting what it sends.
fn feed(s: &mut server::Server, mut data: &[u8]) -> Result<Pumped, Error> {
    let mut p = Pumped::default();
    let mut out = vec![0u8; 20000];
    loop {
        loop {
            match s.poll(&mut out)? {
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
        let n = s.feed(data);
        assert!(n > 0, "server accepted no input although it wants more");
        data = &data[n..];
    }
}

/// The alert a failed server has for its peer, as sent.
fn alert_of(s: &mut server::Server) -> Vec<u8> {
    let mut out = [0; 64];
    let n = s.take_alert(&mut out).unwrap();
    assert_eq!(s.take_alert(&mut out), Ok(0), "an alert is sent once");
    out[..n].to_vec()
}

fn plain_alert(description: u8) -> Vec<u8> {
    vec![21, 3, 3, 0, 2, 2, description]
}

// ---------------------------------------------------------------- the client under our control

const VERSIONS: u16 = 43;
const GROUPS: u16 = 10;
const SIG_ALGS: u16 = 13;
const KEY_SHARE: u16 = 51;
const PSK: u16 = 41;
const EARLY_DATA: u16 = 42;
const PSK_MODES: u16 = 45;
/// A group that the server does not know.
const X448: u16 = 0x001e;

const X_SECRET: [u8; 32] = [0x31; 32];
const P_SECRET: [u8; 32] = [0x32; 32];

/// The public key for one of our secrets; for another group, some bytes.
fn public(group: u16) -> Vec<u8> {
    match group {
        X25519 => crypto::x25519::x25519_base(&X_SECRET).to_vec(),
        P256 => crypto::p256::public_key(&P_SECRET).unwrap().to_vec(),
        _ => vec![9; 56],
    }
}

fn list16(items: &[u16]) -> Vec<u8> {
    let bytes: Vec<u8> = items.iter().flat_map(|i| i.to_be_bytes()).collect();
    vec16(&bytes)
}

fn vec16(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u16).to_be_bytes(), bytes].concat()
}

fn shares(groups: &[u16]) -> Vec<u8> {
    let entries: Vec<u8> = groups
        .iter()
        .flat_map(|&g| [g.to_be_bytes().to_vec(), vec16(&public(g))].concat())
        .collect();
    vec16(&entries)
}

#[derive(Clone)]
struct ClientHello {
    version: u16,
    random: [u8; 32],
    session_id: Vec<u8>,
    suites: Vec<u8>,
    compression: Vec<u8>,
    exts: Vec<(u16, Vec<u8>)>,
}

impl ClientHello {
    /// A hello with key shares for `with_share`, which supports these groups and `others`.
    fn new(with_share: &[u16], others: &[u16]) -> ClientHello {
        ClientHello {
            version: 0x0303,
            random: [0xc1; 32],
            session_id: vec![0x1d; 32],
            suites: vec![0x13, 0x01, 0x13, 0x02, 0x13, 0x03],
            compression: vec![0],
            exts: vec![
                (0x0a0a, vec![]),
                (VERSIONS, vec![4, 0x3a, 0x3a, 3, 4]),
                (GROUPS, list16(&[with_share, others].concat())),
                (SIG_ALGS, list16(&[0x0403, 0x0807])),
                (KEY_SHARE, shares(with_share)),
                (0x0010, vec![0, 3, 2, b'h', b'2']),
            ],
        }
    }

    fn suites(mut self, suites: &[Suite]) -> ClientHello {
        self.suites = suites.iter().flat_map(|s| s.id().to_be_bytes()).collect();
        self
    }

    /// Replaces an extension, or adds it at the end.
    fn ext(mut self, ty: u16, data: impl Into<Vec<u8>>) -> ClientHello {
        match self.exts.iter_mut().find(|e| e.0 == ty) {
            Some(e) => e.1 = data.into(),
            None => self.exts.push((ty, data.into())),
        }
        self
    }

    fn without(mut self, ty: u16) -> ClientHello {
        self.exts.retain(|e| e.0 != ty);
        self
    }

    fn with(mut self, change: impl FnOnce(&mut ClientHello)) -> ClientHello {
        change(&mut self);
        self
    }

    /// Offers a pre-shared key, and early data with it.
    fn early(self) -> ClientHello {
        self.ext(EARLY_DATA, [])
            .ext(PSK_MODES, [1, 1])
            .ext(PSK, [0; 40])
    }

    fn body_before_extensions(&self) -> Vec<u8> {
        let mut b = self.version.to_be_bytes().to_vec();
        b.extend(self.random);
        b.push(self.session_id.len() as u8);
        b.extend(&self.session_id);
        b.extend(vec16(&self.suites));
        b.push(self.compression.len() as u8);
        b.extend(&self.compression);
        b
    }

    fn message(&self) -> Vec<u8> {
        let exts: Vec<u8> = self
            .exts
            .iter()
            .flat_map(|(ty, d)| [ty.to_be_bytes().to_vec(), vec16(d)].concat())
            .collect();
        hs_msg(1, &[self.body_before_extensions(), vec16(&exts)].concat())
    }

    fn record(&self) -> Vec<u8> {
        plain_record(22, &self.message())
    }
}

/// The client's keys and transcript.
struct Peer {
    suite: Suite,
    transcript: Vec<u8>,
    c_hs: Vec<u8>,
    c_ap: Vec<u8>,
    read: Dir,
    write: Dir,
}

/// Takes the first message off `b`.
fn next_message(b: &mut &[u8]) -> (u8, Vec<u8>) {
    let len = u32::from_be_bytes([0, b[1], b[2], b[3]]) as usize;
    let (msg, rest) = b.split_at(4 + len);
    *b = rest;
    (msg[0], msg[4..].to_vec())
}

impl Peer {
    /// Reads ServerHello to Finished, all of it by the byte, and checks signature and Finished.
    /// `transcript` ends with the ClientHello that is answered.
    fn read_flight(
        mut transcript: Vec<u8>,
        hello: &ClientHello,
        suite: Suite,
        group: u16,
        chain: &[&[u8]],
        flight: &[u8],
    ) -> Peer {
        let mut records = split_records(flight);
        let server_hello = records.remove(0);
        let share = match group {
            P256 => {
                let secret = crypto::p256::secret_from_random(&server_seed().p256_random);
                crypto::p256::public_key(&secret).unwrap().to_vec()
            }
            _ => crypto::x25519::x25519_base(&server_seed().x25519_secret).to_vec(),
        };
        let entry = [&group.to_be_bytes()[..], &vec16(&share)].concat();
        let exts = [
            &[0, 43, 0, 2, 3, 4, 0, 51][..],
            &(entry.len() as u16).to_be_bytes(),
            &entry,
        ]
        .concat();
        let body = [
            &[3, 3][..],
            &RANDOM,
            &[hello.session_id.len() as u8],
            &hello.session_id,
            &suite.id().to_be_bytes(),
            &[0],
            &vec16(&exts),
        ]
        .concat();
        assert_eq!(server_hello, plain_record(22, &hs_msg(2, &body)));
        transcript.extend(&server_hello[5..]);
        if !hello.session_id.is_empty() {
            assert_eq!(records.remove(0), [20, 3, 3, 0, 1, 1]);
        }

        let shared = match group {
            P256 => crypto::p256::ecdh(&P_SECRET, share[..].try_into().unwrap()),
            _ => crypto::x25519::x25519(&X_SECRET, share[..].try_into().unwrap()),
        }
        .unwrap();
        let len = suite.hash_len();
        let zeros = vec![0; len];
        let derive = |secret: &[u8], label: &str, context: &[u8]| {
            expand_label(suite, secret, label, &hash(suite, context), len)
        };
        let early = extract(suite, &[], &zeros);
        let hs = extract(suite, &derive(&early, "derived", b""), &shared);
        let c_hs = derive(&hs, "c hs traffic", &transcript);
        let s_hs = derive(&hs, "s hs traffic", &transcript);

        let mut read = Dir::new(suite, &s_hs);
        let mut messages = vec![];
        for r in &records {
            assert!(r.len() <= 5 + 16384 + 17);
            let (ty, content) = read.open(r).unwrap();
            assert_eq!(ty, 22);
            messages.extend(content);
        }
        let mut rest = &messages[..];
        assert_eq!(next_message(&mut rest), (8, vec![0, 0]));
        let vec24 = |b: &[u8]| [&(b.len() as u32).to_be_bytes()[1..], b].concat();
        let list: Vec<u8> = chain
            .iter()
            .flat_map(|c| [&vec24(c)[..], &[0, 0]].concat())
            .collect();
        let certificate = [&[0][..], &vec24(&list)].concat();
        assert_eq!(next_message(&mut rest), (11, certificate));
        let so_far = |rest: &[u8]| {
            let done = &messages[..messages.len() - rest.len()];
            [&transcript, done].concat()
        };
        let label = b"TLS 1.3, server CertificateVerify\0";
        let signed = [&[0x20; 64][..], label, &hash(suite, &so_far(rest))].concat();
        let (ty, verify) = next_message(&mut rest);
        assert_eq!((ty, &verify[..4]), (15, &[8, 7, 0, 64][..]));
        let key = crypto::ed25519::public_key(&LEAF_SEED);
        crypto::ed25519::verify(&key, &signed, verify[4..].try_into().unwrap()).unwrap();
        let fk = expand_label(suite, &s_hs, "finished", &[], len);
        let finished = hmac(suite, &fk, &hash(suite, &so_far(rest)));
        assert_eq!(next_message(&mut rest), (20, finished));
        assert!(rest.is_empty());
        transcript.extend(&messages);

        let master = extract(suite, &derive(&hs, "derived", b""), &zeros);
        Peer {
            suite,
            c_ap: derive(&master, "c ap traffic", &transcript),
            read: Dir::new(suite, &derive(&master, "s ap traffic", &transcript)),
            write: Dir::new(suite, &c_hs),
            transcript,
            c_hs,
        }
    }

    fn finished(&self) -> Vec<u8> {
        let fk = expand_label(
            self.suite,
            &self.c_hs,
            "finished",
            &[],
            self.suite.hash_len(),
        );
        hs_msg(
            20,
            &hmac(self.suite, &fk, &hash(self.suite, &self.transcript)),
        )
    }

    /// The record with our Finished; from then on we write with the application keys.
    fn finish(&mut self) -> Vec<u8> {
        let record = self.write.seal(22, &self.finished(), 0);
        self.write = Dir::new(self.suite, &self.c_ap);
        record
    }

    fn open(&mut self, stream: &[u8]) -> Vec<(u8, Vec<u8>)> {
        split_records(stream)
            .iter()
            .map(|r| self.read.open(r).unwrap())
            .collect()
    }
}

/// Runs `check` on a server that has just answered `hello`.
fn answered(hello: &ClientHello, check: impl FnOnce(&mut server::Server, &mut Peer)) {
    let leaf = leaf_cert();
    let chain = [&leaf[..]];
    let mut mem = Mem::new();
    let mut s = new_server(&chain, &ALL_SUITES, &mut mem);
    let flight = feed(&mut s, &hello.record()).unwrap().sent;
    let suite = Suite::Chacha;
    let group = X25519;
    let mut peer = Peer::read_flight(hello.message(), hello, suite, group, &chain, &flight);
    assert!(!s.is_connected());
    check(&mut s, &mut peer);
}

/// As `answered`, with the handshake completed.
fn connected(check: impl FnOnce(&mut server::Server, &mut Peer)) {
    answered(&ClientHello::new(&[X25519], &[]), |s, peer| {
        let p = feed(s, &peer.finish()).unwrap();
        assert!(s.is_connected() && p.sent.is_empty());
        check(s, peer);
    });
}

// ---------------------------------------------------------------- tests

#[test]
fn our_client_and_our_server() {
    let (leaf, root) = (leaf_cert(), root_cert());
    let chain = [&leaf[..], &root[..]];
    let anchors = [&root[..]];
    for suite in ALL_SUITES {
        let only = [suite];
        let (mut client_mem, mut server_mem) = (Mem::new(), Mem::new());
        let mut c = new_client(verify_cfg(&only, &anchors), &mut client_mem);
        let mut s = new_server(&chain, &ALL_SUITES, &mut server_mem);
        let mut out = vec![0; 20000];
        assert_eq!(s.send(b"early", &mut out), Err(Error::WrongState));
        assert_eq!(s.close(&mut out), Err(Error::WrongState));
        let hello = pump(&mut c, &[]).unwrap().sent;
        let flight = feed(&mut s, &hello).unwrap().sent;
        assert_eq!(s.send(b"early", &mut out), Err(Error::WrongState));
        let finished = pump(&mut c, &flight).unwrap().sent;
        assert!(c.is_connected() && !s.is_connected());
        feed(&mut s, &finished).unwrap();
        assert!(s.is_connected() && !s.was_retried());
        assert_eq!(
            (c.cipher_suite(), s.cipher_suite()),
            (Some(suite), Some(suite))
        );

        let data: Vec<u8> = (0..40_000u32).map(|i| (i / 7) as u8).collect();
        let (mut there, mut back) = (vec![], vec![]);
        let mut rest = &data[..];
        while !rest.is_empty() {
            let (used, n) = c.send(rest, &mut out).unwrap();
            rest = &rest[used..];
            there.extend(feed(&mut s, &out[..n]).unwrap().app);
        }
        let mut rest = &data[..];
        while !rest.is_empty() {
            let (used, n) = s.send(rest, &mut out).unwrap();
            rest = &rest[used..];
            back.extend(pump(&mut c, &out[..n]).unwrap().app);
        }
        assert!(there == data && back == data);

        let n = c.close(&mut out).unwrap();
        assert!(feed(&mut s, &out[..n]).unwrap().closed);
        assert_eq!(s.close(&mut out).map(|n| n > 0), Ok(true));
        assert_eq!(s.close(&mut out), Err(Error::WrongState));
    }
}

#[test]
fn every_byte_of_the_flight() {
    let (leaf, root) = (leaf_cert(), root_cert());
    let chain = [&leaf[..], &root[..]];
    for suite in Suite::all() {
        for group in [X25519, P256] {
            for session_id in [vec![], vec![7; 5], vec![7; 32]] {
                let hello = ClientHello::new(&[group], &[])
                    .suites(&[suite])
                    .with(|h| h.session_id = session_id);
                let mut mem = Mem::new();
                let mut s = new_server(&chain, &ALL_SUITES, &mut mem);
                let flight = feed(&mut s, &hello.record()).unwrap().sent;
                let mut peer =
                    Peer::read_flight(hello.message(), &hello, suite, group, &chain, &flight);
                feed(&mut s, &peer.finish()).unwrap();
                assert!(s.is_connected() && !s.was_retried());
                let mut out = [0; 100];
                let (_, n) = s.send(b"hi", &mut out).unwrap();
                assert_eq!(peer.open(&out[..n]), [(23, b"hi".to_vec())]);
            }
        }
    }
}

#[test]
fn the_server_chooses() {
    let leaf = leaf_cert();
    let chain = [&leaf[..]];
    let hello = ClientHello::new(&[X25519], &[]);
    for suite in ALL_SUITES {
        // The client's order does not count, ours does.
        let mut order = ALL_SUITES.to_vec();
        order.sort_by_key(|s| *s != suite);
        let mut mem = Mem::new();
        let mut s = new_server(&chain, &order, &mut mem);
        feed(&mut s, &hello.record()).unwrap();
        assert_eq!(s.cipher_suite(), Some(suite));
    }
    // x25519 first, but a share that is there wins over a retry.
    for (hello, group) in [
        (ClientHello::new(&[P256, X25519], &[]), X25519),
        (ClientHello::new(&[P256], &[X25519]), P256),
        (ClientHello::new(&[X448, P256], &[X25519]), P256),
    ] {
        let mut mem = Mem::new();
        let mut s = new_server(&chain, &ALL_SUITES, &mut mem);
        let flight = feed(&mut s, &hello.record()).unwrap().sent;
        let suite = Suite::Chacha;
        Peer::read_flight(hello.message(), &hello, suite, group, &chain, &flight);
        assert!(!s.was_retried());
    }
}

/// The HelloRetryRequest that asks for `group`.
fn retry_request(hello: &ClientHello, suite: Suite, group: u16) -> Vec<u8> {
    let random = crypto::sha2::Sha256::digest(b"HelloRetryRequest");
    let body = [
        &[3, 3][..],
        &random,
        &[hello.session_id.len() as u8],
        &hello.session_id,
        &suite.id().to_be_bytes(),
        &[0, 0, 12, 0, 43, 0, 2, 3, 4, 0, 51, 0, 2],
        &group.to_be_bytes(),
    ]
    .concat();
    hs_msg(2, &body)
}

#[test]
fn hello_retry() {
    let leaf = leaf_cert();
    let chain = [&leaf[..]];
    for suite in Suite::all() {
        for (first, group) in [
            (ClientHello::new(&[X448], &[P256]), P256),
            (ClientHello::new(&[X448], &[P256, X25519]), X25519),
            (ClientHello::new(&[], &[X448, X25519]), X25519),
        ] {
            let first = first.suites(&[suite]);
            let mut mem = Mem::new();
            let mut s = new_server(&chain, &ALL_SUITES, &mut mem);
            let sent = feed(&mut s, &first.record()).unwrap().sent;
            let request = retry_request(&first, suite, group);
            let ccs = plain_record(20, &[1]);
            assert_eq!(sent, [&plain_record(22, &request)[..], &ccs].concat());
            assert!(s.was_retried() && !s.is_connected());

            let second = first.clone().ext(KEY_SHARE, shares(&[group]));
            let flight = [ccs, second.record()].concat();
            let flight = feed(&mut s, &flight).unwrap().sent;
            let transcript = [
                hs_msg(254, &hash(suite, &first.message())),
                request,
                second.message(),
            ]
            .concat();
            let mut peer = Peer::read_flight(transcript, &second, suite, group, &chain, &flight);
            feed(&mut s, &peer.finish()).unwrap();
            assert!(s.is_connected());
        }
    }
}

#[test]
fn a_second_hello_must_repeat_the_first() {
    let leaf = leaf_cert();
    let chain = [&leaf[..]];
    let first = ClientHello::new(&[X448], &[P256, X25519]).early();
    let good = first
        .clone()
        .without(EARLY_DATA)
        .ext(KEY_SHARE, shares(&[X25519]));
    let illegal = Error::IllegalParameter;
    let cases = [
        ("as it should be", good.clone(), None),
        ("the first again", first, Some(illegal)),
        (
            "early data",
            {
                let mut h = good.clone();
                h.exts.insert(0, (EARLY_DATA, vec![]));
                h
            },
            Some(illegal),
        ),
        (
            "another group",
            good.clone().ext(KEY_SHARE, shares(&[P256])),
            Some(illegal),
        ),
        (
            "two shares",
            good.clone().ext(KEY_SHARE, shares(&[X25519, P256])),
            Some(illegal),
        ),
        (
            "random",
            good.clone().with(|h| h.random[31] ^= 1),
            Some(illegal),
        ),
        (
            "session id",
            good.clone().with(|h| h.session_id[0] ^= 1),
            Some(illegal),
        ),
        (
            "shorter session id",
            good.clone().with(|h| h.session_id.truncate(31)),
            Some(illegal),
        ),
        (
            "suite",
            good.clone().suites(&[Suite::Aes128]),
            Some(Error::RetrySuiteChanged),
        ),
    ];
    for (name, second, error) in cases {
        let first = ClientHello::new(&[X448], &[P256, X25519]).early();
        let mut mem = Mem::new();
        let mut s = new_server(&chain, &ALL_SUITES, &mut mem);
        feed(&mut s, &first.record()).unwrap();
        assert!(s.was_retried());
        assert_eq!(feed(&mut s, &second.record()).err(), error, "{name}");
        if error.is_some() {
            assert_eq!(alert_of(&mut s), plain_alert(47), "{name}");
        }
    }
}

#[test]
fn hellos_that_are_refused() {
    let good = || ClientHello::new(&[X25519], &[P256]);
    let illegal = Error::IllegalParameter;
    let many = |n: usize| {
        good().with(|h| {
            let have = h.exts.len();
            h.exts
                .extend((have..n).map(|i| (0x5000 + i as u16, vec![])));
        })
    };
    let low_order = [&[0, 29][..], &vec16(&[0; 32])].concat();
    let mut off_curve = shares(&[P256]);
    *off_curve.last_mut().unwrap() ^= 1;
    let cases = [
        (
            "no TLS 1.3",
            good().ext(VERSIONS, [2, 3, 3]),
            Error::VersionNotTls13,
            70,
        ),
        (
            "no versions",
            good().without(VERSIONS),
            Error::VersionNotTls13,
            70,
        ),
        (
            "empty versions",
            good().ext(VERSIONS, [0]),
            Error::BadLength,
            50,
        ),
        (
            "odd versions",
            good().ext(VERSIONS, [3, 3, 4, 3]),
            Error::BadLength,
            50,
        ),
        (
            "bytes after versions",
            good().ext(VERSIONS, [2, 3, 4, 0]),
            Error::TrailingData,
            50,
        ),
        (
            "legacy version",
            good().with(|h| h.version = 0x0302),
            illegal,
            47,
        ),
        (
            "compression",
            good().with(|h| h.compression = vec![1, 0]),
            illegal,
            47,
        ),
        (
            "no compression",
            good().with(|h| h.compression = vec![]),
            illegal,
            47,
        ),
        (
            "long session id",
            good().with(|h| h.session_id = vec![0; 33]),
            illegal,
            47,
        ),
        ("no suites", good().suites(&[]), Error::BadLength, 50),
        (
            "odd suites",
            good().with(|h| h.suites.push(0)),
            Error::BadLength,
            50,
        ),
        (
            "unknown suites",
            good().with(|h| h.suites = vec![0x13, 4, 0xc0, 0x2f]),
            Error::NoCommonCipherSuite,
            40,
        ),
        (
            "no signature_algorithms",
            good().without(SIG_ALGS),
            Error::MissingExtension,
            109,
        ),
        (
            "no Ed25519",
            good().ext(SIG_ALGS, list16(&[0x0403, 0x0804])),
            Error::NoCommonSignatureScheme,
            40,
        ),
        (
            "no supported_groups",
            good().without(GROUPS),
            Error::MissingExtension,
            109,
        ),
        (
            "no key_share",
            good().without(KEY_SHARE),
            Error::MissingExtension,
            109,
        ),
        (
            "no common group",
            ClientHello::new(&[X448], &[0x0018]),
            Error::NoCommonGroup,
            40,
        ),
        (
            "share outside supported_groups",
            good().ext(GROUPS, list16(&[P256])),
            illegal,
            47,
        ),
        (
            "two shares of a group",
            good().ext(KEY_SHARE, shares(&[X25519, X25519])),
            illegal,
            47,
        ),
        (
            "short share",
            good().ext(KEY_SHARE, [0, 5, 0, 29, 0, 1, 9]),
            illegal,
            47,
        ),
        (
            "empty share",
            good().ext(KEY_SHARE, [0, 4, 0, 30, 0, 0]),
            Error::BadLength,
            50,
        ),
        (
            "cut share",
            good().ext(KEY_SHARE, [0, 3, 0, 29, 0]),
            Error::Truncated,
            50,
        ),
        (
            "low order share",
            good().ext(KEY_SHARE, vec16(&low_order)),
            Error::LowOrderKeyShare,
            47,
        ),
        (
            "share off the curve",
            good().ext(KEY_SHARE, off_curve),
            Error::InvalidKeyShare,
            47,
        ),
        (
            "the same extension twice",
            good().with(|h| h.exts.push((0x0a0a, vec![]))),
            Error::DuplicateExtension,
            47,
        ),
        (
            "too many extensions",
            many(MAX_EXTENSIONS + 1),
            Error::TooManyExtensions,
            50,
        ),
        (
            "a cookie from nowhere",
            good().ext(44, vec16(&[1])),
            illegal,
            47,
        ),
        (
            "early data without a key",
            good().ext(EARLY_DATA, []),
            illegal,
            47,
        ),
        (
            "early data with content",
            good().early().ext(EARLY_DATA, [0]),
            Error::TrailingData,
            50,
        ),
        (
            "key without modes",
            good().ext(PSK, [0; 40]),
            Error::MissingExtension,
            109,
        ),
        (
            "key not at the end",
            good().early().ext(0x5000, []),
            illegal,
            47,
        ),
    ];
    let leaf = leaf_cert();
    let chain = [&leaf[..]];
    let run = |record: &[u8]| {
        let mut mem = Mem::new();
        let mut s = new_server(&chain, &ALL_SUITES, &mut mem);
        let result = feed(&mut s, record).map(|p| p.sent.len());
        let alert = alert_of(&mut s);
        if result.is_err() {
            assert_eq!(feed(&mut s, &[]).err(), Some(Error::Failed));
        }
        (result, alert)
    };
    for (name, hello, error, alert) in cases {
        let (result, sent) = run(&hello.record());
        assert_eq!(result, Err(error), "{name}");
        assert_eq!(sent, plain_alert(alert), "{name}");
    }
    for (name, hello) in [
        ("plain", good()),
        ("a key offered", good().early()),
        ("extensions up to the limit", many(MAX_EXTENSIONS)),
    ] {
        assert!(run(&hello.record()).0.is_ok(), "{name}");
    }

    // TLS 1.2 and before may have no extension block at all.
    let old = hs_msg(1, &good().body_before_extensions());
    let (result, sent) = run(&plain_record(22, &old));
    assert_eq!(
        (result, sent),
        (Err(Error::VersionNotTls13), plain_alert(70))
    );
    // No hello may end early or late.
    let body = good().message()[4..].to_vec();
    for n in 0..body.len() {
        let (result, _) = run(&plain_record(22, &hs_msg(1, &body[..n])));
        let error = result.expect_err("cut hello accepted");
        assert!(
            matches!(error, Error::Truncated | Error::VersionNotTls13),
            "{n}: {error:?}"
        );
    }
    let long = hs_msg(1, &[&body[..], &[0]].concat());
    assert_eq!(run(&plain_record(22, &long)).0, Err(Error::TrailingData));
}

#[test]
fn records_around_the_hello() {
    let hello = ClientHello::new(&[X25519], &[]);
    let leaf = leaf_cert();
    let chain = [&leaf[..]];
    let run = |stream: &[u8]| {
        let mut mem = Mem::new();
        let mut s = new_server(&chain, &ALL_SUITES, &mut mem);
        feed(&mut s, stream).map(|p| p.sent.len())
    };
    let ok = run(&hello.record());
    assert!(ok.is_ok());
    // The version in the header of a first hello says nothing (RFC 8446 section 5.1)...
    for minor in 0..=4 {
        let mut r = hello.record();
        r[2] = minor;
        assert_eq!(run(&r), ok);
    }
    let mut r = hello.record();
    r[1] = 2;
    assert_eq!(run(&r), Err(Error::BadRecordVersion));
    // ... in every record of it, but not after it.
    let message = hello.message();
    for cut in [1, 4, 100, message.len() - 1] {
        let mut parts = [
            plain_record(22, &message[..cut]),
            plain_record(22, &message[cut..]),
        ];
        parts[0][2] = 1;
        parts[1][2] = 1;
        assert_eq!(run(&parts.concat()), ok);
    }
    let ccs = plain_record(20, &[1]);
    let mut old = ccs.clone();
    old[2] = 1;
    assert_eq!(
        run(&[hello.record(), old].concat()),
        Err(Error::BadRecordVersion)
    );

    // One change_cipher_spec after the hello, none before it.
    assert_eq!(run(&[hello.record(), ccs.clone()].concat()), ok);
    let unexpected = Err(Error::UnexpectedRecord);
    assert_eq!(run(&[ccs.clone(), hello.record()].concat()), unexpected);
    assert_eq!(
        run(&[hello.record(), ccs.clone(), ccs].concat()),
        unexpected
    );
    // Nothing else may stand in the hello's record, and nothing but a hello comes first.
    let two = plain_record(22, &[hello.message(), hello.message()].concat());
    assert_eq!(run(&two), Err(Error::FragmentedAcrossKeys));
    let finished = plain_record(22, &hs_msg(20, &[0; 32]));
    assert_eq!(run(&finished), Err(Error::UnexpectedMessage));
    assert_eq!(run(&plain_record(23, &[0; 40])), unexpected);
    assert_eq!(run(b"GET / HTTP/1.1\r\n"), Err(Error::UnexpectedRecordType));
}

#[test]
fn what_follows_the_flight() {
    let hello = ClientHello::new(&[X25519], &[]);
    // A Finished that is wrong in any byte.
    for i in 0..32 {
        answered(&hello, |s, peer| {
            let mut finished = peer.finished();
            finished[4 + i] ^= 1;
            let r = peer.write.seal(22, &finished, 0);
            assert_eq!(feed(s, &r).err(), Some(Error::BadFinished));
            assert!(!s.is_connected());
            // Our alert is under the application keys, as everything after our Finished.
            assert_eq!(peer.open(&alert_of(s)), [(21, vec![2, 51])]);
        });
    }
    let cases: [(&str, u8, Vec<u8>, Error); 6] = [
        ("short Finished", 22, hs_msg(20, &[0; 31]), Error::BadLength),
        (
            "a client certificate",
            22,
            hs_msg(11, &[0; 4]),
            Error::UnexpectedMessage,
        ),
        (
            "the end of early data",
            22,
            hs_msg(5, &[]),
            Error::UnexpectedMessage,
        ),
        (
            "another hello",
            22,
            hello.message(),
            Error::UnexpectedMessage,
        ),
        (
            "a KeyUpdate",
            22,
            hs_msg(24, &[0]),
            Error::UnexpectedMessage,
        ),
        ("data before Finished", 23, vec![1], Error::UnexpectedRecord),
    ];
    for (name, ty, content, error) in cases {
        answered(&hello, |s, peer| {
            let r = peer.write.seal(ty, &content, 0);
            assert_eq!(feed(s, &r).err(), Some(error), "{name}");
            assert!(!s.is_connected());
        });
    }
    answered(&hello, |s, peer| {
        // The keys change after Finished, so it must end its record.
        let more = [peer.finished(), hs_msg(24, &[0])].concat();
        let r = peer.write.seal(22, &more, 0);
        assert_eq!(feed(s, &r).err(), Some(Error::FragmentedAcrossKeys));
    });
    answered(&hello, |s, peer| {
        // Data in the same delivery as Finished arrives after the connection is up.
        let stream = [peer.finish(), peer.write.seal(23, b"first", 3)].concat();
        assert_eq!(feed(s, &stream).unwrap().app, b"first");
        assert!(s.is_connected());
    });
    // A client that refuses our flight may not have keys yet for its alert.
    answered(&hello, |s, _| {
        let r = plain_record(21, &[2, 48]);
        assert_eq!(feed(s, &r).err(), Some(Error::PeerAlert(48)));
        assert!(alert_of(s).is_empty());
    });
    answered(&hello, |s, peer| {
        let r = peer.write.seal(21, &[2, 48], 0);
        assert_eq!(feed(s, &r).err(), Some(Error::PeerAlert(48)));
    });
    // Once a record of it could be read, everything has to be protected.
    connected(|s, _| {
        let r = plain_record(21, &[1, 0]);
        assert_eq!(feed(s, &r).err(), Some(Error::UnexpectedRecord));
    });
}

#[test]
fn an_open_connection() {
    connected(|s, peer| {
        // KeyUpdate: theirs, and ours when they ask for it.
        let r = peer.write.seal(22, &hs_msg(24, &[1]), 0);
        peer.write.rekey();
        let answer = feed(s, &r).unwrap().sent;
        assert_eq!(peer.open(&answer), [(22, hs_msg(24, &[0]))]);
        peer.read.rekey();
        let r = peer.write.seal(23, b"new keys", 0);
        assert_eq!(feed(s, &r).unwrap().app, b"new keys");
        let mut out = [0; 100];
        let (_, n) = s.send(b"same here", &mut out).unwrap();
        assert_eq!(peer.open(&out[..n]), [(23, b"same here".to_vec())]);

        let r = peer.write.seal(21, &[1, 0], 0);
        assert!(feed(s, &r).unwrap().closed);
        let n = s.close(&mut out).unwrap();
        assert_eq!(peer.open(&out[..n]), [(21, vec![1, 0])]);
    });
    let hello = ClientHello::new(&[X25519], &[]).message();
    for msg in [
        hello,
        hs_msg(20, &[0; 32]),
        hs_msg(4, &[0; 13]),
        hs_msg(11, &[0; 4]),
    ] {
        connected(|s, peer| {
            let r = peer.write.seal(22, &msg, 0);
            assert_eq!(feed(s, &r).err(), Some(Error::UnexpectedMessage));
            assert_eq!(peer.open(&alert_of(s)), [(21, vec![2, 10])]);
        });
    }
    connected(|s, _| {
        let ccs = plain_record(20, &[1]);
        assert_eq!(feed(s, &ccs).err(), Some(Error::UnexpectedRecord));
    });
}

#[test]
fn early_data_is_skipped() {
    // Records under a key that only the client and some other server know.
    let junk = |len: usize| plain_record(23, &vec![0xee; len]);
    let hello = ClientHello::new(&[X25519], &[P256]).early();
    answered(&hello, |s, peer| {
        let ccs = plain_record(20, &[1]);
        let stream = [ccs, junk(17), junk(16000), peer.finish()].concat();
        feed(s, &stream).unwrap();
        assert!(s.is_connected());
        // That was the end of it.
        assert_eq!(feed(s, &junk(17)).err(), Some(Error::BadRecordMac));
    });
    answered(&hello, |s, _| {
        let mut left = MAX_SKIPPED_EARLY_DATA;
        while left > 0 {
            let len = left.min(10_000);
            assert!(feed(s, &junk(len - 5)).is_ok());
            left -= len;
        }
        assert_eq!(feed(s, &junk(17)).err(), Some(Error::BadRecordMac));
    });
    // Without the offer there is nothing to skip.
    answered(&ClientHello::new(&[X25519], &[]), |s, _| {
        assert_eq!(feed(s, &junk(17)).err(), Some(Error::BadRecordMac));
    });

    // The same before a second hello, when we have no keys at all.
    let leaf = leaf_cert();
    let chain = [&leaf[..]];
    let first = ClientHello::new(&[X448], &[X25519]);
    let second = first.clone().ext(KEY_SHARE, shares(&[X25519]));
    for early in [true, false] {
        let first = if early {
            first.clone().early()
        } else {
            first.clone()
        };
        let mut mem = Mem::new();
        let mut s = new_server(&chain, &ALL_SUITES, &mut mem);
        feed(&mut s, &first.record()).unwrap();
        let result = feed(&mut s, &junk(100));
        if early {
            assert!(result.unwrap().sent.is_empty());
            feed(&mut s, &second.record()).unwrap();
            // After it there is no early data.
            assert_eq!(feed(&mut s, &junk(100)).err(), Some(Error::BadRecordMac));
        } else {
            assert_eq!(result.err(), Some(Error::UnexpectedRecord));
        }
    }
}

#[test]
fn long_chains_and_the_output_buffer() {
    let names: Vec<String> = (0..1200)
        .map(|i| format!("host-{i}.example.test"))
        .collect();
    let sans: Vec<&str> = names.iter().map(String::as_str).collect();
    let big = build_cert(&CertSpec {
        sans: &sans,
        ..Default::default()
    });
    assert!(big.len() > 20_000, "must need two records");
    let (leaf, root) = (leaf_cert(), root_cert());
    let chains: [&[&[u8]]; 3] = [&[&leaf], &[&leaf, &root], &[&big, &root, &root]];
    // The longest answer: P-256, SHA-384 and a session id to echo.
    let hello = ClientHello::new(&[P256], &[]).suites(&[Suite::Aes256]);
    for chain in chains {
        let len = flight_len(chain);
        for (room, fits) in [(len, true), (len - 1, false), (0, false)] {
            let mut mem = Mem::new();
            let mut s = new_server(chain, &ALL_SUITES, &mut mem);
            assert_eq!(s.feed(&hello.record()), hello.record().len());
            let mut out = vec![0; room];
            if fits {
                assert_eq!(s.poll(&mut out), Ok(Event::Send(len)));
                let suite = Suite::Aes256;
                let mut peer = Peer::read_flight(hello.message(), &hello, suite, P256, chain, &out);
                feed(&mut s, &peer.finish()).unwrap();
                assert!(s.is_connected());
            } else {
                assert_eq!(s.poll(&mut out), Err(Error::OutputTooSmall));
                assert_eq!(alert_of(&mut s), plain_alert(80));
            }
        }
    }
}

#[test]
fn configurations_that_are_refused() {
    let (leaf, root) = (leaf_cert(), root_cert());
    let (leaf, root) = (&leaf[..], &root[..]);
    let p384 = include_bytes!("../../../fuzz/corpus/tls_x509/ok-p384");
    let new = |chain: &[&[u8]], key: &[u8; 32], suites: &[CipherSuite]| {
        let mut mem = Mem::new();
        let bufs = Buffers {
            rx: &mut mem.rx,
            hs: &mut mem.hs,
        };
        let cfg = ServerConfig { chain, key, suites };
        server::Server::new(cfg, server_seed(), bufs).err()
    };
    let suites = &ALL_SUITES[..];
    assert_eq!(new(&[leaf], &LEAF_SEED, suites), None);
    assert_eq!(new(&[leaf; 8], &LEAF_SEED, suites), None);
    let cases: [(&[&[u8]], _, _, _); 6] = [
        (&[leaf], &LEAF_SEED, &[][..], Error::IllegalParameter),
        (&[], &LEAF_SEED, suites, Error::NoCertificate),
        (&[leaf; 9], &LEAF_SEED, suites, Error::ChainTooLong),
        (&[leaf], &ROOT_SEED, suites, Error::KeyMismatch),
        (&[root, leaf], &LEAF_SEED, suites, Error::KeyMismatch),
        (
            &[&leaf[1..]],
            &LEAF_SEED,
            suites,
            Error::BadCertificate("Certificate is not a SEQUENCE"),
        ),
    ];
    for (chain, key, suites, error) in cases {
        assert_eq!(new(chain, key, suites), Some(error));
    }
    assert!(matches!(
        new(&[p384], &LEAF_SEED, suites),
        Some(Error::UnsupportedCertificateAlgorithm(_))
    ));
}

#[test]
fn self_signed_certificates() {
    use tls::client::Authentication;
    use tls::self_signed::{MAX_LEN, MAX_NAME, build};
    use tls::x509::Certificate;
    let longest = "a".repeat(63);
    assert_eq!(
        build(&"a".repeat(64), &LEAF_SEED, &mut [0; MAX_LEN]),
        Err(Error::BadHostname)
    );
    let too_long = format!("{}.{}", "a".repeat(32), "b".repeat(MAX_NAME - 32));
    assert_eq!(
        build(&too_long, &LEAF_SEED, &mut [0; MAX_LEN]),
        Err(Error::BadHostname)
    );
    assert_eq!(
        build("", &LEAF_SEED, &mut [0; MAX_LEN]),
        Err(Error::BadHostname)
    );
    // Names on both sides of every step in the length of the length fields.
    for len in 1..=MAX_NAME {
        let name = if len == MAX_NAME {
            format!("{}.b", "a".repeat(len - 2))
        } else {
            longest[..len].to_string()
        };
        let mut out = [0; MAX_LEN];
        let n = build(&name, &LEAF_SEED, &mut out).unwrap();
        for short in [0, 1, 2, n / 2, n - 1] {
            let r = build(&name, &LEAF_SEED, &mut out[..short]);
            assert_eq!(r, Err(Error::OutputTooSmall), "{len} {short}");
        }
        let n = build(&name, &LEAF_SEED, &mut out[..n]).unwrap();
        let cert = Certificate::parse(&out[..n]).unwrap();
        cert.verify_signed_by(&cert.key).unwrap();
        cert.matches_hostname(&name).unwrap();
        assert_eq!(cert.issuer, cert.subject);
    }

    // Our client trusts it when told to, by the certificate or by its hash, and not otherwise.
    let mut der = [0; MAX_LEN];
    let n = build(HOST, &LEAF_SEED, &mut der).unwrap();
    let der = &der[..n];
    let chain = [der];
    let root = root_cert();
    let run = |policy| {
        let cfg = tls::config::Config {
            server_name: HOST,
            suites: &ALL_SUITES,
            policy,
        };
        let (mut client_mem, mut server_mem) = (Mem::new(), Mem::new());
        let mut c = new_client(cfg, &mut client_mem);
        let mut s = new_server(&chain, &ALL_SUITES, &mut server_mem);
        let hello = pump(&mut c, &[]).unwrap().sent;
        let flight = feed(&mut s, &hello).unwrap().sent;
        let finished = pump(&mut c, &flight)?.sent;
        feed(&mut s, &finished).unwrap();
        assert!(s.is_connected());
        Ok(c.authentication())
    };
    let fingerprint = crypto::sha2::Sha256::digest(der);
    let pin = tls::config::VerifyPolicy::PinSha256 { fingerprint };
    assert_eq!(run(pin), Ok(Authentication::Pinned));
    let by_cert = [der];
    let trust = verify_cfg(&ALL_SUITES, &by_cert).policy;
    assert_eq!(run(trust), Ok(Authentication::CertificateChain));
    let other = [&root[..]];
    let trust = verify_cfg(&ALL_SUITES, &other).policy;
    assert_eq!(run(trust), Err(Error::UntrustedIssuer));
}
