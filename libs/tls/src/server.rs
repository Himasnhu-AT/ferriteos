//! The TLS 1.3 server state machine (sans-IO).
//!
//! Usage: create a [`Server`] for each connection and drive it as a [`crate::client::Client`]: `poll`
//! until it returns [`Event::NeedInput`], send every [`Event::Send`] to the peer, and `feed` it the
//! bytes that arrive.
//!
//! The server has one certificate, which it sends whatever name the client asks for, and its key is
//! Ed25519: that is the one signature the crypto crate makes in constant time. A client that does not
//! accept Ed25519 signatures is refused with [`Error::NoCommonSignatureScheme`]; web browsers are
//! among those. The key exchange is x25519 or P-256, with a HelloRetryRequest when the client can do
//! one of them but sent no key share for it.
//!
//! Limits (explicit, not hidden): clients are not asked for a certificate, no session tickets are
//! sent, and a client that offers a pre-shared key gets a full handshake. Early data it sends with that
//! offer is skipped, up to [`MAX_SKIPPED_EARLY_DATA`] bytes.

use crypto::{ct, ed25519};

use crate::client_hello::{self, ClientHello, EXT_KEY_SHARE, EXT_SUPPORTED_VERSIONS};
use crate::client_hello::{GROUPS, HS_CLIENT_HELLO, VERSION_TLS12, VERSION_TLS13};
use crate::config::SIG_ED25519;
use crate::conn::{Buffers, CCS_RECORD, Conn, Event, Link, Phase, Protection, Role};
use crate::handshake::{self, HRR_RANDOM, HS_CERTIFICATE, HS_CERTIFICATE_VERIFY};
use crate::handshake::{HS_ENCRYPTED_EXTENSIONS, HS_FINISHED, HS_SERVER_HELLO};
use crate::handshake::{KeyShare, MAX_CHAIN};
use crate::reader::Writer;
use crate::record::{self, CT_HANDSHAKE, HEADER_LEN, MAX_PLAINTEXT, PROTECTED_OVERHEAD};
use crate::schedule::{self, Secret, Transcript};
use crate::sig::{self, Key};
use crate::x509::Certificate;
use crate::{CipherSuite, Error, MAX_HASH};

/// Early data that is skipped. We never hand out the tickets it needs, so it is meant for another
/// server that had our name before.
pub const MAX_SKIPPED_EARLY_DATA: usize = 64 * 1024;

/// Server configuration.
#[derive(Clone, Copy)]
pub struct ServerConfig<'a> {
    /// DER certificates, the server's own first, then the ones that lead to a root. At most
    /// [`MAX_CHAIN`].
    pub chain: &'a [&'a [u8]],
    /// The Ed25519 private key (RFC 8032 calls it the seed) of the first certificate.
    pub key: &'a [u8; 32],
    /// Cipher suites to accept, in preference order. Must not be empty.
    pub suites: &'a [CipherSuite],
}

/// Randomness the caller supplies for one connection, from a CSPRNG.
pub struct ServerSeed {
    /// ServerHello.random.
    pub random: [u8; 32],
    /// Ephemeral x25519 private key.
    pub x25519_secret: [u8; 32],
    /// Random bytes that the ephemeral P-256 key is made from, if the client has only that group.
    pub p256_random: [u8; 48],
}

/// The length of the longest output of one `poll` during the handshake: ServerHello to Finished.
pub fn flight_len(chain: &[&[u8]]) -> usize {
    const SERVER_HELLO: usize = HEADER_LEN + 4 + 2 + 32 + 33 + 2 + 1 + 2 + 6 + 8 + 65;
    const ENCRYPTED_EXTENSIONS: usize = 4 + 2;
    const VERIFY: usize = 4 + 2 + 2 + 64;
    const FINISHED: usize = 4 + MAX_HASH;
    let certificate = 4 + 1 + 3 + chain.iter().map(|c| 3 + c.len() + 2).sum::<usize>();
    let protected = ENCRYPTED_EXTENSIONS + certificate + VERIFY + FINISHED;
    SERVER_HELLO
        + CCS_RECORD.len()
        + protected
        + protected.div_ceil(MAX_PLAINTEXT) * (HEADER_LEN + PROTECTED_OVERHEAD)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    WaitClientHello,
    WaitSecondHello,
    WaitFinished,
    Done,
}

/// The first ClientHello and our answer, for as much as the second one must agree with them.
#[derive(Clone, Copy)]
struct Retry {
    suite: CipherSuite,
    group: u16,
    random: [u8; 32],
    session_id: ([u8; 32], usize),
}

/// The server's side of the handshake.
struct Core<'a> {
    cfg: ServerConfig<'a>,
    state: State,
    seed: ServerSeed,
    transcript: Transcript,
    retry: Option<Retry>,
    /// What the client's Finished must contain.
    client_finished: Option<Secret>,
    /// What protects the client's application data.
    c_ap: Option<Secret>,
}

/// The server engine, for one connection.
pub struct Server<'a> {
    conn: Conn<'a>,
    core: Core<'a>,
}

impl<'a> Server<'a> {
    /// Checks the configuration: the first certificate must hold the public half of the private key.
    pub fn new(
        cfg: ServerConfig<'a>,
        seed: ServerSeed,
        bufs: Buffers<'a>,
    ) -> Result<Server<'a>, Error> {
        if cfg.suites.is_empty() {
            return Err(Error::IllegalParameter);
        }
        if cfg.chain.len() > MAX_CHAIN {
            return Err(Error::ChainTooLong);
        }
        let leaf = Certificate::parse(cfg.chain.first().ok_or(Error::NoCertificate)?)?;
        let Key::Ed25519(public) = leaf.key else {
            return Err(Error::UnsupportedCertificateAlgorithm(
                "a server key other than Ed25519",
            ));
        };
        if *public != ed25519::public_key(cfg.key) {
            return Err(Error::KeyMismatch);
        }
        let mut conn = Conn::new(bufs)?;
        conn.link.any_version_allowed = true;
        Ok(Server {
            conn,
            core: Core {
                cfg,
                state: State::WaitClientHello,
                seed,
                transcript: Transcript::new(),
                retry: None,
                client_finished: None,
                c_ap: None,
            },
        })
    }

    /// True once the client's Finished verified. Nothing may be sent before that.
    pub fn is_connected(&self) -> bool {
        self.conn.link.phase == Phase::Connected
    }

    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.conn.link.suite
    }

    /// True when we answered the first ClientHello with a HelloRetryRequest.
    pub fn was_retried(&self) -> bool {
        self.core.retry.is_some()
    }

    /// As [`crate::client::Client::feed`].
    pub fn feed(&mut self, data: &[u8]) -> usize {
        self.conn.feed(data)
    }

    /// Advances the state machine by processing buffered input. `out` must hold [`flight_len`] bytes.
    /// After an error the connection is dead: see [`Server::take_alert`].
    pub fn poll<'s>(&'s mut self, out: &mut [u8]) -> Result<Event<'s>, Error> {
        self.conn.poll(&mut self.core, out)
    }

    /// As [`crate::client::Client::send`].
    pub fn send(&mut self, data: &[u8], out: &mut [u8]) -> Result<(usize, usize), Error> {
        self.conn.link.send(data, out)
    }

    /// As [`crate::client::Client::close`].
    pub fn close(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        self.conn.link.close(out)
    }

    /// As [`crate::client::Client::take_alert`].
    pub fn take_alert(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        self.conn.link.take_alert(out)
    }
}

impl Role for Core<'_> {
    fn on_message(
        &mut self,
        link: &mut Link,
        ty: u8,
        raw: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        match (self.state, ty) {
            (State::WaitClientHello | State::WaitSecondHello, HS_CLIENT_HELLO) => {
                self.on_client_hello(link, raw, out)
            }
            (State::WaitFinished, HS_FINISHED) => {
                self.on_client_finished(link, &raw[4..])?;
                Ok(0)
            }
            _ => Err(Error::UnexpectedMessage),
        }
    }

    fn wipe(&mut self) {
        self.wipe_key_secrets();
        for s in [&mut self.client_finished, &mut self.c_ap]
            .into_iter()
            .flatten()
        {
            s.wipe();
        }
    }
}

impl Core<'_> {
    fn wipe_key_secrets(&mut self) {
        ct::wipe(&mut self.seed.x25519_secret);
        ct::wipe(&mut self.seed.p256_random);
    }

    fn on_client_hello(
        &mut self,
        link: &mut Link,
        raw: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if out.len() < flight_len(self.cfg.chain) {
            return Err(Error::OutputTooSmall);
        }
        let hello = client_hello::parse(&raw[4..])?;
        link.any_version_allowed = false;
        // The client waits for our answer, and may send one change_cipher_spec before its next message.
        link.ends_record = true;
        link.ccs_allowed = true;
        let suite = *self
            .cfg
            .suites
            .iter()
            .find(|s| hello.suites.contains(s.id()))
            .ok_or(Error::NoCommonCipherSuite)?;
        if !hello.sig_algs.contains(SIG_ED25519) {
            return Err(Error::NoCommonSignatureScheme);
        }
        let share = match self.retry {
            Some(retry) => {
                link.early_data_to_skip = 0;
                second_share(&hello, &retry, suite)?
            }
            None => {
                if hello.early_data {
                    link.early_data_to_skip = MAX_SKIPPED_EARLY_DATA;
                }
                match GROUPS.iter().find_map(|&g| hello.share(g)) {
                    Some(share) => share,
                    None => return self.ask_for_share(&hello, suite, raw, out),
                }
            }
        };
        self.transcript.select(suite);
        self.transcript.update(raw);
        link.suite = Some(suite);
        self.answer(link, &hello, suite, &share, out)
    }

    /// HelloRetryRequest: the client can do one of our groups, but sent no key share for it.
    fn ask_for_share(
        &mut self,
        hello: &ClientHello,
        suite: CipherSuite,
        raw: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let group = *GROUPS
            .iter()
            .find(|&&g| hello.groups.contains(g))
            .ok_or(Error::NoCommonGroup)?;
        let mut session_id = [0; 32];
        session_id[..hello.session_id.len()].copy_from_slice(hello.session_id);
        self.retry = Some(Retry {
            suite,
            group,
            random: hello.random.try_into().map_err(|_| Error::BadLength)?,
            session_id: (session_id, hello.session_id.len()),
        });
        self.transcript.select(suite);
        self.transcript.update(raw);
        self.transcript.replace_with_message_hash()?;
        self.state = State::WaitSecondHello;
        self.write_server_hello(&HRR_RANDOM, hello, suite, group, None, out)
    }

    /// Writes a ServerHello with our key share, or without one a HelloRetryRequest, as a plaintext
    /// record, with change_cipher_spec after it for a client in middlebox compatibility mode.
    fn write_server_hello(
        &mut self,
        random: &[u8; 32],
        hello: &ClientHello,
        suite: CipherSuite,
        group: u16,
        public: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let msg = out.get_mut(HEADER_LEN..).ok_or(Error::OutputTooSmall)?;
        let mut n = 0;
        self.put(msg, &mut n, HS_SERVER_HELLO, |w| {
            w.u16(VERSION_TLS12)?; // legacy_version
            w.bytes(random)?;
            w.u8(hello.session_id.len() as u8)?;
            w.bytes(hello.session_id)?;
            w.u16(suite.id())?;
            w.u8(0)?; // compression: null
            let exts = w.reserve16()?;
            w.u16(EXT_SUPPORTED_VERSIONS)?;
            w.u16(2)?;
            w.u16(VERSION_TLS13)?;
            w.u16(EXT_KEY_SHARE)?;
            let ext = w.reserve16()?;
            w.u16(group)?;
            if let Some(public) = public {
                let key = w.reserve16()?;
                w.bytes(public)?;
                w.patch16(key)?;
            }
            w.patch16(ext)?;
            w.patch16(exts)
        })?;
        let n = record::split_plaintext(out, CT_HANDSHAKE, n)?;
        if hello.session_id.is_empty() {
            return Ok(n);
        }
        out.get_mut(n..n + CCS_RECORD.len())
            .ok_or(Error::OutputTooSmall)?
            .copy_from_slice(&CCS_RECORD);
        Ok(n + CCS_RECORD.len())
    }

    /// Everything from ServerHello to Finished.
    fn answer(
        &mut self,
        link: &mut Link,
        hello: &ClientHello,
        suite: CipherSuite,
        share: &KeyShare,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let (x25519, p256);
        let (public, shared): (&[u8], _) = match share {
            KeyShare::X25519(peer) => {
                x25519 = crypto::x25519::x25519_base(&self.seed.x25519_secret);
                let shared = crypto::x25519::x25519(&self.seed.x25519_secret, peer);
                (&x25519, shared.map_err(|_| Error::LowOrderKeyShare))
            }
            KeyShare::Secp256r1(peer) => {
                let mut secret = crypto::p256::secret_from_random(&self.seed.p256_random);
                let public = crypto::p256::public_key(&secret);
                let shared = crypto::p256::ecdh(&secret, peer);
                ct::wipe(&mut secret);
                p256 = public.map_err(|_| Error::Crypto)?;
                (&p256, shared.map_err(|_| Error::InvalidKeyShare))
            }
        };
        // Our secrets are good for one exchange.
        self.wipe_key_secrets();
        let mut shared = shared?;
        let random = self.seed.random;
        let start =
            self.write_server_hello(&random, hello, suite, share.group(), Some(public), out)?;
        let th = self.transcript.hash()?;
        let secrets = schedule::handshake_traffic(suite, &shared, &th);
        ct::wipe(&mut shared);
        let (mut hs_secret, mut c_hs, mut s_hs) = secrets?;
        link.read = Some(Protection::new(suite, c_hs)?);
        link.plain_alert_allowed = true;
        // From here on, an error is reported under the keys that the client expects next.
        let w = link.write.insert(Protection::new(suite, s_hs)?);

        let flight = &mut out[start..];
        let buf = flight.get_mut(HEADER_LEN..).ok_or(Error::OutputTooSmall)?;
        let mut n = 0;
        self.put(buf, &mut n, HS_ENCRYPTED_EXTENSIONS, |w| w.u16(0))?;
        let chain = self.cfg.chain;
        self.put(buf, &mut n, HS_CERTIFICATE, |w| {
            w.u8(0)?; // certificate_request_context
            let list = w.reserve24()?;
            for der in chain {
                let cert = w.reserve24()?;
                w.bytes(der)?;
                w.patch24(cert)?;
                w.u16(0)?; // extensions
            }
            w.patch24(list)
        })?;
        let mut content = [0; sig::MAX_SIGNED_LEN];
        let content = sig::server_signed_content(&self.transcript.hash()?, &mut content);
        let signature = ed25519::sign(self.cfg.key, content);
        self.put(buf, &mut n, HS_CERTIFICATE_VERIFY, |w| {
            w.u16(SIG_ED25519)?;
            w.u16(signature.len() as u16)?;
            w.bytes(&signature)
        })?;
        let mine = schedule::finished_verify_data(suite, &s_hs, &self.transcript.hash()?)?;
        self.put(buf, &mut n, HS_FINISHED, |w| w.bytes(mine.as_slice()))?;
        let n = w.seal_flight(n, flight)?;

        let th = self.transcript.hash()?;
        self.client_finished = Some(schedule::finished_verify_data(suite, &c_hs, &th)?);
        let (c_ap, s_ap) = schedule::application_traffic(suite, &hs_secret, &th)?;
        for s in [&mut hs_secret, &mut c_hs, &mut s_hs] {
            s.wipe();
        }
        self.c_ap = Some(c_ap);
        *w = Protection::new(suite, s_ap)?;
        self.state = State::WaitFinished;
        Ok(start + n)
    }

    /// Appends a handshake message to the `n` bytes in `buf` and adds it to the transcript.
    fn put(
        &mut self,
        buf: &mut [u8],
        n: &mut usize,
        ty: u8,
        body: impl FnOnce(&mut Writer) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let rest = buf.get_mut(*n..).ok_or(Error::OutputTooSmall)?;
        let mut w = Writer::new(rest);
        w.u8(ty)?;
        let len = w.reserve24()?;
        body(&mut w)?;
        w.patch24(len)?;
        let total = w.len();
        self.transcript.update(&rest[..total]);
        *n += total;
        Ok(())
    }

    fn on_client_finished(&mut self, link: &mut Link, body: &[u8]) -> Result<(), Error> {
        let suite = link.suite.ok_or(Error::WrongState)?;
        let verify = handshake::parse_finished(body, suite.hash_len())?;
        let expected = self.client_finished.ok_or(Error::WrongState)?;
        if !ct::eq(expected.as_slice(), verify) {
            return Err(Error::BadFinished);
        }
        link.read = Some(Protection::new(suite, self.c_ap.ok_or(Error::WrongState)?)?);
        self.wipe();
        link.ends_record = true;
        link.ccs_allowed = false;
        link.phase = Phase::Connected;
        self.state = State::Done;
        Ok(())
    }
}

/// The key share of a second ClientHello, which must be the first one again with the share we asked for
/// and without early data (RFC 8446 section 4.1.2). Only what the server acts on is compared: a client
/// may well change an extension that we do not know.
fn second_share(hello: &ClientHello, retry: &Retry, suite: CipherSuite) -> Result<KeyShare, Error> {
    if suite != retry.suite {
        return Err(Error::RetrySuiteChanged);
    }
    let (id, len) = &retry.session_id;
    if hello.random != retry.random || hello.session_id != &id[..*len] || hello.early_data {
        return Err(Error::IllegalParameter);
    }
    match hello.share(retry.group) {
        Some(share) if hello.shares == 1 => Ok(share),
        _ => Err(Error::IllegalParameter),
    }
}
