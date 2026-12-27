//! The TLS 1.3 client state machine (sans-IO).
//!
//! Usage: create a [`Client`] with caller-provided buffers, then loop:
//! `poll` until it returns [`Event::NeedInput`], send every [`Event::Send`] to the peer, and
//! `feed` bytes received from the peer. After the handshake, `send` encrypts application data
//! and `poll` yields decrypted data as [`Event::AppData`].
//!
//! Limits (explicit, not hidden): a received record must fit in the receive buffer, a handshake
//! message (including a post-handshake NewSessionTicket) must fit in the handshake buffer, at most
//! [`crate::handshake::MAX_CHAIN`] certificates are accepted, and client certificates, PSK resumption
//! and 0-RTT are not implemented.

use crypto::ct;

use crate::client_hello::{self, GROUP_SECP256R1, GROUP_X25519, Params};
use crate::config::{Config, HANDSHAKE_SIG_ALGS, SIG_ALGS, VerifyPolicy};
use crate::conn::{CCS_RECORD, Conn, Link, Phase, Protection, Role};
use crate::handshake::{self, HelloRetryRequest, KeyShare, ServerHello, ServerReply};
use crate::handshake::{HS_CERTIFICATE, HS_CERTIFICATE_REQUEST, HS_CERTIFICATE_VERIFY};
use crate::handshake::{
    HS_ENCRYPTED_EXTENSIONS, HS_FINISHED, HS_NEW_SESSION_TICKET, HS_SERVER_HELLO,
};
use crate::record::{self, CT_HANDSHAKE, HEADER_LEN};
use crate::schedule::{self, Secret, Transcript};
use crate::sig::{self, StoredKey};
use crate::x509;
use crate::{CipherSuite, Error};

pub use crate::conn::{Buffers, Event, KEY_UPDATE_AFTER_RECORDS, MAX_EMPTY_RECORDS_IN_A_ROW};

/// Randomness the caller supplies (from a CSPRNG; the engine has no entropy source of its own).
pub struct Seed {
    /// ClientHello.random.
    pub random: [u8; 32],
    /// Legacy session id, echoed by the server (middlebox compatibility).
    pub session_id: [u8; 32],
    /// Ephemeral x25519 private key.
    pub x25519_secret: [u8; 32],
    /// Random bytes that the ephemeral P-256 key is made from, if the server asks for that group.
    pub p256_random: [u8; 48],
}

/// How the server was authenticated once the handshake is complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authentication {
    /// Not (yet) known.
    None,
    /// Chain verified to a trust anchor, host name matched, CertificateVerify checked.
    CertificateChain,
    /// Leaf certificate matched the configured pin and CertificateVerify checked.
    Pinned,
    /// **Nobody was authenticated** (insecure policy).
    Unauthenticated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Start,
    WaitServerHello,
    WaitEncryptedExtensions,
    WaitCertificate,
    WaitCertificateVerify,
    WaitFinished,
    Done,
}

/// What a HelloRetryRequest fixed for the rest of the handshake.
#[derive(Clone, Copy)]
struct Retry {
    suite: CipherSuite,
    /// The group of the key share in our second ClientHello.
    group: u16,
}

/// The client's side of the handshake.
struct Core<'a> {
    cfg: Config<'a>,
    state: State,
    seed: Seed,
    transcript: Transcript,
    hs_secret: Option<Secret>,
    c_hs: Option<Secret>,
    s_hs: Option<Secret>,
    retry: Option<Retry>,
    leaf_key: Option<StoredKey>,
    auth: Authentication,
}

/// The client engine.
pub struct Client<'a> {
    conn: Conn<'a>,
    core: Core<'a>,
}

impl<'a> Client<'a> {
    pub fn new(cfg: Config<'a>, seed: Seed, bufs: Buffers<'a>) -> Result<Client<'a>, Error> {
        client_hello::validate_hostname(cfg.server_name)?;
        if cfg.suites.is_empty() {
            return Err(Error::IllegalParameter);
        }
        if let VerifyPolicy::Verify { anchors, .. } = cfg.policy
            && anchors.is_empty()
        {
            return Err(Error::IllegalParameter);
        }
        Ok(Client {
            conn: Conn::new(bufs)?,
            core: Core {
                cfg,
                state: State::Start,
                seed,
                transcript: Transcript::new(),
                hs_secret: None,
                c_hs: None,
                s_hs: None,
                retry: None,
                leaf_key: None,
                auth: Authentication::None,
            },
        })
    }

    /// True once the server's Finished verified and ours was produced by `poll`.
    pub fn is_connected(&self) -> bool {
        self.conn.link.phase == Phase::Connected
    }

    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.conn.link.suite
    }

    /// True when the server answered our first ClientHello with a HelloRetryRequest.
    pub fn was_retried(&self) -> bool {
        self.core.retry.is_some()
    }

    /// How the server was authenticated (valid once connected).
    pub fn authentication(&self) -> Authentication {
        self.core.auth
    }

    /// Copies received bytes into the receive buffer; returns how many were taken (possibly
    /// fewer than offered when the buffer is full: process with `poll` and offer the rest again).
    pub fn feed(&mut self, data: &[u8]) -> usize {
        self.conn.feed(data)
    }

    /// Advances the state machine by processing buffered input (or producing the ClientHello).
    /// After an error the connection is dead: see [`Client::take_alert`].
    pub fn poll<'s>(&'s mut self, out: &mut [u8]) -> Result<Event<'s>, Error> {
        if self.core.state != State::Start || self.conn.link.phase != Phase::Handshake {
            return self.conn.poll(&mut self.core, out);
        }
        match self.core.write_client_hello(GROUP_X25519, None, out) {
            Ok(n) => {
                self.core.state = State::WaitServerHello;
                Ok(Event::Send(n))
            }
            Err(e) => {
                self.conn.link.fail(&mut self.core, e);
                Err(e)
            }
        }
    }

    /// Encrypts as much of `data` as fits in one record into `out`. Returns (bytes of `data`
    /// consumed, bytes written to `out`). Rotates our write keys with a KeyUpdate first when the
    /// record count is high.
    pub fn send(&mut self, data: &[u8], out: &mut [u8]) -> Result<(usize, usize), Error> {
        self.conn.link.send(data, out)
    }

    /// Writes a close_notify alert (protected) and closes the sending side. Allowed once, while
    /// connected or after the peer's own close_notify (a connection that failed cannot send it).
    pub fn close(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        self.conn.link.close(out)
    }

    /// After a local error, writes the fatal alert to send to the peer (encrypted once keys exist).
    /// Returns 0 when there is nothing to send (no error yet, the peer sent the alert, or it
    /// was already taken).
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
        let body = &raw[4..];
        match (self.state, ty) {
            (State::WaitServerHello, HS_SERVER_HELLO) => {
                match handshake::parse_server_hello(body, &self.seed.session_id, self.cfg.suites)? {
                    ServerReply::Retry(hrr) => self.on_hello_retry(link, &hrr, raw, out),
                    ServerReply::Hello(sh) => self.on_server_hello(link, &sh, raw).map(|()| 0),
                }
            }
            (State::WaitEncryptedExtensions, HS_ENCRYPTED_EXTENSIONS) => {
                handshake::parse_encrypted_extensions(body)?;
                self.transcript.update(raw);
                self.state = State::WaitCertificate;
                Ok(0)
            }
            (State::WaitCertificate, HS_CERTIFICATE_REQUEST) => {
                Err(Error::ClientCertificateRequested)
            }
            (State::WaitCertificate, HS_CERTIFICATE) => {
                let list = handshake::parse_certificate(body)?;
                self.check_certificates(&list)?;
                self.transcript.update(raw);
                self.state = State::WaitCertificateVerify;
                Ok(0)
            }
            (State::WaitCertificateVerify, HS_CERTIFICATE_VERIFY) => {
                let cv = handshake::parse_certificate_verify(body)?;
                match self.cfg.policy {
                    VerifyPolicy::InsecureNoAuthentication => {
                        if !SIG_ALGS[..HANDSHAKE_SIG_ALGS].contains(&cv.scheme) {
                            return Err(Error::UnsupportedSignatureScheme);
                        }
                        self.auth = Authentication::Unauthenticated;
                    }
                    _ => {
                        let key = self.leaf_key.as_ref().ok_or(Error::WrongState)?;
                        let th = self.transcript.hash()?;
                        let mut content = [0; sig::MAX_SIGNED_LEN];
                        let content = sig::server_signed_content(&th, &mut content);
                        key.key()?
                            .verify_handshake(cv.scheme, content, cv.signature)?;
                    }
                }
                self.transcript.update(raw);
                self.state = State::WaitFinished;
                Ok(0)
            }
            (State::WaitFinished, HS_FINISHED) => self.on_server_finished(link, body, raw, out),
            (State::Done, HS_NEW_SESSION_TICKET) => {
                handshake::parse_new_session_ticket(body)?;
                Ok(0)
            }
            _ => Err(Error::UnexpectedMessage),
        }
    }

    fn wipe(&mut self) {
        for s in [&mut self.hs_secret, &mut self.c_hs, &mut self.s_hs]
            .into_iter()
            .flatten()
        {
            s.wipe();
        }
        self.wipe_key_secrets();
    }
}

impl Core<'_> {
    fn wipe_key_secrets(&mut self) {
        ct::wipe(&mut self.seed.x25519_secret);
        ct::wipe(&mut self.seed.p256_random);
    }

    /// Writes a ClientHello with a key share for `group` into `out`, as plaintext records, and adds
    /// it to the transcript. Everything but the arguments is the same on every call, as RFC 8446
    /// section 4.1.2 asks of the second one.
    fn write_client_hello(
        &mut self,
        group: u16,
        cookie: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let (x25519, p256);
        let public: &[u8] = if group == GROUP_SECP256R1 {
            let mut secret = crypto::p256::secret_from_random(&self.seed.p256_random);
            let public = crypto::p256::public_key(&secret);
            ct::wipe(&mut secret);
            p256 = public.map_err(|_| Error::Crypto)?;
            &p256
        } else {
            x25519 = crypto::x25519::x25519_base(&self.seed.x25519_secret);
            &x25519
        };
        let params = Params {
            random: &self.seed.random,
            session_id: &self.seed.session_id,
            server_name: self.cfg.server_name,
            share: (group, public),
            cookie,
            suites: self.cfg.suites,
            sig_algs: SIG_ALGS,
        };
        let msg = out.get_mut(HEADER_LEN..).ok_or(Error::OutputTooSmall)?;
        let n = client_hello::build(&params, msg)?;
        self.transcript.update(&msg[..n]);
        record::split_plaintext(out, CT_HANDSHAKE, n)
    }

    /// The ECDHE shared secret. Our secrets are wiped: they are good for one exchange.
    fn key_exchange(&mut self, share: &KeyShare) -> Result<[u8; 32], Error> {
        let shared = match share {
            KeyShare::X25519(peer) => crypto::x25519::x25519(&self.seed.x25519_secret, peer)
                .map_err(|_| Error::LowOrderKeyShare),
            KeyShare::Secp256r1(peer) => {
                let mut secret = crypto::p256::secret_from_random(&self.seed.p256_random);
                let shared = crypto::p256::ecdh(&secret, peer);
                ct::wipe(&mut secret);
                shared.map_err(|_| Error::InvalidKeyShare)
            }
        };
        self.wipe_key_secrets();
        shared
    }

    /// HelloRetryRequest (RFC 8446 section 4.1.4): answers with the second ClientHello.
    fn on_hello_retry(
        &mut self,
        link: &mut Link,
        hrr: &HelloRetryRequest,
        raw: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if self.retry.is_some() {
            return Err(Error::SecondHelloRetry);
        }
        // Our first share was x25519. A server may not ask for a group it already has a share of (with
        // or without a cookie), nor for nothing at all (RFC 8446 sections 4.1.4 and 4.2.8).
        let group = match (hrr.group, hrr.cookie) {
            (Some(GROUP_X25519), _) | (None, None) => return Err(Error::UselessHelloRetry),
            (Some(g), _) => g,
            (None, Some(_)) => GROUP_X25519,
        };
        self.retry = Some(Retry {
            suite: hrr.suite,
            group,
        });
        self.transcript.select(hrr.suite);
        self.transcript.replace_with_message_hash()?;
        self.transcript.update(raw);
        link.ends_record = true;
        link.ccs_allowed = true;
        // RFC 8446 appendix D.4: change_cipher_spec goes before our second flight, which this is.
        let (ccs, rest) = out
            .split_at_mut_checked(CCS_RECORD.len())
            .ok_or(Error::OutputTooSmall)?;
        ccs.copy_from_slice(&CCS_RECORD);
        Ok(CCS_RECORD.len() + self.write_client_hello(group, hrr.cookie, rest)?)
    }

    fn on_server_hello(
        &mut self,
        link: &mut Link,
        sh: &ServerHello,
        raw: &[u8],
    ) -> Result<(), Error> {
        let mut group = GROUP_X25519;
        if let Some(retry) = self.retry {
            if sh.suite != retry.suite {
                return Err(Error::RetrySuiteChanged);
            }
            group = retry.group;
        }
        if sh.share.group() != group {
            return Err(Error::UnsupportedGroup);
        }
        let mut shared = self.key_exchange(&sh.share)?;
        self.transcript.select(sh.suite);
        self.transcript.update(raw);
        let th = self.transcript.hash()?;
        let secrets = schedule::handshake_traffic(sh.suite, &shared, &th);
        ct::wipe(&mut shared);
        let (hs_secret, c, s) = secrets?;
        link.read = Some(Protection::new(sh.suite, s)?);
        link.write = Some(Protection::new(sh.suite, c)?);
        self.hs_secret = Some(hs_secret);
        self.c_hs = Some(c);
        self.s_hs = Some(s);
        link.suite = Some(sh.suite);
        link.ends_record = true;
        // One after each of its two hellos, if there were two.
        link.ccs_allowed = true;
        self.state = State::WaitEncryptedExtensions;
        Ok(())
    }

    fn check_certificates(&mut self, list: &handshake::CertList) -> Result<(), Error> {
        match self.cfg.policy {
            VerifyPolicy::Verify { anchors, time } => {
                let leaf = x509::verify_chain(list.iter(), anchors, time)?;
                leaf.matches_hostname(self.cfg.server_name)?;
                self.leaf_key = Some(StoredKey::new(leaf.spki)?);
                self.auth = Authentication::CertificateChain;
            }
            VerifyPolicy::PinSha256 { fingerprint } => {
                let der = list.iter().next().ok_or(Error::NoCertificate)?;
                if !ct::eq(&x509::fingerprint(der), &fingerprint) {
                    return Err(Error::PinMismatch);
                }
                let leaf = x509::Certificate::parse(der)?;
                self.leaf_key = Some(StoredKey::new(leaf.spki)?);
                self.auth = Authentication::Pinned;
            }
            VerifyPolicy::InsecureNoAuthentication => {}
        }
        Ok(())
    }

    fn on_server_finished(
        &mut self,
        link: &mut Link,
        body: &[u8],
        raw: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let suite = link.suite.ok_or(Error::WrongState)?;
        let verify = handshake::parse_finished(body, suite.hash_len())?;
        let s_hs = self.s_hs.ok_or(Error::WrongState)?;
        let c_hs = self.c_hs.ok_or(Error::WrongState)?;
        let expected = schedule::finished_verify_data(suite, &s_hs, &self.transcript.hash()?)?;
        if !ct::eq(expected.as_slice(), verify) {
            return Err(Error::BadFinished);
        }
        self.transcript.update(raw);
        let th = self.transcript.hash()?;
        let hs_secret = self.hs_secret.ok_or(Error::WrongState)?;
        let (c_ap, s_ap) = schedule::application_traffic(suite, &hs_secret, &th)?;
        // Our Finished covers the transcript up to and including the server's Finished.
        let mine = schedule::finished_verify_data(suite, &c_hs, &th)?;
        let mut msg = [0u8; 4 + crate::MAX_HASH];
        let n = 4 + mine.as_slice().len();
        msg[0] = HS_FINISHED;
        msg[1..4].copy_from_slice(&(mine.as_slice().len() as u32).to_be_bytes()[1..]);
        msg[4..n].copy_from_slice(mine.as_slice());
        // change_cipher_spec, unless it already went out before a second ClientHello, then Finished
        // under the client handshake keys.
        let ccs: &[u8] = if self.retry.is_none() {
            &CCS_RECORD
        } else {
            &[]
        };
        let (head, rest) = out
            .split_at_mut_checked(ccs.len())
            .ok_or(Error::OutputTooSmall)?;
        head.copy_from_slice(ccs);
        let w = link.write.as_mut().ok_or(Error::WrongState)?;
        let m = w.seal_record(CT_HANDSHAKE, &msg[..n], rest)?;
        // Switch to application traffic keys in both directions.
        link.write = Some(Protection::new(suite, c_ap)?);
        link.read = Some(Protection::new(suite, s_ap)?);
        self.wipe();
        link.ends_record = true;
        link.ccs_allowed = false;
        link.phase = Phase::Connected;
        self.state = State::Done;
        Ok(ccs.len() + m)
    }
}
