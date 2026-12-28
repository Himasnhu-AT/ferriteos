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
use crypto::sha2::Sha256;

use crate::alert;
use crate::client_hello::{self, GROUP_SECP256R1, GROUP_X25519, Params};
use crate::config::{Config, SIG_ALGS_INSECURE, SIG_ALGS_VERIFIED, SIG_ED25519, VerifyPolicy};
use crate::handshake::{self, HelloRetryRequest, KeyShare, ServerHello, ServerReply};
use crate::handshake::{HS_CERTIFICATE, HS_CERTIFICATE_REQUEST, HS_CERTIFICATE_VERIFY};
use crate::handshake::{
    HS_ENCRYPTED_EXTENSIONS, HS_FINISHED, HS_KEY_UPDATE, HS_NEW_SESSION_TICKET, HS_SERVER_HELLO,
};
use crate::record::{
    self, CT_ALERT, CT_APPLICATION_DATA, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, HEADER_LEN,
    MAX_PLAINTEXT, PROTECTED_OVERHEAD,
};
use crate::schedule::{self, Secret, TrafficKeys, Transcript};
use crate::x509::{self, Algorithm};
use crate::{CipherSuite, Error, IV_LEN, TAG_LEN};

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

/// Caller-provided working memory.
pub struct Buffers<'a> {
    /// Received bytes not yet processed. Must hold a whole record ([`record::MAX_RECORD`] bytes
    /// for servers that send maximal records; a larger record fails with `BufferFull`).
    pub rx: &'a mut [u8],
    /// Holds one handshake message that spans several records (header included); it also caps the
    /// size of any handshake message. The Certificate message is the large one.
    pub hs: &'a mut [u8],
}

/// What the caller must do next.
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// Feed more received bytes.
    NeedInput,
    /// Transmit the first `n` bytes of the output buffer to the peer.
    Send(usize),
    /// Decrypted application data (valid until the next call).
    AppData(&'a [u8]),
    /// The peer sent close_notify. No more data will arrive.
    Closed,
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
    Connected,
    Closed,
    Failed,
}

enum Cipher {
    Aes128(crypto::aes_gcm::AesGcm),
    Aes256(crypto::aes_gcm::AesGcm),
    Chacha(crypto::chacha20poly1305::ChaCha20Poly1305),
}

impl Cipher {
    fn new(suite: CipherSuite, k: &TrafficKeys) -> Result<Cipher, Error> {
        match suite {
            CipherSuite::Aes128GcmSha256 => {
                let key: &[u8; 16] = k.key[..16].try_into().map_err(|_| Error::Crypto)?;
                Ok(Cipher::Aes128(crypto::aes_gcm::AesGcm::new_128(key)))
            }
            CipherSuite::Aes256GcmSha384 => {
                Ok(Cipher::Aes256(crypto::aes_gcm::AesGcm::new_256(&k.key)))
            }
            CipherSuite::Chacha20Poly1305Sha256 => Ok(Cipher::Chacha(
                crypto::chacha20poly1305::ChaCha20Poly1305::new(&k.key),
            )),
        }
    }

    fn seal(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> Result<[u8; 16], Error> {
        let r = match self {
            Cipher::Aes128(c) | Cipher::Aes256(c) => c.seal(nonce, aad, buf),
            Cipher::Chacha(c) => c.seal(nonce, aad, buf),
        };
        r.map_err(|_| Error::Crypto)
    }

    fn open(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), Error> {
        let r = match self {
            Cipher::Aes128(c) | Cipher::Aes256(c) => c.open(nonce, aad, buf, tag),
            Cipher::Chacha(c) => c.open(nonce, aad, buf, tag),
        };
        r.map_err(|_| Error::BadRecordMac)
    }
}

/// One direction of the record layer.
struct Protection {
    cipher: Cipher,
    iv: [u8; IV_LEN],
    seq: u64,
    secret: Secret,
}

impl Protection {
    fn new(suite: CipherSuite, secret: Secret) -> Result<Protection, Error> {
        let k = schedule::traffic_keys(suite, &secret)?;
        Ok(Protection {
            cipher: Cipher::new(suite, &k)?,
            iv: k.iv,
            seq: 0,
            secret,
        })
    }

    /// KeyUpdate: derive the next traffic secret and keys, reset the sequence number.
    fn rekey(&mut self, suite: CipherSuite) -> Result<(), Error> {
        let next = schedule::next_traffic_secret(suite, &self.secret)?;
        *self = Protection::new(suite, next)?;
        Ok(())
    }

    /// Writes one protected record (header, ciphertext, tag) into `out`; returns its length.
    fn seal_record(&mut self, ctype: u8, content: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if content.len() > MAX_PLAINTEXT {
            return Err(Error::RecordOverflow);
        }
        let inner = content.len() + 1;
        let total = HEADER_LEN + inner + TAG_LEN;
        if out.len() < total {
            return Err(Error::OutputTooSmall);
        }
        if self.seq == u64::MAX {
            return Err(Error::SequenceExhausted);
        }
        record::write_header(out, CT_APPLICATION_DATA, inner + TAG_LEN)?;
        out[HEADER_LEN..HEADER_LEN + content.len()].copy_from_slice(content);
        out[HEADER_LEN + content.len()] = ctype;
        let aad: [u8; HEADER_LEN] = out[..HEADER_LEN].try_into().map_err(|_| Error::Crypto)?;
        let nonce = record::nonce(&self.iv, self.seq);
        let tag = self
            .cipher
            .seal(&nonce, &aad, &mut out[HEADER_LEN..HEADER_LEN + inner])?;
        out[HEADER_LEN + inner..total].copy_from_slice(&tag);
        self.seq += 1;
        Ok(total)
    }
}

/// Number of records after which our write keys are rotated with a KeyUpdate (RFC 8446 section
/// 5.5 limits AES-GCM to 2^24.5 records per key; we rotate at 2^23).
pub const KEY_UPDATE_AFTER_RECORDS: u64 = 1 << 23;
/// KeyUpdate messages the peer may send without any application data in between.
const MAX_KEY_UPDATES_IN_A_ROW: u32 = 8;

/// Application-data records without content the peer may send in a row. They are legal (padding
/// against traffic analysis), but each costs a decryption and delivers nothing.
pub const MAX_EMPTY_RECORDS_IN_A_ROW: u32 = 32;

/// change_cipher_spec, sent once for middlebox compatibility (we use a non-empty legacy session id).
const CCS_RECORD: [u8; 6] = [CT_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1];

/// What a HelloRetryRequest fixed for the rest of the handshake.
#[derive(Clone, Copy)]
struct Retry {
    suite: CipherSuite,
    /// The group of the key share in our second ClientHello.
    group: u16,
}

enum Step {
    Continue,
    NeedInput,
    Send(usize),
    AppData(usize),
    Closed,
}

struct Core {
    state: State,
    seed: Seed,
    suite: Option<CipherSuite>,
    transcript: Transcript,
    hs_secret: Option<Secret>,
    c_hs: Option<Secret>,
    s_hs: Option<Secret>,
    read: Option<Protection>,
    write: Option<Protection>,
    retry: Option<Retry>,
    ccs_seen: bool,
    /// The message just handled must be the last one in its record: the keys change after it, or
    /// (HelloRetryRequest) the server has to wait for our answer.
    ends_record: bool,
    leaf_key: Option<[u8; 32]>,
    auth: Authentication,
    key_updates: u32,
    empty_records: u32,
    pending_alert: Option<u8>,
    close_sent: bool,
}

/// The client engine.
pub struct Client<'a> {
    cfg: Config<'a>,
    rx: &'a mut [u8],
    hs: &'a mut [u8],
    rx_len: usize,
    hs_len: usize,
    drop_front: usize,
    core: Core,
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
        if bufs.rx.len() < HEADER_LEN + 64 || bufs.hs.len() < 64 {
            return Err(Error::BufferFull);
        }
        Ok(Client {
            cfg,
            rx: bufs.rx,
            hs: bufs.hs,
            rx_len: 0,
            hs_len: 0,
            drop_front: 0,
            core: Core {
                state: State::Start,
                seed,
                suite: None,
                transcript: Transcript::new(),
                hs_secret: None,
                c_hs: None,
                s_hs: None,
                read: None,
                write: None,
                retry: None,
                ccs_seen: false,
                ends_record: false,
                leaf_key: None,
                auth: Authentication::None,
                key_updates: 0,
                empty_records: 0,
                pending_alert: None,
                close_sent: false,
            },
        })
    }

    /// True once the server's Finished verified and ours was produced by `poll`.
    pub fn is_connected(&self) -> bool {
        self.core.state == State::Connected
    }

    pub fn cipher_suite(&self) -> Option<CipherSuite> {
        self.core.suite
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
        self.compact();
        let n = data.len().min(self.rx.len() - self.rx_len);
        self.rx[self.rx_len..self.rx_len + n].copy_from_slice(&data[..n]);
        self.rx_len += n;
        n
    }

    fn compact(&mut self) {
        if self.drop_front > 0 {
            self.rx.copy_within(self.drop_front..self.rx_len, 0);
            self.rx_len -= self.drop_front;
            self.drop_front = 0;
        }
    }

    /// Advances the state machine by processing buffered input (or producing the ClientHello).
    /// After an error the connection is dead: see [`Client::take_alert`].
    pub fn poll<'s>(&'s mut self, out: &mut [u8]) -> Result<Event<'s>, Error> {
        match self.poll_inner(out) {
            Ok(Step::NeedInput) => Ok(Event::NeedInput),
            Ok(Step::Send(n)) => Ok(Event::Send(n)),
            Ok(Step::Closed) => Ok(Event::Closed),
            Ok(Step::AppData(n)) => Ok(Event::AppData(&self.rx[HEADER_LEN..HEADER_LEN + n])),
            Ok(Step::Continue) => Err(Error::WrongState),
            Err(e) => {
                self.core.fail(e);
                Err(e)
            }
        }
    }

    fn poll_inner(&mut self, out: &mut [u8]) -> Result<Step, Error> {
        match self.core.state {
            State::Failed => return Err(Error::Failed),
            State::Closed => return Err(Error::Closed),
            State::Start => return self.start(out),
            _ => {}
        }
        loop {
            self.compact();
            let Client {
                cfg,
                rx,
                hs,
                rx_len,
                hs_len,
                drop_front,
                core,
            } = self;
            let hdr = match record::parse_header(&rx[..*rx_len])? {
                None => return Ok(Step::NeedInput),
                Some(h) => h,
            };
            let total = HEADER_LEN + hdr.len;
            if total > rx.len() {
                return Err(Error::BufferFull);
            }
            if *rx_len < total {
                return Ok(Step::NeedInput);
            }
            *drop_front = total;
            match core.on_record(cfg, &mut rx[..total], hs, hs_len, out)? {
                Step::Continue => continue,
                other => return Ok(other),
            }
        }
    }

    fn start(&mut self, out: &mut [u8]) -> Result<Step, Error> {
        let n = self
            .core
            .write_client_hello(&self.cfg, GROUP_X25519, None, out)?;
        self.core.state = State::WaitServerHello;
        Ok(Step::Send(n))
    }

    /// Encrypts as much of `data` as fits in one record into `out`. Returns (bytes of `data`
    /// consumed, bytes written to `out`). Rotates our write keys with a KeyUpdate first when the
    /// record count is high.
    pub fn send(&mut self, data: &[u8], out: &mut [u8]) -> Result<(usize, usize), Error> {
        if self.core.state != State::Connected {
            return Err(Error::WrongState);
        }
        let suite = self.core.suite.ok_or(Error::WrongState)?;
        let w = self.core.write.as_mut().ok_or(Error::WrongState)?;
        let mut written = 0;
        let ku_len = HEADER_LEN + 4 + PROTECTED_OVERHEAD;
        let rotate = w.seq >= KEY_UPDATE_AFTER_RECORDS;
        let room = out.len().saturating_sub(if rotate { ku_len } else { 0 });
        let chunk = data
            .len()
            .min(MAX_PLAINTEXT)
            .min(room.saturating_sub(HEADER_LEN + PROTECTED_OVERHEAD));
        if chunk == 0 && !data.is_empty() {
            return Err(Error::OutputTooSmall);
        }
        if rotate {
            // KeyUpdate(update_not_requested), then switch our sending keys.
            let msg = [HS_KEY_UPDATE, 0, 0, 1, 0];
            written += w.seal_record(CT_HANDSHAKE, &msg, &mut out[..])?;
            w.rekey(suite)?;
        }
        if chunk > 0 {
            written += w.seal_record(CT_APPLICATION_DATA, &data[..chunk], &mut out[written..])?;
        }
        Ok((chunk, written))
    }

    /// Writes a close_notify alert (protected) and closes the sending side. Allowed once, while
    /// connected or after the peer's own close_notify (a connection that failed cannot send it).
    pub fn close(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        let open = self.core.state == State::Connected || self.core.state == State::Closed;
        if !open || self.core.close_sent {
            return Err(Error::WrongState);
        }
        let w = self.core.write.as_mut().ok_or(Error::WrongState)?;
        let n = w.seal_record(CT_ALERT, &[alert::LEVEL_WARNING, alert::CLOSE_NOTIFY], out)?;
        self.core.close_sent = true;
        self.core.state = State::Closed;
        Ok(n)
    }

    /// After a local error, writes the fatal alert to send to the peer (encrypted once keys exist).
    /// Returns 0 when there is nothing to send (no error yet, the peer sent the alert, or it
    /// was already taken).
    pub fn take_alert(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        let Some(desc) = self.core.pending_alert else {
            return Ok(0);
        };
        let body = [alert::LEVEL_FATAL, desc];
        let n = match self.core.write.as_mut() {
            Some(w) => w.seal_record(CT_ALERT, &body, out)?,
            None => {
                if out.len() < HEADER_LEN + 2 {
                    return Err(Error::OutputTooSmall);
                }
                record::write_header(out, CT_ALERT, 2)?;
                out[HEADER_LEN..HEADER_LEN + 2].copy_from_slice(&body);
                HEADER_LEN + 2
            }
        };
        self.core.pending_alert = None;
        Ok(n)
    }
}

impl Core {
    fn fail(&mut self, e: Error) {
        if matches!(self.state, State::Failed | State::Closed) {
            return; // keep the first error's alert; a closed connection has none to send
        }
        self.state = State::Failed;
        self.pending_alert = match e {
            Error::PeerAlert(_) | Error::Closed | Error::Failed => None,
            e => Some(alert::for_error(e)),
        };
        for s in [&mut self.hs_secret, &mut self.c_hs, &mut self.s_hs]
            .into_iter()
            .flatten()
        {
            s.wipe();
        }
        self.wipe_key_secrets();
    }

    fn wipe_key_secrets(&mut self) {
        ct::wipe(&mut self.seed.x25519_secret);
        ct::wipe(&mut self.seed.p256_random);
    }

    /// Writes a ClientHello with a key share for `group` into `out`, as plaintext records, and adds
    /// it to the transcript. Everything but the arguments is the same on every call, as RFC 8446
    /// section 4.1.2 asks of the second one.
    fn write_client_hello(
        &mut self,
        cfg: &Config,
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
            server_name: cfg.server_name,
            share: (group, public),
            cookie,
            suites: cfg.suites,
            sig_algs: match cfg.policy {
                VerifyPolicy::InsecureNoAuthentication => SIG_ALGS_INSECURE,
                _ => SIG_ALGS_VERIFIED,
            },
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
        cfg: &Config,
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
        self.ends_record = true;
        // RFC 8446 appendix D.4: change_cipher_spec goes before our second flight, which this is.
        let (ccs, rest) = out
            .split_at_mut_checked(CCS_RECORD.len())
            .ok_or(Error::OutputTooSmall)?;
        ccs.copy_from_slice(&CCS_RECORD);
        Ok(CCS_RECORD.len() + self.write_client_hello(cfg, group, hrr.cookie, rest)?)
    }

    fn on_server_hello(&mut self, sh: &ServerHello, raw: &[u8]) -> Result<(), Error> {
        let mut group = GROUP_X25519;
        if let Some(retry) = self.retry {
            if sh.suite != retry.suite {
                return Err(Error::RetrySuiteChanged);
            }
            group = retry.group;
            // A server may send one change_cipher_spec after each of its two hellos.
            self.ccs_seen = false;
        }
        if sh.share.group() != group {
            return Err(Error::UnsupportedGroup);
        }
        let mut shared = self.key_exchange(&sh.share)?;
        self.transcript.select(sh.suite);
        self.transcript.update(raw);
        let th = self.transcript.hash()?;
        let hs_secret = schedule::handshake_secret(sh.suite, &shared)?;
        ct::wipe(&mut shared);
        let c = schedule::derive_secret(sh.suite, &hs_secret, b"c hs traffic", &th)?;
        let s = schedule::derive_secret(sh.suite, &hs_secret, b"s hs traffic", &th)?;
        self.read = Some(Protection::new(sh.suite, s)?);
        self.write = Some(Protection::new(sh.suite, c)?);
        self.hs_secret = Some(hs_secret);
        self.c_hs = Some(c);
        self.s_hs = Some(s);
        self.suite = Some(sh.suite);
        self.ends_record = true;
        self.state = State::WaitEncryptedExtensions;
        Ok(())
    }

    fn on_record(
        &mut self,
        cfg: &Config,
        rec: &mut [u8],
        hs: &mut [u8],
        hs_len: &mut usize,
        out: &mut [u8],
    ) -> Result<Step, Error> {
        let ct = rec[0];
        let (body_start, inner_type, content_len) = match (ct, self.read.is_some()) {
            (CT_CHANGE_CIPHER_SPEC, _) => {
                // Compatibility CCS (RFC 8446 section 5): ignored, but only one after a ServerHello or
                // HelloRetryRequest, only before the handshake is over, and only with the exact body.
                if (self.state == State::WaitServerHello && self.retry.is_none())
                    || self.state == State::Connected
                    || self.ccs_seen
                    || *hs_len > 0
                {
                    return Err(Error::UnexpectedRecord);
                }
                if rec[HEADER_LEN..] != [1] {
                    return Err(Error::IllegalParameter);
                }
                self.ccs_seen = true;
                return Ok(Step::Continue);
            }
            (CT_HANDSHAKE | CT_ALERT, false) => (HEADER_LEN, ct, rec.len() - HEADER_LEN),
            (CT_APPLICATION_DATA, true) => {
                let read = self.read.as_mut().ok_or(Error::WrongState)?;
                if rec.len() < HEADER_LEN + 1 + TAG_LEN {
                    return Err(Error::BadLength);
                }
                if read.seq == u64::MAX {
                    return Err(Error::SequenceExhausted);
                }
                let aad: [u8; HEADER_LEN] =
                    rec[..HEADER_LEN].try_into().map_err(|_| Error::Crypto)?;
                let split = rec.len() - TAG_LEN;
                let tag: [u8; TAG_LEN] = rec[split..].try_into().map_err(|_| Error::Crypto)?;
                let nonce = record::nonce(&read.iv, read.seq);
                read.cipher
                    .open(&nonce, &aad, &mut rec[HEADER_LEN..split], &tag)?;
                read.seq += 1;
                let (clen, ity) = record::split_inner(&rec[HEADER_LEN..split])?;
                if clen > MAX_PLAINTEXT {
                    return Err(Error::RecordOverflow);
                }
                (HEADER_LEN, ity, clen)
            }
            _ => return Err(Error::UnexpectedRecord),
        };
        let content = &rec[body_start..body_start + content_len];
        // RFC 8446 section 5.1: no other record type may interleave with a handshake message that
        // is still being reassembled.
        if *hs_len > 0 && inner_type != CT_HANDSHAKE {
            return Err(Error::UnexpectedRecord);
        }
        match inner_type {
            CT_ALERT => {
                let a = alert::parse(content)?;
                if a.description == alert::CLOSE_NOTIFY {
                    self.state = State::Closed;
                    Ok(Step::Closed)
                } else {
                    Err(Error::PeerAlert(a.description))
                }
            }
            CT_HANDSHAKE => {
                if content.is_empty() {
                    return Err(Error::BadLength); // zero-length handshake fragments are forbidden
                }
                self.on_handshake_data(cfg, content, hs, hs_len, out)
            }
            CT_APPLICATION_DATA => {
                if self.state != State::Connected {
                    return Err(Error::UnexpectedRecord);
                }
                // Only real data resets the KeyUpdate limit: empty records cost the peer nothing.
                if content_len == 0 {
                    self.empty_records += 1;
                    if self.empty_records > MAX_EMPTY_RECORDS_IN_A_ROW {
                        return Err(Error::EmptyRecordFlood);
                    }
                    Ok(Step::Continue)
                } else {
                    self.empty_records = 0;
                    self.key_updates = 0;
                    Ok(Step::AppData(content_len))
                }
            }
            _ => Err(Error::UnexpectedRecordType),
        }
    }

    /// Splits record content into handshake messages. A message that lies wholly inside one
    /// record is parsed in place; only a message that spans records is copied into `hs`, so `hs`
    /// must hold the largest single message (header included).
    fn on_handshake_data(
        &mut self,
        cfg: &Config,
        mut content: &[u8],
        hs: &mut [u8],
        hs_len: &mut usize,
        out: &mut [u8],
    ) -> Result<Step, Error> {
        let max_body = hs.len().saturating_sub(4);
        let mut sent = 0;
        while !content.is_empty() {
            if *hs_len > 0 {
                // Finish the pending message: header first, then the body.
                let take = 4usize.saturating_sub(*hs_len).min(content.len());
                hs[*hs_len..*hs_len + take].copy_from_slice(&content[..take]);
                *hs_len += take;
                content = &content[take..];
                if *hs_len < 4 {
                    break;
                }
                let len = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
                if len > max_body {
                    return Err(Error::HandshakeTooLarge);
                }
                let total = 4 + len;
                let take = (total - *hs_len).min(content.len());
                hs[*hs_len..*hs_len + take].copy_from_slice(&content[..take]);
                *hs_len += take;
                content = &content[take..];
                if *hs_len < total {
                    break;
                }
                let ty = hs[0];
                sent += self.on_message(cfg, ty, &hs[..total], &mut out[sent..])?;
                *hs_len = 0;
                if self.ends_record {
                    self.ends_record = false;
                    if !content.is_empty() {
                        return Err(Error::FragmentedAcrossKeys);
                    }
                }
                continue;
            }
            match handshake::split_message(content, max_body)? {
                Some((ty, _, total)) => {
                    sent += self.on_message(cfg, ty, &content[..total], &mut out[sent..])?;
                    content = &content[total..];
                    if self.ends_record {
                        self.ends_record = false;
                        if !content.is_empty() {
                            return Err(Error::FragmentedAcrossKeys);
                        }
                    }
                }
                None => {
                    // Only the start of a message: keep it until the next record.
                    hs[..content.len()].copy_from_slice(content);
                    *hs_len = content.len();
                    break;
                }
            }
        }
        if sent > 0 {
            Ok(Step::Send(sent))
        } else {
            Ok(Step::Continue)
        }
    }

    /// Handles one complete handshake message (`raw` includes the four-byte header). Returns the
    /// number of bytes written to `out`.
    fn on_message(
        &mut self,
        cfg: &Config,
        ty: u8,
        raw: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let body = &raw[4..];
        match (self.state, ty) {
            (State::WaitServerHello, HS_SERVER_HELLO) => {
                match handshake::parse_server_hello(body, &self.seed.session_id, cfg.suites)? {
                    ServerReply::Retry(hrr) => self.on_hello_retry(cfg, &hrr, raw, out),
                    ServerReply::Hello(sh) => self.on_server_hello(&sh, raw).map(|()| 0),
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
                self.check_certificates(cfg, &list)?;
                self.transcript.update(raw);
                self.state = State::WaitCertificateVerify;
                Ok(0)
            }
            (State::WaitCertificateVerify, HS_CERTIFICATE_VERIFY) => {
                let cv = handshake::parse_certificate_verify(body)?;
                match cfg.policy {
                    VerifyPolicy::InsecureNoAuthentication => {
                        if !SIG_ALGS_INSECURE.contains(&cv.scheme) {
                            return Err(Error::UnsupportedSignatureScheme);
                        }
                        self.auth = Authentication::Unauthenticated;
                    }
                    _ => {
                        if cv.scheme != SIG_ED25519 {
                            return Err(Error::UnsupportedSignatureScheme);
                        }
                        let key = self.leaf_key.ok_or(Error::WrongState)?;
                        let th = self.transcript.hash()?;
                        let mut content = [0u8; 64 + 33 + 1 + crate::MAX_HASH];
                        content[..64].fill(0x20);
                        content[64..97].copy_from_slice(b"TLS 1.3, server CertificateVerify");
                        content[97] = 0;
                        let t = th.as_slice();
                        content[98..98 + t.len()].copy_from_slice(t);
                        if !crate::sig::ed25519_verify(&key, &content[..98 + t.len()], cv.signature)
                        {
                            return Err(Error::BadCertificateVerify);
                        }
                    }
                }
                self.transcript.update(raw);
                self.state = State::WaitFinished;
                Ok(0)
            }
            (State::WaitFinished, HS_FINISHED) => self.on_server_finished(body, raw, out),
            (State::Connected, HS_NEW_SESSION_TICKET) => {
                handshake::parse_new_session_ticket(body)?;
                Ok(0)
            }
            (State::Connected, HS_KEY_UPDATE) => self.on_key_update(body, out),
            _ => Err(Error::UnexpectedMessage),
        }
    }

    fn check_certificates(
        &mut self,
        cfg: &Config,
        list: &handshake::CertList,
    ) -> Result<(), Error> {
        match cfg.policy {
            VerifyPolicy::Verify { anchors, time } => {
                let leaf = x509::verify_chain(list.iter(), anchors, time)?;
                leaf.matches_hostname(cfg.server_name)?;
                if leaf.key_alg != Algorithm::Ed25519 {
                    return Err(Error::UnsupportedCertificateAlgorithm);
                }
                let mut k = [0u8; 32];
                k.copy_from_slice(leaf.public_key);
                self.leaf_key = Some(k);
                self.auth = Authentication::CertificateChain;
            }
            VerifyPolicy::PinSha256 { fingerprint } => {
                let der = list.iter().next().ok_or(Error::NoCertificate)?;
                if !ct::eq(&Sha256::digest(der), &fingerprint) {
                    return Err(Error::PinMismatch);
                }
                let leaf = x509::Certificate::parse(der)?;
                if leaf.key_alg != Algorithm::Ed25519 {
                    return Err(Error::UnsupportedCertificateAlgorithm);
                }
                let mut k = [0u8; 32];
                k.copy_from_slice(leaf.public_key);
                self.leaf_key = Some(k);
                self.auth = Authentication::Pinned;
            }
            VerifyPolicy::InsecureNoAuthentication => {}
        }
        Ok(())
    }

    fn on_server_finished(
        &mut self,
        body: &[u8],
        raw: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let suite = self.suite.ok_or(Error::WrongState)?;
        let verify = handshake::parse_finished(body, suite.hash_len())?;
        let s_hs = self.s_hs.ok_or(Error::WrongState)?;
        let c_hs = self.c_hs.ok_or(Error::WrongState)?;
        let expected = schedule::finished_verify_data(suite, &s_hs, &self.transcript.hash()?)?;
        if !ct::eq(expected.as_slice(), verify) {
            return Err(Error::BadFinished);
        }
        self.transcript.update(raw);
        let th = self.transcript.hash()?;
        let master = schedule::master_secret(suite, &self.hs_secret.ok_or(Error::WrongState)?)?;
        let c_ap = schedule::derive_secret(suite, &master, b"c ap traffic", &th)?;
        let s_ap = schedule::derive_secret(suite, &master, b"s ap traffic", &th)?;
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
        let w = self.write.as_mut().ok_or(Error::WrongState)?;
        let m = w.seal_record(CT_HANDSHAKE, &msg[..n], rest)?;
        // Switch to application traffic keys in both directions.
        self.write = Some(Protection::new(suite, c_ap)?);
        self.read = Some(Protection::new(suite, s_ap)?);
        for s in [&mut self.hs_secret, &mut self.c_hs, &mut self.s_hs]
            .into_iter()
            .flatten()
        {
            s.wipe();
        }
        self.ends_record = true;
        self.state = State::Connected;
        Ok(ccs.len() + m)
    }

    fn on_key_update(&mut self, body: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let suite = self.suite.ok_or(Error::WrongState)?;
        let requested = handshake::parse_key_update(body)?;
        self.key_updates += 1;
        if self.key_updates > MAX_KEY_UPDATES_IN_A_ROW {
            return Err(Error::KeyUpdateFlood);
        }
        // The new keys apply from the next record: the message must end its record.
        self.ends_record = true;
        let mut n = 0;
        if requested {
            let w = self.write.as_mut().ok_or(Error::WrongState)?;
            n = w.seal_record(CT_HANDSHAKE, &[HS_KEY_UPDATE, 0, 0, 1, 0], out)?;
            w.rekey(suite)?;
        }
        self.read.as_mut().ok_or(Error::WrongState)?.rekey(suite)?;
        Ok(n)
    }
}
