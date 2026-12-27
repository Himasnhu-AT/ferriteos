//! What both ends of a TLS 1.3 connection do alike: buffering, record protection, reassembly of
//! handshake messages, alerts, KeyUpdate, application data and closing. The handshake itself is in
//! [`crate::client`] and [`crate::server`], which are the two [`Role`]s.

use crate::alert;
use crate::handshake::{self, HS_KEY_UPDATE};
use crate::record::{
    self, CT_ALERT, CT_APPLICATION_DATA, CT_CHANGE_CIPHER_SPEC, CT_HANDSHAKE, HEADER_LEN,
    MAX_PLAINTEXT, PROTECTED_OVERHEAD,
};
use crate::schedule::{self, Secret, TrafficKeys};
use crate::{CipherSuite, Error, IV_LEN, TAG_LEN};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Handshake,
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
pub(crate) struct Protection {
    cipher: Cipher,
    iv: [u8; IV_LEN],
    seq: u64,
    secret: Secret,
}

impl Protection {
    pub fn new(suite: CipherSuite, secret: Secret) -> Result<Protection, Error> {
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
    pub fn seal_record(
        &mut self,
        ctype: u8,
        content: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        out.get_mut(HEADER_LEN..HEADER_LEN + content.len())
            .ok_or(Error::OutputTooSmall)?
            .copy_from_slice(content);
        self.seal_in_place(ctype, content.len(), out)
    }

    /// As `seal_record`, with the `len` bytes of content already in `out`, after the space for the
    /// header.
    pub fn seal_in_place(&mut self, ctype: u8, len: usize, out: &mut [u8]) -> Result<usize, Error> {
        if len > MAX_PLAINTEXT {
            return Err(Error::RecordOverflow);
        }
        let inner = len + 1;
        let total = HEADER_LEN + inner + TAG_LEN;
        if out.len() < total {
            return Err(Error::OutputTooSmall);
        }
        if self.seq == u64::MAX {
            return Err(Error::SequenceExhausted);
        }
        record::write_header(out, CT_APPLICATION_DATA, inner + TAG_LEN)?;
        out[HEADER_LEN + len] = ctype;
        let aad: [u8; HEADER_LEN] = out[..HEADER_LEN].try_into().map_err(|_| Error::Crypto)?;
        let nonce = record::nonce(&self.iv, self.seq);
        let tag = self
            .cipher
            .seal(&nonce, &aad, &mut out[HEADER_LEN..HEADER_LEN + inner])?;
        out[HEADER_LEN + inner..total].copy_from_slice(&tag);
        self.seq += 1;
        Ok(total)
    }

    /// Writes the `n` bytes of handshake messages at `out[HEADER_LEN..]` as protected records, moving
    /// them apart where one record cannot hold them all. Returns the total length on the wire.
    pub fn seal_flight(&mut self, n: usize, out: &mut [u8]) -> Result<usize, Error> {
        const OVERHEAD: usize = HEADER_LEN + PROTECTED_OVERHEAD;
        let records = n.div_ceil(MAX_PLAINTEXT);
        let total = n + records * OVERHEAD;
        if out.len() < total {
            return Err(Error::OutputTooSmall);
        }
        let len = |i: usize| (n - i * MAX_PLAINTEXT).min(MAX_PLAINTEXT);
        // Last record first, so that nothing is overwritten before it has moved.
        for i in (1..records).rev() {
            let from = HEADER_LEN + i * MAX_PLAINTEXT;
            out.copy_within(from..from + len(i), from + i * OVERHEAD);
        }
        for i in 0..records {
            self.seal_in_place(
                CT_HANDSHAKE,
                len(i),
                &mut out[i * (MAX_PLAINTEXT + OVERHEAD)..],
            )?;
        }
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

/// change_cipher_spec, which a peer that wants to look like TLS 1.2 to middleboxes sends once.
pub(crate) const CCS_RECORD: [u8; 6] = [CT_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1];

pub(crate) enum Step {
    Continue,
    NeedInput,
    Send(usize),
    AppData(usize),
    Closed,
}

/// The handshake of one end.
pub(crate) trait Role {
    /// Handles one complete handshake message (`raw` includes the four-byte header), except a
    /// KeyUpdate on an open connection. Returns the number of bytes written to `out`.
    fn on_message(
        &mut self,
        link: &mut Link,
        ty: u8,
        raw: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error>;

    /// The connection failed: overwrites the secrets of the handshake.
    fn wipe(&mut self);
}

/// The state of the record layer and of the connection as a whole.
pub(crate) struct Link {
    pub phase: Phase,
    pub suite: Option<CipherSuite>,
    pub read: Option<Protection>,
    pub write: Option<Protection>,
    /// The peer may send one change_cipher_spec now.
    pub ccs_allowed: bool,
    /// The peer may still send an unprotected alert although we have keys to read with.
    pub plain_alert_allowed: bool,
    /// The record header may carry any version 3.x, as it does around a first ClientHello.
    pub any_version_allowed: bool,
    /// Bytes of early data still to be skipped: records that we cannot read, because the client sent
    /// them under a key that we do not have (RFC 8446 section 4.2.10).
    pub early_data_to_skip: usize,
    /// The message just handled must be the last one in its record: the keys change after it, or
    /// (HelloRetryRequest and what answers it) the peer has to wait for our next message.
    pub ends_record: bool,
    key_updates: u32,
    empty_records: u32,
    pending_alert: Option<u8>,
    close_sent: bool,
}

/// One end of a connection, without its handshake.
pub(crate) struct Conn<'a> {
    rx: &'a mut [u8],
    hs: &'a mut [u8],
    rx_len: usize,
    hs_len: usize,
    drop_front: usize,
    pub link: Link,
}

impl<'a> Conn<'a> {
    pub fn new(bufs: Buffers<'a>) -> Result<Conn<'a>, Error> {
        if bufs.rx.len() < HEADER_LEN + 64 || bufs.hs.len() < 64 {
            return Err(Error::BufferFull);
        }
        Ok(Conn {
            rx: bufs.rx,
            hs: bufs.hs,
            rx_len: 0,
            hs_len: 0,
            drop_front: 0,
            link: Link {
                phase: Phase::Handshake,
                suite: None,
                read: None,
                write: None,
                ccs_allowed: false,
                plain_alert_allowed: false,
                any_version_allowed: false,
                early_data_to_skip: 0,
                ends_record: false,
                key_updates: 0,
                empty_records: 0,
                pending_alert: None,
                close_sent: false,
            },
        })
    }

    /// See [`crate::client::Client::feed`].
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

    /// Processes buffered input until there is something to report.
    pub fn poll<'s>(
        &'s mut self,
        role: &mut impl Role,
        out: &mut [u8],
    ) -> Result<Event<'s>, Error> {
        match self.next_step(role, out) {
            Ok(Step::NeedInput) => Ok(Event::NeedInput),
            Ok(Step::Send(n)) => Ok(Event::Send(n)),
            Ok(Step::Closed) => Ok(Event::Closed),
            Ok(Step::AppData(n)) => Ok(Event::AppData(&self.rx[HEADER_LEN..HEADER_LEN + n])),
            Ok(Step::Continue) => Err(Error::WrongState),
            Err(e) => {
                self.link.fail(role, e);
                Err(e)
            }
        }
    }

    fn next_step(&mut self, role: &mut impl Role, out: &mut [u8]) -> Result<Step, Error> {
        match self.link.phase {
            Phase::Failed => return Err(Error::Failed),
            Phase::Closed => return Err(Error::Closed),
            Phase::Handshake | Phase::Connected => {}
        }
        loop {
            self.compact();
            let Conn {
                rx,
                hs,
                rx_len,
                hs_len,
                drop_front,
                link,
            } = self;
            if link.any_version_allowed && *rx_len >= HEADER_LEN && rx[1] == 3 {
                rx[2] = 3;
            }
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
            match link.on_record(role, &mut rx[..total], hs, hs_len, out)? {
                Step::Continue => continue,
                other => return Ok(other),
            }
        }
    }
}

impl Link {
    pub fn fail(&mut self, role: &mut impl Role, e: Error) {
        if matches!(self.phase, Phase::Failed | Phase::Closed) {
            return; // keep the first error's alert; a closed connection has none to send
        }
        self.phase = Phase::Failed;
        self.pending_alert = match e {
            Error::PeerAlert(_) | Error::Closed | Error::Failed => None,
            e => Some(alert::for_error(e)),
        };
        role.wipe();
    }

    /// Encrypts as much of `data` as fits in one record into `out`. Returns (bytes of `data`
    /// consumed, bytes written to `out`). Rotates our write keys with a KeyUpdate first when the
    /// record count is high.
    pub fn send(&mut self, data: &[u8], out: &mut [u8]) -> Result<(usize, usize), Error> {
        if self.phase != Phase::Connected {
            return Err(Error::WrongState);
        }
        let suite = self.suite.ok_or(Error::WrongState)?;
        let w = self.write.as_mut().ok_or(Error::WrongState)?;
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
        let open = self.phase == Phase::Connected || self.phase == Phase::Closed;
        if !open || self.close_sent {
            return Err(Error::WrongState);
        }
        let w = self.write.as_mut().ok_or(Error::WrongState)?;
        let n = w.seal_record(CT_ALERT, &[alert::LEVEL_WARNING, alert::CLOSE_NOTIFY], out)?;
        self.close_sent = true;
        self.phase = Phase::Closed;
        Ok(n)
    }

    /// After a local error, writes the fatal alert to send to the peer (encrypted once keys exist).
    /// Returns 0 when there is nothing to send (no error yet, the peer sent the alert, or it
    /// was already taken).
    pub fn take_alert(&mut self, out: &mut [u8]) -> Result<usize, Error> {
        let Some(desc) = self.pending_alert else {
            return Ok(0);
        };
        let body = [alert::LEVEL_FATAL, desc];
        let n = match self.write.as_mut() {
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
        self.pending_alert = None;
        Ok(n)
    }

    /// Counts an unreadable record against the early data that may be skipped; false if it is too much.
    fn skip_early_data(&mut self, len: usize) -> bool {
        match self.early_data_to_skip.checked_sub(len) {
            Some(left) => {
                self.early_data_to_skip = left;
                true
            }
            None => false,
        }
    }

    fn on_record(
        &mut self,
        role: &mut impl Role,
        rec: &mut [u8],
        hs: &mut [u8],
        hs_len: &mut usize,
        out: &mut [u8],
    ) -> Result<Step, Error> {
        let ct = rec[0];
        let (body_start, inner_type, content_len) = match (ct, self.read.is_some()) {
            (CT_CHANGE_CIPHER_SPEC, _) => {
                // Compatibility CCS (RFC 8446 section 5): ignored, but only where the role expects one
                // and only with the exact body.
                if !self.ccs_allowed || *hs_len > 0 {
                    return Err(Error::UnexpectedRecord);
                }
                if rec[HEADER_LEN..] != [1] {
                    return Err(Error::IllegalParameter);
                }
                self.ccs_allowed = false;
                return Ok(Step::Continue);
            }
            (CT_HANDSHAKE | CT_ALERT, false) => (HEADER_LEN, ct, rec.len() - HEADER_LEN),
            // A client that gives up on our ServerHello has no keys to protect its alert with.
            (CT_ALERT, true) if self.plain_alert_allowed => {
                (HEADER_LEN, ct, rec.len() - HEADER_LEN)
            }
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
                let opened = read
                    .cipher
                    .open(&nonce, &aad, &mut rec[HEADER_LEN..split], &tag);
                if opened.is_ok() {
                    read.seq += 1;
                } else if self.skip_early_data(rec.len()) {
                    return Ok(Step::Continue);
                }
                opened?;
                self.early_data_to_skip = 0;
                self.plain_alert_allowed = false;
                let (clen, ity) = record::split_inner(&rec[HEADER_LEN..split])?;
                if clen > MAX_PLAINTEXT {
                    return Err(Error::RecordOverflow);
                }
                (HEADER_LEN, ity, clen)
            }
            (CT_APPLICATION_DATA, false) if *hs_len == 0 && self.skip_early_data(rec.len()) => {
                return Ok(Step::Continue);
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
                    self.phase = Phase::Closed;
                    Ok(Step::Closed)
                } else {
                    Err(Error::PeerAlert(a.description))
                }
            }
            CT_HANDSHAKE => {
                if content.is_empty() {
                    return Err(Error::BadLength); // zero-length handshake fragments are forbidden
                }
                self.on_handshake_data(role, content, hs, hs_len, out)
            }
            CT_APPLICATION_DATA => {
                if self.phase != Phase::Connected {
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
        role: &mut impl Role,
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
                sent += self.on_message(role, ty, &hs[..total], &mut out[sent..])?;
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
                    sent += self.on_message(role, ty, &content[..total], &mut out[sent..])?;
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

    fn on_message(
        &mut self,
        role: &mut impl Role,
        ty: u8,
        raw: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if ty == HS_KEY_UPDATE && self.phase == Phase::Connected {
            self.on_key_update(&raw[4..], out)
        } else {
            role.on_message(self, ty, raw, out)
        }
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
