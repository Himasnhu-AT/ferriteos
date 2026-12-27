//! TLS 1.3 client engine for Ferrite (RFC 8446), sans-IO and allocation-free (see docs/ROADMAP.md,
//! M18).
//!
//! The crate does no I/O and reads no clock. The caller feeds received bytes and a trusted time (or
//! says explicitly that it has none), and sends the bytes the engine hands back. All buffers are
//! supplied by the caller. Every parser is strict: a message that is malformed, truncated,
//! inconsistent, carries an extension we did not offer, or uses a feature this client does not
//! implement is rejected with a specific [`Error`], never guessed at.
//!
//! Scope: TLS 1.3 only (no 1.2 fallback), key exchange over x25519 or, when the server asks for it with
//! a HelloRetryRequest, NIST P-256; no client certificates, no PSK or 0-RTT (NewSessionTicket is parsed
//! and ignored).
//! Servers are authenticated by a certificate chain or a pin, with Ed25519, ECDSA (P-256, P-384) and
//! RSA keys: see [`config::VerifyPolicy`], [`x509`] and [`sig`].
#![no_std]
#![forbid(unsafe_code)]

pub mod alert;
pub mod client;
pub mod client_hello;
pub mod config;
pub mod der;
pub mod handshake;
pub mod reader;
pub mod record;
pub mod schedule;
pub mod sig;
pub mod x509;

/// Everything that can go wrong. One flat enum so that logs and tests can name the exact reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A buffer ended before the structure it contains.
    Truncated,
    /// A structure was parsed completely but bytes are left over inside it.
    TrailingData,
    /// A length field is inconsistent or out of range.
    BadLength,
    /// The caller's output buffer is too small (nothing was written).
    OutputTooSmall,
    /// The caller's receive or handshake buffer is too small for what the peer sent.
    BufferFull,
    /// A record header carries an unknown content type.
    UnexpectedRecordType,
    /// A record header carries a legacy version other than 0x0303.
    BadRecordVersion,
    /// A record is longer than the protocol allows (plaintext 2^14, protected 2^14 + 256).
    RecordOverflow,
    /// A protected record failed AEAD authentication (tampered, wrong key or wrong sequence).
    BadRecordMac,
    /// A decrypted record has no non-zero byte, so it carries no content type.
    EmptyInnerPlaintext,
    /// A record of this content type is not allowed in the current state.
    UnexpectedRecord,
    /// A handshake message arrived in the wrong order or at the wrong time.
    UnexpectedMessage,
    /// A handshake message is split across a key change or has unconsumed bytes after it.
    FragmentedAcrossKeys,
    /// A handshake message is larger than the caller's handshake buffer.
    HandshakeTooLarge,
    /// A field holds a value the standard forbids or that we did not offer.
    IllegalParameter,
    /// The server sent a second HelloRetryRequest in one handshake.
    SecondHelloRetry,
    /// A HelloRetryRequest that would not change our ClientHello: it has no cookie, and it names no
    /// group or the one we already sent a key share for.
    UselessHelloRetry,
    /// The ServerHello after a HelloRetryRequest selected another cipher suite than the request did.
    RetrySuiteChanged,
    /// The ServerHello random carries the TLS 1.2 or 1.1 downgrade sentinel (RFC 8446 section 4.1.3).
    DowngradeDetected,
    /// The server did not select TLS 1.3.
    VersionNotTls13,
    /// The server selected a cipher suite we did not offer.
    UnsupportedCipherSuite,
    /// The server selected a key exchange group we did not offer, or one we sent no key share for.
    UnsupportedGroup,
    /// The server echoed a legacy session id different from ours.
    SessionIdMismatch,
    /// An extension is present that we did not offer or that is not allowed in this message.
    UnsupportedExtension,
    /// The same extension appears twice in one message.
    DuplicateExtension,
    /// A required extension is missing.
    MissingExtension,
    /// The server asked for a client certificate; client authentication is not implemented.
    ClientCertificateRequested,
    /// The x25519 shared secret is all zero (small-order peer key).
    LowOrderKeyShare,
    /// The server's P-256 key share is not a point on the curve.
    InvalidKeyShare,
    /// The server's Finished message does not verify.
    BadFinished,
    /// The CertificateVerify signature does not verify.
    BadCertificateVerify,
    /// The CertificateVerify names a signature scheme we did not offer or cannot verify.
    UnsupportedSignatureScheme,
    /// The server sent no certificate.
    NoCertificate,
    /// The certificate chain is longer than this client accepts.
    ChainTooLong,
    /// A certificate failed DER or X.509 parsing; the string names the exact rule.
    BadCertificate(&'static str),
    /// A certificate uses a signature or key algorithm we cannot verify; the string names it.
    UnsupportedCertificateAlgorithm(&'static str),
    /// A certificate or chain signature does not verify.
    BadCertificateSignature,
    /// A certificate is outside its validity period (or not yet valid).
    CertificateExpired,
    /// The chain does not end at a trust anchor.
    UntrustedIssuer,
    /// The search for a path through the chain took more signature checks than any honest chain needs.
    TooManySignatureChecks,
    /// An intermediate or anchor is not a CA, a path length constraint is violated, or key usage
    /// or extended key usage forbids the use.
    BadChainConstraints,
    /// The certificate does not match the requested host name.
    HostnameMismatch,
    /// The configured host name is not a valid DNS name.
    BadHostname,
    /// The SHA-256 of the leaf certificate does not equal the configured pin.
    PinMismatch,
    /// The peer sent an alert (the code is the alert description).
    PeerAlert(u8),
    /// The peer closed the connection with close_notify.
    Closed,
    /// The connection already failed or was closed; no more calls are allowed.
    Failed,
    /// The call is not valid in the current state.
    WrongState,
    /// A record sequence number would wrap, or the key-use limit was reached.
    SequenceExhausted,
    /// The peer sent too many KeyUpdate messages without application data in between.
    KeyUpdateFlood,
    /// The server sent more records without content in a row than the client accepts.
    EmptyRecordFlood,
    /// The crypto library refused an operation.
    Crypto,
}

/// Cipher suites implemented by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherSuite {
    /// TLS_AES_128_GCM_SHA256 (0x1301)
    Aes128GcmSha256,
    /// TLS_AES_256_GCM_SHA384 (0x1302)
    Aes256GcmSha384,
    /// TLS_CHACHA20_POLY1305_SHA256 (0x1303)
    Chacha20Poly1305Sha256,
}

impl CipherSuite {
    pub fn id(self) -> u16 {
        match self {
            CipherSuite::Aes128GcmSha256 => 0x1301,
            CipherSuite::Aes256GcmSha384 => 0x1302,
            CipherSuite::Chacha20Poly1305Sha256 => 0x1303,
        }
    }

    pub fn from_id(id: u16) -> Option<CipherSuite> {
        match id {
            0x1301 => Some(CipherSuite::Aes128GcmSha256),
            0x1302 => Some(CipherSuite::Aes256GcmSha384),
            0x1303 => Some(CipherSuite::Chacha20Poly1305Sha256),
            _ => None,
        }
    }

    /// Output size of the suite's hash (and of every HKDF secret).
    pub fn hash_len(self) -> usize {
        match self {
            CipherSuite::Aes256GcmSha384 => 48,
            _ => 32,
        }
    }

    /// AEAD key length.
    pub fn key_len(self) -> usize {
        match self {
            CipherSuite::Aes128GcmSha256 => 16,
            _ => 32,
        }
    }
}

/// Largest hash output of any implemented suite.
pub const MAX_HASH: usize = 48;
/// AEAD IV (nonce) length for every implemented suite.
pub const IV_LEN: usize = 12;
/// AEAD tag length for every implemented suite.
pub const TAG_LEN: usize = 16;
