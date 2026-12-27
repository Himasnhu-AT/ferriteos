//! Client configuration.

use crate::CipherSuite;

/// How the server is authenticated. There is deliberately no default.
#[derive(Debug, Clone, Copy)]
pub enum VerifyPolicy<'a> {
    /// Full verification: a chain of valid signatures must lead from the server's certificate to one
    /// of `anchors`, the certificate must match the host name, and the CertificateVerify signature
    /// must be made with its key. See [`crate::x509`] for the rules.
    Verify {
        anchors: Anchors<'a>,
        time: TimeSource,
    },
    /// Authenticates by the SHA-256 of the leaf certificate DER. The key in it must be one we can
    /// verify with and its CertificateVerify must verify: a pin without the signature check would
    /// authenticate nothing, because the certificate is public and an active attacker could replay
    /// it with a Finished MAC computed from its own key exchange. Host name and validity are not
    /// checked (the pin is the identity).
    PinSha256 { fingerprint: [u8; 32] },
    /// **No authentication at all.** Any certificate, any signature scheme and any host name is
    /// accepted: a man in the middle is undetectable. Provides confidentiality against passive
    /// observers only. Opt-in; there is no `Default`.
    InsecureNoAuthentication,
}

/// Whom to trust as the start of a chain.
#[derive(Debug, Clone, Copy)]
pub enum Anchors<'a> {
    /// DER certificates. Each is trusted as an issuer, within its own constraints, and a server
    /// certificate that is byte for byte one of them is trusted directly.
    Certificates(&'a [&'a [u8]]),
    /// A root store in the form of [`crate::x509::RootStore`].
    Store(&'a [u8]),
}

impl Anchors<'_> {
    pub fn is_empty(&self) -> bool {
        match self {
            Anchors::Certificates(list) => list.is_empty(),
            Anchors::Store(bytes) => bytes.is_empty(),
        }
    }
}

/// Where the engine gets the time for certificate validity checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeSource {
    /// Seconds since 1970-01-01T00:00:00Z from a clock the caller trusts.
    Unix(u64),
    /// The caller has no trusted wall clock. Validity periods are **not** checked; this is named
    /// loudly because an expired certificate is then accepted.
    NoTrustedClockSkipValidity,
}

/// Client configuration.
#[derive(Debug, Clone, Copy)]
pub struct Config<'a> {
    /// DNS name sent as SNI and matched against the certificate (unless the policy skips it).
    pub server_name: &'a str,
    /// Cipher suites to offer, in preference order. Must not be empty.
    pub suites: &'a [CipherSuite],
    pub policy: VerifyPolicy<'a>,
}

/// Signature schemes (RFC 8446 section 4.2.3).
pub const SIG_ED25519: u16 = 0x0807;
pub const SIG_ECDSA_SECP256R1_SHA256: u16 = 0x0403;
pub const SIG_ECDSA_SECP384R1_SHA384: u16 = 0x0503;
pub const SIG_RSA_PSS_RSAE_SHA256: u16 = 0x0804;
pub const SIG_RSA_PSS_RSAE_SHA384: u16 = 0x0805;
pub const SIG_RSA_PSS_RSAE_SHA512: u16 = 0x0806;
pub const SIG_RSA_PKCS1_SHA256: u16 = 0x0401;
pub const SIG_RSA_PKCS1_SHA384: u16 = 0x0501;
pub const SIG_RSA_PKCS1_SHA512: u16 = 0x0601;

/// The schemes we offer, under every policy: a ClientHello does not tell whether the client checks.
pub const SIG_ALGS: &[u16] = &[
    SIG_ED25519,
    SIG_ECDSA_SECP256R1_SHA256,
    SIG_ECDSA_SECP384R1_SHA384,
    SIG_RSA_PSS_RSAE_SHA256,
    SIG_RSA_PSS_RSAE_SHA384,
    SIG_RSA_PSS_RSAE_SHA512,
    SIG_RSA_PKCS1_SHA256,
    SIG_RSA_PKCS1_SHA384,
    SIG_RSA_PKCS1_SHA512,
];

/// How many of [`SIG_ALGS`], from the front, may sign a handshake. The PKCS#1 v1.5 schemes after them
/// are for certificates only (RFC 8446 section 4.2.3).
pub const HANDSHAKE_SIG_ALGS: usize = 6;
