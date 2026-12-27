//! Alert protocol (RFC 8446 section 6).

use crate::Error;

pub const CLOSE_NOTIFY: u8 = 0;
pub const UNEXPECTED_MESSAGE: u8 = 10;
pub const BAD_RECORD_MAC: u8 = 20;
pub const RECORD_OVERFLOW: u8 = 22;
pub const HANDSHAKE_FAILURE: u8 = 40;
pub const BAD_CERTIFICATE: u8 = 42;
pub const UNSUPPORTED_CERTIFICATE: u8 = 43;
pub const CERTIFICATE_EXPIRED: u8 = 45;
pub const CERTIFICATE_UNKNOWN: u8 = 46;
pub const ILLEGAL_PARAMETER: u8 = 47;
pub const UNKNOWN_CA: u8 = 48;
pub const DECODE_ERROR: u8 = 50;
pub const DECRYPT_ERROR: u8 = 51;
pub const PROTOCOL_VERSION: u8 = 70;
pub const INTERNAL_ERROR: u8 = 80;
pub const INAPPROPRIATE_FALLBACK: u8 = 86;
pub const USER_CANCELED: u8 = 90;
pub const MISSING_EXTENSION: u8 = 109;
pub const UNSUPPORTED_EXTENSION: u8 = 110;

pub const LEVEL_WARNING: u8 = 1;
pub const LEVEL_FATAL: u8 = 2;

/// A parsed alert body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alert {
    pub level: u8,
    pub description: u8,
}

/// Parses an alert body: exactly two bytes. In TLS 1.3 the level is informational, but a value
/// other than warning (1) or fatal (2) is malformed and rejected.
pub fn parse(body: &[u8]) -> Result<Alert, Error> {
    if body.len() != 2 {
        return Err(Error::BadLength);
    }
    if body[0] != LEVEL_WARNING && body[0] != LEVEL_FATAL {
        return Err(Error::IllegalParameter);
    }
    Ok(Alert {
        level: body[0],
        description: body[1],
    })
}

/// The alert description a local error should be reported with.
pub fn for_error(e: Error) -> u8 {
    match e {
        Error::Truncated
        | Error::TrailingData
        | Error::BadLength
        | Error::TooManyExtensions
        | Error::BadCertificate(_) => DECODE_ERROR,
        Error::RecordOverflow => RECORD_OVERFLOW,
        Error::BadRecordMac => BAD_RECORD_MAC,
        Error::UnexpectedRecordType
        | Error::UnexpectedRecord
        | Error::UnexpectedMessage
        | Error::EmptyInnerPlaintext
        | Error::BadRecordVersion
        | Error::FragmentedAcrossKeys
        | Error::SecondHelloRetry
        | Error::EmptyRecordFlood => UNEXPECTED_MESSAGE,
        Error::BadFinished | Error::BadCertificateVerify | Error::BadCertificateSignature => {
            DECRYPT_ERROR
        }
        Error::UnsupportedExtension => UNSUPPORTED_EXTENSION,
        Error::MissingExtension => MISSING_EXTENSION,
        Error::VersionNotTls13 => PROTOCOL_VERSION,
        Error::DowngradeDetected => ILLEGAL_PARAMETER,
        Error::CertificateExpired => CERTIFICATE_EXPIRED,
        Error::UntrustedIssuer | Error::BadChainConstraints | Error::TooManySignatureChecks => {
            UNKNOWN_CA
        }
        Error::HostnameMismatch | Error::PinMismatch | Error::NoCertificate => BAD_CERTIFICATE,
        Error::UnsupportedCertificateAlgorithm(_) => UNSUPPORTED_CERTIFICATE,
        Error::HandshakeTooLarge | Error::BufferFull | Error::OutputTooSmall | Error::Crypto => {
            INTERNAL_ERROR
        }
        Error::ClientCertificateRequested
        | Error::NoCommonCipherSuite
        | Error::NoCommonGroup
        | Error::NoCommonSignatureScheme => HANDSHAKE_FAILURE,
        _ => ILLEGAL_PARAMETER,
    }
}
