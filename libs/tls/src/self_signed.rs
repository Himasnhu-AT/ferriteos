//! Makes a self-signed certificate for a key that has nobody to vouch for it. Such a certificate names
//! its key and nothing more: a client has to know it, or its SHA-256, from somewhere else.

use crypto::ed25519;
use crypto::sha2::Sha256;

use crate::Error;
use crate::client_hello::validate_hostname;
use crate::der::{
    TAG_BIT_STRING, TAG_GENERALIZED_TIME, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE,
    TAG_UTC_TIME,
};

/// Longest name: X.520 allows a commonName 64 characters.
pub const MAX_NAME: usize = 64;
/// Room for a certificate with the longest name.
pub const MAX_LEN: usize = 512;

const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_SET: u8 = 0x31;

struct Der<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl Der<'_> {
    fn bytes(&mut self, b: &[u8]) -> Result<(), Error> {
        self.buf
            .get_mut(self.len..self.len + b.len())
            .ok_or(Error::OutputTooSmall)?
            .copy_from_slice(b);
        self.len += b.len();
        Ok(())
    }

    /// An element whose content `f` writes.
    fn tlv(
        &mut self,
        tag: u8,
        f: impl FnOnce(&mut Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.bytes(&[tag, 0])?;
        let start = self.len;
        f(self)?;
        let n = self.len - start;
        // The length takes one byte up to 127, and moves the content for one or two bytes more.
        let [high, low] = u16::try_from(n)
            .map_err(|_| Error::BadLength)?
            .to_be_bytes();
        let more: &[u8] = match n {
            0..=0x7f => {
                self.buf[start - 1] = low;
                return Ok(());
            }
            0x80..=0xff => &[low],
            _ => &[high, low],
        };
        self.bytes(more)?;
        self.buf.copy_within(start..start + n, start + more.len());
        self.buf[start - 1] = 0x80 | more.len() as u8;
        self.buf[start..start + more.len()].copy_from_slice(more);
        Ok(())
    }

    fn value(&mut self, tag: u8, content: &[u8]) -> Result<(), Error> {
        self.tlv(tag, |w| w.bytes(content))
    }

    fn ed25519(&mut self) -> Result<(), Error> {
        self.tlv(TAG_SEQUENCE, |w| w.value(TAG_OID, &[0x2b, 0x65, 0x70]))
    }

    fn common_name(&mut self, name: &str) -> Result<(), Error> {
        self.tlv(TAG_SEQUENCE, |w| {
            w.tlv(TAG_SET, |w| {
                w.tlv(TAG_SEQUENCE, |w| {
                    w.value(TAG_OID, &[0x55, 0x04, 0x03])?;
                    w.value(TAG_UTF8_STRING, name.as_bytes())
                })
            })
        })
    }

    fn bits(&mut self, content: &[u8]) -> Result<(), Error> {
        self.tlv(TAG_BIT_STRING, |w| {
            w.bytes(&[0])?;
            w.bytes(content)
        })
    }
}

/// Writes a certificate for the DNS name `name` and the Ed25519 private key `key`, signed with that
/// key, into `out` and returns its length.
///
/// It is valid from 1970 and has "no well-defined expiration date" (RFC 5280 section 4.1.2.5): whoever
/// trusts it trusts the key itself, and no clock is needed to make it.
pub fn build(name: &str, key: &[u8; 32], out: &mut [u8]) -> Result<usize, Error> {
    validate_hostname(name)?;
    if name.len() > MAX_NAME {
        return Err(Error::BadHostname);
    }
    let public = ed25519::public_key(key);
    // Positive and in the shortest form, which the first byte decides.
    let mut serial = [0x40; 8];
    serial[1..].copy_from_slice(&Sha256::digest(&public)[..7]);
    let mut w = Der { buf: out, len: 0 };
    w.tlv(TAG_SEQUENCE, |w| {
        let start = w.len;
        w.tlv(TAG_SEQUENCE, |w| {
            w.tlv(0xa0, |w| w.value(TAG_INTEGER, &[2]))?; // version 3
            w.value(TAG_INTEGER, &serial)?;
            w.ed25519()?;
            w.common_name(name)?; // issuer
            w.tlv(TAG_SEQUENCE, |w| {
                w.value(TAG_UTC_TIME, b"700101000000Z")?;
                w.value(TAG_GENERALIZED_TIME, b"99991231235959Z")
            })?;
            w.common_name(name)?; // subject
            w.tlv(TAG_SEQUENCE, |w| {
                w.ed25519()?;
                w.bits(&public)
            })?;
            w.tlv(0xa3, |w| {
                w.tlv(TAG_SEQUENCE, |w| {
                    w.tlv(TAG_SEQUENCE, |w| {
                        w.value(TAG_OID, &[0x55, 0x1d, 0x11])?; // subjectAltName
                        w.tlv(TAG_OCTET_STRING, |w| {
                            w.tlv(TAG_SEQUENCE, |w| w.value(0x82, name.as_bytes()))
                        })
                    })
                })
            })
        })?;
        let signature = ed25519::sign(key, &w.buf[start..w.len]);
        w.ed25519()?;
        w.bits(&signature)
    })?;
    Ok(w.len)
}
