//! Strict X.509 (RFC 5280): certificate parsing, chain building and the root store.
//!
//! Parsed: version (v3 required), serial, signature algorithm, issuer and subject (as raw DER),
//! validity, subject public key, and the extensions basicConstraints, keyUsage, extendedKeyUsage and
//! subjectAltName. Other extensions are skipped when non-critical; an unknown **critical**
//! extension (for example policyConstraints) is an error because we cannot enforce it.
//! nameConstraints is an error whether it is marked critical or not: ignoring it would accept
//! names the issuing CA was never allowed to vouch for.
//!
//! Signatures: Ed25519, ECDSA on P-256 and P-384 and RSA PKCS#1 v1.5 with 2048, 3072 or 4096 bits,
//! the last two with SHA-256, SHA-384 or SHA-512 (see [`crate::sig`]). No revocation checking is
//! done (no CRL/OCSP).

use crate::Error;
use crate::config::{Anchors, TimeSource};
use crate::der::{self, Der, TAG_BIT_STRING, TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE};
use crate::handshake::MAX_CHAIN;
use crate::sig::{Key, SigAlg};

fn bad(rule: &'static str) -> Error {
    Error::BadCertificate(rule)
}

const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25];
const OID_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
const OID_EKU_ANY: &[u8] = &[0x55, 0x1d, 0x25, 0x00];
const OID_EKU_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
// Non-critical extensions we skip by name: SKI, AKI, certificatePolicies, CRL distribution points.
const SKIPPABLE: &[&[u8]] = &[
    &[0x55, 0x1d, 0x0e],
    &[0x55, 0x1d, 0x23],
    &[0x55, 0x1d, 0x20],
    &[0x55, 0x1d, 0x1f],
];

/// The SHA-256 of a DER certificate, by which a client can pin it.
pub fn fingerprint(der: &[u8]) -> [u8; 32] {
    crypto::sha2::Sha256::digest(der)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BasicConstraints {
    pub ca: bool,
    pub path_len: Option<u32>,
}

/// A parsed certificate; every slice borrows from the DER it came from.
#[derive(Debug, Clone, Copy)]
pub struct Certificate<'a> {
    pub der: &'a [u8],
    /// The signed region (tbsCertificate with its header).
    pub tbs: &'a [u8],
    /// Raw DER of the issuer Name, compared byte-for-byte with the issuer's subject.
    pub issuer: &'a [u8],
    pub subject: &'a [u8],
    pub not_before: i64,
    pub not_after: i64,
    /// Raw DER of the SubjectPublicKeyInfo, and the key in it.
    pub spki: &'a [u8],
    pub key: Key<'a>,
    pub sig_alg: SigAlg,
    pub signature: &'a [u8],
    pub basic_constraints: Option<BasicConstraints>,
    /// keyUsage first byte (digitalSignature = 0x80, keyCertSign = 0x04), if present.
    pub key_usage: Option<u8>,
    /// extendedKeyUsage lists serverAuth or anyExtendedKeyUsage; true when the extension is absent.
    pub server_auth_ok: bool,
    san: Option<&'a [u8]>,
}

impl<'a> Certificate<'a> {
    /// Parses one DER certificate. The whole slice must be exactly the certificate.
    pub fn parse(der_bytes: &'a [u8]) -> Result<Certificate<'a>, Error> {
        let mut top = Der::new(der_bytes);
        let cert = top.expect(TAG_SEQUENCE, "Certificate is not a SEQUENCE")?;
        top.finish("data after Certificate")?;
        let mut c = Der::new(cert.value);
        let tbs = c.expect(TAG_SEQUENCE, "tbsCertificate")?;
        let outer_alg = c.expect(TAG_SEQUENCE, "signatureAlgorithm")?;
        let sig = c.expect(TAG_BIT_STRING, "signatureValue")?;
        c.finish("data after signatureValue")?;
        let sig_alg = SigAlg::parse(outer_alg)?;
        let signature = der::bit_string_whole_bytes(sig)?;

        let mut t = Der::new(tbs.value);
        // version [0] EXPLICIT INTEGER, required to be v3 (2) because we depend on extensions.
        let v = t.expect(0xa0, "version [0]")?;
        let mut vd = Der::new(v.value);
        let vi = vd.expect(der::TAG_INTEGER, "version INTEGER")?;
        vd.finish("data in version")?;
        if der::small_uint(vi)? != 2 {
            return Err(bad("certificate is not X.509 v3"));
        }
        let serial = der::integer_bytes(t.expect(der::TAG_INTEGER, "serialNumber")?)?;
        if serial[0] & 0x80 != 0 || serial.len() > 20 {
            return Err(bad("serialNumber negative or longer than 20 octets"));
        }
        if t.expect(TAG_SEQUENCE, "signature")?.raw != outer_alg.raw {
            return Err(bad(
                "signature algorithm differs inside and outside tbsCertificate",
            ));
        }
        let issuer = t.expect(TAG_SEQUENCE, "issuer")?;
        let validity = t.expect(TAG_SEQUENCE, "validity")?;
        let subject = t.expect(TAG_SEQUENCE, "subject")?;
        let spki = t.expect(TAG_SEQUENCE, "subjectPublicKeyInfo")?;

        let (not_before, not_after) = parse_validity(validity)?;

        let mut out = Certificate {
            der: der_bytes,
            tbs: tbs.raw,
            issuer: issuer.raw,
            subject: subject.raw,
            not_before,
            not_after,
            spki: spki.raw,
            key: Key::parse(spki)?,
            sig_alg,
            signature,
            basic_constraints: None,
            key_usage: None,
            server_auth_ok: true,
            san: None,
        };

        if matches!(t.peek_tag(), Some(0xa1) | Some(0xa2)) {
            return Err(bad("unique identifiers are not allowed"));
        }
        if t.peek_tag() == Some(0xa3) {
            let ext = t.expect(0xa3, "extensions [3]")?;
            let mut ed = Der::new(ext.value);
            let list = ed.expect(TAG_SEQUENCE, "Extensions")?;
            ed.finish("data after Extensions")?;
            if list.value.is_empty() {
                return Err(bad("empty Extensions"));
            }
            out.parse_extensions(list.value)?;
        }
        t.finish("unexpected field in tbsCertificate")?;
        Ok(out)
    }

    fn parse_extensions(&mut self, list: &'a [u8]) -> Result<(), Error> {
        let mut l = Der::new(list);
        let mut seen: [Option<&[u8]>; 16] = [None; 16];
        let mut n = 0usize;
        while !l.is_empty() {
            let e = l.expect(TAG_SEQUENCE, "Extension")?;
            let mut ed = Der::new(e.value);
            let oid = ed.expect(TAG_OID, "extnID")?.value;
            let critical = if ed.peek_tag() == Some(der::TAG_BOOLEAN) {
                let b = der::boolean(ed.next()?)?;
                if !b {
                    return Err(bad("critical FALSE must be omitted (DER default)"));
                }
                true
            } else {
                false
            };
            let value = ed.expect(TAG_OCTET_STRING, "extnValue")?.value;
            ed.finish("data in Extension")?;
            // Duplicate check over the extensions we track by name.
            let known = oid == OID_BASIC_CONSTRAINTS
                || oid == OID_KEY_USAGE
                || oid == OID_SAN
                || oid == OID_EKU;
            if known {
                if seen.iter().flatten().any(|&s| s == oid) {
                    return Err(bad("duplicate extension"));
                }
                seen[n] = Some(oid);
                n += 1;
            }
            if oid == OID_BASIC_CONSTRAINTS {
                self.basic_constraints = Some(parse_basic_constraints(value)?);
            } else if oid == OID_KEY_USAGE {
                let mut d = Der::new(value);
                let bits = d.expect(TAG_BIT_STRING, "keyUsage")?;
                d.finish("data after keyUsage")?;
                if bits.value.len() < 2 || bits.value[0] > 7 {
                    return Err(bad("malformed keyUsage"));
                }
                self.key_usage = Some(bits.value[1]);
            } else if oid == OID_SAN {
                let mut d = Der::new(value);
                let names = d.expect(TAG_SEQUENCE, "subjectAltName")?;
                d.finish("data after subjectAltName")?;
                if names.value.is_empty() {
                    return Err(bad("empty subjectAltName"));
                }
                // Structural check now so that name iteration cannot fail later.
                let mut nd = Der::new(names.value);
                while !nd.is_empty() {
                    nd.next()?;
                }
                self.san = Some(names.value);
            } else if oid == OID_EKU {
                let mut d = Der::new(value);
                let seq = d.expect(TAG_SEQUENCE, "extKeyUsage")?;
                d.finish("data after extKeyUsage")?;
                let mut sd = Der::new(seq.value);
                let mut ok = false;
                while !sd.is_empty() {
                    let o = sd.expect(TAG_OID, "KeyPurposeId")?.value;
                    if o == OID_EKU_SERVER_AUTH || o == OID_EKU_ANY {
                        ok = true;
                    }
                }
                self.server_auth_ok = ok;
            } else if oid == OID_NAME_CONSTRAINTS {
                return Err(bad("nameConstraints is not enforced"));
            } else if critical && !SKIPPABLE.contains(&oid) {
                return Err(bad("unknown critical extension"));
            }
        }
        Ok(())
    }

    /// True when the certificate is self-issued (subject equals issuer byte for byte).
    pub fn is_self_issued(&self) -> bool {
        self.subject == self.issuer
    }

    /// Checks the validity period against `time`. `NoTrustedClockSkipValidity` skips the check.
    pub fn check_validity(&self, time: TimeSource) -> Result<(), Error> {
        check_validity((self.not_before, self.not_after), time)
    }

    /// Verifies that `key` signed this certificate.
    pub fn verify_signed_by(&self, key: &Key) -> Result<(), Error> {
        key.verify(self.sig_alg, self.tbs, self.signature)
    }

    /// Matches `host` against the dNSName entries of subjectAltName (the Common Name is never
    /// used). Errors when there is no SAN at all.
    pub fn matches_hostname(&self, host: &str) -> Result<(), Error> {
        let san = self.san.ok_or(Error::HostnameMismatch)?;
        let mut d = Der::new(san);
        while !d.is_empty() {
            let n = d.next()?;
            // dNSName is [2] IMPLICIT IA5String.
            if n.tag == 0x82 && dns_name_matches(n.value, host.as_bytes()) {
                return Ok(());
            }
        }
        Err(Error::HostnameMismatch)
    }
}

/// (notBefore, notAfter) in Unix seconds.
fn parse_validity(t: der::Tlv) -> Result<(i64, i64), Error> {
    let mut d = Der::new(t.value);
    let (not_before, not_after) = (der::time(d.next()?)?, der::time(d.next()?)?);
    d.finish("data in validity")?;
    if not_before > not_after {
        return Err(bad("notBefore after notAfter"));
    }
    Ok((not_before, not_after))
}

fn check_validity((from, to): (i64, i64), time: TimeSource) -> Result<(), Error> {
    match time {
        TimeSource::NoTrustedClockSkipValidity => Ok(()),
        TimeSource::Unix(now) => match i64::try_from(now) {
            Ok(now) if (from..=to).contains(&now) => Ok(()),
            _ => Err(Error::CertificateExpired),
        },
    }
}

fn parse_basic_constraints(value: &[u8]) -> Result<BasicConstraints, Error> {
    let mut d = Der::new(value);
    let seq = d.expect(TAG_SEQUENCE, "basicConstraints")?;
    d.finish("data after basicConstraints")?;
    let mut s = Der::new(seq.value);
    let mut ca = false;
    if s.peek_tag() == Some(der::TAG_BOOLEAN) {
        ca = der::boolean(s.next()?)?;
        if !ca {
            return Err(bad("cA FALSE must be omitted (DER default)"));
        }
    }
    let mut path_len = None;
    if s.peek_tag() == Some(der::TAG_INTEGER) {
        if !ca {
            return Err(bad("pathLenConstraint without cA"));
        }
        path_len = Some(der::small_uint(s.next()?)?);
    }
    s.finish("data in basicConstraints")?;
    Ok(BasicConstraints { ca, path_len })
}

/// Host-name matching for one dNSName entry (RFC 6125 section 6.4, tightened): ASCII
/// case-insensitive; the pattern may be a wildcard only as the **whole leftmost label** (`*.example.com`),
/// with at least two further labels, and it matches exactly one non-empty label. A trailing dot or
/// an empty label in either name never matches.
pub fn dns_name_matches(pattern: &[u8], host: &[u8]) -> bool {
    if pattern.is_empty() || host.is_empty() || !pattern.is_ascii() || !host.is_ascii() {
        return false;
    }
    if pattern.ends_with(b".")
        || host.ends_with(b".")
        || pattern.starts_with(b".")
        || host.starts_with(b".")
    {
        return false;
    }
    let (p_first, p_rest) = split_label(pattern);
    if p_first.contains(&b'*') {
        if p_first != b"*" {
            return false;
        }
        let Some(p_rest) = p_rest else { return false };
        if p_rest.contains(&b'*') || !p_rest.contains(&b'.') {
            return false; // "*.com" and "*.*.example.com" are refused
        }
        let (h_first, h_rest) = split_label(host);
        let Some(h_rest) = h_rest else { return false };
        if h_first.is_empty() || h_first.contains(&b'*') {
            return false;
        }
        return eq_ignore_case(p_rest, h_rest) && !h_rest.is_empty() && no_empty_labels(h_rest);
    }
    eq_ignore_case(pattern, host) && no_empty_labels(host) && !pattern.contains(&b'*')
}

fn split_label(s: &[u8]) -> (&[u8], Option<&[u8]>) {
    match s.iter().position(|&c| c == b'.') {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    }
}

fn no_empty_labels(s: &[u8]) -> bool {
    s.split(|&c| c == b'.').all(|l| !l.is_empty())
}

fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.eq_ignore_ascii_case(y))
}

/// Signature checks spent on one chain at most. A path of [`MAX_CHAIN`] certificates needs one each;
/// the rest is for issuers that share a name. Without a limit a server could make us try every order
/// of certificates that all have the same name.
pub const MAX_SIGNATURE_CHECKS: u32 = 24;

/// One root of a [`RootStore`]: a name and a key trusted to issue certificates. The path length is the
/// only constraint it can have; the script that writes the store refuses roots with others.
#[derive(Debug, Clone, Copy)]
pub struct Root<'a> {
    /// Raw DER of the Name.
    pub subject: &'a [u8],
    pub not_before: i64,
    pub not_after: i64,
    pub key: Key<'a>,
    pub path_len: Option<u32>,
}

/// Trusted roots in a compact form: one after the other, each a DER SEQUENCE of the certificate's
/// subject, validity and subjectPublicKeyInfo as they are in the certificate, and its
/// pathLenConstraint if it has one.
#[derive(Debug, Clone, Copy)]
pub struct RootStore<'a>(pub &'a [u8]);

impl<'a> RootStore<'a> {
    /// The roots called `subject` (raw DER), or all of them. The keys of others are not looked at.
    pub fn roots(
        &self,
        subject: Option<&'a [u8]>,
    ) -> impl Iterator<Item = Result<Root<'a>, Error>> + use<'a> {
        let mut d = Der::new(self.0);
        let mut next = move || {
            while !d.is_empty() {
                let mut r = Der::new(d.expect(TAG_SEQUENCE, "root store entry")?.value);
                let name = r.expect(TAG_SEQUENCE, "name of a root")?.raw;
                if subject.is_some_and(|s| s != name) {
                    continue;
                }
                let (not_before, not_after) =
                    parse_validity(r.expect(TAG_SEQUENCE, "validity of a root")?)?;
                let key = Key::parse(r.expect(TAG_SEQUENCE, "key of a root")?)?;
                let path_len = match r.is_empty() {
                    true => None,
                    false => Some(der::small_uint(r.next()?)?),
                };
                r.finish("data in a root store entry")?;
                return Ok(Some(Root {
                    subject: name,
                    not_before,
                    not_after,
                    key,
                    path_len,
                }));
            }
            Ok(None)
        };
        let mut failed = false;
        core::iter::from_fn(move || {
            if failed {
                return None;
            }
            let r = next().transpose();
            failed = matches!(r, Some(Err(_)));
            r
        })
    }
}

/// Validates `chain` (DER certificates as the server sent them, its own first) and returns the
/// parsed leaf. The host name is not checked here.
///
/// The leaf must be inside its validity period and usable for server authentication and digital
/// signatures. A path is then searched from it to an anchor: the issuer of a certificate is an anchor
/// or, failing that, any other certificate of the chain, whatever its position, that has the right
/// name, is inside its validity period, is a CA that may sign certificates for servers
/// (basicConstraints, keyUsage and extendedKeyUsage when present, pathLenConstraint) and verifies the
/// signature. Certificates that are not on the path that was found do not matter: servers send
/// expired cross-signed ones and roots that nobody needs.
pub fn verify_chain<'a>(
    chain: impl Iterator<Item = &'a [u8]>,
    anchors: Anchors,
    time: TimeSource,
) -> Result<Certificate<'a>, Error> {
    let mut chain = chain;
    let leaf = Certificate::parse(chain.next().ok_or(Error::NoCertificate)?)?;
    let mut search = Search {
        others: [None; MAX_CHAIN - 1],
        anchors,
        time,
        checks: 0,
        why: None,
    };
    let mut n = 0;
    for der_bytes in chain {
        *search.others.get_mut(n).ok_or(Error::ChainTooLong)? = Certificate::parse(der_bytes)
            .map_err(|e| search.why.get_or_insert(e))
            .ok();
        n += 1;
    }
    if !leaf.server_auth_ok || leaf.key_usage.is_some_and(|ku| ku & 0x80 == 0) {
        return Err(Error::BadChainConstraints);
    }
    leaf.check_validity(time)?;
    if let Anchors::Certificates(list) = anchors
        && list.contains(&leaf.der)
    {
        return Ok(leaf);
    }
    if search.climb(&leaf, 0, 0)? {
        Ok(leaf)
    } else {
        Err(search.why.unwrap_or(Error::UntrustedIssuer))
    }
}

struct Search<'a, 't> {
    /// The certificates after the leaf that could be parsed.
    others: [Option<Certificate<'a>>; MAX_CHAIN - 1],
    anchors: Anchors<'t>,
    time: TimeSource,
    checks: u32,
    /// The first reason why something that could have been on the path was not. It is reported when
    /// there is no path.
    why: Option<Error>,
}

impl Search<'_, '_> {
    /// Looks for a path from `c` to an anchor. `used` has a bit for each of `others` that is on the
    /// path so far, and `below` counts the CA certificates on it that a pathLenConstraint counts.
    /// An error ends the search.
    fn climb(&mut self, c: &Certificate, used: u32, below: usize) -> Result<bool, Error> {
        match self.anchors {
            Anchors::Certificates(list) => {
                for der_bytes in list {
                    let a = Certificate::parse(der_bytes)?;
                    if a.subject == c.issuer && self.issued(c, &a, below)? {
                        return Ok(true);
                    }
                }
            }
            Anchors::Store(bytes) => {
                for root in RootStore(bytes).roots(Some(c.issuer)) {
                    let root = root?;
                    let allowed = check_path_len(root.path_len, below).and_then(|()| {
                        check_validity((root.not_before, root.not_after), self.time)
                    });
                    if self.signed(c, &root.key, allowed)? {
                        return Ok(true);
                    }
                }
            }
        }
        for i in 0..self.others.len() {
            let Some(up) = self.others[i] else { continue };
            if used >> i & 1 == 1 || up.subject != c.issuer || !self.issued(c, &up, below)? {
                continue;
            }
            let below = below + usize::from(!up.is_self_issued());
            if self.climb(&up, used | 1 << i, below)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn issued(&mut self, c: &Certificate, by: &Certificate, below: usize) -> Result<bool, Error> {
        let allowed = check_ca(by, below).and_then(|()| by.check_validity(self.time));
        self.signed(c, &by.key, allowed)
    }

    /// Whether `key` signed `c`, provided its owner is `allowed` to.
    fn signed(
        &mut self,
        c: &Certificate,
        key: &Key,
        allowed: Result<(), Error>,
    ) -> Result<bool, Error> {
        let r = allowed.and_then(|()| {
            self.checks += 1;
            if self.checks > MAX_SIGNATURE_CHECKS {
                return Err(Error::TooManySignatureChecks);
            }
            c.verify_signed_by(key)
        });
        match r {
            Ok(()) => Ok(true),
            Err(Error::TooManySignatureChecks) => Err(Error::TooManySignatureChecks),
            Err(e) => {
                self.why.get_or_insert(e);
                Ok(false)
            }
        }
    }
}

/// A certificate that signs another must be a CA, may sign certificates (keyUsage) and vouch for
/// servers (extendedKeyUsage), and its pathLenConstraint must admit the `below` intermediate
/// certificates between it and the leaf that are not self-issued.
fn check_ca(c: &Certificate, below: usize) -> Result<(), Error> {
    match c.basic_constraints {
        Some(BasicConstraints { ca: true, path_len })
            if c.key_usage.is_none_or(|ku| ku & 0x04 != 0) && c.server_auth_ok =>
        {
            check_path_len(path_len, below)
        }
        _ => Err(Error::BadChainConstraints),
    }
}

fn check_path_len(limit: Option<u32>, below: usize) -> Result<(), Error> {
    match limit {
        Some(n) if (n as usize) < below => Err(Error::BadChainConstraints),
        _ => Ok(()),
    }
}
