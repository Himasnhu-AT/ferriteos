#![no_main]
//! DER and X.509 parsing, host-name matching and chain validation on arbitrary bytes.
use libfuzzer_sys::fuzz_target;
use tls::config::{Anchors, TimeSource};
use tls::der::Der;
use tls::x509::{self, Certificate};

fuzz_target!(|data: &[u8]| {
    let mut d = Der::new(data);
    while let Ok(t) = d.next() {
        let _ = tls::der::time(t);
        let _ = tls::der::small_uint(t);
        let _ = tls::der::boolean(t);
    }
    if let Ok(c) = Certificate::parse(data) {
        let _ = c.matches_hostname("example.test");
        let _ = c.check_validity(TimeSource::Unix(1_800_000_000));
        let _ = c.verify_signed_by(&c.key);
        // A certificate as its own anchor and as its own chain.
        let anchors: [&[u8]; 1] = [data];
        let _ = x509::verify_chain(core::iter::once(data), Anchors::Certificates(&anchors), TimeSource::NoTrustedClockSkipValidity);
    }
    // As a root store, and as an SPKI.
    for r in x509::RootStore(data).roots(None) {
        if r.is_err() {
            break;
        }
    }
    let _ = tls::sig::StoredKey::new(data);
    // The first byte splits the input into a pattern and a host name.
    if let Some((&n, rest)) = data.split_first() {
        let n = (n as usize).min(rest.len());
        let _ = x509::dns_name_matches(&rest[..n], &rest[n..]);
    }
});
