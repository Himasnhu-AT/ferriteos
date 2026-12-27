//! HelloRetryRequest (RFC 8446 sections 4.1.2, 4.1.4, 4.4.1 and appendix D.4) against the independent
//! test server, which checks the second ClientHello field by field and keeps its own transcript.

mod common;
use common::*;
use tls::Error;
use tls::client::Authentication;

/// Runs a handshake with a server that asks for these retries, one after the other; `check` sees both
/// sides afterwards.
fn run(
    suite: Suite,
    retry: impl IntoIterator<Item = Retry>,
    faults: Faults,
    check: impl FnOnce(&mut tls::client::Client, &mut Server, Result<(), Error>),
) {
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    let mut srv = default_server(suite);
    srv.retry = retry.into_iter().collect();
    srv.faults = faults;
    let r = handshake(&mut c, &mut srv);
    check(&mut c, &mut srv, r);
}

fn error(retry: impl IntoIterator<Item = Retry>, faults: Faults) -> Option<Error> {
    let mut e = None;
    run(Suite::Chacha, retry, faults, |_, _, r| e = r.err());
    e
}

fn p256() -> Option<Retry> {
    Some(Retry {
        group: Some(P256),
        ..Default::default()
    })
}

#[test]
fn retry_for_a_group_a_cookie_or_both() {
    let cookies = [None, Some(vec![9]), Some((0..=255).collect::<Vec<u8>>())];
    for suite in Suite::all() {
        for group in [None, Some(P256)] {
            for cookie in &cookies {
                if group.is_none() && cookie.is_none() {
                    continue;
                }
                let retry = Retry {
                    group,
                    cookie: cookie.clone(),
                    ..Default::default()
                };
                run(suite, Some(retry), Faults::default(), |c, srv, r| {
                    assert_eq!(r, Ok(()), "{suite:?} {group:?} {cookie:?}");
                    assert!(c.is_connected() && c.was_retried());
                    assert_eq!(c.authentication(), Authentication::CertificateChain);
                    assert_eq!(c.cipher_suite(), Some(to_suite(suite)));
                    assert_eq!(srv.hellos.len(), 2);
                    // Data in both directions.
                    let rec = srv.app_record(b"down");
                    assert_eq!(pump(c, &rec).unwrap().app, b"down");
                    let mut out = [0; 64];
                    let (_, n) = c.send(b"up", &mut out).unwrap();
                    assert_eq!(srv.open_client(&out[..n]), Ok((23, b"up".to_vec())));
                });
            }
        }
    }
}

#[test]
fn no_retry_is_reported_as_none() {
    run(Suite::Chacha, None, Faults::default(), |c, srv, r| {
        assert_eq!(r, Ok(()));
        assert!(!c.was_retried());
        assert_eq!(srv.hellos.len(), 1);
    });
}

#[test]
fn flights_in_pieces_and_without_compatibility_records() {
    for faults in [
        Faults {
            no_ccs: true,
            ..Default::default()
        },
        Faults {
            fragment: Some(1),
            ..Default::default()
        },
    ] {
        assert_eq!(error(p256(), faults), None);
    }
    // Every flight one byte at a time.
    let root = root_cert();
    let anchors = [root.as_slice()];
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    let mut srv = default_server(Suite::Aes256);
    srv.retry = p256().into_iter().collect();
    let mut sent = pump(&mut c, &[]).unwrap().sent;
    for _ in 0..2 {
        let flight = srv.on_client_hello(&sent);
        sent.clear();
        for b in flight {
            sent.extend(pump(&mut c, &[b]).unwrap().sent);
        }
    }
    srv.on_client_finished(&sent).unwrap();
    assert!(c.is_connected());
}

#[test]
fn cookie_that_needs_two_records() {
    // The largest request that fits the client's 16 KiB handshake buffer.
    let retry = Retry {
        group: Some(P256),
        cookie: Some(vec![0xc0; 16384 - 94]),
        ..Default::default()
    };
    run(Suite::Aes128, Some(retry), Faults::default(), |_, _, r| {
        assert_eq!(r, Ok(()))
    });
}

#[test]
fn second_retry_is_refused() {
    let cookie = Retry {
        cookie: Some(vec![1]),
        ..Default::default()
    };
    let group = p256().unwrap();
    let twice = [group.clone(), group.clone()];
    run(Suite::Chacha, twice, Faults::default(), |c, _, r| {
        assert_eq!(r, Err(Error::SecondHelloRetry));
        let mut out = [0; 64];
        // fatal unexpected_message, still in plaintext
        assert_eq!(c.take_alert(&mut out), Ok(7));
        assert_eq!(out[..7], [21, 3, 3, 0, 2, 2, 10]);
        assert_eq!(c.poll(&mut out), Err(Error::Failed));
    });
    // Also when the second one asks for something new.
    for requests in [[cookie.clone(), group.clone()], [group, cookie]] {
        assert_eq!(
            error(requests, Faults::default()),
            Some(Error::SecondHelloRetry)
        );
    }
}

#[test]
fn retry_that_changes_nothing_is_refused() {
    for (group, cookie) in [
        (None, None),
        (Some(X25519), None),
        (Some(X25519), Some(vec![1])),
    ] {
        let retry = Retry {
            group,
            cookie,
            ..Default::default()
        };
        assert_eq!(
            error(Some(retry), Faults::default()),
            Some(Error::UselessHelloRetry)
        );
    }
}

#[test]
fn server_hello_must_match_the_retry() {
    // Another suite than the request named, although we offered both.
    let retry = Retry {
        group: Some(P256),
        suite: Some(0x1301),
        ..Default::default()
    };
    assert_eq!(
        error(Some(retry), Faults::default()),
        Some(Error::RetrySuiteChanged)
    );
    // Another group than the one of the share we sent, with and without a retry.
    let cookie = Some(Retry {
        cookie: Some(vec![1]),
        ..Default::default()
    });
    for (retry, group) in [(p256(), X25519), (cookie, P256), (None, P256)] {
        let faults = Faults {
            share_group: Some(group),
            ..Default::default()
        };
        assert_eq!(error(retry, faults), Some(Error::UnsupportedGroup));
    }
}

#[test]
fn point_off_the_curve_is_refused() {
    let faults = Faults {
        bad_point: true,
        ..Default::default()
    };
    assert_eq!(error(p256(), faults), Some(Error::InvalidKeyShare));
}

#[test]
fn first_hello_enters_the_transcript_as_its_hash() {
    // A server that hashes the first ClientHello itself derives other keys.
    let faults = Faults {
        raw_hello_in_transcript: true,
        ..Default::default()
    };
    assert_eq!(error(p256(), faults), Some(Error::BadRecordMac));
}

#[test]
fn nothing_may_follow_the_request_in_its_record() {
    for trailing in [vec![2], hs_msg(2, &[0; 40])] {
        let retry = Retry {
            group: Some(P256),
            trailing,
            ..Default::default()
        };
        assert_eq!(
            error(Some(retry), Faults::default()),
            Some(Error::FragmentedAcrossKeys)
        );
    }
}

#[test]
fn request_split_across_records() {
    let retry = |split, trailing| Retry {
        group: Some(P256),
        cookie: Some((0..200).collect()),
        split: Some(split),
        trailing,
        ..Default::default()
    };
    // The request is 294 bytes long: 294 records to a single one, also with the header or the cookie cut.
    for split in [1, 3, 4, 5, 90, 147, 293, 294] {
        for suite in Suite::all() {
            run(
                suite,
                [retry(split, vec![])],
                Faults::default(),
                |c, _, r| {
                    assert_eq!(r, Ok(()), "{suite:?} {split}");
                    assert!(c.was_retried());
                },
            );
        }
        for trailing in [vec![2], hs_msg(2, &[0; 40])] {
            assert_eq!(
                error([retry(split, trailing)], Faults::default()),
                Some(Error::FragmentedAcrossKeys),
                "{split}"
            );
        }
    }
}

#[test]
fn change_cipher_spec_once_after_each_hello() {
    const CCS: &[u8] = &[20, 3, 3, 0, 1, 1];
    let root = root_cert();
    let anchors = [root.as_slice()];
    // After the request the server's own flight already has one: a second is too many.
    let mut mem = Mem::new();
    let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
    let mut srv = default_server(Suite::Chacha);
    srv.retry = p256().into_iter().collect();
    let hello = pump(&mut c, &[]).unwrap().sent;
    let request = srv.on_client_hello(&hello);
    assert!(request.ends_with(CCS));
    pump(&mut c, &request).unwrap();
    assert_eq!(pump(&mut c, CCS).err(), Some(Error::UnexpectedRecord));
}

#[test]
fn output_buffer_too_small_for_the_second_hello() {
    let root = root_cert();
    let anchors = [root.as_slice()];
    for size in [0, 5, 6, 10, 11, 100, 214] {
        let mut mem = Mem::new();
        let mut c = new_client(verify_cfg(&ALL_SUITES, &anchors), &mut mem);
        let mut srv = default_server(Suite::Chacha);
        srv.retry = p256().into_iter().collect();
        let hello = pump(&mut c, &[]).unwrap().sent;
        let request = srv.on_client_hello(&hello);
        c.feed(&request);
        assert_eq!(c.poll(&mut vec![0; size]), Err(Error::OutputTooSmall));
    }
}
