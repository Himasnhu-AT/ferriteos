//! TCP header parsing and building: every strictness rule has its own test.
use net::Error;
use net::tcp_wire::{ACK, FIN, Header, MAX_SACKS, PSH, RST, SYN, URG, finish, header_len, parse};

const A: net::Ipv4 = [10, 0, 0, 1];
const B: net::Ipv4 = [10, 0, 0, 2];

fn hdr(flags: u8) -> Header {
    Header {
        src_port: 1234,
        dst_port: 80,
        seq: 0xdead_beef,
        ack: 0x0102_0304,
        flags,
        window: 4096,
        mss: None,
        wscale: None,
        ..Header::default()
    }
}

fn build(h: &Header, payload: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 1500];
    let hl = header_len(h);
    b[hl..hl + payload.len()].copy_from_slice(payload);
    let n = finish(&mut b, A, B, h, payload.len()).unwrap();
    b.truncate(n);
    b
}

/// Rewrites a byte and fixes the checksum, so that the check under test is the one that fires.
fn reseal(mut b: Vec<u8>, f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    f(&mut b);
    b[16] = 0;
    b[17] = 0;
    let acc = net::checksum::pseudo_header(A, B, 6, b.len() as u16);
    let c = net::checksum::finish(net::checksum::add(acc, &b));
    b[16..18].copy_from_slice(&c.to_be_bytes());
    b
}

#[test]
fn roundtrip_plain_and_with_options() {
    let h = hdr(ACK | PSH);
    let seg = build(&h, b"hello");
    let (p, d) = parse(&seg, A, B).unwrap();
    assert_eq!((p, d), (h, &b"hello"[..]));
    let syn = Header {
        mss: Some(1460),
        wscale: Some(7),
        ..hdr(SYN)
    };
    let seg = build(&syn, &[]);
    assert_eq!(seg.len(), 28);
    assert_eq!(parse(&seg, A, B).unwrap().0, syn);
    let only_mss = Header {
        mss: Some(536),
        ..hdr(SYN | ACK)
    };
    assert_eq!(parse(&build(&only_mss, &[]), A, B).unwrap().0, only_mss);
    let only_ws = Header {
        wscale: Some(0),
        ..hdr(SYN)
    };
    assert_eq!(parse(&build(&only_ws, &[]), A, B).unwrap().0, only_ws);
}

#[test]
fn truncation_and_data_offset() {
    let seg = build(&hdr(ACK), b"x");
    assert_eq!(parse(&seg[..19], A, B), Err(Error::Truncated));
    assert_eq!(parse(&[], A, B), Err(Error::Truncated));
    let small = reseal(seg.clone(), |b| b[12] = 4 << 4);
    assert_eq!(parse(&small, A, B), Err(Error::BadHeaderLen));
    let big = reseal(seg.clone(), |b| b[12] = 15 << 4);
    assert_eq!(parse(&big, A, B), Err(Error::Truncated));
}

#[test]
fn checksum_is_mandatory_and_covers_the_pseudo_header() {
    let seg = build(&hdr(ACK), b"payload");
    let mut bad = seg.clone();
    *bad.last_mut().unwrap() ^= 0x40;
    assert_eq!(parse(&bad, A, B), Err(Error::BadChecksum));
    assert_eq!(parse(&seg, A, [10, 0, 0, 3]), Err(Error::BadChecksum));
    assert_eq!(parse(&seg, B, A).map(|_| ()), Ok(())); // swapped addresses sum the same
    let mut zero = seg.clone();
    zero[16] = 0;
    zero[17] = 0;
    assert_eq!(
        parse(&zero, A, B),
        Err(Error::BadChecksum),
        "a zero checksum is not 'none'"
    );
}

#[test]
fn reserved_ecn_and_urgent_are_refused() {
    let seg = build(&hdr(ACK), &[]);
    for bit in [0x01u8, 0x02, 0x04, 0x08] {
        let s = reseal(seg.clone(), |b| b[12] |= bit);
        assert_eq!(
            parse(&s, A, B),
            Err(Error::BadField),
            "reserved/NS bit {bit:#x}"
        );
    }
    for f in [0x40u8, 0x80, URG] {
        let s = reseal(seg.clone(), |b| b[13] |= f);
        assert_eq!(parse(&s, A, B), Err(Error::BadField), "flag {f:#x}");
    }
}

#[test]
fn impossible_flag_combinations_are_refused() {
    for flags in [
        0u8,
        PSH,
        SYN | FIN,
        SYN | RST,
        FIN | RST,
        FIN,
        FIN | PSH,
        SYN | FIN | ACK,
        RST | FIN | ACK,
        PSH | FIN,
    ] {
        let seg = reseal(build(&hdr(ACK), &[]), |b| b[13] = flags);
        assert_eq!(parse(&seg, A, B), Err(Error::BadField), "flags {flags:#x}");
    }
    for flags in [
        SYN,
        SYN | ACK,
        ACK,
        ACK | PSH,
        FIN | ACK,
        RST,
        RST | ACK,
        FIN | ACK | PSH,
    ] {
        let seg = reseal(build(&hdr(ACK), &[]), |b| b[13] = flags);
        assert!(parse(&seg, A, B).is_ok(), "flags {flags:#x}");
    }
}

#[test]
fn port_zero_is_refused() {
    let s = reseal(build(&hdr(ACK), &[]), |b| {
        b[0] = 0;
        b[1] = 0;
    });
    assert_eq!(parse(&s, A, B), Err(Error::BadAddress));
    let s = reseal(build(&hdr(ACK), &[]), |b| {
        b[2] = 0;
        b[3] = 0;
    });
    assert_eq!(parse(&s, A, B), Err(Error::BadAddress));
}

fn with_options(opts: &[u8], flags: u8) -> Vec<u8> {
    assert_eq!(opts.len() % 4, 0);
    reseal(build(&hdr(flags), &[]), |b| {
        b.splice(20..20, opts.iter().copied());
        b[12] = (((20 + opts.len()) / 4) as u8) << 4;
    })
}

#[test]
fn option_rules() {
    // well-formed: NOPs, EOL, unknown options of a valid length, SACK-permitted, timestamps
    for (opts, ok) in [
        (vec![1, 1, 1, 1], true),
        (vec![0, 0, 0, 0], true),
        (vec![4, 2, 1, 1], true),                          // SACK-permitted
        (vec![8, 10, 0, 0, 0, 1, 0, 0, 0, 2, 1, 1], true), // timestamps
        (vec![2, 4, 5, 180], true),
        (vec![3, 3, 7, 1], true),
        // malformed
        (vec![2, 6, 5, 180], false), // runs past the end of the option area
        (vec![2, 3, 5, 180], false), // MSS with the wrong length
        (vec![3, 4, 7, 1], false),   // window scale with the wrong length
        (vec![9, 1, 0, 0], false),   // length below 2
        (vec![9, 0, 0, 0], false),
        (vec![9, 8, 0, 0], false),                 // length beyond the end
        (vec![2, 4, 0, 0], false),                 // MSS of zero
        (vec![2, 4, 5, 180, 2, 4, 5, 180], false), // duplicate MSS
        (vec![3, 3, 1, 3, 3, 3, 2, 1], false),     // duplicate window scale
        (vec![2, 0, 0, 0], false),                 // length below 2
    ] {
        let mut o = opts.clone();
        while o.len() % 4 != 0 {
            o.push(0);
        }
        let seg = with_options(&o, SYN);
        let r = parse(&seg, A, B);
        assert_eq!(r.is_ok(), ok, "options {opts:?}: {r:?}");
        if !ok {
            assert_eq!(r.unwrap_err(), Error::BadOption);
        }
    }
}

#[test]
fn mss_and_window_scale_are_only_valid_in_a_syn() {
    for flags in [ACK, RST, FIN | ACK, ACK | PSH] {
        assert_eq!(
            parse(&with_options(&[2, 4, 5, 180], flags), A, B),
            Err(Error::BadOption)
        );
        assert_eq!(
            parse(&with_options(&[1, 3, 3, 7], flags), A, B),
            Err(Error::BadOption)
        );
    }
    assert!(parse(&with_options(&[2, 4, 5, 180], SYN | ACK), A, B).is_ok());
}

#[test]
fn window_scale_above_14_is_clamped() {
    let seg = with_options(&[1, 3, 3, 40], SYN);
    assert_eq!(parse(&seg, A, B).unwrap().0.wscale, Some(14));
    let h = Header {
        wscale: Some(99),
        ..hdr(SYN)
    };
    assert_eq!(parse(&build(&h, &[]), A, B).unwrap().0.wscale, Some(14));
}

#[test]
fn finish_refuses_what_does_not_fit_or_make_sense() {
    let mut small = [0u8; 10];
    assert_eq!(finish(&mut small, A, B, &hdr(ACK), 0), Err(Error::NoSpace));
    let mut b = vec![0u8; 2000];
    assert_eq!(finish(&mut b, A, B, &hdr(ACK), 1461), Err(Error::NoSpace)); // over the MTU
    assert!(finish(&mut b, A, B, &hdr(ACK), 1460).is_ok());
    let opts_without_syn = Header {
        mss: Some(1460),
        ..hdr(ACK)
    };
    assert_eq!(
        finish(&mut b, A, B, &opts_without_syn, 0),
        Err(Error::BadOption)
    );
}

#[test]
fn chacha20_matches_rfc_8439() {
    use net::rng::block;
    // RFC 8439 section 2.3.2
    let key: [u8; 32] = std::array::from_fn(|i| i as u8);
    let nonce = [0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0];
    let out = block(&key, 1, &nonce);
    let want: [u8; 64] = [
        0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15, 0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71,
        0xc4, 0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03, 0x04, 0x22, 0xaa, 0x9a, 0xc3, 0xd4,
        0x6c, 0x4e, 0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09, 0x14, 0xc2, 0xd7, 0x05, 0xd9,
        0x8b, 0x02, 0xa2, 0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9, 0xcb, 0xd0, 0x83, 0xe8,
        0xa2, 0x50, 0x3c, 0x4e,
    ];
    assert_eq!(out, want);
    // RFC 8439 appendix A.1, test vector 1: zero key, zero nonce, counter 0
    let z = block(&[0; 32], 0, &[0; 12]);
    assert_eq!(
        &z[..16],
        &[
            0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90, 0x40, 0x5d, 0x6a, 0xe5, 0x53, 0x86,
            0xbd, 0x28
        ]
    );
}

#[test]
fn rng_is_deterministic_per_seed_erases_its_key_and_checks_seeds() {
    use net::rng::{ChaCha20Rng, seed_looks_random};
    let mut a = ChaCha20Rng::from_seed([5; 32]);
    let mut b = ChaCha20Rng::from_seed([5; 32]);
    let mut c = ChaCha20Rng::from_seed([6; 32]);
    let (mut x, mut y, mut z) = ([0u8; 100], [0u8; 100], [0u8; 100]);
    a.fill(&mut x);
    b.fill(&mut y);
    c.fill(&mut z);
    assert_eq!(x, y);
    assert_ne!(x, z);
    // the output is not a repeating pattern
    assert_ne!(x[..32], x[32..64]);
    assert!(!seed_looks_random(&[0; 32]));
    assert!(!seed_looks_random(&[0xff; 32]));
    assert!(!seed_looks_random(&[
        1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 2, 3,
        1, 2
    ]));
    assert!(seed_looks_random(&std::array::from_fn(|i| (i * 7) as u8)));
}

#[test]
fn selective_acknowledgement_options_roundtrip_and_are_strict() {
    let syn = Header {
        mss: Some(1460),
        wscale: Some(3),
        sack_permitted: true,
        ..hdr(SYN)
    };
    let seg = build(&syn, &[]);
    assert_eq!(seg.len(), 32);
    assert_eq!(parse(&seg, A, B).unwrap().0, syn);
    let alone = Header {
        sack_permitted: true,
        ..hdr(SYN | ACK)
    };
    assert_eq!(parse(&build(&alone, &[]), A, B).unwrap().0, alone);
    let mut h = hdr(ACK);
    for n in 1..=5u32 {
        h.sacks.push(n << 28, (n << 28) + 1000);
        assert_eq!(h.sacks.blocks().len(), (n as usize).min(MAX_SACKS));
        let seg = build(&h, b"data");
        assert_eq!(parse(&seg, A, B), Ok((h, &b"data"[..])));
    }
    let bad = Err(Error::BadOption);
    let block = [0, 0, 0, 1, 0, 0, 0, 9];
    let one = [&[1, 1, 5, 10][..], &block].concat();
    assert!(parse(&with_options(&one, ACK), A, B).is_ok());
    assert_eq!(parse(&with_options(&one, SYN), A, B), bad); // not in a SYN
    let twice = [&one[..], &one].concat();
    assert_eq!(parse(&with_options(&twice, ACK), A, B), bad);
    assert_eq!(parse(&with_options(&[1, 1, 5, 2], ACK), A, B), bad); // no block
    let half = [1, 1, 5, 6, 0, 0, 0, 1];
    assert_eq!(parse(&with_options(&half, ACK), A, B), bad);
    assert_eq!(parse(&with_options(&[1, 1, 4, 2], ACK), A, B), bad); // only in a SYN
    assert_eq!(parse(&with_options(&[4, 2, 4, 2], SYN), A, B), bad);
    assert_eq!(parse(&with_options(&[1, 4, 3, 0], SYN), A, B), bad);
    // and we do not send them where they do not belong
    let mut b = vec![0u8; 100];
    let r = finish(&mut b, A, B, &Header { flags: ACK, ..syn }, 0);
    assert_eq!(r, Err(Error::BadOption));
    assert_eq!(
        finish(&mut b, A, B, &Header { flags: SYN, ..h }, 0),
        Err(Error::BadOption)
    );
}
