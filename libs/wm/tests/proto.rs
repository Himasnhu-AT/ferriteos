use wm::proto::*;

fn all_requests() -> Vec<Request<'static>> {
    let create = |role, title| Request::Create {
        role,
        parent: 7,
        x: -3,
        y: i32::MIN,
        w: 640,
        h: 480,
        title,
    };
    vec![
        Request::Hello { version: VERSION },
        Request::Hello { version: u16::MAX },
        create(Role::Toplevel, "hello"),
        create(Role::Popup, ""),
        Request::Attach {
            id: 3,
            slot: 1,
            w: 10,
            h: 20,
            stride: 16,
        },
        Request::Commit {
            id: 3,
            slot: 255,
            x: 1,
            y: 2,
            w: 3,
            h: u32::MAX,
        },
        Request::SetTitle {
            id: 4,
            title: "naïve ✓",
        },
        Request::KeepOpen { id: u32::MAX },
        Request::Close { id: 9 },
        Request::Detach { id: 2, slot: 1 },
    ]
}

fn all_server_msgs() -> Vec<ServerMsg> {
    let mut all = vec![
        Reply::Ok,
        Reply::Welcome {
            version: 1,
            scale: 2,
            screen_w: 2560,
            screen_h: 1600,
            features: FEATURE_POPUP,
        },
        Reply::Created {
            id: 8,
            w: 1,
            h: 2,
            scale: 1,
        },
    ];
    all.extend((1..=10).map(|e| Reply::Err(WmError::from_u8(e).unwrap())));
    let mut all: Vec<ServerMsg> = (all.into_iter().enumerate())
        .map(|(i, reply)| ServerMsg::Reply {
            serial: u32::MAX - i as u32,
            reply,
        })
        .collect();
    all.extend(
        [
            Event::Key {
                id: 1,
                key: KeyCode::Char('é'),
                mods: MOD_SHIFT | MOD_CTRL | MOD_ALT,
                pressed: true,
            },
            Event::Key {
                id: 1,
                key: KeyCode::PageDown,
                mods: 0,
                pressed: false,
            },
            Event::Pointer {
                id: 2,
                kind: PointerKind::Down,
                x: -5,
                y: 7,
                buttons: 5,
            },
            Event::Pointer {
                id: 2,
                kind: PointerKind::Leave,
                x: i32::MAX,
                y: i32::MIN,
                buttons: 0,
            },
            Event::Focus {
                id: 3,
                gained: true,
            },
            Event::Configure {
                id: 3,
                w: 100,
                h: 200,
                scale: 2,
            },
            Event::CloseRequested { id: 4 },
            Event::Release { id: 4, slot: 1 },
            Event::Dropped { count: 12 },
        ]
        .map(ServerMsg::Event),
    );
    all
}

#[test]
fn round_trips() {
    let mut b = [0u8; MAX_MSG];
    for (i, r) in all_requests().into_iter().enumerate() {
        let serial = 0xfeed_0000 + i as u32;
        let n = r.encode(serial, &mut b).unwrap();
        assert_eq!(Request::decode(&b[..n]), Ok((serial, r)));
    }
    for m in all_server_msgs() {
        let n = m.encode(&mut b).unwrap();
        assert_eq!(ServerMsg::decode(&b[..n]), Ok(m));
    }
    for k in [
        KeyCode::Backspace,
        KeyCode::Delete,
        KeyCode::Left,
        KeyCode::Right,
        KeyCode::Up,
        KeyCode::Down,
        KeyCode::Home,
        KeyCode::End,
        KeyCode::Tab,
        KeyCode::Enter,
        KeyCode::Escape,
        KeyCode::PageUp,
        KeyCode::PageDown,
        KeyCode::Char('a'),
        KeyCode::Char('\u{10ffff}'),
    ] {
        assert_eq!(KeyCode::from_u32(k.to_u32().unwrap()), Ok(k));
    }
}

#[test]
fn every_truncation_and_extension_is_rejected() {
    let mut b = [0u8; MAX_MSG + 1];
    for r in all_requests() {
        let n = r.encode(1, &mut b).unwrap();
        for cut in 0..n {
            assert!(Request::decode(&b[..cut]).is_err(), "{r:?} cut {cut}");
        }
        b[n] = 0;
        assert_eq!(Request::decode(&b[..n + 1]), Err(WireError::Trailing));
    }
    for m in all_server_msgs() {
        let n = m.encode(&mut b).unwrap();
        for cut in 0..n {
            assert!(ServerMsg::decode(&b[..cut]).is_err(), "{m:?} cut {cut}");
        }
        b[n] = 0;
        assert_eq!(ServerMsg::decode(&b[..n + 1]), Err(WireError::Trailing));
    }
}

#[test]
fn small_output_buffers_report_no_space() {
    let mut big = [0u8; MAX_MSG];
    for r in all_requests() {
        let n = r.encode(1, &mut big).unwrap();
        for size in 0..n {
            let mut small = vec![0u8; size];
            assert_eq!(r.encode(1, &mut small), Err(WireError::NoSpace), "{r:?}");
        }
    }
    for m in all_server_msgs() {
        let n = m.encode(&mut big).unwrap();
        for size in 0..n {
            let mut small = vec![0u8; size];
            assert_eq!(m.encode(&mut small), Err(WireError::NoSpace), "{m:?}");
        }
    }
}

#[test]
fn opcode_spaces_do_not_overlap() {
    let mut b = [0u8; MAX_MSG];
    for r in all_requests() {
        let n = r.encode(1, &mut b).unwrap();
        assert_eq!(ServerMsg::decode(&b[..n]), Err(WireError::BadOp));
    }
    for m in all_server_msgs() {
        let n = m.encode(&mut b).unwrap();
        assert_eq!(Request::decode(&b[..n]), Err(WireError::BadOp));
    }
    assert_eq!(Request::decode(&[]), Err(WireError::Truncated));
    assert_eq!(Request::decode(&[0]), Err(WireError::BadOp));
    assert_eq!(Request::decode(&[9, 0, 0, 0, 0]), Err(WireError::BadOp));
}

/// A `SetTitle` for window 1 with these raw title bytes after the length byte.
fn title_msg(len: u8, bytes: &[u8]) -> Vec<u8> {
    let mut m = vec![5u8, 0, 0, 0, 0, 1, 0, 0, 0, len];
    m.extend(bytes);
    m
}

#[test]
fn titles_are_validated_both_ways() {
    let mut b = [0u8; MAX_MSG];
    let long = "x".repeat(MAX_TITLE + 1);
    let set = |title| Request::SetTitle { id: 1, title };
    assert_eq!(set(&long).encode(0, &mut b), Err(WireError::TooLong));
    assert!(set(&long[1..]).encode(0, &mut b).is_ok());
    for bad in ["a\nb", "a\0b", "\u{7f}", "\u{85}"] {
        assert_eq!(set(bad).encode(0, &mut b), Err(WireError::BadString));
    }
    let over = title_msg((MAX_TITLE + 1) as u8, &[b'a'; MAX_TITLE + 1]);
    assert_eq!(Request::decode(&over), Err(WireError::TooLong));
    for bad in [&[0xff, 0xfe][..], &[0], &[0xc2, 0x85]] {
        let m = title_msg(bad.len() as u8, bad);
        assert_eq!(Request::decode(&m), Err(WireError::BadString), "{bad:?}");
    }
    // the length byte claims more than there is
    assert_eq!(
        Request::decode(&title_msg(5, b"a")),
        Err(WireError::Truncated)
    );
}

#[test]
fn keys_flags_and_enums_are_validated() {
    let mut b = [0u8; MAX_MSG];
    let key = |key, mods| {
        ServerMsg::Event(Event::Key {
            id: 1,
            key,
            mods,
            pressed: true,
        })
    };
    assert_eq!(
        key(KeyCode::Char('\n'), 0).encode(&mut b),
        Err(WireError::BadKey)
    );
    assert_eq!(
        key(KeyCode::Char('a'), 8).encode(&mut b),
        Err(WireError::BadFlag)
    );
    let up = ServerMsg::Event(Event::Pointer {
        id: 1,
        kind: PointerKind::Up,
        x: 0,
        y: 0,
        buttons: 8,
    });
    assert_eq!(up.encode(&mut b), Err(WireError::BadFlag));
    let key = |k: u32, m: u8, p: u8| {
        let mut v = vec![0x90u8, 1, 0, 0, 0];
        v.extend(k.to_le_bytes());
        v.extend([m, p]);
        ServerMsg::decode(&v)
    };
    assert!(key('a' as u32, 0, 1).is_ok());
    assert!(key(0x11_000c, 0, 1).is_ok());
    for bad in [0, 0x7f, 0xd800, 0x11_000d, u32::MAX] {
        assert_eq!(key(bad, 0, 1), Err(WireError::BadKey), "{bad:#x}");
    }
    assert_eq!(key(97, 8, 1), Err(WireError::BadFlag));
    assert_eq!(key(97, 0, 2), Err(WireError::BadFlag));
    let pointer = |kind: u8, buttons: u8| {
        let mut v = vec![0x91u8, 1, 0, 0, 0, kind];
        v.extend([0; 8]);
        v.push(buttons);
        ServerMsg::decode(&v)
    };
    assert!(pointer(3, 7).is_ok());
    assert_eq!(pointer(4, 0), Err(WireError::BadValue));
    assert_eq!(pointer(0, 9), Err(WireError::BadFlag));
    assert_eq!(
        ServerMsg::decode(&[0x92, 1, 0, 0, 0, 2]),
        Err(WireError::BadFlag)
    );
    for bad in [0, 11, 255] {
        assert_eq!(
            ServerMsg::decode(&[0x81, 0, 0, 0, 0, bad]),
            Err(WireError::BadValue)
        );
    }
    // an unknown role
    let create = all_requests()[2];
    let n = create.encode(0, &mut b).unwrap();
    b[5] = 2;
    assert_eq!(Request::decode(&b[..n]), Err(WireError::BadValue));
}

#[test]
fn random_bytes_never_panic_and_accepted_ones_re_encode_identically() {
    let mut s = 0x1234_5678_9abc_def0u64;
    let mut b = [0u8; MAX_MSG];
    let mut accepted = 0;
    for _ in 0..200_000 {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let len = ((s >> 40) % 40) as usize;
        let mut m = Vec::with_capacity(len);
        let mut t = s;
        for i in 0..len {
            t = t
                .wrapping_mul(6364136223846793005)
                .wrapping_add(i as u64 + 1);
            m.push(if i == 0 {
                [
                    1u8, 2, 3, 4, 5, 6, 7, 8, 0x80, 0x81, 0x82, 0x83, 0x90, 0x91, 0x92, 0x93, 0x94,
                    0x95, 0x96, 0,
                ][(t >> 50) as usize % 20]
            } else {
                (t >> 56) as u8
            });
        }
        if let Ok((serial, r)) = Request::decode(&m) {
            let n = r.encode(serial, &mut b).unwrap();
            assert_eq!(&b[..n], &m[..]);
            accepted += 1;
        }
        if let Ok(e) = ServerMsg::decode(&m) {
            let n = e.encode(&mut b).unwrap();
            assert_eq!(&b[..n], &m[..]);
            accepted += 1;
        }
    }
    assert!(accepted > 1000, "only {accepted} messages were valid");
}

#[test]
fn messages_fit_the_message_limit() {
    let mut b = [0u8; MAX_MSG];
    let title = "y".repeat(MAX_TITLE);
    let r = Request::Create {
        role: Role::Toplevel,
        parent: 0,
        x: 0,
        y: 0,
        w: 1,
        h: 1,
        title: &title,
    };
    assert!(r.encode(0, &mut b).is_ok());
}

#[test]
fn frames_come_back_whole_however_the_pipe_cuts_them() {
    let all = all_server_msgs();
    let mut stream = Vec::new();
    for m in &all {
        let mut b = [0u8; MAX_MSG + 1];
        let n = frame(m, &mut b).unwrap();
        stream.extend(&b[..n]);
    }
    for piece in [1, 2, 3, 7, 64, 4096] {
        let mut f = Frames::new();
        let mut got = Vec::new();
        let mut rest = &stream[..];
        while !rest.is_empty() {
            let room = f.room();
            let n = room.len().min(piece).min(rest.len());
            assert!(n > 0, "no room for the rest of a message");
            room[..n].copy_from_slice(&rest[..n]);
            f.filled(n);
            rest = &rest[n..];
            while let Some(m) = f.next_msg() {
                got.push(m.unwrap());
            }
        }
        assert_eq!(got, all, "in pieces of {piece}");
    }
}

#[test]
fn a_frame_of_impossible_length_is_an_error() {
    for len in [0, MAX_MSG as u8 + 1, 255] {
        let mut f = Frames::new();
        f.room()[0] = len;
        f.filled(1);
        assert_eq!(f.next_msg(), Some(Err(WireError::TooLong)));
    }
}
