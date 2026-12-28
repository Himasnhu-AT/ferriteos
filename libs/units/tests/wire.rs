//! The messages between `svc` and the service manager.
use units::wire::{MAX_MSG, MAX_WHY, Reply, Request, Shown, Told, WireError};

#[test]
fn everything_comes_back_as_it_was_said() {
    let mut b = [0; MAX_MSG];
    for r in [
        Request::Unit { index: 0 },
        Request::Unit { index: u32::MAX },
        Request::Start { name: "greeter" },
        Request::Stop { name: "a" },
        Request::Restart { name: "web-2" },
        Request::Reload,
    ] {
        let n = r.encode(&mut b).unwrap();
        assert_eq!(Request::decode(&b[..n]), Ok(r));
        // neither more nor less than the message
        assert_eq!(Request::decode(&b[..n + 1]), Err(WireError::Trailing));
        assert!(Request::decode(&b[..n - 1]).is_err());
    }
    let (name, long) = ("n".repeat(32), "w".repeat(MAX_WHY));
    for r in [
        Reply::Done,
        Reply::NoSuchUnit,
        Reply::Refused { why: "not listed" },
        Reply::Unit {
            name: &name,
            shown: Shown::System,
            why: &long,
        },
        Reply::Unit {
            name: "greeter",
            shown: Shown::Running,
            why: "",
        },
    ] {
        let n = r.encode(&mut b).unwrap();
        assert_eq!(Reply::decode(&b[..n]), Ok(r));
        assert_eq!(Reply::decode(&b[..n + 1]), Err(WireError::Trailing));
        assert!(Reply::decode(&b[..n - 1]).is_err());
    }
}

#[test]
fn nothing_that_could_move_the_cursor_gets_through() {
    let mut b = [0; MAX_MSG];
    for why in ["\x1b[2J", "two\nlines", "caf\u{e9}"] {
        let r = Reply::Refused { why };
        assert_eq!(r.encode(&mut b), Err(WireError::BadText));
    }
    assert_eq!(Reply::decode(b"\x03\x01\x1b"), Err(WireError::BadText));
    for name in ["", "Up", "../x", "a b"] {
        assert!(Request::Start { name }.encode(&mut b).is_err(), "{name}");
    }
    assert_eq!(Request::decode(b"\x02\x02A."), Err(WireError::BadText));
}

#[test]
fn unknown_and_oversized_messages_are_errors() {
    let mut b = [0; MAX_MSG];
    for bytes in [&b""[..], b"\x00", b"\x06", b"\xff"] {
        assert!(Request::decode(bytes).is_err());
        assert!(Reply::decode(bytes).is_err());
    }
    // a state there is not
    assert_eq!(Reply::decode(b"\x04\x0a\x01a\x00"), Err(WireError::BadOp));
    let why = &"w".repeat(MAX_WHY + 1);
    assert_eq!(
        Reply::Refused { why }.encode(&mut b),
        Err(WireError::TooLong)
    );
    assert_eq!(
        Request::Start { name: "abc" }.encode(&mut b[..3]),
        Err(WireError::NoSpace)
    );
}

#[test]
fn every_state_has_its_own_word() {
    let mut words: Vec<&str> = (0..10)
        .map(|n| {
            let b = [4, n, 1, b'a', 0];
            match Reply::decode(&b) {
                Ok(Reply::Unit { shown, .. }) => {
                    assert_eq!(shown as u8, n);
                    shown.word()
                }
                r => panic!("{r:?}"),
            }
        })
        .collect();
    words.sort_unstable();
    words.dedup();
    assert_eq!(words.len(), 10);
}

#[test]
fn what_a_unit_tells_comes_back_as_it_was_said() {
    let mut b = [0; MAX_MSG];
    let long = "w".repeat(MAX_WHY);
    for t in [Told::Ready, Told::NotRun { why: &long }] {
        let n = t.encode(&mut b).unwrap();
        assert_eq!(Told::decode(&b[..n]), Ok(t));
        assert_eq!(Told::decode(&b[..n + 1]), Err(WireError::Trailing));
        assert!(Told::decode(&b[..n - 1]).is_err());
    }
    for op in (0..=255).filter(|op| ![1, 2].contains(op)) {
        assert_eq!(Told::decode(&[op]), Err(WireError::BadOp));
    }
    // it goes to root's terminal
    assert_eq!(Told::decode(&[2, 1, 27]), Err(WireError::BadText));
}
