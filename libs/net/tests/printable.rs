//! What a server sent, made fit for a terminal.
use net::printable::{MIN_OUT, Printable, write_all};

/// Filters the pieces with an output buffer of `room` bytes.
fn shown<'a>(pieces: impl IntoIterator<Item = &'a [u8]>, room: usize) -> Vec<u8> {
    let mut p = Printable::default();
    let mut all = Vec::new();
    for mut piece in pieces {
        while !piece.is_empty() {
            let mut out = vec![0; room];
            let (taken, n) = p.feed(piece, &mut out);
            assert!(taken > 0, "no progress with {room} bytes of room");
            all.extend(&out[..n]);
            piece = &piece[taken..];
        }
    }
    all.extend(p.end());
    assert_eq!(p.end(), b"", "the end is said once");
    all
}

const CASES: &[(&[u8], &str)] = &[
    (b"", ""),
    (b"plain\ttext\n", "plain\ttext\n"),
    (b"\x1b[31mred\x1b[0m", "?[31mred?[0m"),
    (b"\x1b]0;title\x07", "?]0;title?"),
    (b"\0\x08\x0b\x0c\x7f", "?????"),
    // U+009B is ESC [ in one character, also as a byte by itself; U+00A0 is the first that is harmless
    (b"\xc2\x9b2J \x9b2J \xc2\x80\xc2\x9f", "?2J ?2J ??"),
    (b"\xc2\xa0", "\u{a0}"),
    (
        "caf\u{e9} \u{20ac} \u{1f980}".as_bytes(),
        "caf\u{e9} \u{20ac} \u{1f980}",
    ),
    // line ends
    (b"a\r\nb\r\n\r\n", "a\nb\n\n"),
    (b"over\rwritten", "over?written"),
    (b"\r\r\n\r", "?\n?"),
    // not UTF-8: one mark for each beginning of a character, and what follows is shown
    (b"\xff\xfe", "??"),
    (b"\xe2\x82A", "?A"),
    (b"\xe2\x82\x1b[A", "??[A"),
    (b"\xe2\xe2\x82\xac", "?\u{20ac}"),
    (b"\xf0\x9f\xa6", "?"),
    // too long a form of ESC, and half of a surrogate pair
    (b"\xc0\x9b", "??"),
    (b"\xed\xa0\x80", "???"),
];

#[test]
fn control_characters_and_broken_text_are_replaced() {
    for &(data, want) in CASES {
        let got = shown([data], 64);
        assert_eq!(String::from_utf8_lossy(&got), want, "{data:?}");
    }
}

#[test]
fn it_makes_no_difference_where_the_pieces_end() {
    for &(data, want) in CASES {
        for i in 0..=data.len() {
            for j in i..=data.len() {
                for room in [MIN_OUT, 5, 64] {
                    let got = shown([&data[..i], &data[i..j], &data[j..]], room);
                    let got = String::from_utf8_lossy(&got).into_owned();
                    assert_eq!(got, want, "{data:?} cut at {i} and {j}, room {room}");
                }
            }
        }
        assert_eq!(shown(data.chunks(1), MIN_OUT), want.as_bytes());
    }
}

#[test]
fn whatever_comes_nothing_that_controls_a_terminal_goes_out() {
    // every pair of bytes, with something around it
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            let got = shown([&[b'x', a][..], &[b, b'\n'][..]], 16);
            let text = String::from_utf8(got).expect("what is shown is UTF-8");
            let bad = |c: char| c.is_control() && c != '\n' && c != '\t';
            assert!(!text.contains(bad), "{a:#x} {b:#x}: {text:?}");
            assert!(text.starts_with('x') && text.ends_with('\n'));
        }
    }
    // and all characters that are not control characters stay
    let all: String = (' '..=char::MAX).filter(|c| !c.is_control()).collect();
    assert_eq!(shown(all.as_bytes().chunks(4093), 1024), all.as_bytes());
}

#[test]
fn a_write_that_takes_a_part_is_followed_by_the_rest() {
    let data: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
    for most in [1, 3, 4096, 9000] {
        let mut got: Vec<u8> = Vec::new();
        let r = write_all(&data, -5, |d| {
            let n = d.len().min(most);
            got.extend(&d[..n]);
            n as i64
        });
        assert_eq!((r, got == data), (Ok(()), true), "{most} at a time");
    }
    // an error ends it, also after a part, and so does a write that takes nothing or too much
    let mut answers = [4096, -32].into_iter();
    let r = write_all(&data, -5, |_| answers.next().unwrap());
    assert_eq!(r, Err(-32));
    assert_eq!(write_all(&data, -5, |_| 0), Err(-5));
    assert_eq!(write_all(b"abc", -5, |_| 4), Err(-5));
    assert_eq!(write_all(b"", -5, |_| panic!("nothing to write")), Ok(()));
}
