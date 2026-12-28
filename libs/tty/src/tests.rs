use super::*;
use std::{string::String, vec, vec::Vec};
use termios::{KEYS, Keys, RESET};

fn tty() -> Tty {
    Tty::new(Winsize::default())
}

fn with(change: impl Fn(&mut Termios)) -> Tty {
    let mut t = tty();
    let mut set = t.settings();
    change(&mut set);
    t.set_settings(set);
    t
}

fn raw(min: u8, time: u8) -> Tty {
    with(|s| {
        s.local = 0;
        s.input = 0;
        s.output = 0;
        s.keys[cc::VMIN] = min;
        s.keys[cc::VTIME] = time;
    })
}

fn typed(t: &mut Tty, data: &[u8]) -> u64 {
    let r = t.type_in(data, 0).unwrap();
    assert_eq!(r.taken, data.len());
    r.signals
}

fn read(t: &mut Tty) -> Option<Vec<u8>> {
    let mut b = [0; 8192];
    match t.read(&mut b, 0, 0) {
        Read::Data(n) => Some(b[..n].to_vec()),
        Read::Wait(_) => None,
    }
}

fn shown(t: &mut Tty) -> Vec<u8> {
    let mut b = [0; OUTPUT];
    match t.take(&mut b) {
        Taken::Data(n) => b[..n].to_vec(),
        _ => Vec::new(),
    }
}

/// What a terminal shows after `bytes`, starting in column `at`: the lines, without blanks at the end.
fn screen(bytes: &[u8], at: usize) -> Vec<String> {
    let mut lines: Vec<Vec<char>> = vec![vec![]];
    let mut x = at;
    for ch in String::from_utf8(bytes.to_vec()).unwrap().chars() {
        match ch {
            '\r' => x = 0,
            '\n' => lines.push(vec![]),
            '\x08' => x = x.checked_sub(1).expect("behind the edge"),
            '\t' => x = (x / 8 + 1) * 8,
            '\x07' => {}
            ch => {
                assert!(!ch.is_control(), "{ch:?}");
                let line = lines.last_mut().unwrap();
                line.resize(line.len().max(x + 1), ' ');
                line[x] = ch;
                x += 1;
            }
        }
    }
    let text = |l: Vec<char>| l.into_iter().collect::<String>().trim_end().into();
    lines.into_iter().map(text).collect()
}

#[test]
fn a_line_is_read_when_it_is_done() {
    let mut t = tty();
    typed(&mut t, b"ab");
    assert_eq!(read(&mut t), None);
    assert!(!t.ready_slave().read);
    typed(&mut t, b"c\rnext\n");
    assert!(t.ready_slave().read);
    // one line at a time, and no more than fits
    let mut b = [0; 2];
    assert_eq!(t.read(&mut b, 0, 0), Read::Data(2));
    assert_eq!(read(&mut t).unwrap(), b"c\n");
    assert_eq!(read(&mut t).unwrap(), b"next\n");
    assert_eq!(read(&mut t), None);
    assert_eq!(shown(&mut t), b"abc\r\nnext\r\n");
}

#[test]
fn the_end_of_the_input() {
    let mut t = tty();
    typed(&mut t, b"\x04");
    assert_eq!(read(&mut t).unwrap(), b"");
    assert_eq!(read(&mut t), None, "one ^D is one end");
    typed(&mut t, b"abc\x04de\n");
    // it goes with the bytes before it, also when these just fit
    let mut b = [0; 3];
    assert_eq!(t.read(&mut b, 0, 0), Read::Data(3));
    assert_eq!(read(&mut t).unwrap(), b"de\n");
    assert_eq!(shown(&mut t), b"abcde\r\n");
}

#[test]
fn a_nul_byte_is_input() {
    let mut t = tty();
    typed(&mut t, b"a\0b\n");
    assert_eq!(read(&mut t).unwrap(), b"a\0b\n");
}

#[test]
fn erasing() {
    for (keys, line, see) in [
        (&b"abc\x7f\x7fd\n"[..], &b"ad\n"[..], "ad"),
        (b"\x7f\x7fx\n", b"x\n", "x"),
        // all bytes of a character, one column
        ("h\u{e9}\x7fi\n".as_bytes(), b"hi\n", "hi"),
        (
            "\u{65e5}\u{672c}\x7f\n".as_bytes(),
            "\u{65e5}\n".as_bytes(),
            "\u{65e5}",
        ),
        // a control character is shown as two
        (b"a\x01\x7fb\n", b"ab\n", "ab"),
        (b"a\tb\x7f\x7fc\n", b"ac\n", "ac"),
        (b"\t\t\x7fx\n", b"\tx\n", "        x"),
        (b"cat foo/bar \x17x\n", b"cat foo/x\n", "cat foo/x"),
        (b"one two\x17\x17\x17\x17x\n", b"x\n", "x"),
        (b"wrong\x15right\n", b"right\n", "right"),
        (b"\x15\x17x\n", b"x\n", "x"),
    ] {
        let mut t = tty();
        typed(&mut t, keys);
        assert_eq!(read(&mut t).unwrap(), line, "{keys:?}");
        assert_eq!(screen(&shown(&mut t), 0), [see, ""], "{keys:?}");
    }
}

#[test]
fn erasing_does_not_reach_the_line_before() {
    let mut t = tty();
    typed(&mut t, b"first\nab\x15\x7f\x17c\n");
    assert_eq!(read(&mut t).unwrap(), b"first\n");
    assert_eq!(read(&mut t).unwrap(), b"c\n");
}

#[test]
fn the_screen_shows_the_line_whatever_is_typed() {
    let mut seed = 1u32;
    let mut next = |n: u32| {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (seed >> 16) % n
    };
    for round in 0..2000 {
        let mut t = tty();
        let prompt = &b"0123456789$ "[..round % 12];
        assert_eq!(t.write(prompt), Ok(prompt.len()));
        for _ in 0..next(60) {
            let keys = [
                "a", "_z", " ", "\t", "\x01", "\u{e9}", "\u{20ac}", "/", "\x7f", "\x7f", "\x7f",
                "\x17", "\x15", "\x16\x7f",
            ];
            let key = keys[next(if round % 3 == 0 { 14 } else { 11 }) as usize];
            typed(&mut t, key.as_bytes());
        }
        typed(&mut t, b"\n");
        let line = read(&mut t).unwrap();
        let mut want = prompt.to_vec();
        for &b in &line {
            match b {
                b'\n' => want.extend(b"\r\n"),
                b'\t' => want.push(b),
                b if is_control(b) => want.extend([b'^', b ^ 0x40]),
                b => want.push(b),
            }
        }
        assert_eq!(screen(&shown(&mut t), 0), screen(&want, 0), "{line:?}");
    }
}

#[test]
fn the_other_echo_settings() {
    let see = |change: fn(&mut Termios), keys: &[u8]| {
        let mut t = with(change);
        typed(&mut t, keys);
        shown(&mut t)
    };
    // a password: nothing but the end of the line, if that is wanted
    assert_eq!(
        see(|s| s.local &= !lflag::ECHO, b"pw\x7f\x15\x12\x16x\n"),
        b""
    );
    assert_eq!(
        see(|s| s.local = lflag::ICANON | lflag::ECHONL, b"pw\n"),
        b"\r\n"
    );
    assert_eq!(see(|s| s.local &= !lflag::ECHOE, b"ab\x7f"), b"ab^?");
    assert_eq!(see(|s| s.local &= !lflag::ECHOKE, b"ab\x15c"), b"ab^U\r\nc");
    assert_eq!(see(|s| s.local &= !lflag::ECHOCTL, b"\x01"), b"\x01");
    assert_eq!(see(|s| s.output = 0, b"a\n"), b"a\n");
    assert_eq!(see(|_| {}, b"a\x01\x12b"), b"a^A^R\r\na^Ab");
}

#[test]
fn a_key_that_is_switched_off_is_a_byte() {
    let mut t = with(|s| s.keys = [0; 19]);
    assert_eq!(typed(&mut t, b"\0\x03\x04\x15\x16\x7f\n"), 0);
    assert_eq!(read(&mut t).unwrap(), b"\0\x03\x04\x15\x16\x7f\n");
    // the extended keys
    let mut t = with(|s| s.local &= !lflag::IEXTEN);
    typed(&mut t, b"a\x16\x17\x12\n");
    assert_eq!(read(&mut t).unwrap(), b"a\x16\x17\x12\n");
}

#[test]
fn the_next_byte_is_no_key() {
    let mut t = tty();
    assert_eq!(typed(&mut t, b"\x16\x03\x16\x16\x16\n\x16\x04\n"), 0);
    assert_eq!(read(&mut t).unwrap(), b"\x03\x16\n\x04\n");
    // split over two writes
    typed(&mut t, b"\x16");
    assert_eq!(typed(&mut t, b"\x03\n"), 0);
    assert_eq!(read(&mut t).unwrap(), b"\x03\n");
}

#[test]
fn other_line_ends() {
    let mut t = with(|s| {
        s.keys[cc::VEOL] = b';';
        s.keys[cc::VEOL2] = b'!';
    });
    typed(&mut t, b"a;b!c\n");
    for want in [&b"a;"[..], b"b!", b"c\n"] {
        assert_eq!(read(&mut t).unwrap(), want);
    }
    let mut t = with(|s| s.input = iflag::INLCR);
    typed(&mut t, b"a\nb\r");
    assert_eq!(read(&mut t), None);
    let mut t = with(|s| s.input = iflag::IGNCR);
    typed(&mut t, b"a\rb\n");
    assert_eq!(read(&mut t).unwrap(), b"ab\n");
}

#[test]
fn the_keys_that_send_signals() {
    for (key, sig, see) in [(3, SIGINT, "^C"), (28, SIGQUIT, "^\\"), (26, SIGTSTP, "^Z")] {
        let mut t = tty();
        assert_eq!(t.write(b"output"), Ok(6));
        typed(&mut t, b"done\nhalf");
        assert_eq!(typed(&mut t, &[key]), 1 << sig);
        // what waited in both directions is thrown away
        assert_eq!(read(&mut t), None);
        assert_eq!(shown(&mut t), see.as_bytes());
        typed(&mut t, b"x\n");
        assert_eq!(read(&mut t).unwrap(), b"x\n");
        let mut t = with(|s| s.local |= lflag::NOFLSH);
        typed(&mut t, b"done\nhalf");
        assert_eq!(typed(&mut t, &[key]), 1 << sig);
        assert_eq!(read(&mut t).unwrap(), b"done\n");
        typed(&mut t, b"\n");
        assert_eq!(read(&mut t).unwrap(), b"half\n");
        let mut t = with(|s| s.local &= !lflag::ISIG);
        assert_eq!(typed(&mut t, &[key, b'\n']), 0);
        assert_eq!(read(&mut t).unwrap(), [key, b'\n']);
    }
    let mut t = tty();
    assert_eq!(typed(&mut t, b"\x03\x1a"), 1 << SIGINT | 1 << SIGTSTP);
}

#[test]
fn a_program_that_does_not_read_gets_the_signal_all_the_same() {
    let mut t = tty();
    let lines = b"0123456\n".repeat(INPUT / 8 + 10);
    let r = t.type_in(&lines, 0).unwrap();
    // the last place but one is not for a byte that does not end the line
    assert_eq!((r.taken, r.signals), (INPUT, 0));
    assert!(!t.ready_master().write);
    let rest = &lines[r.taken..];
    assert_eq!(t.type_in(rest, 0).unwrap().taken, 0);
    let mut more = rest.to_vec();
    more.extend(b"\x16\x03");
    assert_eq!(t.type_in(&more, 0).unwrap(), Typed::default());
    more.extend(b"abc\x03new\n");
    let r = t.type_in(&more, 0).unwrap();
    assert_eq!((r.taken, r.signals), (more.len(), 1 << SIGINT));
    assert_eq!(read(&mut t).unwrap(), b"new\n");
    // the same text in pieces: a ^V at the end of one is for the first byte of the next
    let mut t = tty();
    assert_eq!(t.type_in(&lines, 0).unwrap().taken, INPUT);
    let mut literal = None;
    for part in [&b"abc\x16"[..], b"\x03def", b"ghi"] {
        assert_eq!(
            t.type_behind(part, &mut literal, 0).unwrap(),
            Typed::default()
        );
    }
    let r = t.type_behind(b"jk\x03new\n", &mut literal, 0).unwrap();
    assert_eq!((r.taken, r.signals), (7, 1 << SIGINT));
    assert_eq!(read(&mut t).unwrap(), b"new\n");
    // the ^V may have been typed before the text
    let mut t = tty();
    typed(&mut t, &lines[..INPUT - 8]);
    typed(&mut t, b"\x16");
    let mut literal = None;
    let r = t.type_behind(b"\x03x", &mut literal, 0).unwrap();
    assert_eq!((r, literal), (Typed::default(), Some(false)));
    // with NOFLSH nothing may be thrown away, so the key waits
    let mut t = with(|s| s.local |= lflag::NOFLSH);
    assert_eq!(t.type_in(&lines, 0).unwrap().taken, INPUT);
    assert_eq!(t.type_in(b"a\x03", 0).unwrap(), Typed::default());
    // in raw mode there may be no such keys
    let mut t = raw(1, 0);
    assert_eq!(t.type_in(&lines, 0).unwrap().taken, INPUT);
    assert_eq!(t.type_in(b"\x03", 0).unwrap(), Typed::default());
    assert_eq!(read(&mut t).unwrap(), &lines[..INPUT]);
    assert_eq!(t.type_in(b"\x03", 0).unwrap().taken, 1);
}

#[test]
fn a_line_that_is_too_long_rings_the_bell() {
    let mut t = tty();
    let long = [b'x'; INPUT + 100];
    for part in long.chunks(200) {
        typed(&mut t, part);
        shown(&mut t);
    }
    typed(&mut t, b"y");
    assert_eq!(shown(&mut t), b"\x07");
    // it can still be ended, edited and killed
    typed(&mut t, b"\x7fz");
    typed(&mut t, b"\n");
    let line = read(&mut t).unwrap();
    assert_eq!(line.len(), INPUT);
    assert_eq!(&line[INPUT - 3..], b"xz\n");
    shown(&mut t);
    // too long to be rubbed out on the screen in one go: it starts afresh below
    for part in long.chunks(200) {
        typed(&mut t, part);
        shown(&mut t);
    }
    typed(&mut t, b"\x15");
    assert_eq!(shown(&mut t), b"^U\r\n");
}

#[test]
fn output_waits_for_the_master_and_leaves_room_for_the_echo() {
    let mut t = tty();
    let flood = [b'.'; 3 * OUTPUT];
    assert_eq!(t.write(&flood), Ok(OUTPUT - ECHO_ROOM));
    assert_eq!(t.write(b"."), Ok(0));
    assert!(!t.ready_slave().write && !t.drained());
    typed(&mut t, b"typed");
    let seen = shown(&mut t);
    assert!(seen.ends_with(b"..typed"));
    assert!(t.drained() && t.ready_slave().write);
    // a newline that becomes two bytes is not split
    let mut t = tty();
    assert_eq!(
        t.write(&flood[..OUTPUT - ECHO_ROOM - 1]),
        Ok(OUTPUT - ECHO_ROOM - 1)
    );
    assert_eq!(t.write(b"\n"), Ok(0));
    // an echo that does not fit is left out as a whole, the byte is not
    let mut t = tty();
    assert_eq!(t.write(&flood), Ok(OUTPUT - ECHO_ROOM));
    typed(&mut t, &[b'e'; ECHO_ROOM - 1]);
    typed(&mut t, b"\x01\n");
    assert_eq!(shown(&mut t).len(), OUTPUT - 1);
    assert_eq!(read(&mut t).unwrap().len(), ECHO_ROOM + 1);
}

#[test]
fn stop_and_start() {
    let mut t = tty();
    typed(&mut t, b"\x13");
    assert_eq!(t.write(b"later"), Ok(5));
    assert_eq!(shown(&mut t), b"");
    assert!(!t.ready_master().read);
    typed(&mut t, b"\x11");
    assert_eq!(shown(&mut t), b"later");
    // ^C, and switching the keys off, start it too
    typed(&mut t, b"\x13\x03");
    assert_eq!(shown(&mut t), b"^C");
    typed(&mut t, b"\x13");
    let mut set = t.settings();
    set.input &= !iflag::IXON;
    t.set_settings(set);
    assert_eq!(t.write(b"x"), Ok(1));
    assert_eq!(shown(&mut t), b"x");
    typed(&mut t, b"\x13\n");
    assert_eq!(read(&mut t).unwrap(), b"\x13\n");
    // one key for both
    let mut t = with(|s| s.keys[cc::VSTART] = 19);
    typed(&mut t, b"\x13");
    assert!(t.stopped);
    typed(&mut t, b"\x13");
    assert!(!t.stopped);
}

#[test]
fn raw_mode_passes_every_byte() {
    let mut t = raw(1, 0);
    let all: Vec<u8> = (0..=255).collect();
    assert_eq!(typed(&mut t, &all), 0);
    assert_eq!(read(&mut t).unwrap(), all);
    assert_eq!(shown(&mut t), b"");
    assert_eq!(t.write(&all), Ok(256));
    assert_eq!(shown(&mut t), all);
}

#[test]
fn how_long_a_raw_read_waits() {
    let mut b = [0; 4];
    // VMIN 0, VTIME 0: what is there
    let mut t = raw(0, 0);
    assert_eq!(t.read(&mut b, 50, 50), Read::Data(0));
    // VTIME alone: one byte or the time
    let mut t = raw(0, 2);
    assert_eq!(t.read(&mut b, 50, 50), Read::Wait(Some(250)));
    assert_eq!(t.read(&mut b, 50, 250), Read::Data(0));
    typed(&mut t, b"x");
    assert_eq!(t.read(&mut b, 50, 60), Read::Data(1));
    // VMIN alone: that many, or as many as the caller has room for
    let mut t = raw(3, 0);
    assert_eq!(t.read(&mut b, 0, 9999), Read::Wait(None));
    typed(&mut t, b"xy");
    assert!(!t.ready_slave().read);
    assert_eq!(t.read(&mut b, 0, 9999), Read::Wait(None));
    assert_eq!(t.read(&mut b[..2], 0, 0), Read::Data(2));
    typed(&mut t, b"xyzab");
    assert!(t.ready_slave().read);
    assert_eq!(t.read(&mut b, 0, 0), Read::Data(4));
    // both: the time runs between the bytes, not before the first
    let mut t = raw(3, 1);
    assert_eq!(t.read(&mut b, 0, 9999), Read::Wait(None));
    assert_eq!(t.type_in(b"x", 1000).unwrap().taken, 1);
    assert_eq!(t.read(&mut b, 0, 1050), Read::Wait(Some(1100)));
    assert_eq!(t.type_in(b"y", 1090).unwrap().taken, 1);
    assert_eq!(t.read(&mut b, 0, 1100), Read::Wait(Some(1190)));
    assert_eq!(t.read(&mut b, 0, 1190), Read::Data(2));
    // for a byte that was there before, from the call
    assert_eq!(t.type_in(b"z", 1200).unwrap().taken, 1);
    assert_eq!(t.read(&mut b, 5000, 5000), Read::Wait(Some(5100)));
    assert_eq!(t.read(&mut [], 0, 0), Read::Data(0));
}

#[test]
fn what_was_typed_survives_a_change_of_mode() {
    let canonical = tty().settings();
    let mut t = tty();
    typed(&mut t, b"one\nha\x04lf");
    t.set_settings(raw(1, 0).settings());
    assert_eq!(read(&mut t).unwrap(), b"one\nhalf");
    typed(&mut t, b"raw\x03");
    t.set_settings(canonical);
    // no end of line, but nothing that could still be edited either
    typed(&mut t, b"\x15x\n");
    assert_eq!(read(&mut t).unwrap(), b"raw\x03x\n");
}

#[test]
fn flushing() {
    let mut t = tty();
    for (what, left) in [
        (Flush::Input, (None, &b"outin\r\nha"[..])),
        (Flush::Output, (Some(b"in\n".to_vec()), b"")),
        (Flush::Both, (None, b"")),
    ] {
        assert_eq!(t.write(b"out"), Ok(3));
        typed(&mut t, b"in\nha");
        t.flush(what);
        assert_eq!((read(&mut t), &shown(&mut t)[..]), left, "{what:?}");
        t.flush(Flush::Both);
    }
}

#[test]
fn the_master_goes_away() {
    let mut t = tty();
    assert_eq!(t.write(b"unread"), Ok(6));
    typed(&mut t, b"typed\n");
    t.close_master();
    for _ in 0..2 {
        assert_eq!(read(&mut t).unwrap(), b"");
        assert_eq!(t.write(b"x"), Err(HungUp));
    }
    assert!(t.drained());
    let all = Ready {
        read: true,
        write: true,
        hangup: true,
    };
    assert_eq!(t.ready_slave(), all);
}

#[test]
fn the_programs_go_away() {
    let mut t = tty();
    typed(&mut t, b"\x13");
    assert_eq!(t.write(b"last words"), Ok(10));
    assert!(!t.ready_master().hangup);
    t.close_slave();
    let mut b = [0; 6];
    // stopped or not: nobody could start it again
    assert_eq!(t.take(&mut b), Taken::Data(6));
    assert_eq!(t.take(&mut b), Taken::Data(4));
    assert_eq!(t.take(&mut b), Taken::Closed);
    assert_eq!(t.type_in(b"x", 0), Err(HungUp));
    let all = Ready {
        read: true,
        write: true,
        hangup: true,
    };
    assert_eq!(t.ready_master(), all);
}

#[test]
fn the_settings_as_linux_has_them() {
    let d = Termios::default();
    let b = d.encode();
    // iflag, oflag, cflag, lflag, line, keys: 0, 1, 2 are ^C, ^\ and DEL
    assert_eq!(b[..4], 0x4500u32.to_le_bytes());
    assert_eq!(b[4..8], 5u32.to_le_bytes());
    assert_eq!(b[8..12], 0xbfu32.to_le_bytes());
    assert_eq!(b[12..16], 0x8a3bu32.to_le_bytes());
    assert_eq!(b[16..20], [0, 3, 28, 127]);
    assert_eq!(Termios::decode(&b), d);
    // what this terminal does not have is not kept
    let all = Termios::decode(&[0xff; 36]);
    assert_eq!(
        (all.input, all.output, all.local),
        (iflag::ALL, oflag::ALL, lflag::ALL)
    );
    assert_eq!(all.keys, [0xff; 19]);
    let w = Winsize {
        rows: 24,
        columns: 300,
        width: 1,
        height: 2,
    };
    assert_eq!(w.encode(), [24, 0, 44, 1, 1, 0, 2, 0]);
    assert_eq!(Winsize::decode(&w.encode()), w);
    let mut t = tty();
    assert!(t.set_size(w) && !t.set_size(w));
    assert_eq!(t.size(), w);
}

/// Offers the keys to a terminal, as login and the desktop's daemon do; the signals they sent.
fn pass_on(keys: &mut Keys, t: &mut Tty) -> u64 {
    let mut signals = 0;
    keys.offer(|k| {
        let r = t.type_in(k, 0).unwrap();
        signals = r.signals;
        r.taken
    });
    signals
}

#[test]
fn a_signal_gets_through_however_much_was_typed_before() {
    let (mut keys, mut t) = (Keys::default(), tty());
    let mut lost = 0;
    // four times what both have room for, in pieces, to a program that never reads
    for _ in 0..4 * (INPUT + KEYS) / 16 {
        lost += usize::from(!keys.typed(b"0123456789abcd\r\n"));
        assert_eq!(pass_on(&mut keys, &mut t), 0);
    }
    assert!(lost > 0 && !t.ready_master().write);
    // in the middle of a line that has a gap, too
    keys.typed(b"gap");
    keys.lost();
    // a new line starts behind it
    keys.typed(b"rest \x03first\rsecond\r");
    assert_eq!(pass_on(&mut keys, &mut t), 1 << SIGINT);
    assert!(keys.is_empty());
    assert_eq!(read(&mut t).unwrap(), b"first\n");
    assert_eq!(read(&mut t).unwrap(), b"second\n");
    assert!(read(&mut t).is_none());
    // nor is a signal lost that waits here when there is no room any more
    let mut keys = Keys::default();
    keys.typed(b"\x1a\x03\x03");
    for _ in 0..2 * KEYS {
        keys.typed(b"x");
    }
    keys.typed(b"\x1c");
    keys.offer(|k| {
        assert_eq!(k, b"\x1a\x03\x15\x1c");
        4
    });
    for b in [0x03, 0x1a, 0x1c].into_iter().cycle().take(3 * KEYS) {
        keys.typed(&[b]);
    }
    keys.offer(|k| {
        assert!(!k.contains(&b'x') && [0x03, 0x1a, 0x1c].iter().all(|b| k.contains(b)));
        0
    });
}

/// From the serial line to the signal, with a login that comes late: nothing is read before all was sent.
#[test]
fn a_signal_behind_a_paste_gets_through_when_nobody_was_quick_enough() {
    let mut line = conin::RxRing::new();
    let (mut keys, mut t) = (Keys::default(), tty());
    for b in [&[b'0'; 7000][..], b"\n\x03echo next\n"].concat() {
        line.push(b);
    }
    let mut signals = 0;
    while !line.is_empty() {
        if line.take_lost() {
            keys.lost();
        }
        let mut b = [0; 1024];
        let n = line.read(&mut b);
        keys.typed(&b[..n]);
        signals |= pass_on(&mut keys, &mut t);
    }
    assert_eq!(signals, 1 << SIGINT);
    // what followed the ^C was lost, and what is typed now is a line of its own
    for b in *b"rest\nwhole\n" {
        assert!(line.push(b));
    }
    let mut b = [0; 1024];
    let n = line.read(&mut b);
    keys.typed(&b[..n]);
    pass_on(&mut keys, &mut t);
    assert_eq!(read(&mut t).unwrap(), b"whole\n");
}

#[test]
fn a_whole_line_before_a_gap_is_passed_on() {
    let mut line = conin::RxRing::new();
    let (mut keys, mut t) = (Keys::default(), tty());
    for b in *b"echo one\nrm -rf /tmp" {
        line.push(b);
    }
    line.note_lost();
    for b in *b"/x\necho two\n" {
        line.push(b);
    }
    while !line.is_empty() {
        if line.take_lost() {
            keys.lost();
        }
        let mut b = [0; 1024];
        let n = line.read(&mut b);
        keys.typed(&b[..n]);
        pass_on(&mut keys, &mut t);
    }
    assert_eq!(read(&mut t).unwrap(), b"echo one\n");
    assert_eq!(read(&mut t).unwrap(), b"echo two\n");
    assert!(read(&mut t).is_none());
}

#[test]
fn a_line_with_a_gap_is_never_passed_on() {
    let (mut keys, mut t) = (Keys::default(), tty());
    keys.typed(b"rm old");
    pass_on(&mut keys, &mut t);
    keys.lost();
    assert!(keys.typed(b"files\recho whole\r"));
    pass_on(&mut keys, &mut t);
    assert_eq!(read(&mut t).unwrap(), b"echo whole\n");
    // the same when it is here that there is no room
    let mut keys = Keys::default();
    assert!(keys.typed(&[b'a'; KEYS]));
    assert!(!keys.typed(b"bc"));
    assert!(keys.typed(b"d\rwhole\r"));
    let mut got: Vec<u8> = Vec::new();
    keys.offer(|k| {
        got.extend(k);
        k.len()
    });
    assert_eq!(got, b"\x15whole\r");
}

#[test]
fn keys_wait_in_order_and_only_as_many_as_there_is_room_for() {
    let mut keys = Keys::default();
    for i in 0..10_000u32 {
        keys.typed(&[b'a' + (i % 26) as u8]);
        keys.offer(|k| {
            assert!(k.len() <= KEYS);
            0
        });
    }
    let mut keys = Keys::default();
    keys.typed(b"abcdef");
    keys.offer(|_| 2);
    keys.typed(b"gh");
    keys.offer(|k| {
        assert_eq!(k, b"cdefgh");
        usize::MAX
    });
    assert!(keys.is_empty());
    keys.offer(|_| panic!("there is nothing to offer"));
}

#[test]
fn the_reset_undoes_what_would_harm_the_next_user() {
    // the terminal's own echo shows a password, a locked keyboard types nothing
    for part in ["\x1b[12h", "\x1b[2l"] {
        assert!(RESET.contains(part), "{part:?}");
    }
}

#[test]
fn the_reset_is_whole_sequences_and_ends_on_a_new_line() {
    // CAN ends what was begun; behind it every ESC starts a sequence that has its final byte
    let rest = RESET.strip_prefix("\x18\x1b\\").unwrap();
    let rest = rest.strip_suffix("\r\n").unwrap();
    let mut parts = rest.split('\x1b');
    assert_eq!(parts.next(), Some(""));
    for p in parts {
        let p = p.trim_end_matches('\x0f');
        let whole = match p.strip_prefix('[') {
            Some(csi) => {
                let (last, params) = csi.as_bytes().split_last().unwrap();
                last.is_ascii_alphabetic() && params.iter().all(|b| b"?;0123456789".contains(b))
            }
            None => p == "(B" || p == ">",
        };
        assert!(whole, "{p:?}");
    }
}

#[test]
fn a_line_editor_gets_every_key_and_nothing_is_shown() {
    let mut t = with(|s| *s = s.for_line_editor());
    let all: Vec<u8> = (1..=255).collect();
    for &b in &all {
        assert_eq!(typed(&mut t, &[b]), 0);
        assert_eq!(read(&mut t).unwrap(), [b]);
    }
    assert_eq!(shown(&mut t), b"");
    // lines that it prints still start at the edge
    t.write(b"a\n").unwrap();
    assert_eq!(shown(&mut t), b"a\r\n");
    // a line that was typed for it is a line for the program that comes next
    let was = t.settings();
    typed(&mut t, b"next\r");
    t.set_settings(Termios::default());
    assert_eq!(t.settings().for_line_editor(), was);
    assert_eq!(read(&mut t).unwrap(), b"next\r");
}

/// The kernel masks interrupts while it types a piece of 256 bytes.
#[test]
fn a_piece_is_little_work_however_long_the_line_is() {
    const PIECE: usize = 256;
    let mut seed = 7u32;
    let mut next = |n: usize| {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
        (seed >> 16) as usize % n
    };
    let work = |t: &mut Tty, keys: &[u8]| {
        let before = ring::WORK.get();
        assert_eq!(t.type_in(keys, 0).unwrap().taken, keys.len());
        ring::WORK.get() - before
    };
    let full = || {
        let mut t = tty();
        typed(&mut t, &[b'x'; INPUT - 6]);
        t
    };
    // a tab is erased in the same time in a short line and in a long one
    let tabs = b"\t\x7f".repeat(PIECE / 2);
    let mut t = full();
    for _ in 0..256 {
        shown(&mut t); // so that there is room for the echo
        assert!(work(&mut t, &tabs) <= 64 * PIECE);
    }
    // and nothing is more than going through both buffers a few times
    let keys = b"x\t\x7f\x7f\x17\x15\x12\x12\x16\x03 \xc3\xa9\n";
    for round in 0..500 {
        let mut t = full();
        if round % 2 == 0 {
            t.set.local |= lflag::NOFLSH;
        }
        let some = &keys[..1 + next(keys.len())];
        let piece: Vec<u8> = (0..PIECE).map(|_| some[next(some.len())]).collect();
        let before = ring::WORK.get();
        t.type_in(&piece, 0).unwrap();
        let done = ring::WORK.get() - before;
        assert!(done <= 8 * (INPUT + OUTPUT), "{done} for {piece:?}");
    }
}

#[test]
fn a_line_that_is_printed_again_is_erased_where_it_is_now() {
    // behind the prompt the tab is 6 columns wide, in the new line 7
    let mut t = with(|s| s.output |= oflag::ONLCR);
    assert_eq!(t.write(b"$ "), Ok(2));
    typed(&mut t, b"a\tb\x12\x7f\x7f\x7fc\n");
    assert_eq!(read(&mut t).unwrap(), b"c\n");
    assert_eq!(screen(&shown(&mut t), 0), ["$ a     b^R", "c", ""]);
}
