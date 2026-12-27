//! Drives a terminal from both sides with arbitrary bytes and settings. Nothing may panic, take more
//! than it was given, or be stuck when the other side has taken everything.
#![no_main]
use libfuzzer_sys::fuzz_target;
use tty::{Flush, Read, Taken, Termios, Tty, Winsize};

fuzz_target!(|data: &[u8]| {
    let mut t = Tty::new(Winsize::default());
    let mut now = 0u64;
    let mut rest = data;
    while let [op, len, tail @ ..] = rest {
        let (part, after) = tail.split_at(usize::from(*len).min(tail.len()));
        rest = after;
        now += u64::from(*len);
        let mut out = [0; 300];
        match op % 8 {
            0 | 1 => {
                // up to 16 times the same, to fill the buffers
                for _ in 0..op / 16 {
                    let typed = t.type_in(part, now).expect("the slave is open");
                    assert!(typed.taken <= part.len());
                }
                if t.type_in(part, now).is_ok_and(|typed| typed.taken == 0) {
                    let mut literal = None;
                    for piece in part.chunks(7) {
                        let typed = t.type_behind(piece, &mut literal, now);
                        let typed = typed.expect("the slave is open");
                        assert!(typed.taken <= piece.len());
                        if typed.taken > 0 {
                            break;
                        }
                    }
                }
            }
            2 => {
                for _ in 0..op / 16 {
                    assert!(t.write(part).expect("the master is open") <= part.len());
                }
            }
            3 => {
                if let Read::Data(n) = t.read(&mut out[..part.len()], now, now) {
                    assert!(n <= part.len());
                }
            }
            4 => {
                if let Taken::Data(n) = t.take(&mut out[..part.len()]) {
                    assert!((1..=part.len()).contains(&n));
                }
            }
            5 => {
                let mut b = [0; Termios::SIZE];
                b[..part.len().min(36)].copy_from_slice(&part[..part.len().min(36)]);
                let set = Termios::decode(&b);
                assert_eq!(Termios::decode(&set.encode()), set);
                t.set_settings(set);
            }
            6 => t.flush([Flush::Input, Flush::Output, Flush::Both][usize::from(op / 8) % 3]),
            _ => t.set_settings(Termios::default()),
        }
        let (slave, master) = (t.ready_slave(), t.ready_master());
        assert!(!slave.hangup && !master.hangup);
    }
    // with sane settings everything can be read and written to the end
    t.set_settings(Termios::default());
    let mut out = [0; 300];
    while let Read::Data(_) = t.read(&mut out, now, now) {}
    while let Taken::Data(_) = t.take(&mut out) {}
    assert_eq!(t.type_in(b"\x03x\n", now).map(|r| r.taken), Ok(3));
    assert_eq!(t.read(&mut out, now, now), Read::Data(2));
    t.close_slave();
    while let Taken::Data(_) = t.take(&mut out) {}
    assert_eq!(t.take(&mut out), Taken::Closed);
});
