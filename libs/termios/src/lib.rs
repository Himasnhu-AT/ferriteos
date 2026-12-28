//! What the two sides of a terminal and the programs on it have in common. Without a heap, so that every
//! program can use it; what a terminal does is in `libs/tty`.
//!
//! The settings of a terminal in the form Linux programs know: struct termios (36 bytes, as the kernel
//! has it on aarch64) and struct winsize (8 bytes).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod keys;
pub use keys::{KEYS, Keys, RESET};

pub mod iflag {
    pub const INLCR: u32 = 0o100;
    pub const IGNCR: u32 = 0o200;
    pub const ICRNL: u32 = 0o400;
    pub const IXON: u32 = 0o2000;
    pub const IUTF8: u32 = 0o40000;
    pub const ALL: u32 = INLCR | IGNCR | ICRNL | IXON | IUTF8;
}

pub mod oflag {
    pub const OPOST: u32 = 1;
    pub const ONLCR: u32 = 4;
    pub const ALL: u32 = OPOST | ONLCR;
}

pub mod lflag {
    pub const ISIG: u32 = 1;
    pub const ICANON: u32 = 2;
    pub const ECHO: u32 = 0o10;
    pub const ECHOE: u32 = 0o20;
    pub const ECHOK: u32 = 0o40;
    pub const ECHONL: u32 = 0o100;
    pub const NOFLSH: u32 = 0o200;
    pub const TOSTOP: u32 = 0o400;
    pub const ECHOCTL: u32 = 0o1000;
    pub const ECHOKE: u32 = 0o4000;
    pub const IEXTEN: u32 = 0o100000;
    pub const ALL: u32 =
        ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHONL | NOFLSH | TOSTOP | ECHOCTL | ECHOKE | IEXTEN;
}

/// Places in [Termios::keys].
pub mod cc {
    pub const VINTR: usize = 0;
    pub const VQUIT: usize = 1;
    pub const VERASE: usize = 2;
    pub const VKILL: usize = 3;
    pub const VEOF: usize = 4;
    pub const VTIME: usize = 5;
    pub const VMIN: usize = 6;
    pub const VSTART: usize = 8;
    pub const VSTOP: usize = 9;
    pub const VSUSP: usize = 10;
    pub const VEOL: usize = 11;
    pub const VREPRINT: usize = 12;
    pub const VWERASE: usize = 14;
    pub const VLNEXT: usize = 15;
    pub const VEOL2: usize = 16;
}

/// 38400 baud (there is no line, so no speed), 8 bits, receiver on: programs want to see something.
const LINE: u32 = 0o17 | 0o60 | 0o200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Termios {
    pub input: u32,
    pub output: u32,
    pub local: u32,
    pub keys: [u8; 19],
}

impl Default for Termios {
    fn default() -> Termios {
        use lflag::*;
        let mut keys = [0; 19];
        for (place, key) in [
            (cc::VINTR, 3),
            (cc::VQUIT, 28),
            (cc::VERASE, 127),
            (cc::VKILL, 21),
            (cc::VEOF, 4),
            (cc::VMIN, 1),
            (cc::VSTART, 17),
            (cc::VSTOP, 19),
            (cc::VSUSP, 26),
            (cc::VREPRINT, 18),
            (cc::VWERASE, 23),
            (cc::VLNEXT, 22),
        ] {
            keys[place] = key;
        }
        Termios {
            input: iflag::ICRNL | iflag::IXON | iflag::IUTF8,
            output: oflag::ALL,
            local: ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN,
            keys,
        }
    }
}

impl Termios {
    pub const SIZE: usize = 36;

    /// Settings that a terminal without a line does not have (parity, speeds) and the flags that this
    /// one does not know are left out: as POSIX has it, a program sees what it got when it reads the
    /// settings back.
    pub fn decode(b: &[u8; Self::SIZE]) -> Termios {
        let word = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let mut keys = [0; 19];
        keys.copy_from_slice(&b[17..]);
        Termios {
            input: word(0) & iflag::ALL,
            output: word(4) & oflag::ALL,
            local: word(12) & lflag::ALL,
            keys,
        }
    }

    /// These settings for a program that edits a line itself: every key reaches it at once and as it was
    /// typed, and none is shown or sends a signal. Output is not changed.
    pub fn for_line_editor(mut self) -> Termios {
        use iflag::{ICRNL, IGNCR, INLCR, IXON};
        use lflag::{ECHO, ECHONL, ICANON, IEXTEN, ISIG};
        self.input &= !(ICRNL | INLCR | IGNCR | IXON);
        self.local &= !(ICANON | ECHO | ECHONL | ISIG | IEXTEN);
        self.keys[cc::VMIN] = 1;
        self.keys[cc::VTIME] = 0;
        self
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0; Self::SIZE];
        for (i, word) in [self.input, self.output, LINE, self.local]
            .iter()
            .enumerate()
        {
            b[4 * i..4 * i + 4].copy_from_slice(&word.to_le_bytes());
        }
        // byte 16 is the line discipline, of which there is one: 0
        b[17..].copy_from_slice(&self.keys);
        b
    }
}

/// The size of the window, in characters and (if known) in pixels.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Winsize {
    pub rows: u16,
    pub columns: u16,
    pub width: u16,
    pub height: u16,
}

impl Winsize {
    pub const SIZE: usize = 8;

    pub fn decode(b: &[u8; Self::SIZE]) -> Winsize {
        let half = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        Winsize {
            rows: half(0),
            columns: half(2),
            width: half(4),
            height: half(6),
        }
    }

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0; Self::SIZE];
        for (i, half) in [self.rows, self.columns, self.width, self.height]
            .iter()
            .enumerate()
        {
            b[2 * i..2 * i + 2].copy_from_slice(&half.to_le_bytes());
        }
        b
    }
}
