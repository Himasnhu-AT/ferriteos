//! What the program between a keyboard and a terminal needs, whether the keyboard is a serial line or a
//! window: a place for keys that the terminal has no room for, and how to leave a screen as it was.

/// Most keys that wait here, besides those that wait in the terminal.
pub const KEYS: usize = 1024;
/// Erases the line that is being typed, for a line editor as for a terminal.
const KILL: u8 = 0x15;

/// Is it a key that sends a signal: ^C, ^Z or ^\?
const fn signals(b: u8) -> bool {
    matches!(b, 0x03 | 0x1a | 0x1c)
}

/// Keys that the terminal has not taken yet, because no program reads them.
///
/// The keyboard is read all the time, so that a key that sends a signal gets through (see
/// `type_in` in `libs/tty`). When there is no room any more, or keys were lost before they came here, a line
/// has a gap: it is never handed on. What was typed of it is erased, and the rest is dropped, up to the end
/// of the line or to one of ^C, ^Z and ^\, which end a line too and are always handed on.
///
/// A password may be among the keys: what was handed on or dropped is overwritten.
pub struct Keys {
    /// The first `len` of these wait, the others are 0.
    waiting: [u8; KEYS],
    len: usize,
    gap: bool,
}

impl Default for Keys {
    fn default() -> Keys {
        Keys {
            waiting: [0; KEYS],
            len: 0,
            gap: false,
        }
    }
}

impl Keys {
    /// There is room: `len` is less than [KEYS].
    fn push(&mut self, b: u8) {
        self.waiting[self.len] = b;
        self.len += 1;
    }

    /// Leaves the first `len` keys.
    fn shorten(&mut self, len: usize) {
        self.waiting[len..self.len].fill(0);
        self.len = len;
    }

    /// Takes what was typed. False if something of it was lost just now.
    pub fn typed(&mut self, data: &[u8]) -> bool {
        let mut whole = true;
        for &b in data {
            if self.len == KEYS && (!self.gap || signals(b)) {
                self.lost();
                whole = false;
            }
            if signals(b) {
                self.gap = false;
            }
            if !self.gap {
                self.push(b);
            } else if matches!(b, b'\r' | b'\n') {
                self.gap = false;
            }
        }
        whole
    }

    /// Some keys were lost.
    pub fn lost(&mut self) {
        if self.len == KEYS {
            // of all that waits only the signals stay, each once
            let mut kept = 0;
            for i in 0..KEYS {
                let b = self.waiting[i];
                if signals(b) && !self.waiting[..kept].contains(&b) {
                    self.waiting[kept] = b;
                    kept += 1;
                }
            }
            self.shorten(kept);
        }
        self.push(KILL);
        self.gap = true;
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Hands the keys to `take`, which says how many it took.
    pub fn offer(&mut self, take: impl FnOnce(&[u8]) -> usize) {
        if self.len > 0 {
            let n = take(&self.waiting[..self.len]).min(self.len);
            self.waiting.copy_within(n..self.len, 0);
            self.shorten(self.len - n);
        }
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.shorten(0);
        core::hint::black_box(&self.waiting);
    }
}

/// Undoes what the programs of a session may have done to a serial terminal, whose next user is
/// somebody else, and goes to its last line: ends an unfinished sequence; the first screen, the whole of
/// it scrolling, no origin mode and no margins at the sides; no colours, the plain character set, a visible
/// cursor, lines that wrap, no insert mode; a keyboard that is not locked, and no echo of the terminal's own,
/// which would show the next password; keys that send what they always send, and no reports of the mouse, of
/// the focus or around pasted text.
///
/// The text stays, and the title of a window: nothing can put that back.
pub const RESET: &str = "\x18\x1b\\\x1b[?1047l\x1b[?6l\x1b[?69l\x1b[r\x1b[m\x1b(B\x0f\x1b[?25h\x1b[?5l\x1b[?7h\x1b[2l\x1b[4l\x1b[12h\x1b[20l\x1b[?1l\x1b>\x1b[?9l\x1b[?1000;1002;1003;1004;1006;2004l\x1b[999;1H\r\n";
