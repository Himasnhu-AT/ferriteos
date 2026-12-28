//! A terminal: what lies between somebody who types and looks (the master side) and the programs of a
//! session (the slave side), as POSIX and Linux have it: line editing, echo, the keys that send
//! signals, flow control, raw mode with VMIN and VTIME, and who may read, write and change what.
//!
//! The kernel owns the waiting, the clock and the processes; this crate decides, and is tested on the
//! host. It never waits: each function says how much it took or what to wait for.
//!
//! - Memory is bounded: [INPUT] cells of typed input and [OUTPUT] bytes of output. The slave cannot use
//!   the last [ECHO_ROOM] bytes of the output, so typing is seen while a program writes. An echo that has
//!   no room at all is left out as a whole, never cut.
//! - A line that is being typed holds at most [INPUT] - 1 bytes and its end; more rings the bell.
//! - When programs do not read, typed input waits on the master side. The keys that send signals do not
//!   wait behind it: they throw it away in any case (unless NOFLSH is set).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

mod access;
mod ring;

pub use access::{Access, Caller, LENDERS, Owner, Refused, Use};
use ring::Ring;
pub use termios::{Termios, Winsize, cc, iflag, lflag, oflag};

/// Bytes of typed input that wait for a reader, the line that is being typed included.
pub const INPUT: usize = 4096;
/// Bytes of output that wait for the master.
pub const OUTPUT: usize = 4096;
/// What of [OUTPUT] is kept for the echo.
pub const ECHO_ROOM: usize = 512;

pub const SIGINT: u64 = 2;
pub const SIGQUIT: u64 = 3;
pub const SIGTSTP: u64 = 20;

/// A typed byte that ends a line.
const END: u16 = 1 << 8;
/// The end of input (^D): ends what was typed, and is no byte itself.
const EOF: u16 = 1 << 9;
/// Above the marks a cell of the line that is being typed has the columns that its echo takes (0 to 8), so
/// that a character is erased without a look at the ones before it.
const COLUMNS: u32 = 10;

/// What became of typed bytes.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Typed {
    /// This many were taken. The rest has no room until a program reads.
    pub taken: usize,
    /// A bit for each signal that the foreground group gets.
    pub signals: u64,
}

/// What a read by a program got.
#[derive(Debug, PartialEq, Eq)]
pub enum Read {
    /// This many bytes; none: the end of the input, or in raw mode with VMIN 0 nothing in time.
    Data(usize),
    /// Nothing yet: look again when there is new input, or at this time.
    Wait(Option<u64>),
}

/// What the master got.
#[derive(Debug, PartialEq, Eq)]
pub enum Taken {
    Data(usize),
    Empty,
    /// All was read and no program holds the terminal any more.
    Closed,
}

/// The other side is gone.
#[derive(Debug, PartialEq, Eq)]
pub struct HungUp;

/// What a side can do without waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ready {
    pub read: bool,
    pub write: bool,
    /// The other side is closed.
    pub hangup: bool,
}

/// Which waiting bytes to throw away (tcflush).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flush {
    Input,
    Output,
    Both,
}

pub struct Tty {
    set: Termios,
    size: Winsize,
    /// Typed bytes, oldest first; the first `done` of them can be read, the others are the line that is
    /// being typed.
    input: Ring<u16>,
    done: usize,
    output: Ring<u8>,
    /// The column behind the last byte of output, and the one behind the typed line if nothing else were
    /// written (for tabs).
    column: usize,
    line_end: usize,
    /// ^S was typed.
    stopped: bool,
    /// ^V was typed: the next byte is no key.
    literal: bool,
    /// When a byte was typed last, in the clock of the caller.
    typed_at: u64,
    master_closed: bool,
    slave_closed: bool,
}

fn cell(b: u8, columns: usize) -> u16 {
    u16::from(b) | (columns as u16) << COLUMNS
}

fn is_control(b: u8) -> bool {
    b < 0x20 || b == 0x7f
}

impl Tty {
    pub fn new(size: Winsize) -> Tty {
        Tty {
            set: Termios::default(),
            size,
            input: Ring::new(INPUT),
            done: 0,
            output: Ring::new(OUTPUT),
            column: 0,
            line_end: 0,
            stopped: false,
            literal: false,
            typed_at: 0,
            master_closed: false,
            slave_closed: false,
        }
    }

    pub fn settings(&self) -> Termios {
        self.set
    }

    pub fn size(&self) -> Winsize {
        self.size
    }

    /// Whether the size is another one than before.
    pub fn set_size(&mut self, size: Winsize) -> bool {
        core::mem::replace(&mut self.size, size) != size
    }

    /// Changes the settings. What was typed can be read afterwards, whole lines or not.
    pub fn set_settings(&mut self, set: Termios) {
        let was = self.canonical();
        self.set = set;
        self.literal = false;
        if !self.flow() {
            self.stopped = false;
        }
        if was != self.canonical() {
            if was {
                self.input.retain(|c| c & EOF == 0);
            }
            self.done = self.input.len();
            self.line_end = self.column;
        }
    }

    pub fn flush(&mut self, what: Flush) {
        if what != Flush::Output {
            self.input.clear();
            self.done = 0;
            self.literal = false;
            self.line_end = self.column;
        }
        if what != Flush::Input {
            self.output.clear();
        }
    }

    /// The master has read all output.
    pub fn drained(&self) -> bool {
        self.output.len() == 0 || self.master_closed
    }

    /// The last holder of the master is gone: nobody types or looks any more.
    pub fn close_master(&mut self) {
        self.master_closed = true;
        self.flush(Flush::Both);
    }

    /// The last program that held the terminal is gone.
    pub fn close_slave(&mut self) {
        self.slave_closed = true;
        self.flush(Flush::Input);
    }

    fn local(&self, flag: u32) -> bool {
        self.set.local & flag != 0
    }

    fn canonical(&self) -> bool {
        self.local(lflag::ICANON)
    }

    fn flow(&self) -> bool {
        self.set.input & iflag::IXON != 0
    }

    /// Is `b` the key for `what`? A key that is 0 is switched off.
    fn is(&self, b: u8, what: usize) -> bool {
        b != 0 && self.set.keys[what] == b
    }

    fn signal(&self, b: u8) -> Option<u64> {
        if !self.local(lflag::ISIG) {
            return None;
        }
        [
            (cc::VINTR, SIGINT),
            (cc::VQUIT, SIGQUIT),
            (cc::VSUSP, SIGTSTP),
        ]
        .into_iter()
        .find_map(|(key, sig)| self.is(b, key).then_some(sig))
    }

    /// Somebody types `data` at the time `now` (ms).
    pub fn type_in(&mut self, data: &[u8], now: u64) -> Result<Typed, HungUp> {
        if self.slave_closed {
            return Err(HungUp);
        }
        let mut signals = 0;
        let mut bell = false;
        let mut i = 0;
        while let Some(&b) = data.get(i) {
            match self.key(b, &mut signals) {
                Key::Taken => {}
                Key::Bell => bell = true,
                Key::Full => {
                    let mut literal = self.literal;
                    let Some(skip) = self.next_signal(&data[i..], &mut literal) else {
                        break;
                    };
                    self.literal = false;
                    i += skip;
                    continue;
                }
            }
            self.typed_at = now;
            i += 1;
        }
        if bell {
            self.echo(b"\x07");
        }
        Ok(Typed { taken: i, signals })
    }

    /// For the pieces of a longer text, once [Tty::type_in] has no room for the next byte: looks in
    /// `part` for a key that sends a signal, and goes on from there. Nothing is taken if there is none.
    /// `literal` is None for the piece that begins with that byte and is then handed from piece to piece.
    pub fn type_behind(
        &mut self,
        part: &[u8],
        literal: &mut Option<bool>,
        now: u64,
    ) -> Result<Typed, HungUp> {
        let mut quoted = literal.unwrap_or(self.literal);
        let Some(skip) = self.next_signal(part, &mut quoted) else {
            *literal = Some(quoted);
            return if self.slave_closed {
                Err(HungUp)
            } else {
                Ok(Typed::default())
            };
        };
        self.literal = false;
        let mut typed = self.type_in(&part[skip..], now)?;
        typed.taken += skip;
        Ok(typed)
    }

    /// Where in `rest`, which has no room, the next key is that sends a signal and so throws away what is
    /// before it. `literal`: the byte before it was ^V.
    fn next_signal(&self, rest: &[u8], literal: &mut bool) -> Option<usize> {
        if self.local(lflag::NOFLSH) {
            return None;
        }
        for (i, &b) in rest.iter().enumerate() {
            if *literal {
                *literal = false;
            } else if self.signal(b).is_some() {
                return Some(i);
            } else {
                *literal = self.local(lflag::IEXTEN) && self.is(b, cc::VLNEXT);
            }
        }
        None
    }

    fn key(&mut self, b: u8, signals: &mut u64) -> Key {
        if self.literal {
            let k = self.store(b, 0);
            if k == Key::Full {
                return k;
            }
            self.literal = false;
            if k == Key::Taken {
                self.echo_typed(b);
            }
            return k;
        }
        if self.flow() {
            if self.is(b, cc::VSTOP) {
                // one key for both switches
                self.stopped = !(self.stopped && self.is(b, cc::VSTART));
                return Key::Taken;
            }
            if self.is(b, cc::VSTART) {
                self.stopped = false;
                return Key::Taken;
            }
        }
        if let Some(sig) = self.signal(b) {
            if !self.local(lflag::NOFLSH) {
                self.flush(Flush::Both);
            }
            self.stopped = false;
            self.echo_typed(b);
            *signals |= 1 << sig;
            return Key::Taken;
        }
        let b = match b {
            b'\r' if self.set.input & iflag::IGNCR != 0 => return Key::Taken,
            b'\r' if self.set.input & iflag::ICRNL != 0 => b'\n',
            b'\n' if self.set.input & iflag::INLCR != 0 => b'\r',
            b => b,
        };
        if self.local(lflag::IEXTEN) && self.is(b, cc::VLNEXT) {
            self.literal = true;
            if self.local(lflag::ECHO) && self.local(lflag::ECHOCTL) {
                self.echo(b"^\x08");
            }
            return Key::Taken;
        }
        if self.canonical()
            && let Some(k) = self.line_key(b)
        {
            return k;
        }
        let k = self.store(b, 0);
        if k == Key::Taken {
            self.echo_typed(b);
        }
        k
    }

    /// The keys that edit or end a line.
    fn line_key(&mut self, b: u8) -> Option<Key> {
        let extended = self.local(lflag::IEXTEN);
        if self.is(b, cc::VERASE) {
            self.erase_char();
        } else if extended && self.is(b, cc::VWERASE) {
            self.erase_word();
        } else if self.is(b, cc::VKILL) {
            self.erase_line(b);
        } else if extended && self.is(b, cc::VREPRINT) {
            self.print_again(b);
        } else if self.is(b, cc::VEOF) {
            return Some(self.store(0, EOF));
        } else if b == b'\n' || self.is(b, cc::VEOL) || extended && self.is(b, cc::VEOL2) {
            let k = self.store(b, END);
            if k == Key::Taken {
                self.echo_typed(b);
                self.line_end = self.column;
            }
            return Some(k);
        } else {
            return None;
        }
        Some(Key::Taken)
    }

    fn store(&mut self, b: u8, mark: u16) -> Key {
        let ends = mark != 0;
        if !self.canonical() {
            if !self.input.push(u16::from(b)) {
                return Key::Full;
            }
            self.done += 1;
            return Key::Taken;
        }
        // the last place is for the end of the line
        if self.input.room() < if ends { 1 } else { 2 } {
            return if self.done == 0 { Key::Bell } else { Key::Full };
        }
        if self.done == self.input.len() {
            self.line_end = self.column;
        }
        let columns = self.width(b);
        self.input.push(cell(b, columns) | mark);
        self.line_end += columns;
        if ends {
            self.done = self.input.len();
        }
        Key::Taken
    }

    /// The columns that the echo of `b` takes behind the typed line.
    fn width(&self, b: u8) -> usize {
        let utf8 = self.set.input & iflag::IUTF8 != 0;
        match b {
            b'\t' => 8 - self.line_end % 8,
            _ if is_control(b) => 2 * usize::from(self.local(lflag::ECHOCTL)),
            0x80..=0xbf if utf8 => 0,
            _ => 1,
        }
    }

    /// Takes the last character off the line (all its bytes) and returns its columns.
    fn pop(&mut self) -> Option<usize> {
        let utf8 = self.set.input & iflag::IUTF8 != 0;
        let mut columns = 0;
        loop {
            if self.input.len() == self.done {
                return None;
            }
            let last = self.input.pop_last()?;
            columns += usize::from(last >> COLUMNS);
            let more = utf8 && last & 0xc0 == 0x80 && self.input.len() > self.done;
            if !more {
                break;
            }
        }
        self.line_end = self.line_end.saturating_sub(columns);
        Some(columns)
    }

    fn rub_out(&mut self, columns: usize) {
        if self.local(lflag::ECHO) && self.local(lflag::ECHOE) {
            for _ in 0..columns {
                self.echo(b"\x08 \x08");
            }
        }
    }

    fn erase_char(&mut self) {
        let Some(columns) = self.pop() else {
            return;
        };
        if self.local(lflag::ECHOE) {
            self.rub_out(columns);
        } else {
            self.echo_typed(self.set.keys[cc::VERASE]);
        }
    }

    /// The last word and what is behind it. A word is letters, digits and '_', and every byte that is not
    /// ASCII.
    fn erase_word(&mut self) {
        let mut in_word = false;
        while self.input.len() > self.done {
            let last = self.input.get(self.input.len() - 1) as u8;
            let part = last.is_ascii_alphanumeric() || last == b'_' || last >= 0x80;
            if in_word && !part {
                break;
            }
            in_word |= part;
            let Some(columns) = self.pop() else {
                break;
            };
            self.rub_out(columns);
        }
    }

    fn erase_line(&mut self, key: u8) {
        let mut columns = 0;
        while let Some(w) = self.pop() {
            columns += w;
        }
        let rub = self.local(lflag::ECHOE) && self.local(lflag::ECHOKE);
        if rub && 3 * columns <= self.output.room() {
            self.rub_out(columns);
        } else if self.local(lflag::ECHOK) {
            self.echo_typed(key);
            if self.local(lflag::ECHO) {
                self.echo(b"\n");
            }
        }
    }

    fn print_again(&mut self, key: u8) {
        let len = self.input.len();
        if !self.local(lflag::ECHO) || len - self.done > self.output.room() {
            return;
        }
        self.echo_typed(key);
        self.echo(b"\n");
        self.line_end = self.column;
        for i in self.done..len {
            // it begins in another column now, so its tabs are as wide as that makes them
            let old = self.input.get(i);
            let columns = self.width(old as u8);
            self.input
                .set(i, cell(old as u8, columns) | old & (END | EOF));
            self.line_end += columns;
            self.echo_typed(old as u8);
        }
    }

    /// The echo of a typed byte.
    fn echo_typed(&mut self, b: u8) {
        let on = self.local(lflag::ECHO);
        if b == b'\n' {
            if on || self.canonical() && self.local(lflag::ECHONL) {
                self.echo(b"\n");
            }
        } else if on {
            if is_control(b) && b != b'\t' && self.local(lflag::ECHOCTL) {
                self.echo(&[b'^', b ^ 0x40]);
            } else {
                self.echo(&[b]);
            }
        }
    }

    /// Puts `bytes` into the output, all or none.
    fn echo(&mut self, bytes: &[u8]) {
        let need: usize = bytes.iter().map(|&b| self.printed(b)).sum();
        if need <= self.output.room() {
            for &b in bytes {
                self.print(b);
            }
        }
    }

    fn newline_becomes_two(&self) -> bool {
        self.set.output & (oflag::OPOST | oflag::ONLCR) == oflag::OPOST | oflag::ONLCR
    }

    /// How many bytes `b` becomes in the output.
    fn printed(&self, b: u8) -> usize {
        1 + usize::from(b == b'\n' && self.newline_becomes_two())
    }

    /// The caller has checked that there is room.
    fn print(&mut self, b: u8) {
        match b {
            b'\n' if self.newline_becomes_two() => {
                self.output.push(b'\r');
                self.column = 0;
            }
            b'\r' => self.column = 0,
            0x08 => self.column = self.column.saturating_sub(1),
            b'\t' => self.column = (self.column / 8 + 1) * 8,
            _ if is_control(b) || b & 0xc0 == 0x80 => {}
            _ => self.column += 1,
        }
        // only the place within eight columns matters
        if self.column >= 1 << 20 {
            self.column -= 1 << 20;
        }
        self.output.push(b);
    }

    /// A program writes: returns how many bytes were taken; 0: there is no room now.
    pub fn write(&mut self, data: &[u8]) -> Result<usize, HungUp> {
        if self.master_closed {
            return Err(HungUp);
        }
        let mut n = 0;
        for &b in data {
            if self.output.room() < ECHO_ROOM + self.printed(b) {
                break;
            }
            self.print(b);
            n += 1;
        }
        if n > 0 && self.input.len() == self.done {
            self.line_end = self.column;
        }
        Ok(n)
    }

    /// A program that began to read at `since` reads at the time `now` (ms).
    pub fn read(&mut self, out: &mut [u8], since: u64, now: u64) -> Read {
        if self.master_closed || out.is_empty() {
            return Read::Data(0);
        }
        if self.canonical() {
            return if self.done == 0 {
                Read::Wait(None)
            } else {
                Read::Data(self.read_line(out))
            };
        }
        let min = usize::from(self.set.keys[cc::VMIN]);
        let time = u64::from(self.set.keys[cc::VTIME]) * 100;
        let enough = min.clamp(1, out.len());
        if self.done < enough {
            // with VMIN the time runs from the last byte, without it from the call
            let until = match (min, self.done) {
                (0, _) => Some(since.saturating_add(time)),
                (_, 0) => None,
                _ if time == 0 => None,
                _ => Some(self.typed_at.max(since).saturating_add(time)),
            };
            match until {
                Some(t) if t <= now => {}
                until => return Read::Wait(until),
            }
        }
        let n = self.done.min(out.len());
        for b in &mut out[..n] {
            *b = self.input.pop_first() as u8;
        }
        self.done -= n;
        Read::Data(n)
    }

    /// At most one line. `done` is not 0.
    fn read_line(&mut self, out: &mut [u8]) -> usize {
        let mut n = 0;
        while self.done > 0 {
            // an end of input behind the last byte that fits goes with it: it is not a second one
            let next = self.input.get(0);
            if n == out.len() && next & EOF == 0 {
                break;
            }
            self.input.pop_first();
            self.done -= 1;
            if next & EOF != 0 {
                break;
            }
            out[n] = next as u8;
            n += 1;
            if next & END != 0 {
                break;
            }
        }
        n
    }

    /// The master reads what the programs wrote and the echo.
    pub fn take(&mut self, out: &mut [u8]) -> Taken {
        let n = if self.stopped && !self.slave_closed {
            0
        } else {
            self.output.len().min(out.len())
        };
        for b in &mut out[..n] {
            *b = self.output.pop_first();
        }
        match n {
            0 if self.slave_closed && self.output.len() == 0 => Taken::Closed,
            0 => Taken::Empty,
            n => Taken::Data(n),
        }
    }

    pub fn ready_slave(&self) -> Ready {
        let least = if self.canonical() || self.set.keys[cc::VTIME] != 0 {
            1
        } else {
            usize::from(self.set.keys[cc::VMIN]).max(1)
        };
        Ready {
            read: self.done >= least || self.master_closed,
            write: self.output.room() >= ECHO_ROOM + 2 || self.master_closed,
            hangup: self.master_closed,
        }
    }

    pub fn ready_master(&self) -> Ready {
        let waits = self.output.len() != 0 && !self.stopped;
        Ready {
            read: waits || self.slave_closed,
            // a line that is too long is taken and rings the bell
            write: self.input.room() >= 2 || self.done == 0 || self.slave_closed,
            hangup: self.slave_closed,
        }
    }
}

#[derive(PartialEq, Eq)]
enum Key {
    Taken,
    /// Thrown away: the line is full.
    Bell,
    /// No room until a program reads.
    Full,
}

#[cfg(test)]
mod tests;
