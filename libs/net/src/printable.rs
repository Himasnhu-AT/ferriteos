//! Makes what a server sent fit to be shown on a terminal.
//!
//! A terminal obeys control characters: escape sequences move the cursor, change what is on the screen
//! or its title, and some terminals answer to them as if somebody had typed. So a response that is
//! shown has a `?` in place of
//! - each control character except newline and tab: U+0000 to U+001F, U+007F and U+0080 to U+009F,
//!   which has a one-character form of what ESC [ begins. The carriage return of a CR LF is left out;
//! - each byte, or beginning of a character, that is not UTF-8: a terminal that does not expect UTF-8
//!   takes the bytes 0x80 to 0x9F for control characters.
//!
//! Text arrives in pieces that end anywhere, so what cannot be judged yet is kept for the next one.

/// Room that [`Printable::feed`] needs in its output to get on.
pub const MIN_OUT: usize = 4;

/// What stands for a character that is not shown.
const HIDDEN: u8 = b'?';

/// The filter, with what it keeps between two pieces: a CR, or the beginning of a character.
#[derive(Debug, Default)]
pub struct Printable {
    held: [u8; 4],
    n: usize,
}

impl Printable {
    /// Filters `data` into `out`, which has at least [`MIN_OUT`] bytes. Returns how much of `data` it
    /// took, all of it if `out` is large enough, and how much it wrote.
    pub fn feed(&mut self, data: &[u8], out: &mut [u8]) -> (usize, usize) {
        let mut at = 0;
        for (i, &b) in data.iter().enumerate() {
            // at most a character of four bytes, or a '?' for what was held and one more character
            if out.len() - at < MIN_OUT {
                return (i, at);
            }
            let mut put = |s: &[u8]| {
                out[at..at + s.len()].copy_from_slice(s);
                at += s.len();
            };
            if self.n > 0 && !self.goes_on(b) {
                self.n = 0;
                put(&[HIDDEN]);
            }
            self.held[self.n] = b;
            self.n += 1;
            let c = match core::str::from_utf8(&self.held[..self.n]) {
                Ok("\r") => continue,
                Ok("\r\n") => Some('\n'),
                Ok(s) => s.chars().next(),
                Err(e) if e.error_len().is_none() => continue,
                Err(_) => None,
            };
            self.n = 0;
            match c {
                Some(c) if c == '\n' || c == '\t' || !c.is_control() => {
                    put(c.encode_utf8(&mut [0; 4]).as_bytes());
                }
                _ => put(&[HIDDEN]),
            }
        }
        (data.len(), at)
    }

    /// Whether `b` belongs to what is held.
    fn goes_on(&self, b: u8) -> bool {
        if self.held[0] == b'\r' {
            return b == b'\n';
        }
        let mut c = self.held;
        c[self.n] = b;
        match core::str::from_utf8(&c[..=self.n]) {
            Ok(_) => true,
            Err(e) => e.error_len().is_none(),
        }
    }

    /// What is left to show when nothing more comes: the last character was cut off, or a CR.
    pub fn end(&mut self) -> &'static [u8] {
        match core::mem::take(&mut self.n) {
            0 => b"",
            _ => &[HIDDEN],
        }
    }
}

/// Hands all of `data` to `write`, which takes some of it at a time and returns how much, or a
/// negative error. A write that takes nothing would go on for ever: that is `stuck`.
pub fn write_all(
    mut data: &[u8],
    stuck: i64,
    mut write: impl FnMut(&[u8]) -> i64,
) -> Result<(), i64> {
    while !data.is_empty() {
        match write(data) {
            0 => return Err(stuck),
            e if e < 0 => return Err(e),
            n => data = data.get(n as usize..).ok_or(stuck)?,
        }
    }
    Ok(())
}
