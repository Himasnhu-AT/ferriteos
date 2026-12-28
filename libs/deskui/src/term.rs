//! Terminal scrollback and the line being typed.
use alloc::string::String;
use alloc::vec::Vec;

/// Most scrollback lines kept.
pub const MAX_LINES: usize = 1000;

/// What the Terminal window shows: wrapped scrollback lines (with an error flag), the prompt and
/// the input being edited.
#[derive(Debug, Clone, Default)]
pub struct TermBuf {
    pub lines: Vec<(String, bool)>,
    pub prompt: String,
    pub input: String,
    /// The unfinished last line of a byte stream (see [`TermBuf::feed`]) and the cursor in it.
    cur: Vec<char>,
    col: usize,
    /// Bytes of a UTF-8 sequence that a read cut in two.
    split: Vec<u8>,
}

impl TermBuf {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.lines.clear();
    }

    /// Forgets everything, including the unfinished line of a byte stream.
    pub fn reset(&mut self) {
        *self = TermBuf::default();
    }

    /// Feeds the bytes a program printed, as a terminal does: LF ends the line, CR returns to the
    /// start, BS moves the cursor back (the shell erases with BS SPACE BS), TAB goes to the next
    /// multiple of four columns, BEL and other control bytes do nothing, and a line that reaches
    /// `cols` wraps. UTF-8 may be split across calls; bytes that are not valid UTF-8 show as
    /// U+FFFD. The unfinished last line is kept in `prompt`, so the window shows it with the
    /// caret behind it; `input` stays empty.
    pub fn feed(&mut self, bytes: &[u8], cols: usize) {
        let cols = cols.max(1);
        self.split.extend_from_slice(bytes);
        let raw = core::mem::take(&mut self.split);
        let mut rest: &[u8] = &raw;
        while !rest.is_empty() {
            match core::str::from_utf8(rest) {
                Ok(s) => {
                    s.chars().for_each(|c| self.put(c, cols));
                    rest = &[];
                }
                Err(e) => {
                    let (ok, tail) = rest.split_at(e.valid_up_to());
                    // `ok` was validated by from_utf8 just now, so this cannot fail
                    core::str::from_utf8(ok)
                        .expect("validated prefix")
                        .chars()
                        .for_each(|c| self.put(c, cols));
                    match e.error_len() {
                        Some(n) => {
                            self.put('\u{fffd}', cols);
                            rest = &tail[n..];
                        }
                        None => {
                            // a sequence cut by the end of this read: wait for the rest
                            self.split = tail.to_vec();
                            rest = &[];
                        }
                    }
                }
            }
        }
        while self.cur.len() > self.col && self.cur.last() == Some(&' ') {
            self.cur.pop();
        }
        self.prompt = self.cur.iter().collect();
        self.input.clear();
    }

    fn commit(&mut self) {
        while self.cur.last() == Some(&' ') {
            self.cur.pop();
        }
        let line: String = self.cur.drain(..).collect();
        self.lines.push((line, false));
        self.col = 0;
        if self.lines.len() > MAX_LINES {
            self.lines.drain(..self.lines.len() - MAX_LINES);
        }
    }

    fn put(&mut self, c: char, cols: usize) {
        match c {
            '\n' => self.commit(),
            '\r' => self.col = 0,
            '\u{8}' => self.col = self.col.saturating_sub(1),
            '\t' => {
                // as the terminal behind it counts, which erases a tab with as many backspaces
                for _ in 0..8 - self.col % 8 {
                    self.put(' ', cols);
                }
            }
            c if c.is_control() => {}
            c => {
                if self.col >= cols {
                    self.commit();
                }
                if self.col < self.cur.len() {
                    self.cur[self.col] = c;
                } else {
                    self.cur.push(c);
                }
                self.col += 1;
            }
        }
    }

    /// Appends text, expanding tabs and wrapping at `cols` characters (a zero width is treated as
    /// one column, so the call always terminates). Only the last [`MAX_LINES`] lines are kept.
    pub fn push_text(&mut self, text: &str, err: bool, cols: usize) {
        let cols = cols.max(1);
        for raw in text.split('\n') {
            let line: String = raw.replace('\r', "").replace('\t', "    ");
            let chars: Vec<char> = line.chars().collect();
            if chars.is_empty() {
                self.lines.push((String::new(), err));
            }
            for part in chars.chunks(cols) {
                self.lines.push((part.iter().collect(), err));
            }
        }
        if self.lines.len() > MAX_LINES {
            self.lines.drain(..self.lines.len() - MAX_LINES);
        }
    }
}
