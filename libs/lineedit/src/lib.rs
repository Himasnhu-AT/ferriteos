//! Line editing for the text console, in user space: the kernel's console-read call hands over raw
//! bytes (CR for Enter, DEL or BS for backspace), and everything else happens here.
//!
//! [LineEditor] is a byte-at-a-time state machine; [LineReader] drives it from a [Console]
//! (reads in chunks, so bytes that arrive after a newline are kept for the next line).
//!
//! Rules, all explicit:
//! - The line has a cursor. Printable ASCII is inserted at the cursor; DEL and BS erase the
//!   character before it; the Delete key (CSI 3 ~) erases the one under it; ^U erases the whole
//!   line; ^C abandons it ([Outcome::Interrupted]); ^D on an empty line is end of input
//!   ([Outcome::Eof]).
//! - Left and Right (CSI D, CSI C, SS3 D, SS3 C), Home and End (CSI H, CSI F, CSI 1 ~, 4 ~, 7 ~,
//!   8 ~, SS3 H, SS3 F, ^A, ^E) move the cursor. Any other escape sequence, including every CSI
//!   with a modifier parameter such as ESC [ 1 ; 5 C, is consumed without effect.
//! - CR, LF and CR LF each end a line once (a CR LF pair is not two lines).
//! - A line longer than the limit, or containing a byte the editor does not accept (non-ASCII,
//!   control characters such as TAB), is never returned truncated or repaired: it ends with
//!   [Outcome::Rejected] when Enter is pressed. An insert beyond the limit is refused and marks
//!   the line TooLong. Erasing does not clear the mark; only ^U does.
//! - Echo is exact mid-line: edits in the middle of the line redraw it (BS back to the start,
//!   reprint, blank leftover columns, BS back to the cursor). With echo off (passwords) nothing is
//!   echoed except the final newline.
//! - History is opt-in ([LineEditor::enable_history], [LineReader::with_history]): the last 16
//!   different-from-their-predecessor non-empty lines that ended with [Outcome::Line]. Up (CSI A,
//!   SS3 A, ^P) goes to the previous entry, Down (CSI B, ^N) to the next; the line being typed is
//!   kept as a draft and comes back when Down passes the newest entry. The cursor goes to the end
//!   of a recalled line. History is neither recorded nor navigable while echo is off, and
//!   navigation is refused (bell) while the line carries a rejection mark (^U first). Without
//!   history, Up and Down are consumed without effect and ^P and ^N are control rejects.
//! - Tab completion is opt-in ([LineEditor::set_completion], [LineReader::read_line_with]): the
//!   word before the cursor (it starts after a space or one of the characters ;|&<>( ) goes to a
//!   [Completer], with the line in front of it. A word containing a quote, backslash, dollar,
//!   backtick or glob character is never completed (bell). Candidates must start with the word, else the completer is faulty (bell, no change).
//!   No candidate: bell. A common prefix longer than the word is inserted; a single candidate is
//!   inserted plus a space unless it ends with '/'. Otherwise the candidates are listed and the
//!   prompt and line redrawn. An insert that would exceed the limit is refused with a bell.
//!   Completion never runs with echo off (Tab is then a control reject, as without completion).
#![no_std]
#![forbid(unsafe_code)]

/// Largest line limit a [LineEditor] can be configured with.
pub const CAP: usize = 1024;
/// Number of lines the history keeps.
pub const HISTORY_MAX: usize = 16;
/// Most candidates a [Matches] holds.
pub const MATCHES_MAX: usize = 64;
/// Longest candidate a [Matches] accepts, in bytes.
pub const MATCH_LEN: usize = 64;

const BEL: u8 = 7;
const BS: u8 = 8;
const TAB: u8 = 9;
const LF: u8 = b'\n';
const CR: u8 = b'\r';
const ESC: u8 = 0x1b;
const DEL: u8 = 0x7f;
const CTRL_A: u8 = 1;
const CTRL_C: u8 = 3;
const CTRL_D: u8 = 4;
const CTRL_E: u8 = 5;
const CTRL_N: u8 = 14;
const CTRL_P: u8 = 16;
const CTRL_U: u8 = 21;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    TooLong,
    NotAscii,
    Control,
}

/// How a finished line ended (what [LineReader::read_line] returns).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Done {
    /// A complete line is available from [LineReader::line].
    Line,
    /// Enter was pressed on a line that must not be used.
    Rejected(Reject),
    /// ^C: the line was abandoned.
    Interrupted,
    /// ^D on an empty line.
    Eof,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Keep feeding bytes.
    Pending,
    /// Tab was pressed with completion enabled (and echo on): call [LineEditor::complete], then
    /// keep feeding bytes. The line is not finished.
    Complete,
    /// A complete line is available from [LineEditor::line].
    Line,
    /// Enter was pressed on a line that must not be used.
    Rejected(Reject),
    /// ^C: the line was abandoned.
    Interrupted,
    /// ^D on an empty line.
    Eof,
}

/// What to show for one input byte. The variants that print the line take it from the argument
/// of [Echo::emit] (the editor's line after the step), so an Echo stays small and Copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Echo {
    None,
    Byte(u8),
    /// Move the cursor back over n characters and blank them (BS SPACE BS each). Cursor at the
    /// end of the line.
    Erase(usize),
    /// Move the cursor left n columns (BS each).
    Back(usize),
    /// Print line[from..to] (moves the cursor right over them).
    Reprint {
        from: usize,
        to: usize,
    },
    /// Redraw after a mid-line edit: BS back to the line start (back columns), print the whole
    /// line, blank blank leftover columns, BS back so the cursor is at column cursor.
    Redraw {
        back: usize,
        cursor: usize,
        blank: usize,
    },
    /// ^C and a newline.
    Interrupt,
    Newline,
}

fn put_n<F: FnMut(&[u8])>(f: &mut F, b: u8, n: usize) {
    let chunk = [b; 8];
    let mut left = n;
    while left > 0 {
        let k = left.min(chunk.len());
        f(&chunk[..k]);
        left -= k;
    }
}

fn put_bytes<F: FnMut(&[u8])>(f: &mut F, s: &[u8]) {
    for c in s.chunks(16) {
        f(c);
    }
}

impl Echo {
    /// Emits the bytes through f in pieces of at most 16 bytes. line is the editor's current line
    /// (its bytes), which the printing variants read; a variant that reaches past it is a bug and
    /// panics.
    pub fn emit(&self, line: &[u8], mut f: impl FnMut(&[u8])) {
        match *self {
            Echo::None => {}
            Echo::Byte(b) => f(&[b]),
            Echo::Erase(n) => {
                for _ in 0..n {
                    f(&[BS, b' ', BS]);
                }
            }
            Echo::Back(n) => put_n(&mut f, BS, n),
            Echo::Reprint { from, to } => {
                assert!(
                    from <= to && to <= line.len(),
                    "echo reprint outside the line"
                );
                put_bytes(&mut f, &line[from..to]);
            }
            Echo::Redraw {
                back,
                cursor,
                blank,
            } => {
                assert!(cursor <= line.len(), "echo cursor outside the line");
                put_n(&mut f, BS, back);
                put_bytes(&mut f, line);
                put_n(&mut f, b' ', blank);
                put_n(&mut f, BS, line.len() + blank - cursor);
            }
            Echo::Interrupt => f(b"^C\n"),
            Echo::Newline => f(b"\n"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    pub echo: Echo,
    pub outcome: Outcome,
}

fn pend(echo: Echo) -> Step {
    Step {
        echo,
        outcome: Outcome::Pending,
    }
}

/// Why [Matches::push] refused a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchesFull {
    /// Already [MATCHES_MAX] candidates.
    Full,
    /// Longer than [MATCH_LEN] bytes.
    TooLong,
    /// Contains a byte outside printable ASCII (0x20..=0x7e).
    NotPrintable,
}

/// Candidates for a completion: fixed capacity, no allocation.
pub struct Matches {
    items: [[u8; MATCH_LEN]; MATCHES_MAX],
    lens: [u8; MATCHES_MAX],
    n: usize,
}

impl Default for Matches {
    fn default() -> Self {
        Matches::new()
    }
}

impl Matches {
    pub fn new() -> Matches {
        Matches {
            items: [[0; MATCH_LEN]; MATCHES_MAX],
            lens: [0; MATCHES_MAX],
            n: 0,
        }
    }

    /// Adds a candidate (a full replacement for the word being completed).
    pub fn push(&mut self, s: &str) -> Result<(), MatchesFull> {
        if self.n == MATCHES_MAX {
            return Err(MatchesFull::Full);
        }
        let b = s.as_bytes();
        if b.len() > MATCH_LEN {
            return Err(MatchesFull::TooLong);
        }
        if !b.iter().all(|c| (0x20..=0x7e).contains(c)) {
            return Err(MatchesFull::NotPrintable);
        }
        self.items[self.n][..b.len()].copy_from_slice(b);
        // MATCH_LEN is 64, so the length fits a byte
        self.lens[self.n] = b.len() as u8;
        self.n += 1;
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    fn bytes(&self, i: usize) -> &[u8] {
        &self.items[i][..self.lens[i] as usize]
    }

    fn iter_bytes(&self) -> impl Iterator<Item = &[u8]> {
        (0..self.n).map(move |i| self.bytes(i))
    }

    /// The candidates in the order they were pushed.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.iter_bytes()
            .map(|b| core::str::from_utf8(b).expect("candidates are printable ASCII"))
    }
}

/// Supplies completions for the word before the cursor.
pub trait Completer {
    /// Pushes every candidate for word into out; before is the line up to the word. Each candidate
    /// is a full replacement for the word and must start with it. Err means the completer could not
    /// produce candidates (a bell, no change).
    #[allow(clippy::result_unit_err)]
    fn complete(&mut self, before: &str, word: &str, out: &mut Matches) -> Result<(), ()>;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Esc {
    None,
    Seen,
    Csi,
    Ss3,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    Delete,
}

struct History {
    items: [[u8; CAP]; HISTORY_MAX],
    lens: [usize; HISTORY_MAX],
    n: usize,
}

impl History {
    fn push(&mut self, line: &[u8]) {
        if self.n > 0 && &self.items[self.n - 1][..self.lens[self.n - 1]] == line {
            return;
        }
        if self.n == HISTORY_MAX {
            self.items.copy_within(1.., 0);
            self.lens.copy_within(1.., 0);
            self.n -= 1;
        }
        self.items[self.n].fill(0);
        self.items[self.n][..line.len()].copy_from_slice(line);
        self.lens[self.n] = line.len();
        self.n += 1;
    }

    /// Puts a line in front of all others, if there is room. A line is not kept twice in a row.
    fn push_oldest(&mut self, line: &[u8]) {
        if self.n == HISTORY_MAX || (self.n > 0 && &self.items[0][..self.lens[0]] == line) {
            return;
        }
        self.items.copy_within(..self.n, 1);
        self.lens.copy_within(..self.n, 1);
        self.items[0].fill(0);
        self.items[0][..line.len()].copy_from_slice(line);
        self.lens[0] = line.len();
        self.n += 1;
    }
}

/// A completion that could not be carried out (the caller rings the bell).
struct Refused;

fn is_word_sep(b: u8) -> bool {
    matches!(b, b' ' | b';' | b'|' | b'&' | b'<' | b'>' | b'(')
}

pub struct LineEditor {
    buf: [u8; CAP],
    max: usize,
    len: usize,
    cur: usize,
    echo: bool,
    prev_cr: bool,
    esc: Esc,
    csi_param: u16,
    csi_digits: bool,
    csi_other: bool,
    reject: Option<Reject>,
    finished: bool,
    completion: bool,
    hist_on: bool,
    hist: History,
    browse: Option<usize>,
    draft: [u8; CAP],
    draft_len: usize,
}

impl LineEditor {
    /// An editor accepting lines of at most max bytes (1..=[CAP]).
    pub fn new(max: usize) -> LineEditor {
        assert!((1..=CAP).contains(&max), "line limit out of range");
        LineEditor {
            buf: [0; CAP],
            max,
            len: 0,
            cur: 0,
            echo: true,
            prev_cr: false,
            esc: Esc::None,
            csi_param: 0,
            csi_digits: false,
            csi_other: false,
            reject: None,
            finished: false,
            completion: false,
            hist_on: false,
            hist: History {
                items: [[0; CAP]; HISTORY_MAX],
                lens: [0; HISTORY_MAX],
                n: 0,
            },
            browse: None,
            draft: [0; CAP],
            draft_len: 0,
        }
    }

    /// Chooses whether typed characters are echoed (effective from the next byte).
    pub fn set_echo(&mut self, on: bool) {
        self.echo = on;
    }

    /// Turns history on (recording and Up/Down navigation). It stays on; the entries survive
    /// [LineEditor::reset].
    pub fn enable_history(&mut self) {
        self.hist_on = true;
    }

    /// Chooses whether Tab reports [Outcome::Complete] (only while echo is on); otherwise Tab is a
    /// control character and rejects the line.
    pub fn set_completion(&mut self, on: bool) {
        self.completion = on;
    }

    /// Number of history entries (0 when history is off or empty).
    pub fn history_len(&self) -> usize {
        self.hist.n
    }

    /// History entry i, 0 being the oldest.
    pub fn history_entry(&self, i: usize) -> Option<&str> {
        if i >= self.hist.n {
            return None;
        }
        core::str::from_utf8(&self.hist.items[i][..self.hist.lens[i]]).ok()
    }

    /// Starts a fresh line (the CR LF memory and the history are kept).
    pub fn reset(&mut self) {
        self.buf.fill(0);
        self.draft.fill(0);
        self.draft_len = 0;
        self.browse = None;
        self.len = 0;
        self.cur = 0;
        self.esc = Esc::None;
        self.reject = None;
        self.finished = false;
    }

    /// The finished line (valid after [Outcome::Line]; ASCII by construction).
    pub fn line(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    /// The line's bytes (what the printing [Echo] variants read).
    fn text(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Characters typed so far on the unfinished line.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The cursor column: 0..=[LineEditor::len].
    pub fn cursor(&self) -> usize {
        self.cur
    }

    fn echoed(&self, e: Echo) -> Echo {
        if self.echo { e } else { Echo::None }
    }

    fn bell(&self) -> Step {
        pend(self.echoed(Echo::Byte(BEL)))
    }

    fn end(&mut self) -> Step {
        self.finished = true;
        let outcome = match self.reject {
            Some(r) => Outcome::Rejected(r),
            None => Outcome::Line,
        };
        if outcome == Outcome::Line && self.hist_on && self.echo && self.len > 0 {
            self.hist.push(&self.buf[..self.len]);
        }
        // the newline is shown even without echo, so the next prompt starts on its own line
        Step {
            echo: Echo::Newline,
            outcome,
        }
    }

    fn note(&mut self, r: Reject) {
        self.reject.get_or_insert(r);
    }

    /// Inserts s at the cursor (the caller checked it fits) and returns what to show.
    fn insert_at_cursor(&mut self, s: &[u8]) -> Echo {
        let (old_cur, old_len) = (self.cur, self.len);
        assert!(old_len + s.len() <= self.max, "insert beyond the limit");
        self.buf.copy_within(old_cur..old_len, old_cur + s.len());
        self.buf[old_cur..old_cur + s.len()].copy_from_slice(s);
        self.len += s.len();
        self.cur += s.len();
        if old_cur == old_len {
            Echo::Reprint {
                from: old_cur,
                to: self.len,
            }
        } else {
            Echo::Redraw {
                back: old_cur,
                cursor: self.cur,
                blank: 0,
            }
        }
    }

    fn key(&mut self, k: Key) -> Step {
        match k {
            Key::Up | Key::Down if self.hist_on && self.echo => self.history_nav(k == Key::Up),
            Key::Up | Key::Down => pend(Echo::None),
            Key::Left => {
                if self.cur == 0 {
                    return pend(Echo::None);
                }
                self.cur -= 1;
                pend(self.echoed(Echo::Back(1)))
            }
            Key::Right => {
                if self.cur == self.len {
                    return pend(Echo::None);
                }
                self.cur += 1;
                pend(self.echoed(Echo::Reprint {
                    from: self.cur - 1,
                    to: self.cur,
                }))
            }
            Key::Home => {
                let n = core::mem::replace(&mut self.cur, 0);
                pend(self.echoed(Echo::Back(n)))
            }
            Key::End => {
                let from = core::mem::replace(&mut self.cur, self.len);
                pend(self.echoed(Echo::Reprint { from, to: self.len }))
            }
            Key::Delete => {
                if self.cur == self.len {
                    return pend(Echo::None);
                }
                self.buf.copy_within(self.cur + 1..self.len, self.cur);
                self.len -= 1;
                self.buf[self.len] = 0;
                pend(self.echoed(Echo::Redraw {
                    back: self.cur,
                    cursor: self.cur,
                    blank: 1,
                }))
            }
        }
    }

    fn csi_key(&self, fin: u8) -> Option<Key> {
        if self.csi_other {
            return None;
        }
        match (fin, self.csi_digits, self.csi_param) {
            (b'A', false, _) => Some(Key::Up),
            (b'B', false, _) => Some(Key::Down),
            (b'C', false, _) => Some(Key::Right),
            (b'D', false, _) => Some(Key::Left),
            (b'H', false, _) => Some(Key::Home),
            (b'F', false, _) => Some(Key::End),
            (b'~', true, 1 | 7) => Some(Key::Home),
            (b'~', true, 4 | 8) => Some(Key::End),
            (b'~', true, 3) => Some(Key::Delete),
            _ => None,
        }
    }

    fn history_nav(&mut self, up: bool) -> Step {
        if self.reject.is_some() {
            return self.bell();
        }
        let n = self.hist.n;
        match (up, self.browse) {
            (true, None) if n > 0 => {
                self.draft[..self.len].copy_from_slice(&self.buf[..self.len]);
                self.draft_len = self.len;
                self.browse = Some(n - 1);
                self.recall(Some(n - 1))
            }
            (true, Some(i)) if i > 0 => {
                self.browse = Some(i - 1);
                self.recall(Some(i - 1))
            }
            (false, Some(i)) if i + 1 < n => {
                self.browse = Some(i + 1);
                self.recall(Some(i + 1))
            }
            (false, Some(_)) => {
                self.browse = None;
                self.recall(None)
            }
            // nothing older, nothing newer, or no history at all
            _ => self.bell(),
        }
    }

    /// Replaces the line with history entry i (None: the saved draft), cursor at the end.
    fn recall(&mut self, i: Option<usize>) -> Step {
        let (old_cur, old_len) = (self.cur, self.len);
        let new_len = match i {
            Some(i) => {
                let l = self.hist.lens[i];
                assert!(l <= self.max, "history entry longer than the line limit");
                self.buf[..l].copy_from_slice(&self.hist.items[i][..l]);
                l
            }
            None => {
                let l = self.draft_len;
                assert!(l <= self.max, "draft longer than the line limit");
                self.buf[..l].copy_from_slice(&self.draft[..l]);
                l
            }
        };
        if old_len > new_len {
            self.buf[new_len..old_len].fill(0);
        }
        self.len = new_len;
        self.cur = new_len;
        pend(self.echoed(Echo::Redraw {
            back: old_cur,
            cursor: new_len,
            blank: old_len.saturating_sub(new_len),
        }))
    }

    /// Carries out a completion after [Outcome::Complete]: asks completer about the word before
    /// the cursor and writes everything to show through f (a bell on any refusal). prompt is
    /// printed again after a list of candidates. Does nothing while echo is off.
    pub fn complete(
        &mut self,
        completer: &mut dyn Completer,
        prompt: &[u8],
        mut f: impl FnMut(&[u8]),
    ) {
        if !self.echo {
            return;
        }
        if self.try_complete(completer, prompt, &mut f).is_err() {
            f(&[BEL]);
        }
    }

    fn try_complete<F: FnMut(&[u8])>(
        &mut self,
        completer: &mut dyn Completer,
        prompt: &[u8],
        f: &mut F,
    ) -> Result<(), Refused> {
        let mut start = self.cur;
        while start > 0 && !is_word_sep(self.buf[start - 1]) {
            start -= 1;
        }
        let wl = self.cur - start;
        let mut wbuf = [0u8; CAP];
        wbuf[..self.cur].copy_from_slice(&self.buf[..self.cur]);
        let (before, word) = wbuf[..self.cur].split_at(start);
        if word.iter().any(|b| b"'\"\\$\x60*?[".contains(b)) {
            return Err(Refused);
        }
        let before = core::str::from_utf8(before).map_err(|_| Refused)?;
        let word_str = core::str::from_utf8(word).map_err(|_| Refused)?;
        let mut m = Matches::new();
        let asked = completer.complete(before, word_str, &mut m);
        asked.map_err(|()| Refused)?;
        // a candidate that does not extend the word is a bug in the completer
        if m.iter_bytes().any(|c| !c.starts_with(word)) {
            return Err(Refused);
        }
        let first = m.iter_bytes().next().ok_or(Refused)?;
        let mut common = first.len();
        for c in m.iter_bytes().skip(1) {
            common = first
                .iter()
                .zip(c)
                .take(common)
                .take_while(|(a, b)| a == b)
                .count();
        }
        let ext = &first[wl..common];
        let mut add = [0u8; MATCH_LEN + 1];
        let mut al = ext.len();
        add[..al].copy_from_slice(ext);
        if m.len() == 1 && !first.ends_with(b"/") {
            add[al] = b' ';
            al += 1;
        }
        if m.len() == 1 || !ext.is_empty() {
            if al == 0 || self.len + al > self.max {
                return Err(Refused);
            }
            let e = self.insert_at_cursor(&add[..al]);
            e.emit(self.text(), f);
            return Ok(());
        }
        // several candidates, nothing to add: list them and redraw the prompt and line
        f(b"\n");
        for (i, c) in m.iter_bytes().enumerate() {
            if i > 0 {
                f(b"  ");
            }
            put_bytes(f, c);
        }
        f(b"\n");
        put_bytes(f, prompt);
        put_bytes(f, self.text());
        put_n(f, BS, self.len - self.cur);
        Ok(())
    }

    pub fn feed(&mut self, b: u8) -> Step {
        if self.finished {
            // the previous line was consumed by the caller; its buffer is wiped before reuse
            self.reset();
        }
        let ctrl = b < 0x20 || b == DEL;
        match self.esc {
            Esc::None => {}
            Esc::Seen if ctrl => self.esc = Esc::None, // a control byte is not part of it
            Esc::Seen => {
                self.esc = match b {
                    b'[' => {
                        self.csi_param = 0;
                        self.csi_digits = false;
                        self.csi_other = false;
                        Esc::Csi
                    }
                    b'O' => Esc::Ss3,
                    _ => Esc::None,
                };
                return pend(Echo::None);
            }
            Esc::Ss3 if ctrl => self.esc = Esc::None,
            Esc::Ss3 => {
                self.esc = Esc::None;
                return match b {
                    b'A' => self.key(Key::Up),
                    b'B' => self.key(Key::Down),
                    b'C' => self.key(Key::Right),
                    b'D' => self.key(Key::Left),
                    b'H' => self.key(Key::Home),
                    b'F' => self.key(Key::End),
                    _ => pend(Echo::None),
                };
            }
            Esc::Csi => match b {
                b'0'..=b'9' => {
                    self.csi_digits = true;
                    self.csi_param = self
                        .csi_param
                        .saturating_mul(10)
                        .saturating_add(u16::from(b - b'0'));
                    return pend(Echo::None);
                }
                0x20..=0x3f => {
                    // ';' and every other parameter or intermediate byte: not a plain key
                    self.csi_other = true;
                    return pend(Echo::None);
                }
                0x40..=0x7e => {
                    self.esc = Esc::None;
                    return match self.csi_key(b) {
                        Some(k) => self.key(k),
                        None => pend(Echo::None),
                    };
                }
                // anything else ends the sequence and is handled as a normal byte below
                _ => self.esc = Esc::None,
            },
        }
        let was_cr = core::mem::replace(&mut self.prev_cr, false);
        match b {
            CR => {
                self.prev_cr = true;
                self.end()
            }
            LF if was_cr => pend(Echo::None),
            LF => self.end(),
            ESC => {
                self.esc = Esc::Seen;
                pend(Echo::None)
            }
            CTRL_C => {
                self.finished = true;
                Step {
                    echo: Echo::Interrupt,
                    outcome: Outcome::Interrupted,
                }
            }
            CTRL_D if self.len == 0 && self.reject.is_none() => {
                self.finished = true;
                Step {
                    echo: Echo::None,
                    outcome: Outcome::Eof,
                }
            }
            CTRL_D => {
                self.note(Reject::Control);
                pend(self.echoed(Echo::Byte(BEL)))
            }
            CTRL_A => self.key(Key::Home),
            CTRL_E => self.key(Key::End),
            CTRL_P if self.hist_on && self.echo => self.history_nav(true),
            CTRL_N if self.hist_on && self.echo => self.history_nav(false),
            TAB if self.completion && self.echo => Step {
                echo: Echo::None,
                outcome: Outcome::Complete,
            },
            BS | DEL => {
                if self.cur == 0 {
                    return pend(Echo::None);
                }
                let at_end = self.cur == self.len;
                self.buf.copy_within(self.cur..self.len, self.cur - 1);
                self.len -= 1;
                self.cur -= 1;
                self.buf[self.len] = 0;
                if at_end {
                    pend(self.echoed(Echo::Erase(1)))
                } else {
                    pend(self.echoed(Echo::Redraw {
                        back: self.cur + 1,
                        cursor: self.cur,
                        blank: 1,
                    }))
                }
            }
            CTRL_U => {
                let (n, cur) = (self.len, self.cur);
                self.buf[..n].fill(0);
                self.len = 0;
                self.cur = 0;
                self.reject = None;
                if cur == n {
                    pend(self.echoed(Echo::Erase(n)))
                } else {
                    pend(self.echoed(Echo::Redraw {
                        back: cur,
                        cursor: 0,
                        blank: n,
                    }))
                }
            }
            0x20..=0x7e => {
                if self.len < self.max {
                    let e = self.insert_at_cursor(&[b]);
                    let e = match e {
                        Echo::Reprint { .. } => Echo::Byte(b),
                        other => other,
                    };
                    pend(self.echoed(e))
                } else {
                    self.note(Reject::TooLong);
                    pend(self.echoed(Echo::Byte(BEL)))
                }
            }
            0x80..=0xff => {
                self.note(Reject::NotAscii);
                pend(self.echoed(Echo::Byte(BEL)))
            }
            _ => {
                self.note(Reject::Control);
                pend(self.echoed(Echo::Byte(BEL)))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoError {
    /// No byte arrived within the idle timeout.
    Timeout,
    /// The system reported that input was lost (ring overflow or a damaged byte). [LineReader] has thrown the
    /// rest of the line away.
    Lost,
    /// Any other failure (a negative system call result).
    Other(i64),
}

/// The console as the line reader sees it.
pub trait Console {
    /// Blocks until at least one byte is available (at most buf.len() are returned) or timeout_ms
    /// passes.
    fn read(&mut self, buf: &mut [u8], timeout_ms: u64) -> Result<usize, IoError>;
    fn write(&mut self, bytes: &[u8]);
}

/// How long nothing must come for a damaged line to be over that was not ended.
const ABANDONED_MS: u64 = 3000;
/// The same for what comes by itself behind the end of a damaged line: a paste.
const PASTED_MS: u64 = 200;

pub struct LineReader {
    ed: LineEditor,
    pend: [u8; 64],
    pos: usize,
    end: usize,
}

impl LineReader {
    pub fn new(max_line: usize) -> LineReader {
        LineReader {
            ed: LineEditor::new(max_line),
            pend: [0; 64],
            pos: 0,
            end: 0,
        }
    }

    /// A reader that keeps the last [HISTORY_MAX] lines and recalls them with Up and Down (never
    /// while echo is off).
    pub fn with_history(max_line: usize) -> LineReader {
        let mut r = LineReader::new(max_line);
        r.ed.enable_history();
        r
    }

    /// Adds lines from earlier sessions to the history, the oldest first: all of them are older than what
    /// it has, and the newest are taken as far as there is room. Returns how many are none that could
    /// have been typed here: empty, longer than the limit or not printable ASCII.
    pub fn add_older<'a>(&mut self, lines: impl DoubleEndedIterator<Item = &'a str>) -> usize {
        let mut unusable = 0;
        for line in lines.rev() {
            let printable = line.bytes().all(|b| (b' '..=b'~').contains(&b));
            if printable && (1..=self.ed.max).contains(&line.len()) {
                self.ed.hist.push_oldest(line.as_bytes());
            } else {
                unusable += 1;
            }
        }
        unusable
    }

    /// The line after [Outcome::Line].
    pub fn line(&self) -> &str {
        self.ed.line()
    }

    /// Bytes received but not yet consumed (typed ahead).
    pub fn buffered(&self) -> usize {
        self.end - self.pos
    }

    /// Zeroes the last line (and any saved draft), for a caller that has finished with a
    /// password. Bytes typed ahead and not yet consumed are kept: they belong to the next line.
    pub fn wipe(&mut self) {
        self.ed.reset();
        // the buffers may never be read again: keep the stores
        core::hint::black_box(&self.ed.buf);
        core::hint::black_box(&self.ed.draft);
    }

    /// Throws away the last line and what was typed ahead.
    pub fn discard(&mut self) {
        self.ed.reset();
        self.pend.fill(0);
        self.pos = 0;
        self.end = 0;
    }

    /// Throws away what is left of a damaged line without showing it: it may be the end of a password, and
    /// the next line that is read may be one with echo. The line is over at its end, at ^C or when nothing
    /// more is typed. What was sent with it goes too, a password behind a user name perhaps.
    fn skip_line<C: Console>(&mut self, con: &mut C) -> Result<(), IoError> {
        let mut patience = ABANDONED_MS;
        loop {
            let got = con.read(&mut self.pend, patience);
            let ends = |b: &u8| matches!(b, b'\r' | b'\n' | 0x03);
            let ended = self.pend.iter().any(ends);
            self.pend.fill(0);
            match got {
                Ok(_) if ended => patience = PASTED_MS,
                Ok(_) => {}
                Err(IoError::Lost) => patience = ABANDONED_MS, // in the next line, perhaps
                Err(IoError::Timeout) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    }

    /// Reads one line. Bytes typed ahead are used first. Any error discards the partial line (and
    /// everything buffered, which may be damaged), so a half-typed password never survives. After
    /// [IoError::Lost] the rest of that line is gone too and was not shown. Tab is a control
    /// character here (the line is rejected).
    pub fn read_line<C: Console>(
        &mut self,
        con: &mut C,
        echo: bool,
        idle_timeout_ms: u64,
    ) -> Result<Done, IoError> {
        self.read_inner(con, echo, idle_timeout_ms, None)
    }

    /// Like [LineReader::read_line], but Tab completes the word before the cursor through
    /// completer; prompt is reprinted after a list of candidates. With echo off Tab is not
    /// completion (the line is rejected, completer is not called).
    pub fn read_line_with<C: Console>(
        &mut self,
        con: &mut C,
        echo: bool,
        idle_timeout_ms: u64,
        prompt: &[u8],
        completer: &mut dyn Completer,
    ) -> Result<Done, IoError> {
        self.read_inner(con, echo, idle_timeout_ms, Some((prompt, completer)))
    }

    fn read_inner<C: Console>(
        &mut self,
        con: &mut C,
        echo: bool,
        idle_timeout_ms: u64,
        mut comp: Option<(&[u8], &mut dyn Completer)>,
    ) -> Result<Done, IoError> {
        if !self.ed.finished {
            self.ed.reset(); // an earlier read ended mid-line (Err): start clean
        }
        self.ed.set_echo(echo);
        self.ed.set_completion(comp.is_some());
        loop {
            while self.pos < self.end {
                let b = self.pend[self.pos];
                self.pend[self.pos] = 0;
                self.pos += 1;
                let step = self.ed.feed(b);
                step.echo.emit(self.ed.text(), |s| con.write(s));
                match step.outcome {
                    Outcome::Pending => {}
                    Outcome::Complete => {
                        if let Some((prompt, completer)) = comp.as_mut() {
                            self.ed.complete(&mut **completer, prompt, |s| con.write(s));
                        }
                    }
                    Outcome::Line => return Ok(Done::Line),
                    Outcome::Rejected(r) => return Ok(Done::Rejected(r)),
                    Outcome::Interrupted => return Ok(Done::Interrupted),
                    Outcome::Eof => return Ok(Done::Eof),
                }
            }
            self.pos = 0;
            self.end = 0;
            match con.read(&mut self.pend, idle_timeout_ms) {
                Ok(n) => {
                    // a console that returns more than it was given is broken, not trusted
                    self.end = n.min(self.pend.len());
                }
                Err(e) => {
                    self.discard();
                    if e == IoError::Lost {
                        self.skip_line(con)?;
                    }
                    return Err(e);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{collections::VecDeque, string::String, vec::Vec};

    /// Feeds bytes and collects echo and outcomes.
    fn run(ed: &mut LineEditor, input: &[u8]) -> (Vec<u8>, Vec<(Outcome, String)>) {
        let mut echo = Vec::new();
        let mut outs = Vec::new();
        for &b in input {
            let s = ed.feed(b);
            s.echo.emit(ed.text(), |x| echo.extend_from_slice(x));
            if s.outcome != Outcome::Pending {
                outs.push((s.outcome, String::from(ed.line())));
            }
        }
        (echo, outs)
    }

    fn lines(input: &[u8], max: usize) -> Vec<(Outcome, String)> {
        run(&mut LineEditor::new(max), input).1
    }

    #[test]
    fn plain_lines_with_every_line_ending() {
        for end in [&b"\n"[..], b"\r", b"\r\n"] {
            let mut inp = b"one".to_vec();
            inp.extend_from_slice(end);
            inp.extend_from_slice(b"two");
            inp.extend_from_slice(end);
            let l = lines(&inp, 32);
            assert_eq!(
                l,
                [(Outcome::Line, "one".into()), (Outcome::Line, "two".into())],
                "ending {end:?}"
            );
        }
    }

    #[test]
    fn crlf_is_one_line_but_lf_cr_is_two() {
        assert_eq!(lines(b"a\r\nb\r\n", 8).len(), 2);
        // empty lines in a row are real empty lines
        assert_eq!(lines(b"\n\n\n", 8).len(), 3);
        assert_eq!(lines(b"\r\r", 8).len(), 2);
        assert_eq!(lines(b"\n\r", 8).len(), 2);
        // a CR LF split by the caller's chunking is still one line end (memory survives reset)
        let mut ed = LineEditor::new(8);
        assert_eq!(run(&mut ed, b"x\r").1.len(), 1);
        assert_eq!(run(&mut ed, b"\ny\n").1, [(Outcome::Line, "y".into())]);
    }

    #[test]
    fn backspace_and_delete_erase_one_character() {
        for key in [8u8, 127u8] {
            let mut ed = LineEditor::new(16);
            let (echo, out) = run(&mut ed, &[b'a', b'b', b'x', key, b'c', b'\n']);
            assert_eq!(out, [(Outcome::Line, "abc".into())]);
            assert_eq!(echo, b"abx\x08 \x08c\n");
        }
    }

    #[test]
    fn backspace_on_an_empty_line_does_nothing() {
        let mut ed = LineEditor::new(16);
        let (echo, out) = run(&mut ed, &[127, 8, 127, b'\n']);
        assert_eq!(out, [(Outcome::Line, "".into())]);
        assert_eq!(echo, b"\n", "no stray erase sequences");
        // erasing past the start of the line never reaches the previous line
        let mut ed = LineEditor::new(16);
        let out = run(&mut ed, b"ab\n\x7f\x7fc\n").1;
        assert_eq!(
            out,
            [(Outcome::Line, "ab".into()), (Outcome::Line, "c".into())]
        );
    }

    #[test]
    fn kill_line_clears_everything_including_a_rejection() {
        let mut ed = LineEditor::new(4);
        let (echo, out) = run(&mut ed, b"abcdefgh\x15ok\n");
        assert_eq!(out, [(Outcome::Line, "ok".into())]);
        assert!(echo.starts_with(b"abcd\x07\x07\x07\x07"));
        let n = echo.windows(3).filter(|w| *w == b"\x08 \x08").count();
        assert_eq!(n, 4);
    }

    #[test]
    fn overflow_is_rejected_not_truncated() {
        let l = lines(b"12345678\nnext\n", 4);
        assert_eq!(
            l,
            [
                (Outcome::Rejected(Reject::TooLong), "1234".into()),
                (Outcome::Line, "next".into())
            ]
        );
        // exactly at the limit is fine
        assert_eq!(lines(b"1234\n", 4), [(Outcome::Line, "1234".into())]);
        // erasing after the overflow does not make the line valid
        assert_eq!(
            lines(b"123456\x7f\x7f\x7f\n", 4)[0].0,
            Outcome::Rejected(Reject::TooLong)
        );
    }

    #[test]
    fn limit_of_one_and_the_maximum() {
        assert_eq!(lines(b"a\n", 1), [(Outcome::Line, "a".into())]);
        assert_eq!(lines(b"ab\n", 1)[0].0, Outcome::Rejected(Reject::TooLong));
        let mut long = std::vec![b'x'; CAP];
        long.push(b'\n');
        assert_eq!(lines(&long, CAP)[0].0, Outcome::Line);
        long.insert(0, b'x');
        assert_eq!(lines(&long, CAP)[0].0, Outcome::Rejected(Reject::TooLong));
    }

    #[test]
    #[should_panic(expected = "line limit")]
    fn zero_limit_is_a_bug() {
        LineEditor::new(0);
    }

    #[test]
    #[should_panic(expected = "line limit")]
    fn limit_above_capacity_is_a_bug() {
        LineEditor::new(CAP + 1);
    }

    #[test]
    fn non_ascii_and_control_bytes_reject_the_line() {
        assert_eq!(
            lines("h\u{e9}llo\n".as_bytes(), 16)[0].0,
            Outcome::Rejected(Reject::NotAscii)
        );
        assert_eq!(
            lines(b"a\tb\n", 16)[0].0,
            Outcome::Rejected(Reject::Control)
        );
        assert_eq!(
            lines(b"a\x00b\n", 16)[0].0,
            Outcome::Rejected(Reject::Control)
        );
        // the first reason wins
        assert_eq!(
            lines(b"a\tb\xff\n", 16)[0].0,
            Outcome::Rejected(Reject::Control)
        );
        // and the next line is clean again
        let l = lines(b"\xff\nok\n", 16);
        assert_eq!(l[1], (Outcome::Line, "ok".into()));
    }

    #[test]
    fn interrupt_abandons_the_line() {
        let mut ed = LineEditor::new(16);
        let (echo, out) = run(&mut ed, b"secret\x03fresh\n");
        assert_eq!(
            out,
            [
                (Outcome::Interrupted, "secret".into()),
                (Outcome::Line, "fresh".into())
            ]
        );
        assert!(echo.windows(3).any(|w| w == b"^C\n"));
        // the abandoned text is gone from the buffer once the next line starts
        let mut ed = LineEditor::new(16);
        run(&mut ed, b"secret\x03");
        ed.feed(b'x');
        assert!(ed.buf[1..8].iter().all(|b| *b == 0));
    }

    #[test]
    fn eof_only_on_an_empty_line() {
        assert_eq!(lines(b"\x04", 8), [(Outcome::Eof, "".into())]);
        // after typing something ^D is refused and the line is marked bad
        let l = lines(b"ab\x04\n", 8);
        assert_eq!(l, [(Outcome::Rejected(Reject::Control), "ab".into())]);
        // after an erase back to empty it is end of input again
        assert_eq!(lines(b"a\x7f\x04", 8)[0].0, Outcome::Eof);
    }

    #[test]
    fn unsupported_escape_sequences_are_swallowed_and_known_keys_act() {
        // up arrow (no history: swallowed), left, delete key (CSI 3 ~), an SS3 sequence that is
        // not a key, a bare ESC + letter
        let l = lines(b"a\x1b[Ab\x1b[D\x1b[3~c\x1bOPd\x1bxe\n", 16);
        assert_eq!(l, [(Outcome::Line, "acde".into())]);
        // a CSI with a modifier parameter is swallowed and has no effect
        assert_eq!(lines(b"\x1b[1;5Cz\n", 16), [(Outcome::Line, "z".into())]);
        for seq in [
            &b"\x1b[1;5D"[..],
            b"\x1b[1;2C",
            b"\x1b[5~",
            b"\x1b[200~",
            b"\x1b[?25h",
            b"\x1b[1A",
            b"\x1b[2J",
            b"\x1b[~",
        ] {
            let mut inp = b"ab".to_vec();
            inp.extend_from_slice(seq);
            inp.extend_from_slice(b"c\n");
            assert_eq!(lines(&inp, 16), [(Outcome::Line, "abc".into())], "{seq:?}");
        }
        // a control byte inside a sequence ends it and is handled (here: newline)
        assert_eq!(lines(b"a\x1b[\n", 16), [(Outcome::Line, "a".into())]);
        assert_eq!(lines(b"a\x1bO\n", 16), [(Outcome::Line, "a".into())]);
        // an unfinished sequence at the end of a line does not leak into the next line
        let l = lines(b"a\x1b\nb\n", 16);
        assert_eq!(l.len(), 2);
        assert_eq!(l[1], (Outcome::Line, "b".into()));
    }

    #[test]
    fn silent_mode_echoes_only_the_newline() {
        let mut ed = LineEditor::new(16);
        ed.set_echo(false);
        let (echo, out) = run(&mut ed, b"hunter2\x7fX\n");
        assert_eq!(out, [(Outcome::Line, "hunterX".into())]);
        assert_eq!(echo, b"\n");
        // overflow and rejects are silent too (no bell that reveals the length)
        let mut ed = LineEditor::new(2);
        ed.set_echo(false);
        let (echo, _) = run(&mut ed, b"abcdef\n");
        assert_eq!(echo, b"\n");
    }

    #[test]
    fn every_byte_value_is_handled_without_panic() {
        for b in 0..=255u8 {
            let mut ed = LineEditor::new(4);
            for _ in 0..8 {
                ed.feed(b);
            }
            ed.feed(b'\n');
            ed.feed(b'\n');
        }
    }

    #[test]
    fn a_long_random_stream_never_returns_an_overlong_or_non_ascii_line() {
        let mut ed = LineEditor::new(10);
        let mut x = 0x2545_f491u32;
        let mut lines_seen = 0;
        for _ in 0..200_000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let r = (x >> 8) as u8;
            let b = if r < 200 {
                0x20 + r % 95
            } else {
                [b'\n', 0x7f, 8, 21, 3, 4, 0x1b, b'[', b'A', 0x80][r as usize % 10]
            };
            let s = ed.feed(b);
            if s.outcome == Outcome::Line {
                lines_seen += 1;
                let l = ed.line();
                assert!(l.len() <= 10);
                assert!(l.bytes().all(|b| (0x20..0x7f).contains(&b)));
            }
        }
        assert!(lines_seen > 100);
    }

    // --- LineReader over a scripted console ---

    struct Script {
        chunks: VecDeque<Result<Vec<u8>, IoError>>,
        out: Vec<u8>,
        reads: usize,
        asked: Vec<u64>,
    }

    impl Script {
        fn new(c: Vec<Result<Vec<u8>, IoError>>) -> Script {
            Script {
                chunks: c.into(),
                out: Vec::new(),
                reads: 0,
                asked: Vec::new(),
            }
        }
    }

    impl Console for Script {
        fn read(&mut self, buf: &mut [u8], timeout_ms: u64) -> Result<usize, IoError> {
            self.reads += 1;
            self.asked.push(timeout_ms);
            match self.chunks.pop_front() {
                None => Err(IoError::Timeout),
                Some(Err(e)) => Err(e),
                Some(Ok(mut c)) => {
                    // a chunk larger than the buffer is delivered in pieces, like the real ring
                    let rest = if c.len() > buf.len() {
                        c.split_off(buf.len())
                    } else {
                        Vec::new()
                    };
                    buf[..c.len()].copy_from_slice(&c);
                    let n = c.len();
                    if !rest.is_empty() {
                        self.chunks.push_front(Ok(rest));
                    }
                    Ok(n)
                }
            }
        }
        fn write(&mut self, b: &[u8]) {
            self.out.extend_from_slice(b);
        }
    }

    #[test]
    fn partial_lines_wait_for_the_rest() {
        let mut con = Script::new(std::vec![
            Ok(b"al".to_vec()),
            Ok(b"ic".to_vec()),
            Ok(b"e\n".to_vec())
        ]);
        let mut r = LineReader::new(32);
        assert_eq!(r.read_line(&mut con, true, 1000), Ok(Done::Line));
        assert_eq!(r.line(), "alice");
        assert_eq!(con.reads, 3);
        assert_eq!(con.out, b"alice\n");
        assert_eq!(con.asked, [1000, 1000, 1000]);
    }

    #[test]
    fn wipe_leaves_no_trace_of_a_password_and_keeps_typed_ahead_input() {
        let has = |b: &[u8]| b.windows(6).any(|w| w == b"hunter");
        let mut con = Script::new(std::vec![Ok(b"hunter2\nnext\n".to_vec())]);
        let mut r = LineReader::new(32);
        assert_eq!(r.read_line(&mut con, false, 10), Ok(Done::Line));
        assert!(has(&r.ed.buf), "the line is held until it is wiped");
        r.wipe();
        assert!(!has(&r.ed.buf) && !has(&r.ed.draft) && !has(&r.pend));
        assert_eq!(r.line(), "");
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "next");
    }

    #[test]
    fn wipe_clears_a_rejected_and_an_interrupted_password() {
        for input in [&b"hunter2\t\n"[..], b"hunter2\x03"] {
            let mut con = Script::new(std::vec![Ok(input.to_vec())]);
            let mut r = LineReader::new(32);
            r.read_line(&mut con, false, 10).unwrap();
            r.wipe();
            assert!(r.ed.buf.iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn typed_ahead_bytes_are_kept_for_the_next_line() {
        let mut con = Script::new(std::vec![Ok(b"alice\nsecret\nexit\r\nrest".to_vec())]);
        let mut r = LineReader::new(32);
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "alice");
        assert_eq!(r.read_line(&mut con, false, 10), Ok(Done::Line));
        assert_eq!(r.line(), "secret");
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "exit");
        assert_eq!(con.reads, 1, "one read served three lines");
        // the password was not echoed; the user name was
        assert_eq!(con.out, b"alice\n\nexit\n");
        assert_eq!(
            r.buffered(),
            5,
            "the LF of the CR LF and the start of the next line"
        );
        // the unfinished "rest" is completed by the next chunk
        con.chunks.push_back(Ok(b"!\n".to_vec()));
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "rest!");
    }

    #[test]
    fn chunks_larger_than_the_buffer_are_not_lost() {
        let mut data = std::vec![b'a'; 200];
        data.push(b'\n');
        let mut con = Script::new(std::vec![Ok(data)]);
        let mut r = LineReader::new(250);
        assert_eq!(r.read_line(&mut con, false, 10), Ok(Done::Line));
        assert_eq!(r.line().len(), 200);
    }

    #[test]
    fn timeout_discards_the_partial_line() {
        let mut con = Script::new(std::vec![
            Ok(b"half".to_vec()),
            Err(IoError::Timeout),
            Ok(b"new\n".to_vec())
        ]);
        let mut r = LineReader::new(32);
        assert_eq!(r.read_line(&mut con, false, 10), Err(IoError::Timeout));
        assert_eq!(r.buffered(), 0);
        assert_eq!(r.read_line(&mut con, false, 10), Ok(Done::Line));
        assert_eq!(r.line(), "new", "the half-typed text did not survive");
    }

    #[test]
    fn lost_input_discards_the_line_and_everything_buffered() {
        let mut con = Script::new(std::vec![
            Ok(b"abc\ndef".to_vec()),
            Err(IoError::Lost),
            Ok(b"f\n".to_vec()),
            Err(IoError::Timeout),
            Ok(b"ghi\n".to_vec()),
        ]);
        let mut r = LineReader::new(32);
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "abc");
        assert_eq!(r.read_line(&mut con, true, 10), Err(IoError::Lost));
        assert_eq!(r.buffered(), 0);
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "ghi");
    }

    #[test]
    fn the_rest_of_a_damaged_line_is_never_shown() {
        /// What comes behind the gap, and how long the reader waits for each piece of it and for more.
        type Case<'a> = (&'a [Result<&'a [u8], IoError>], &'a [u64]);
        let cases: [Case; 6] = [
            (&[Ok(b"word\n")], &[3000, 200]),
            (&[Ok(b"wo"), Ok(b"rd"), Ok(b"\r")], &[3000, 3000, 3000, 200]),
            (&[Ok(b"wo\x03")], &[3000, 200]),
            (&[Ok(b"wo")], &[3000, 3000]),
            (&[Ok(b"ice\npass"), Ok(b"word\n")], &[3000, 200, 200]),
            (
                &[Ok(b"ice\npa"), Err(IoError::Lost), Ok(b"word\n")],
                &[3000, 200, 3000, 200],
            ),
        ];
        for (rest, waits) in cases {
            for echo in [true, false] {
                let mut script = std::vec![Ok(b"al".to_vec()), Err(IoError::Lost)];
                script.extend(rest.iter().map(|r| r.map(<[u8]>::to_vec)));
                script.push(Err(IoError::Timeout));
                script.push(Ok(b"bob\n".to_vec()));
                let mut con = Script::new(script);
                let mut r = LineReader::new(32);
                assert_eq!(r.read_line(&mut con, echo, 10), Err(IoError::Lost));
                assert_eq!(con.out, if echo { &b"al"[..] } else { b"" }, "{rest:?}");
                assert_eq!(con.asked, [&[10, 10], waits].concat(), "{rest:?}");
                assert_eq!(r.buffered(), 0);
                assert_eq!(r.pend, [0; 64], "a part of a password is left");
                assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
                assert_eq!(r.line(), "bob", "{rest:?}");
            }
        }
        // a console that fails meanwhile says so
        let mut con = Script::new(std::vec![Err(IoError::Lost), Err(IoError::Other(-5))]);
        let mut r = LineReader::new(32);
        assert_eq!(r.read_line(&mut con, true, 10), Err(IoError::Other(-5)));
    }

    #[test]
    fn other_errors_pass_through() {
        let mut con = Script::new(std::vec![Err(IoError::Other(-4))]);
        let mut r = LineReader::new(32);
        assert_eq!(r.read_line(&mut con, true, 10), Err(IoError::Other(-4)));
    }

    #[test]
    fn interrupt_and_eof_come_through_the_reader() {
        let mut con = Script::new(std::vec![Ok(b"zz\x03\x04".to_vec())]);
        let mut r = LineReader::new(32);
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Interrupted));
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Eof));
    }

    #[test]
    fn rejected_line_does_not_stop_the_next() {
        let mut con = Script::new(std::vec![Ok(b"toolongline\nok\n".to_vec())]);
        let mut r = LineReader::new(4);
        assert_eq!(
            r.read_line(&mut con, true, 10),
            Ok(Done::Rejected(Reject::TooLong))
        );
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "ok");
    }

    #[test]
    fn crlf_split_across_reads_is_one_line_end() {
        let mut con = Script::new(std::vec![Ok(b"a\r".to_vec()), Ok(b"\nb\r\n".to_vec())]);
        let mut r = LineReader::new(8);
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "a");
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "b");
    }

    // --- cursor, mid-line echo, history, completion ---

    /// A tiny terminal: BS moves left, printable bytes overwrite, newline clears the screen.
    struct Term {
        cells: Vec<u8>,
        col: usize,
    }

    impl Term {
        fn new() -> Term {
            Term {
                cells: Vec::new(),
                col: 0,
            }
        }

        fn put(&mut self, bytes: &[u8]) {
            for &b in bytes {
                match b {
                    BS => {
                        assert!(self.col > 0, "echo moved left of column 0");
                        self.col -= 1;
                    }
                    BEL => {}
                    b'\n' => {
                        self.cells.clear();
                        self.col = 0;
                    }
                    0x20..=0x7e => {
                        if self.col == self.cells.len() {
                            self.cells.push(b);
                        } else {
                            self.cells[self.col] = b;
                        }
                        self.col += 1;
                    }
                    _ => panic!("unexpected echo byte {b}"),
                }
            }
        }

        fn check(&self, ed: &LineEditor) {
            let l = ed.line().as_bytes();
            assert!(
                self.cells.len() >= l.len(),
                "screen {:?} shorter than line {:?}",
                self.cells,
                l
            );
            assert_eq!(&self.cells[..l.len()], l, "screen text");
            assert!(
                self.cells[l.len()..].iter().all(|c| *c == b' '),
                "stale columns {:?}",
                self.cells
            );
            assert_eq!(self.col, ed.cursor(), "screen cursor");
        }
    }

    /// Feeds input; echo goes to both a log and the terminal (checked after every byte when the
    /// prompt is empty).
    fn drive(
        ed: &mut LineEditor,
        input: &[u8],
        comp: &mut dyn Completer,
        prompt: &[u8],
    ) -> (Vec<u8>, Vec<(Outcome, String)>) {
        let mut echo = Vec::new();
        let mut outs = Vec::new();
        let mut term = Term::new();
        for &b in input {
            let s = ed.feed(b);
            s.echo.emit(ed.text(), |x| {
                echo.extend_from_slice(x);
                term.put(x);
            });
            match s.outcome {
                Outcome::Complete => ed.complete(comp, prompt, |x| {
                    echo.extend_from_slice(x);
                    term.put(x);
                }),
                Outcome::Pending => {}
                o => outs.push((o, String::from(ed.line()))),
            }
            if matches!(s.outcome, Outcome::Pending | Outcome::Complete) && prompt.is_empty() {
                term.check(ed);
            }
        }
        (echo, outs)
    }

    struct Words(&'static [&'static str]);

    impl Completer for Words {
        fn complete(&mut self, _: &str, word: &str, out: &mut Matches) -> Result<(), ()> {
            for w in self.0 {
                if w.starts_with(word) {
                    out.push(w).map_err(|_| ())?;
                }
            }
            Ok(())
        }
    }

    /// Records what it was asked about and returns fixed candidates.
    struct Rec {
        words: Vec<String>,
        before: Vec<String>,
        give: Result<Vec<&'static str>, ()>,
    }

    impl Completer for Rec {
        fn complete(&mut self, before: &str, word: &str, out: &mut Matches) -> Result<(), ()> {
            self.words.push(String::from(word));
            self.before.push(String::from(before));
            for c in self.give.clone()? {
                out.push(c).map_err(|_| ())?;
            }
            Ok(())
        }
    }

    fn none() -> Words {
        Words(&[])
    }

    fn with_cursor(input: &[u8]) -> LineEditor {
        let mut ed = LineEditor::new(16);
        run(&mut ed, input);
        ed
    }

    #[test]
    fn cursor_keys_in_every_encoding() {
        let left: [&[u8]; 3] = [b"\x1b[D", b"\x1bOD", b"\x02"];
        for k in &left[..2] {
            let mut inp = b"abc".to_vec();
            inp.extend_from_slice(k);
            let ed = with_cursor(&inp);
            assert_eq!((ed.line(), ed.cursor()), ("abc", 2), "{k:?}");
        }
        for k in [&b"\x1b[C"[..], b"\x1bOC"] {
            let mut inp = b"abc\x01".to_vec();
            inp.extend_from_slice(k);
            let ed = with_cursor(&inp);
            assert_eq!(ed.cursor(), 1, "{k:?}");
        }
        for k in [&b"\x1b[H"[..], b"\x1b[1~", b"\x1b[7~", b"\x1bOH", b"\x01"] {
            let mut inp = b"abc".to_vec();
            inp.extend_from_slice(k);
            assert_eq!(with_cursor(&inp).cursor(), 0, "home {k:?}");
        }
        for k in [&b"\x1b[F"[..], b"\x1b[4~", b"\x1b[8~", b"\x1bOF", b"\x05"] {
            let mut inp = b"abc\x01".to_vec();
            inp.extend_from_slice(k);
            assert_eq!(with_cursor(&inp).cursor(), 3, "end {k:?}");
        }
        // stops at both ends
        let ed = with_cursor(b"ab\x1b[C\x1b[C\x1b[D\x1b[D\x1b[D\x1b[D");
        assert_eq!(ed.cursor(), 0);
        let ed = with_cursor(b"ab\x1b[D\x1b[C\x1b[C\x1b[C");
        assert_eq!(ed.cursor(), 2);
        // modifier forms are swallowed with no effect
        let ed = with_cursor(b"abc\x1b[1;5D\x1b[1;5H\x1b[1;2F");
        assert_eq!(ed.cursor(), 3);
    }

    #[test]
    fn insert_delete_and_backspace_at_the_cursor() {
        let l = lines(b"abcd\x1b[D\x1b[DX\n", 16);
        assert_eq!(l, [(Outcome::Line, "abXcd".into())]);
        // backspace removes the character before the cursor
        assert_eq!(lines(b"abcd\x1b[D\x1b[D\x7f\n", 16)[0].1, "acd");
        assert_eq!(lines(b"abcd\x1b[D\x1b[D\x08\n", 16)[0].1, "acd");
        // delete removes the one under it; at the end it does nothing
        assert_eq!(lines(b"abcd\x1b[D\x1b[D\x1b[3~\n", 16)[0].1, "abd");
        assert_eq!(lines(b"abcd\x1b[3~\x1b[3~\n", 16)[0].1, "abcd");
        // backspace at the start does nothing
        assert_eq!(lines(b"ab\x01\x7f\x7fc\n", 16)[0].1, "cab");
        // home, type, end, type
        assert_eq!(lines(b"bc\x1b[Ha\x1b[Fd\n", 16)[0].1, "abcd");
        // ^U from the middle kills the whole line
        let mut ed = LineEditor::new(16);
        let (_, out) = drive(&mut ed, b"abcdef\x1b[D\x1b[D\x15xy\n", &mut none(), b"");
        assert_eq!(out, [(Outcome::Line, "xy".into())]);
    }

    #[test]
    fn mid_line_echo_is_a_redraw_and_end_of_line_echo_is_unchanged() {
        let mut ed = LineEditor::new(16);
        let (echo, _) = run(&mut ed, b"abcd\x1b[D\x1b[DX");
        assert_eq!(echo, b"abcd\x08\x08\x08\x08abXcd\x08\x08");
        // delete mid-line: back, reprint, blank the leftover column, back to the cursor
        let (echo, _) = run(&mut ed, b"\x1b[3~");
        assert_eq!(echo, b"\x08\x08\x08abXd \x08\x08");
        // backspace at the end keeps the classic sequence
        let mut ed = LineEditor::new(16);
        let (echo, _) = run(&mut ed, b"abc\x7f");
        assert_eq!(echo, b"abc\x08 \x08");
        // right arrow reprints the character it passes
        let mut ed = LineEditor::new(16);
        let (echo, _) = run(&mut ed, b"abc\x01\x1b[C\x1b[C");
        assert_eq!(echo, b"abc\x08\x08\x08ab");
        // end reprints the rest
        let (echo, _) = run(&mut ed, b"\x05");
        assert_eq!(echo, b"c");
        // ^U from the middle blanks the whole line
        let mut ed = LineEditor::new(16);
        let (echo, _) = run(&mut ed, b"abc\x1b[D\x15");
        assert_eq!(echo, b"abc\x08\x08\x08   \x08\x08\x08");
    }

    #[test]
    fn echo_off_moves_the_cursor_silently() {
        let mut ed = LineEditor::new(16);
        ed.set_echo(false);
        let (echo, out) = run(&mut ed, b"abc\x1b[D\x1b[DX\x1b[3~\x7f\x01\x05\n");
        assert_eq!(echo, b"\n");
        assert_eq!(out, [(Outcome::Line, "ac".into())]);
    }

    #[test]
    fn insert_beyond_the_limit_mid_line_is_refused_and_marks_the_line() {
        let mut ed = LineEditor::new(3);
        let (echo, out) = run(&mut ed, b"abc\x1b[DX\n");
        assert_eq!(echo, b"abc\x08\x07\n");
        assert_eq!(out, [(Outcome::Rejected(Reject::TooLong), "abc".into())]);
        // erasing does not clear the mark, ^U does
        assert_eq!(
            lines(b"abc\x1b[DX\x7f\x7f\x7f\n", 3)[0].0,
            Outcome::Rejected(Reject::TooLong)
        );
        assert_eq!(
            lines(b"abc\x1b[DX\x15ok\n", 3),
            [(Outcome::Line, "ok".into())]
        );
    }

    #[test]
    fn eof_and_control_rules_hold_with_a_cursor() {
        assert_eq!(lines(b"\x1b[D\x1b[C\x04", 8)[0].0, Outcome::Eof);
        assert_eq!(
            lines(b"ab\x01\x04\n", 8)[0].0,
            Outcome::Rejected(Reject::Control)
        );
        assert_eq!(lines(b"a\x01\x1b[3~\x04", 8)[0].0, Outcome::Eof);
        // ^B and ^F are not keys here
        assert_eq!(
            lines(b"a\x02\n", 8)[0].0,
            Outcome::Rejected(Reject::Control)
        );
    }

    fn xorshift(x: &mut u32) -> u32 {
        *x ^= *x << 13;
        *x ^= *x >> 17;
        *x ^= *x << 5;
        *x
    }

    const EDIT_KEYS: &[&[u8]] = &[
        b"\x7f",
        b"\x08",
        b"\x15",
        b"\x01",
        b"\x05",
        b"\x1b[D",
        b"\x1b[C",
        b"\x1bOD",
        b"\x1bOC",
        b"\x1b[H",
        b"\x1b[F",
        b"\x1b[1~",
        b"\x1b[4~",
        b"\x1b[7~",
        b"\x1b[8~",
        b"\x1bOH",
        b"\x1bOF",
        b"\x1b[3~",
        b"\x1b[1;5C",
        b"\x1b[1;2D",
        b"\x1b[5~",
        b"\x1b[",
        b"\x1b",
        b"\x1bO",
        b"\x80",
        b"\x00",
        b"\x04",
    ];
    const HIST_KEYS: &[&[u8]] = &[
        b"\x1b[A", b"\x1b[B", b"\x1bOA", b"\x10", b"\x0e", b"\n", b"\r\n", b"\x03",
    ];

    /// Random edit streams: the screen always equals the line, the cursor the screen cursor, the
    /// line stays printable ASCII within the limit and the cursor within the line.
    fn fuzz(seed: u32, max: usize, keys: &[&[u8]], alpha: &[u8], tab: bool, hist: bool) -> usize {
        let mut ed = LineEditor::new(max);
        if hist {
            ed.enable_history();
        }
        ed.set_completion(tab);
        let mut comp = Words(&["status", "stat_all", "stop", "dir/", "ab", "ac", "abc", "a"]);
        let mut term = Term::new();
        let mut x = seed;
        let mut lines_seen = 0;
        for _ in 0..40_000 {
            let r = xorshift(&mut x) as usize;
            let tok: Vec<u8> = if r % 5 < 2 {
                std::vec![alpha[(r >> 8) % alpha.len()]]
            } else if tab && r.is_multiple_of(17) {
                std::vec![b'\t']
            } else if r.is_multiple_of(29) {
                std::vec![b'\n']
            } else {
                keys[(r >> 8) % keys.len()].to_vec()
            };
            for b in tok {
                let s = ed.feed(b);
                s.echo.emit(ed.text(), |e| term.put(e));
                match s.outcome {
                    Outcome::Complete => ed.complete(&mut comp, b"", |e| term.put(e)),
                    Outcome::Pending => {}
                    Outcome::Line => {
                        lines_seen += 1;
                        assert!(ed.line().len() <= max);
                        assert!(ed.line().bytes().all(|c| (0x20..0x7f).contains(&c)));
                    }
                    _ => {}
                }
                if matches!(s.outcome, Outcome::Pending | Outcome::Complete) {
                    term.check(&ed);
                    assert!(ed.cursor() <= ed.len() && ed.len() <= max);
                    assert!(ed.line().bytes().all(|c| (0x20..0x7f).contains(&c)));
                }
                if hist {
                    assert!(ed.history_len() <= HISTORY_MAX);
                    for i in 0..ed.history_len() {
                        let e = ed.history_entry(i).unwrap();
                        assert!(!e.is_empty() && e.len() <= max);
                        assert!(e.bytes().all(|c| (0x20..0x7f).contains(&c)));
                        if i > 0 {
                            assert_ne!(ed.history_entry(i - 1), Some(e));
                        }
                    }
                }
            }
        }
        lines_seen
    }

    #[test]
    fn random_edit_keys_keep_screen_cursor_and_line_in_step() {
        for (seed, max) in [(0x2545_f491, 10), (7, 1), (99, 40), (12345, 3)] {
            let n = fuzz(seed, max, EDIT_KEYS, b"abcXYZ 09~;[O", false, false);
            assert!(n > 20, "lines {n}");
        }
    }

    #[test]
    fn random_streams_with_history_keep_screen_cursor_and_line_in_step() {
        let keys: Vec<&[u8]> = EDIT_KEYS.iter().chain(HIST_KEYS).copied().collect();
        for (seed, max) in [(0x2545_f491, 10), (5, 2), (77, 30)] {
            let n = fuzz(seed, max, &keys, b"abcXYZ 09", false, true);
            assert!(n > 20, "lines {n}");
        }
    }

    #[test]
    fn random_streams_with_completion_keep_screen_cursor_and_line_in_step() {
        let keys: Vec<&[u8]> = EDIT_KEYS.iter().chain(HIST_KEYS).copied().collect();
        for (seed, max) in [(0x2545_f491, 12), (31, 5), (8, 60)] {
            let n = fuzz(seed, max, &keys, b"abcstop /;", true, true);
            assert!(n > 20, "lines {n}");
        }
    }

    // --- history ---

    fn hist_editor(max: usize) -> LineEditor {
        let mut ed = LineEditor::new(max);
        ed.enable_history();
        ed
    }

    fn entries(ed: &LineEditor) -> Vec<&str> {
        (0..ed.history_len())
            .map(|i| ed.history_entry(i).unwrap())
            .collect()
    }

    #[test]
    fn history_up_and_down_walk_the_entries() {
        let mut ed = hist_editor(16);
        run(&mut ed, b"one\ntwo\nthree\n");
        assert_eq!(entries(&ed), ["one", "two", "three"]);
        run(&mut ed, b"\x1b[A");
        assert_eq!((ed.line(), ed.cursor()), ("three", 5));
        run(&mut ed, b"\x1b[A\x1bOA");
        assert_eq!(ed.line(), "one");
        // already the oldest: a bell, no change
        let (echo, _) = run(&mut ed, b"\x1b[A");
        assert_eq!((echo.as_slice(), ed.line()), (&b"\x07"[..], "one"));
        run(&mut ed, b"\x1b[B");
        assert_eq!(ed.line(), "two");
        run(&mut ed, b"\x0e");
        assert_eq!(ed.line(), "three");
        run(&mut ed, b"\x10");
        assert_eq!(ed.line(), "two");
        run(&mut ed, b"\x1b[B\x1b[B");
        assert_eq!((ed.line(), ed.cursor()), ("", 0));
        // nothing newer than the draft
        let (echo, _) = run(&mut ed, b"\x1b[B");
        assert_eq!(echo, b"\x07");
        assert_eq!(
            entries(&ed),
            ["one", "two", "three"],
            "navigation never edits history"
        );
    }

    #[test]
    fn history_redraw_echo_replaces_the_line_on_screen() {
        let mut ed = hist_editor(16);
        let mut term = Term::new();
        let mut feed = |ed: &mut LineEditor, inp: &[u8]| {
            for &b in inp {
                let s = ed.feed(b);
                s.echo.emit(ed.text(), |e| term.put(e));
                if s.outcome == Outcome::Pending {
                    term.check(ed);
                }
            }
        };
        feed(&mut ed, b"short\nmuch longer line\n");
        feed(&mut ed, b"typed\x1b[D\x1b[A");
        assert_eq!(ed.line(), "much longer line");
        feed(&mut ed, b"\x1b[A");
        assert_eq!(ed.line(), "short");
        feed(&mut ed, b"\x1b[B\x1b[B");
        assert_eq!((ed.line(), ed.cursor()), ("typed", 5));
        let (echo, _) = run(&mut hist_with(&["ab"]), b"\x1b[A");
        assert_eq!(echo, b"ab");
    }

    fn hist_with(l: &[&str]) -> LineEditor {
        let mut ed = hist_editor(16);
        for s in l {
            run(&mut ed, s.as_bytes());
            run(&mut ed, b"\n");
        }
        ed
    }

    #[test]
    fn the_draft_is_kept_and_restored() {
        let mut ed = hist_with(&["old"]);
        run(&mut ed, b"dra\x1b[A");
        assert_eq!(ed.line(), "old");
        run(&mut ed, b"\x1b[B");
        assert_eq!((ed.line(), ed.cursor()), ("dra", 3));
        // the draft survives walking further back and forth
        let mut ed = hist_with(&["a", "b"]);
        run(&mut ed, b"zz\x1b[A\x1b[A\x1b[B\x1b[B");
        assert_eq!(ed.line(), "zz");
        // a draft typed in the middle of the line comes back whole
        let mut ed = hist_with(&["a"]);
        run(&mut ed, b"xyz\x1b[D\x1b[A\x1b[B");
        assert_eq!((ed.line(), ed.cursor()), ("xyz", 3));
    }

    #[test]
    fn only_non_empty_distinct_lines_are_recorded() {
        let mut ed = hist_editor(8);
        run(&mut ed, b"\n\na\na\nb\na\na\n");
        assert_eq!(entries(&ed), ["a", "b", "a"]);
        // rejected, interrupted and end-of-input lines are not stored
        run(&mut ed, b"toolongline\n");
        run(&mut ed, b"c\x03");
        run(&mut ed, b"t\tt\n");
        run(&mut ed, b"\x04");
        assert_eq!(entries(&ed), ["a", "b", "a"]);
        // a line that was recalled and accepted unchanged is a duplicate of the newest only
        run(&mut ed, b"\x1b[A\n");
        assert_eq!(entries(&ed), ["a", "b", "a"]);
        run(&mut ed, b"\x1b[A\x1b[A\n");
        assert_eq!(entries(&ed), ["a", "b", "a", "b"]);
    }

    #[test]
    fn history_keeps_the_newest_sixteen() {
        let mut ed = hist_editor(8);
        for i in 0..20 {
            run(&mut ed, std::format!("l{i}\n").as_bytes());
        }
        assert_eq!(ed.history_len(), HISTORY_MAX);
        assert_eq!(ed.history_entry(0), Some("l4"));
        assert_eq!(ed.history_entry(15), Some("l19"));
        assert_eq!(ed.history_entry(16), None);
        for _ in 0..16 {
            run(&mut ed, b"\x1b[A");
        }
        assert_eq!(ed.line(), "l4");
    }

    #[test]
    fn nothing_is_recorded_or_recalled_while_echo_is_off() {
        let mut ed = hist_with(&["visible"]);
        ed.set_echo(false);
        let (echo, out) = run(&mut ed, b"hunter2\n");
        assert_eq!((echo.as_slice(), out[0].0), (&b"\n"[..], Outcome::Line));
        // Up is swallowed: the old entry does not appear and the editor is not confused
        let (echo, out) = run(&mut ed, b"x\x1b[A\x1bOAy\n");
        assert_eq!(echo, b"\n");
        assert_eq!(out, [(Outcome::Line, "xy".into())]);
        // ^P and ^N are plain control characters then
        assert_eq!(
            run(&mut ed, b"\x10\n").1[0].0,
            Outcome::Rejected(Reject::Control)
        );
        assert_eq!(
            run(&mut ed, b"\x0e\n").1[0].0,
            Outcome::Rejected(Reject::Control)
        );
        assert_eq!(entries(&ed), ["visible"]);
        // with echo back on, navigation works again and the password is not there
        ed.set_echo(true);
        run(&mut ed, b"\x1b[A");
        assert_eq!(ed.line(), "visible");
        run(&mut ed, b"\x1b[A");
        assert_eq!(ed.line(), "visible");
    }

    #[test]
    fn echo_turned_off_mid_line_does_not_record_the_line() {
        let mut ed = hist_editor(8);
        run(&mut ed, b"abc");
        ed.set_echo(false);
        run(&mut ed, b"\n");
        assert_eq!(ed.history_len(), 0);
    }

    #[test]
    fn editing_a_recalled_line_returns_the_edit_and_leaves_history_alone() {
        let mut ed = hist_with(&["ls", "pwd"]);
        let (_, out) = run(&mut ed, b"\x1b[A\x1b[A\x7fx\n");
        assert_eq!(out, [(Outcome::Line, "lx".into())]);
        assert_eq!(entries(&ed), ["ls", "pwd", "lx"]);
        // edits to a recalled line are dropped when moving on, never written back
        run(&mut ed, b"\x1b[A\x1b[AEDIT\x1b[A");
        assert_eq!(ed.line(), "ls");
        assert_eq!(entries(&ed), ["ls", "pwd", "lx"]);
    }

    #[test]
    fn history_is_refused_while_the_line_carries_a_rejection_mark() {
        let mut ed = hist_editor(2);
        run(&mut ed, b"ab\n");
        let (echo, _) = run(&mut ed, b"abc");
        assert_eq!(echo, b"ab\x07");
        let (echo, _) = run(&mut ed, b"\x1b[A");
        assert_eq!((echo.as_slice(), ed.line()), (&b"\x07"[..], "ab"));
        run(&mut ed, b"\x15\x1b[A");
        assert_eq!(ed.line(), "ab");
    }

    #[test]
    fn up_with_an_empty_history_rings_the_bell() {
        let mut ed = hist_editor(8);
        let (echo, _) = run(&mut ed, b"\x1b[A");
        assert_eq!(echo, b"\x07");
    }

    #[test]
    fn without_history_up_and_down_do_nothing() {
        let (echo, out) = run(&mut LineEditor::new(8), b"a\x1b[A\x1b[B\x1bOAb\n");
        assert_eq!(out, [(Outcome::Line, "ab".into())]);
        assert_eq!(echo, b"ab\n");
        assert_eq!(lines(b"\x10\n", 8)[0].0, Outcome::Rejected(Reject::Control));
        assert_eq!(lines(b"\x0e\n", 8)[0].0, Outcome::Rejected(Reject::Control));
    }

    #[test]
    fn history_survives_reset_and_discard() {
        let mut ed = hist_with(&["keep"]);
        ed.reset();
        assert_eq!(entries(&ed), ["keep"]);
    }

    #[test]
    fn history_through_the_reader_across_chunk_boundaries() {
        let mut con = Script::new(std::vec![
            Ok(b"one\ntwo\n".to_vec()),
            Ok(b"\x1b".to_vec()),
            Ok(b"[".to_vec()),
            Ok(b"A\n".to_vec()),
            Ok(b"\x1b[A".to_vec()),
            Ok(b"\x1b[A\x1b".to_vec()),
            Ok(b"[B\n".to_vec()),
        ]);
        let mut r = LineReader::with_history(32);
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "one");
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "two");
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(
            r.line(),
            "two",
            "ESC [ A split over three reads recalled the entry"
        );
        assert_eq!(con.out, b"one\ntwo\ntwo\n");
        // history entries: one, two (the recalled duplicate was not added again)
        con.out.clear();
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "two");
    }

    #[test]
    fn reader_history_ignores_passwords_and_failed_lines() {
        let mut con = Script::new(std::vec![Ok(
            b"secret\ntoolongtoolong\n\x03\x04ok\n\x1b[A\n".to_vec()
        )]);
        let mut r = LineReader::with_history(8);
        assert_eq!(r.read_line(&mut con, false, 10), Ok(Done::Line));
        assert_eq!(
            r.read_line(&mut con, true, 10),
            Ok(Done::Rejected(Reject::TooLong))
        );
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Interrupted));
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Eof));
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "ok");
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "ok", "only the accepted line is in the history");
        // a reader without history ignores Up
        let mut con = Script::new(std::vec![Ok(b"ok\n\x1b[A\n".to_vec())]);
        let mut r = LineReader::new(8);
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "");
    }

    #[test]
    fn lines_from_an_earlier_session_can_be_recalled() {
        let mut r = LineReader::with_history(8);
        for bad in ["", "123456789", "a\tb", "a\x1b[A", "a\x7f", "na\u{ef}ve"] {
            assert_eq!(r.add_older([bad].into_iter()), 1, "{bad:?}");
        }
        assert_eq!(r.add_older(["old", "12345678", "\t", " ~"].into_iter()), 1);
        let mut con = Script::new(std::vec![Ok(
            b"\x1b[A\x1b[A\n\x1b[A\x1b[A\x1b[A\x1b[A\n".to_vec()
        )]);
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "12345678");
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "old");
    }

    #[test]
    fn lines_read_late_are_older_than_what_was_typed_meanwhile() {
        let mut r = LineReader::with_history(8);
        let mut con = Script::new(std::vec![Ok(b"new1\nnew2\n".to_vec())]);
        for _ in 0..2 {
            assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        }
        let entries = |r: &LineReader| -> Vec<String> {
            (0..r.ed.history_len())
                .map(|i| r.ed.history_entry(i).unwrap().into())
                .collect()
        };
        assert_eq!(r.add_older(["a", "b", "b", "new1"].into_iter()), 0);
        assert_eq!(entries(&r), ["a", "b", "new1", "new2"]);
        // the newest of them, as far as there is room
        let old: Vec<String> = (0..HISTORY_MAX).map(|i| std::format!("o{i}")).collect();
        assert_eq!(r.add_older(old.iter().map(String::as_str)), 0);
        let got = entries(&r);
        assert_eq!(got.len(), HISTORY_MAX);
        assert_eq!(got[..2], ["o4", "o5"]);
        assert_eq!(got[11..], ["o15", "a", "b", "new1", "new2"]);
    }

    #[test]
    fn a_timeout_keeps_the_history_but_drops_the_draft() {
        let mut con = Script::new(std::vec![
            Ok(b"ls\n".to_vec()),
            Ok(b"par".to_vec()),
            Err(IoError::Timeout),
            Ok(b"\x1b[A\x1b[B\n".to_vec()),
        ]);
        let mut r = LineReader::with_history(8);
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.read_line(&mut con, true, 10), Err(IoError::Timeout));
        assert_eq!(r.read_line(&mut con, true, 10), Ok(Done::Line));
        assert_eq!(r.line(), "", "the discarded draft does not come back");
    }

    // --- completion ---

    const SET: &[&str] = &["status", "stat_all", "stop", "dir/"];

    #[test]
    fn no_candidates_rings_the_bell_and_changes_nothing() {
        let mut ed = LineEditor::new(16);
        ed.set_completion(true);
        let (echo, out) = drive(&mut ed, b"zz\t\n", &mut Words(SET), b"");
        assert_eq!(echo, b"zz\x07\n");
        assert_eq!(out, [(Outcome::Line, "zz".into())]);
    }

    #[test]
    fn a_common_prefix_longer_than_the_word_is_inserted() {
        let mut ed = LineEditor::new(16);
        ed.set_completion(true);
        let (echo, out) = drive(&mut ed, b"sta\t\n", &mut Words(SET), b"");
        assert_eq!(echo, b"stat\n");
        assert_eq!(out, [(Outcome::Line, "stat".into())]);
    }

    #[test]
    fn a_single_candidate_is_inserted_with_a_space_unless_it_ends_with_a_slash() {
        let mut ed = LineEditor::new(16);
        ed.set_completion(true);
        let (echo, out) = drive(&mut ed, b"sto\t\n", &mut Words(SET), b"");
        assert_eq!(echo, b"stop \n");
        assert_eq!(out, [(Outcome::Line, "stop ".into())]);
        let (_, out) = drive(&mut ed, b"di\t\n", &mut Words(SET), b"");
        assert_eq!(out, [(Outcome::Line, "dir/".into())]);
        // the whole word already typed: just the space
        let (_, out) = drive(&mut ed, b"stop\t\n", &mut Words(SET), b"");
        assert_eq!(out, [(Outcome::Line, "stop ".into())]);
        // a directory that is complete already: nothing to add, bell
        let (echo, out) = drive(&mut ed, b"dir/\t\n", &mut Words(SET), b"");
        assert_eq!(echo, b"dir/\x07\n");
        assert_eq!(out, [(Outcome::Line, "dir/".into())]);
    }

    #[test]
    fn several_candidates_without_an_extension_are_listed_and_the_line_redrawn() {
        let mut ed = LineEditor::new(16);
        ed.set_completion(true);
        let (echo, out) = drive(
            &mut ed,
            b"st\t\n",
            &mut Words(&["status", "stat_all", "stop"]),
            b"$ ",
        );
        assert_eq!(echo, b"st\nstatus  stat_all  stop\n$ st\n");
        assert_eq!(out, [(Outcome::Line, "st".into())]);
        // the cursor goes back to where it was
        let mut ed = LineEditor::new(16);
        ed.set_completion(true);
        let (echo, _) = drive(&mut ed, b"ax\x1b[D\t", &mut Words(&["ab", "ac"]), b"$ ");
        assert_eq!(echo, b"ax\x08\nab  ac\n$ ax\x08");
        assert_eq!(ed.cursor(), 1);
        // with an empty prompt the screen model checks the redraw too
        let mut ed = LineEditor::new(16);
        ed.set_completion(true);
        drive(&mut ed, b"ax\x1b[D\x1b[D\t", &mut Words(&["ab", "ba"]), b"");
        assert_eq!(ed.cursor(), 0);
    }

    #[test]
    fn completing_in_the_middle_of_the_line_inserts_there() {
        let mut ed = LineEditor::new(16);
        ed.set_completion(true);
        let (_, out) = drive(&mut ed, b"stax\x1b[D\t\n", &mut Words(SET), b"");
        assert_eq!(out, [(Outcome::Line, String::from("statx"))]);
        let mut ed = LineEditor::new(16);
        ed.set_completion(true);
        let (_, out) = drive(&mut ed, b"stox\x1b[D\t!\n", &mut Words(SET), b"");
        assert_eq!(out, [(Outcome::Line, "stop !x".into())]);
    }

    #[test]
    fn the_word_starts_after_a_space_or_a_shell_operator() {
        for (inp, word) in [
            (&b"ls st\t"[..], "st"),
            (b"ls  st\t", "st"),
            (b"a;st\t", "st"),
            (b"a|st\t", "st"),
            (b"a&st\t", "st"),
            (b"a<st\t", "st"),
            (b"a>st\t", "st"),
            (b"a&&st\t", "st"),
            (b"a $(st\t", "st"),
            (b"\t", ""),
            (b"ls \t", ""),
            (b"ab cd\x1b[D\t", "c"),
        ] {
            let mut ed = LineEditor::new(32);
            ed.set_completion(true);
            let mut rec = Rec {
                words: Vec::new(),
                before: Vec::new(),
                give: Ok(Vec::new()),
            };
            drive(&mut ed, inp, &mut rec, b"");
            assert_eq!(rec.words, [word], "{inp:?}");
            // up to the cursor, the line is what stands before the word and the word
            let typed = [&rec.before[0][..], word].concat();
            assert!(ed.line().starts_with(&typed), "{inp:?}: {typed:?}");
        }
    }

    #[test]
    fn words_with_quoting_or_expansion_characters_are_not_completed() {
        for c in [b'\'', b'"', b'\\', b'$', 0x60, b'*', b'?', b'['] {
            let mut ed = LineEditor::new(32);
            ed.set_completion(true);
            let mut rec = Rec {
                words: Vec::new(),
                before: Vec::new(),
                give: Ok(std::vec!["x"]),
            };
            let inp = [b'a', c, b'b', b'\t'];
            let (echo, _) = drive(&mut ed, &inp, &mut rec, b"");
            assert!(rec.words.is_empty(), "completer asked about {c}");
            assert_eq!(echo, [b'a', c, b'b', 7], "{c}");
        }
        // a word after the offending one is fine
        let mut ed = LineEditor::new(32);
        ed.set_completion(true);
        let mut rec = Rec {
            words: Vec::new(),
            before: Vec::new(),
            give: Ok(Vec::new()),
        };
        drive(&mut ed, b"a'b c\t", &mut rec, b"");
        assert_eq!(rec.words, ["c"]);
    }

    #[test]
    fn a_candidate_that_does_not_start_with_the_word_is_an_error() {
        for give in [std::vec!["zzz"], std::vec!["ab", "zzz"], std::vec!["a"]] {
            let mut ed = LineEditor::new(16);
            ed.set_completion(true);
            let mut rec = Rec {
                words: Vec::new(),
                before: Vec::new(),
                give: Ok(give.clone()),
            };
            let (echo, _) = drive(&mut ed, b"ab\t", &mut rec, b"");
            assert_eq!(echo, b"ab\x07", "{give:?}");
            assert_eq!(ed.line(), "ab");
        }
        // a completer that fails
        let mut ed = LineEditor::new(16);
        ed.set_completion(true);
        let mut rec = Rec {
            words: Vec::new(),
            before: Vec::new(),
            give: Err(()),
        };
        let (echo, _) = drive(&mut ed, b"ab\t", &mut rec, b"");
        assert_eq!(echo, b"ab\x07");
    }

    #[test]
    fn an_insert_that_would_overflow_is_refused_without_marking_the_line() {
        let mut ed = LineEditor::new(4);
        ed.set_completion(true);
        let (echo, out) = drive(&mut ed, b"ab\t\n", &mut Words(&["abcdefgh"]), b"");
        assert_eq!(echo, b"ab\x07\n");
        assert_eq!(out, [(Outcome::Line, "ab".into())]);
        // the extension fits but the trailing space does not
        let mut ed = LineEditor::new(4);
        ed.set_completion(true);
        let (echo, out) = drive(&mut ed, b"st\t\n", &mut Words(&["stop"]), b"");
        assert_eq!(echo, b"st\x07\n");
        assert_eq!(out, [(Outcome::Line, "st".into())]);
        // exactly full is fine
        let mut ed = LineEditor::new(5);
        ed.set_completion(true);
        let (_, out) = drive(&mut ed, b"st\t\n", &mut Words(&["stop"]), b"");
        assert_eq!(out, [(Outcome::Line, "stop ".into())]);
    }

    #[test]
    fn tab_is_a_control_character_unless_completion_is_on_and_echo_is_on() {
        assert_eq!(
            lines(b"a\tb\n", 16)[0].0,
            Outcome::Rejected(Reject::Control)
        );
        let mut ed = LineEditor::new(16);
        ed.set_completion(true);
        ed.set_echo(false);
        let mut rec = Rec {
            words: Vec::new(),
            before: Vec::new(),
            give: Ok(std::vec!["abc"]),
        };
        let (echo, out) = drive(&mut ed, b"ab\t\n", &mut rec, b"p");
        assert_eq!(echo, b"\n");
        assert_eq!(out, [(Outcome::Rejected(Reject::Control), "ab".into())]);
        assert!(rec.words.is_empty());
        // complete() itself does nothing with echo off
        let mut out = Vec::new();
        ed.complete(&mut rec, b"", |s| out.extend_from_slice(s));
        assert!(out.is_empty() && rec.words.is_empty());
    }

    #[test]
    fn matches_has_explicit_limits() {
        let mut m = Matches::new();
        assert!(m.is_empty());
        for i in 0..MATCHES_MAX {
            assert_eq!(m.push(&std::format!("c{i}")), Ok(()));
        }
        assert_eq!(m.push("one more"), Err(MatchesFull::Full));
        assert_eq!(m.len(), MATCHES_MAX);
        assert_eq!(m.iter().next(), Some("c0"));
        assert_eq!(m.iter().last(), Some("c63"));
        let mut m = Matches::new();
        let ok = "x".repeat(MATCH_LEN);
        assert_eq!(m.push(&ok), Ok(()));
        assert_eq!(
            m.push(&"x".repeat(MATCH_LEN + 1)),
            Err(MatchesFull::TooLong)
        );
        assert_eq!(m.push("h\u{e9}"), Err(MatchesFull::NotPrintable));
        assert_eq!(m.push("a\tb"), Err(MatchesFull::NotPrintable));
        assert_eq!(m.push(""), Ok(()));
        assert_eq!(m.len(), 2);
        assert_eq!(m.iter().collect::<Vec<_>>(), [ok.as_str(), ""]);
    }

    #[test]
    fn completion_through_the_reader_across_chunk_boundaries() {
        let mut con = Script::new(std::vec![
            Ok(b"sto".to_vec()),
            Ok(b"\t".to_vec()),
            Ok(b"x\n".to_vec()),
        ]);
        let mut r = LineReader::new(32);
        let mut w = Words(SET);
        assert_eq!(
            r.read_line_with(&mut con, true, 10, b"$ ", &mut w),
            Ok(Done::Line)
        );
        assert_eq!(r.line(), "stop x");
        assert_eq!(con.out, b"stop x\n");
        // listing reprints the prompt
        let mut con = Script::new(std::vec![Ok(b"st\t\n".to_vec())]);
        let mut w = Words(&["status", "stop"]);
        assert_eq!(
            r.read_line_with(&mut con, true, 10, b"$ ", &mut w),
            Ok(Done::Line)
        );
        assert_eq!(r.line(), "st");
        assert_eq!(con.out, b"st\nstatus  stop\n$ st\n");
        // an escape sequence split around a Tab
        let mut con = Script::new(std::vec![
            Ok(b"ab\x1b".to_vec()),
            Ok(b"[D\t".to_vec()),
            Ok(b"\n".to_vec())
        ]);
        let mut w = Words(&["abc"]);
        assert_eq!(
            r.read_line_with(&mut con, true, 10, b"", &mut w),
            Ok(Done::Line)
        );
        assert_eq!(r.line(), "abc b");
    }

    #[test]
    fn plain_read_line_and_silent_reads_do_not_complete() {
        let mut r = LineReader::new(32);
        let mut con = Script::new(std::vec![Ok(b"a\tb\n".to_vec())]);
        assert_eq!(
            r.read_line(&mut con, true, 10),
            Ok(Done::Rejected(Reject::Control))
        );
        let mut rec = Rec {
            words: Vec::new(),
            before: Vec::new(),
            give: Ok(std::vec!["abc"]),
        };
        let mut con = Script::new(std::vec![Ok(b"a\tb\n".to_vec())]);
        assert_eq!(
            r.read_line_with(&mut con, false, 10, b"", &mut rec),
            Ok(Done::Rejected(Reject::Control))
        );
        assert!(rec.words.is_empty());
        assert_eq!(con.out, b"\n");
        // completion is off again afterwards
        let mut con = Script::new(std::vec![Ok(b"a\tb\n".to_vec())]);
        assert_eq!(
            r.read_line(&mut con, true, 10),
            Ok(Done::Rejected(Reject::Control))
        );
    }
}
