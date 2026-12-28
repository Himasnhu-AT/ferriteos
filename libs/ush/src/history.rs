//! The lines typed at the interactive shell, kept across sessions: a file in the home directory with
//! one line per command, the oldest first.
//!
//! A shell writes each line before it runs it, so a session that is ended from outside loses nothing.
//! Several shells of one user can share the file: each takes what is there when it starts and appends
//! what is typed into it. Only the end of a long file is read, and a file longer than [MAX] is cut
//! down to that part. Every change is a single request to the file service, so a power cut leaves the
//! file as it was before or after it.
//!
//! What goes wrong for a while ([passes]), such as an answer of the file service that comes too late,
//! costs no line: those not written yet are kept, a bounded number of them, and written together with a
//! later one. Whoever was not answered in time does not know whether the line was written, so before it
//! is written again the shell looks whether the file has it. What stays wrong ends the history.
//!
//! A line that begins with a space is not written to the file: that is how one keeps a line with a
//! password in it out of there. (What a program reads itself, such as the login, never gets here.)
use crate::{E, EINTR, ENOMEM, ETIMEDOUT, Res, Sys, path};
use alloc::{format, string::String, vec, vec::Vec};
use fsproto::wire::*;

/// Name of the file in the home directory. Only its owner can read it.
pub const FILE: &str = ".sh_history";
/// How much of the end of the file a shell looks at.
pub const TAIL: u64 = 32 * 1024;
/// Length over which the file is cut down to [TAIL].
pub const MAX: u64 = 4 * TAIL;

/// Most lines a shell is given when it starts: a file of very short ones must not fill its memory.
pub const RECALL: usize = 64;

/// How long the shell leaves the file alone when it has failed twice in a row. Each attempt can take as
/// long as the file service has for an answer, and the user waits for it.
pub const PAUSE_MS: u64 = 10_000;

/// Whether an error can be gone at the next attempt.
fn passes(e: E) -> bool {
    matches!(
        e,
        ETIMEDOUT | EINTR | EAGAIN | EBUSY | ENOMEM | EMFILE | EIO | ENOSPC
        // the file service began a new session for a client that was not there for its answer: a file
        // opened before that is closed
        | EBADF
    )
}

/// What the shell does after one of the calls below: nothing of it is an error, a shell without a history
/// works.
#[derive(Default, PartialEq, Eq, Debug)]
pub struct News {
    /// Lines of earlier sessions, the oldest first: the file was read for the first time. All of them are
    /// older than what was typed into this shell.
    pub older: Vec<String>,
    /// To be said to the user.
    pub say: Option<String>,
}

/// An attempt to write that may have succeeded.
struct Doubt {
    /// Where the lines are if it did: at this offset of the file, or after it.
    from: u64,
    /// How many of the waiting lines it was about, from the first.
    lines: usize,
}

/// The history file of one user.
pub struct History {
    home: String,
    /// The user whose lines they are.
    uid: u32,
    /// The last line taken; a line that is typed twice in a row is kept once.
    last: String,
    /// The lines of earlier sessions have been read.
    opened: bool,
    /// Lines not written yet, the oldest first: at most [RECALL], and at most [TAIL] bytes.
    waiting: Vec<String>,
    doubt: Option<Doubt>,
    /// Lines that waited for too long and had to make room.
    dropped: usize,
    /// Attempts that failed since the last one that did not, and when the last one did.
    failures: u32,
    failed_ms: u64,
    /// The user knows that lines are waiting.
    told: bool,
    /// Something stays wrong: no line is written any more.
    ended: bool,
}

impl History {
    /// The history of the user `uid` in the directory `home`. Nothing is read yet.
    pub fn new(home: &str, uid: u32) -> History {
        History {
            home: String::from(home),
            uid,
            last: String::new(),
            opened: false,
            waiting: Vec::new(),
            doubt: None,
            dropped: 0,
            failures: 0,
            failed_ms: 0,
            told: false,
            ended: false,
        }
    }

    /// At the start of a session: reads what earlier ones left. If that fails for now, it is tried again
    /// with the lines that are typed.
    pub fn start<S: Sys>(&mut self, sys: &mut S) -> News {
        self.attempt(sys)
    }

    /// Adds a line that was typed, except one that begins with a space.
    pub fn add<S: Sys>(&mut self, sys: &mut S, line: &str) -> News {
        if self.ended {
            return News::default();
        }
        if !line.is_empty() && !line.starts_with(' ') && line != self.last {
            self.last = String::from(line);
            self.waiting.push(String::from(line));
            self.make_room();
        }
        let paused = self.failures > 1 && sys.uptime_ms().saturating_sub(self.failed_ms) < PAUSE_MS;
        if paused || (self.opened && self.waiting.is_empty()) {
            return News::default();
        }
        self.attempt(sys)
    }

    /// At the end of a session: one last attempt, if lines are waiting. The caller sees to it that the
    /// calls of `sys` do not take long now.
    pub fn finish<S: Sys>(&mut self, sys: &mut S) -> News {
        if self.ended || (self.waiting.is_empty() && self.dropped == 0) {
            return News::default();
        }
        let mut news = self.attempt(sys);
        let lost = self.waiting.len() + self.dropped;
        if lost > 0 && !self.ended {
            news.say = Some(format!("{FILE}: {lost} line(s) could not be written"));
        }
        news
    }

    /// The oldest waiting lines go when there are too many.
    fn make_room(&mut self) {
        let bytes = |w: &[String]| w.iter().map(|l| l.len() as u64 + 1).sum::<u64>();
        while self.waiting.len() > RECALL || bytes(&self.waiting) > TAIL {
            self.waiting.remove(0);
            self.dropped += 1;
            // the others of a doubtful attempt still stand together
            self.doubt = self.doubt.take().and_then(|d| {
                let lines = d.lines.checked_sub(1).filter(|&n| n > 0)?;
                Some(Doubt { lines, ..d })
            });
        }
    }

    /// Does all there is to do: reads the file if that has not been done, and writes what waits.
    fn attempt<S: Sys>(&mut self, sys: &mut S) -> News {
        let mut news = News::default();
        let done = path::resolve(&self.home, FILE).and_then(|path| {
            let file = Lines {
                path,
                uid: self.uid,
            };
            if !self.opened {
                news.older = file.open(sys)?;
                self.opened = true;
                // typed again as the first thing in this session: as if it were typed twice in a row
                match self.waiting.first() {
                    None => self.last = news.older.last().cloned().unwrap_or_default(),
                    Some(l) if Some(l) == news.older.last() && self.doubt.is_none() => {
                        self.waiting.remove(0);
                    }
                    Some(_) => {}
                }
            }
            self.write(sys, &file)
        });
        let Err(e) = done else {
            self.failures = 0;
            return news;
        };
        self.failures += 1;
        self.failed_ms = sys.uptime_ms();
        if !passes(e) {
            self.ended = true;
            self.waiting = Vec::new();
            news.say = Some(format!(
                "{FILE}: {}; the history is not kept",
                crate::errmsg(e)
            ));
        } else if !self.told {
            self.told = true;
            news.say = Some(format!(
                "{FILE}: {}; what you type is kept and written later",
                crate::errmsg(e)
            ));
        }
        news
    }

    fn write<S: Sys>(&mut self, sys: &mut S, file: &Lines) -> Res<()> {
        if self.waiting.is_empty() {
            return Ok(());
        }
        // it can have grown, or be gone
        let mut size = file.size(sys)?.unwrap_or(0);
        if let Some(d) = &self.doubt {
            // a file that is shorter now was cut down, to its last lines
            let from = if size < d.from { 0 } else { d.from };
            let from = from.max(size.saturating_sub(2 * TAIL));
            let since = match size - from {
                0 => Vec::new(),
                n => file.read(sys, from, n)?,
            };
            // what is read from the middle of the file on can begin inside a line
            let whole = from == 0 || from == d.from;
            if has_lines(&since, whole, joined(&self.waiting[..d.lines]).as_bytes()) {
                self.waiting.drain(..d.lines);
            }
            self.doubt = None;
            if self.waiting.is_empty() {
                return Ok(());
            }
        }
        if size > MAX {
            size = file.tail(sys, size)?.len() as u64;
        }
        // until the answer says that it was written
        self.doubt = Some(Doubt {
            from: size,
            lines: self.waiting.len(),
        });
        file.append(sys, &joined(&self.waiting))?;
        self.doubt = None;
        self.waiting.clear();
        Ok(())
    }
}

fn joined(lines: &[String]) -> String {
    lines.iter().flat_map(|l| [l.as_str(), "\n"]).collect()
}

/// Whether `data` has these whole lines in it, one after the other. `whole`: it begins with a whole line.
fn has_lines(data: &[u8], whole: bool, lines: &[u8]) -> bool {
    let begins = |i: usize| match i {
        0 => whole,
        _ => data[i - 1] == b'\n',
    };
    (0..data.len()).any(|i| begins(i) && data[i..].starts_with(lines))
}

/// The file itself.
struct Lines {
    path: String,
    uid: u32,
}

impl Lines {
    /// The last lines in the file, at most [RECALL], the oldest first. Without a file one is made.
    fn open<S: Sys>(&self, sys: &mut S) -> Res<Vec<String>> {
        let Some(size) = self.size(sys)? else {
            self.append(sys, "")?;
            return Ok(Vec::new());
        };
        let data = self.tail(sys, size)?;
        let mut lines: Vec<String> = String::from_utf8_lossy(&data)
            .lines()
            .rev()
            .filter(|l| !l.is_empty())
            .take(RECALL)
            .map(String::from)
            .collect();
        lines.reverse();
        Ok(lines)
    }

    /// The length of the file, None if there is none. A link is refused, wherever it leads, and so is a
    /// file of somebody else or with a second name, under which others may know it. One that others
    /// may read is made private.
    fn size<S: Sys>(&self, sys: &mut S) -> Res<Option<u64>> {
        let st = match sys.lstat(&self.path) {
            Ok(st) => st,
            Err(ENOENT) => return Ok(None),
            Err(e) => return Err(e),
        };
        match st.kind {
            b'-' if st.nlink > 1 || sys.owner(&self.path)?.0 != self.uid => return Err(EPERM),
            b'-' if st.mode & 0o777 != 0o600 => sys.chmod(&self.path, 0o600)?,
            b'-' => {}
            b'l' => return Err(ELOOP),
            _ => return Err(EISDIR),
        }
        Ok(Some(st.size))
    }

    /// The whole lines in the last [TAIL] bytes of the file, which is `size` long. A file longer than
    /// [MAX] is cut down to them.
    fn tail<S: Sys>(&self, sys: &mut S, size: u64) -> Res<Vec<u8>> {
        let from = size.saturating_sub(TAIL);
        let mut data = self.read(sys, from, TAIL)?;
        // something else wrote the file, and the next line must not be added to its last one
        let open_end = data.last().is_some_and(|&b| b != b'\n');
        if from > 0 {
            // the first line is there in part only
            let cut = data.iter().position(|&b| b == b'\n');
            data.drain(..cut.map_or(data.len(), |i| i + 1));
        }
        if open_end && !data.is_empty() {
            data.push(b'\n');
        }
        if size > MAX {
            with_file(sys, &self.path, O_WRITE, |sys, f| sys.rewrite(f, &data))?;
        } else if open_end {
            self.append(sys, "\n")?;
        }
        Ok(data)
    }

    fn append<S: Sys>(&self, sys: &mut S, text: &str) -> Res<()> {
        let flags = O_WRITE | O_APPEND | O_CREATE | O_PRIVATE;
        with_file(sys, &self.path, flags, |sys, f| match text {
            "" => Ok(()),
            _ => sys.write(f, 0, text.as_bytes()).map(|_| ()),
        })
    }

    /// At most `most` bytes from the offset `from` on.
    fn read<S: Sys>(&self, sys: &mut S, from: u64, most: u64) -> Res<Vec<u8>> {
        with_file(sys, &self.path, O_READ, |sys, f| {
            let mut data = vec![0; most as usize];
            let mut len = 0;
            while len < data.len() {
                match sys.read(f, from + len as u64, &mut data[len..])? {
                    0 => break,
                    n => len += n,
                }
            }
            data.truncate(len);
            Ok(data)
        })
    }
}

/// Runs `f` with the file open and closes it, whatever `f` returned.
fn with_file<S: Sys, R>(
    sys: &mut S,
    path: &str,
    flags: u32,
    f: impl FnOnce(&mut S, &S::File) -> Res<R>,
) -> Res<R> {
    let file = sys.open(path, flags)?;
    let r = f(sys, &file);
    let closed = sys.close(file);
    let r = r?;
    closed?;
    Ok(r)
}
