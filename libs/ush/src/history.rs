//! The lines typed at the interactive shell, kept across sessions: a file in the home directory with
//! one line per command, the oldest first.
//!
//! A shell writes each line before it runs it, so a session that is ended from outside loses nothing.
//! Several shells of one user can share the file: each takes what is there when it starts and appends
//! what is typed into it. Only the end of a long file is read, and a file longer than [MAX] is cut
//! down to that part. Every change is a single request to the file service, so a power cut leaves the
//! file as it was before or after it.
//!
//! A line that begins with a space is not written to the file: that is how one keeps a line with a
//! password in it out of there. (What a program reads itself, such as the login, never gets here.)
use crate::{Res, Sys, path};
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

/// The history file of one user.
pub struct History {
    path: String,
    /// The user whose lines they are.
    uid: u32,
    /// The last line written; a line that is typed twice in a row is kept once.
    last: String,
}

impl History {
    /// Opens the history of the user `uid` in the directory `home`, or starts one. Returns it with the last lines in it,
    /// at most [RECALL], the oldest first.
    pub fn open<S: Sys>(sys: &mut S, home: &str, uid: u32) -> Res<(History, Vec<String>)> {
        let mut history = History {
            path: path::resolve(home, FILE)?,
            uid,
            last: String::new(),
        };
        let Some(size) = history.size(sys)? else {
            history.append(sys, "")?;
            return Ok((history, Vec::new()));
        };
        let data = history.tail(sys, size)?;
        let mut lines: Vec<String> = String::from_utf8_lossy(&data)
            .lines()
            .rev()
            .filter(|l| !l.is_empty())
            .take(RECALL)
            .map(String::from)
            .collect();
        lines.reverse();
        history.last = lines.last().cloned().unwrap_or_default();
        Ok((history, lines))
    }

    /// Adds a line that was typed, except one that begins with a space.
    pub fn add<S: Sys>(&mut self, sys: &mut S, line: &str) -> Res<()> {
        if line.is_empty() || line.starts_with(' ') || line == self.last {
            return Ok(());
        }
        // it can have grown, or be gone
        if let Some(size) = self.size(sys)?
            && size > MAX
        {
            self.tail(sys, size)?;
        }
        self.append(sys, &format!("{line}\n"))?;
        self.last = String::from(line);
        Ok(())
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
        let mut data = self.read(sys, from)?;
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

    fn read<S: Sys>(&self, sys: &mut S, from: u64) -> Res<Vec<u8>> {
        with_file(sys, &self.path, O_READ, |sys, f| {
            let mut data = vec![0; TAIL as usize];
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
