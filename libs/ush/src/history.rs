//! The lines typed at the interactive shell, kept across sessions: a file in the home directory with
//! one line per command, the oldest first.
//!
//! A shell writes each line before it runs it, so a session that is ended from outside loses nothing.
//! Several shells of one user can share the file: each takes what is there when it starts and appends
//! what is typed into it. Only the end of a long file is read, and a file longer than [MAX] is cut
//! down to that part when a shell starts.
use crate::{Res, Sys, path};
use alloc::{format, string::String, vec, vec::Vec};
use fsproto::wire::*;

/// Name of the file in the home directory. Only its owner can read it.
pub const FILE: &str = ".sh_history";
/// How much of the end of the file a shell looks at.
pub const TAIL: u64 = 32 * 1024;
/// Length from which on a shell that starts drops all but [TAIL].
pub const MAX: u64 = 4 * TAIL;

/// The history file of one user.
pub struct History {
    path: String,
    /// The last line written; a line that is typed twice in a row is kept once.
    last: String,
}

impl History {
    /// Opens the history in the directory `home`, or starts one. Returns it with the lines at its end,
    /// the oldest first.
    pub fn open<S: Sys>(sys: &mut S, home: &str) -> Res<(History, Vec<String>)> {
        let path = path::resolve(home, FILE)?;
        let mut history = History {
            path,
            last: String::new(),
        };
        let size = match sys.stat(&history.path) {
            Ok(st) if st.kind == b'-' => st.size,
            Ok(_) => return Err(EISDIR),
            Err(ENOENT) => {
                history.write(sys, O_CREATE | O_EXCL | O_PRIVATE, b"")?;
                return Ok((history, Vec::new()));
            }
            Err(e) => return Err(e),
        };
        let from = size.saturating_sub(TAIL);
        let mut data = history.read(sys, from)?;
        if from > 0 {
            // the first line is there in part only
            let cut = data.iter().position(|&b| b == b'\n');
            data.drain(..cut.map_or(data.len(), |i| i + 1));
        }
        if data.last().is_some_and(|&b| b != b'\n') {
            // written by something else, or cut off by a power failure
            data.push(b'\n');
            history.write(sys, O_APPEND, b"\n")?;
        }
        if size > MAX {
            history.replace(sys, &data)?;
        }
        let lines: Vec<String> = String::from_utf8_lossy(&data)
            .lines()
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect();
        history.last = lines.last().cloned().unwrap_or_default();
        Ok((history, lines))
    }

    /// Adds a line that was typed.
    pub fn add<S: Sys>(&mut self, sys: &mut S, line: &str) -> Res<()> {
        if line.is_empty() || line == self.last {
            return Ok(());
        }
        // the file can have been removed since
        let flags = O_APPEND | O_CREATE | O_PRIVATE;
        self.write(sys, flags, format!("{line}\n").as_bytes())?;
        self.last = String::from(line);
        Ok(())
    }

    fn write<S: Sys>(&self, sys: &mut S, flags: u32, data: &[u8]) -> Res<()> {
        write_file(sys, &self.path, flags, data)
    }

    fn read<S: Sys>(&self, sys: &mut S, from: u64) -> Res<Vec<u8>> {
        let f = sys.open(&self.path, O_READ)?;
        let mut data = vec![0; TAIL as usize];
        let mut len = 0;
        let mut res = Ok(1);
        while len < data.len() && matches!(res, Ok(1..)) {
            res = sys.read(&f, from + len as u64, &mut data[len..]);
            len += res.unwrap_or(0);
        }
        let closed = sys.close(f);
        res?;
        closed?;
        data.truncate(len);
        Ok(data)
    }

    /// Makes `data` the whole file, in one step.
    fn replace<S: Sys>(&self, sys: &mut S, data: &[u8]) -> Res<()> {
        let new = format!("{}.new", self.path);
        write_file(sys, &new, O_CREATE | O_TRUNC | O_PRIVATE, data)?;
        sys.replace_from(&new, &self.path)
    }
}

fn write_file<S: Sys>(sys: &mut S, path: &str, flags: u32, data: &[u8]) -> Res<()> {
    let f = sys.open(path, O_WRITE | flags)?;
    let written = if data.is_empty() {
        Ok(())
    } else {
        sys.write(&f, 0, data).map(|_| ())
    };
    let closed = sys.close(f);
    written?;
    closed
}
