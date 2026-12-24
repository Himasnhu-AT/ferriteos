//! File manager: a directory listing with a selection, navigation, new folder and delete, all
//! through file requests (one outstanding at a time).
use alloc::{format, string::String, vec::Vec};
use deskproto::{FsRep, FsReq, MAX_PATH};
use fsproto::wire::{EACCES, ELOOP, ENAMETOOLONG, ENOENT, ENOTDIR};

/// Most entries one directory listing shows.
pub const MAX_ENTRIES: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub dir: bool,
    pub size: u64,
}

#[derive(Debug)]
enum Op {
    Idle,
    /// Reading names of `target`.
    Names {
        target: String,
        names: Vec<String>,
    },
    /// Asking for the type and size of each name.
    Stats {
        target: String,
        names: Vec<String>,
        done: Vec<Entry>,
        /// The folder has more entries than were read.
        cut: bool,
    },
    /// A change (new folder, delete) is under way; the listing is read again after it.
    Change {
        what: &'static str,
    },
}

/// What activating an entry does.
#[derive(Debug, PartialEq, Eq)]
pub enum Act {
    Nothing,
    Request(FsReq),
    /// A file: open it in the editor.
    Edit(String),
}

#[derive(Debug)]
pub struct Files {
    pub cwd: String,
    pub entries: Vec<Entry>,
    pub sel: Option<usize>,
    pub status: String,
    pub top: usize,
    /// `cwd` has been read at least once.
    listed: bool,
    op: Op,
}

/// `dir` and `name` joined with exactly one slash.
pub fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// The parent of an absolute path; the root is its own parent.
pub fn parent(path: &str) -> String {
    match path.trim_end_matches('/').rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => path[..i].into(),
    }
}

fn err(e: i32) -> String {
    crate::xfer::errno_message(e)
}

impl Files {
    pub fn new(home: &str) -> Files {
        Files {
            cwd: home.into(),
            entries: Vec::new(),
            sel: None,
            status: String::new(),
            top: 0,
            listed: false,
            op: Op::Idle,
        }
    }

    pub fn busy(&self) -> bool {
        !matches!(self.op, Op::Idle)
    }

    pub fn selected(&self) -> Option<&Entry> {
        self.sel.and_then(|i| self.entries.get(i))
    }

    /// Path of the selected entry.
    pub fn selected_path(&self) -> Option<String> {
        self.selected().map(|e| join(&self.cwd, &e.name))
    }

    /// Starts reading directory `path` (the current one stays shown until it worked).
    pub fn list(&mut self, path: &str) -> Option<FsReq> {
        if self.busy() {
            return None;
        }
        self.op = Op::Names {
            target: path.into(),
            names: Vec::new(),
        };
        self.status = format!("Reading {path}...");
        Some(FsReq::Entry {
            path: path.into(),
            index: 0,
        })
    }

    pub fn refresh(&mut self) -> Option<FsReq> {
        let cwd = self.cwd.clone();
        self.list(&cwd)
    }

    pub fn go_up(&mut self) -> Option<FsReq> {
        let p = parent(&self.cwd);
        self.list(&p)
    }

    pub fn select(&mut self, i: usize) {
        if i < self.entries.len() {
            self.sel = Some(i);
        }
    }

    pub fn select_next(&mut self, forward: bool) {
        if self.entries.is_empty() {
            return;
        }
        let n = self.entries.len();
        self.sel = Some(match (self.sel, forward) {
            (None, true) => 0,
            (None, false) => n - 1,
            (Some(i), true) => (i + 1).min(n - 1),
            (Some(i), false) => i.saturating_sub(1),
        });
    }

    /// Keeps the selection inside a window of `rows` rows.
    pub fn scroll_to_selection(&mut self, rows: usize) {
        let rows = rows.max(1);
        if let Some(i) = self.sel {
            if i < self.top {
                self.top = i;
            } else if i >= self.top + rows {
                self.top = i + 1 - rows;
            }
        }
    }

    /// Opens the selected entry: a folder is entered, a file goes to the editor.
    pub fn activate(&mut self) -> Act {
        let Some(e) = self.selected().cloned() else {
            return Act::Nothing;
        };
        let path = join(&self.cwd, &e.name);
        if path.len() > MAX_PATH {
            self.status = format!("{}: the path is too long", e.name);
            return Act::Nothing;
        }
        if e.dir {
            match self.list(&path) {
                Some(r) => Act::Request(r),
                None => Act::Nothing,
            }
        } else {
            Act::Edit(path)
        }
    }

    /// Makes a folder named "New Folder" (or "New Folder 2", ...) here.
    pub fn new_folder(&mut self) -> Option<FsReq> {
        if self.busy() {
            return None;
        }
        let mut name = String::from("New Folder");
        let mut n = 2;
        while self.entries.iter().any(|e| e.name == name) {
            name = format!("New Folder {n}");
            n += 1;
        }
        let path = join(&self.cwd, &name);
        if path.len() > MAX_PATH {
            self.status = "The path is too long".into();
            return None;
        }
        self.op = Op::Change { what: "create" };
        self.status = format!("Creating {name}...");
        Some(FsReq::Mkdir { path })
    }

    /// Deletes the selected file or empty folder.
    pub fn delete_selected(&mut self) -> Option<FsReq> {
        if self.busy() {
            return None;
        }
        let path = self.selected_path()?;
        if path.len() > MAX_PATH {
            self.status = "The path is too long".into();
            return None;
        }
        self.op = Op::Change { what: "delete" };
        self.status = format!("Deleting {path}...");
        Some(FsReq::Remove { path })
    }

    fn fail(&mut self, what: &str, e: i32) -> Option<FsReq> {
        self.op = Op::Idle;
        self.status = format!("{what}: {}", err(e));
        None
    }

    /// Handles the file service's reply; returns the next request, if any.
    pub fn reply(&mut self, rep: FsRep) -> Option<FsReq> {
        match core::mem::replace(&mut self.op, Op::Idle) {
            Op::Idle => None,
            Op::Names { target, mut names } => match rep {
                FsRep::Entry(Some(n)) => {
                    if names.len() >= MAX_ENTRIES {
                        // the folder has more entries than the list holds: show what was read
                        return self.begin_stats(target, names, true);
                    }
                    names.push(n);
                    let req = FsReq::Entry {
                        path: target.clone(),
                        index: names.len() as u32,
                    };
                    self.op = Op::Names { target, names };
                    Some(req)
                }
                FsRep::Entry(None) => self.begin_stats(target, names, false),
                FsRep::Err(e) => self.fail(&target, e),
                _ => self.fail(&target, deskproto_protocol()),
            },
            Op::Stats {
                target,
                names,
                mut done,
                cut,
            } => match rep {
                FsRep::Stat { size, dir, .. } => {
                    done.push(Entry {
                        name: names[done.len()].clone(),
                        dir,
                        size,
                    });
                    self.next_stat(target, names, done, cut)
                }
                // a link that leads nowhere, or a name that cannot be asked about, is still a
                // name in the folder
                FsRep::Err(ENOENT | ELOOP | EACCES | ENOTDIR | ENAMETOOLONG) => {
                    done.push(unknown(&names[done.len()]));
                    self.next_stat(target, names, done, cut)
                }
                FsRep::Err(e) => {
                    let name = names[done.len()].clone();
                    self.fail(&name, e)
                }
                _ => self.fail(&target, deskproto_protocol()),
            },
            Op::Change { what } => match rep {
                FsRep::Done => {
                    self.status = format!("Done ({what})");
                    self.refresh()
                }
                FsRep::Err(e) => self.fail(what, e),
                _ => self.fail(what, deskproto_protocol()),
            },
        }
    }

    fn begin_stats(&mut self, target: String, names: Vec<String>, cut: bool) -> Option<FsReq> {
        self.next_stat(target, names, Vec::new(), cut)
    }

    fn next_stat(
        &mut self,
        target: String,
        names: Vec<String>,
        mut done: Vec<Entry>,
        cut: bool,
    ) -> Option<FsReq> {
        // a name too long for a request is listed without its type and size
        while let Some(name) = names.get(done.len()) {
            if join(&target, name).len() <= MAX_PATH {
                break;
            }
            done.push(unknown(name));
        }
        if done.len() < names.len() {
            let path = join(&target, &names[done.len()]);
            self.op = Op::Stats {
                target,
                names,
                done,
                cut,
            };
            return Some(FsReq::Stat { path });
        }
        // every entry is known: show the folder, folders first
        let mut entries = done;
        entries.sort_by(|a, b| b.dir.cmp(&a.dir).then_with(|| a.name.cmp(&b.name)));
        let was = self.selected().map(|e| e.name.clone());
        let again = self.listed && target == self.cwd;
        self.cwd = target;
        self.listed = true;
        // a folder shown for the first time starts at its first entry; reading the same folder
        // again keeps the selected entry, or none when it is gone (selecting a neighbour would
        // make the next Delete hit a file nobody picked)
        self.sel = if again {
            was.and_then(|n| entries.iter().position(|e| e.name == n))
        } else if entries.is_empty() {
            None
        } else {
            Some(0)
        };
        self.top = 0;
        self.status = if cut {
            format!("{} items (the list is cut at {MAX_ENTRIES})", entries.len())
        } else {
            format!("{} items", entries.len())
        };
        self.entries = entries;
        None
    }
}

/// An entry nothing is known about but its name.
fn unknown(name: &str) -> Entry {
    Entry {
        name: name.into(),
        dir: false,
        size: 0,
    }
}

/// The error number shown when a reply does not answer the request.
fn deskproto_protocol() -> i32 {
    fsproto::wire::EPROTO
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    fn name(f: &mut Files, n: &str) -> Option<FsReq> {
        f.reply(FsRep::Entry(Some(n.to_string())))
    }
    fn stat(f: &mut Files) -> Option<FsReq> {
        f.reply(FsRep::Stat {
            size: 3,
            dir: false,
            mode: 0o644,
        })
    }

    #[test]
    fn a_name_too_long_to_ask_about_does_not_break_the_listing() {
        let long = "n".repeat(255);
        // so deep that a short name fits beside it and a long one does not
        let dir = format!("/{}", "d".repeat(250)).repeat(16);
        let mut f = Files::new(&dir);
        f.refresh().unwrap();
        name(&mut f, "a.txt").unwrap();
        name(&mut f, &long).unwrap();
        name(&mut f, "z.txt").unwrap();
        // only the two names that fit a request are asked about
        assert_eq!(
            f.reply(FsRep::Entry(None)),
            Some(FsReq::Stat {
                path: format!("{dir}/a.txt")
            })
        );
        assert_eq!(
            stat(&mut f),
            Some(FsReq::Stat {
                path: format!("{dir}/z.txt")
            })
        );
        assert_eq!(stat(&mut f), None);
        let names: Vec<&str> = f.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a.txt", long.as_str(), "z.txt"]);
        // neither opening nor deleting it sends a request the daemon could not decode
        f.select(1);
        assert_eq!(f.activate(), Act::Nothing);
        assert!(f.status.contains("too long"));
        assert_eq!(f.delete_selected(), None);
        assert!(!f.busy());
    }

    #[test]
    fn a_link_that_leads_nowhere_does_not_break_the_listing() {
        for e in [ENOENT, ELOOP] {
            let mut f = Files::new("/home/alice");
            f.refresh().unwrap();
            name(&mut f, "dangling").unwrap();
            name(&mut f, "z.txt").unwrap();
            f.reply(FsRep::Entry(None)).unwrap();
            assert!(f.reply(FsRep::Err(e)).is_some());
            assert_eq!(stat(&mut f), None);
            assert_eq!(f.entries.len(), 2);
            assert!(!f.busy());
        }
    }
}
