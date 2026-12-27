//! The `.app` folder: what an application looks like on disk, and the loader that checks one.
//!
//! ```text
//! /apps/Text Editor.app/        the name people see, with the suffix ".app"
//! ├── manifest                  what the app may do (libs/manifest)
//! ├── bin/text-editor           the program: the one file in bin/
//! └── assets/                   optional: files the program reads, in folders if it likes
//! ```
//!
//! The rules, all of them checked, and nothing repaired or skipped:
//!
//! - The folder holds `manifest`, `bin`, perhaps `assets`, and nothing else.
//! - The name is 1 to [MAX_NAME] ASCII letters, digits, single spaces and '-', and begins and ends
//!   with a letter or digit ([valid_name]).
//! - `bin` holds exactly one file: lower-case letters, digits and '-', beginning with a letter, at
//!   most [MAX_PROGRAM_NAME] bytes. Its owner may execute it. It is an ELF program that the system
//!   can load, and its pages fit `limit.memory-pages` of the manifest.
//! - `assets` holds at most [MAX_ASSETS] files and folders, [MAX_ASSET_DEPTH] levels deep and
//!   [MAX_ASSET_BYTES] in all. Names are printable ASCII and do not begin with a dot.
//! - There are only files and folders, no links: a bundle never reaches outside itself. All of it
//!   belongs to the owner in [Rules], and nobody else may write to any of it, nor to the folder the
//!   apps are in. So nobody but the owner can change a bundle between the check and the start.
//! - Two apps in one folder have neither the same id nor names that differ only in case. If they
//!   do, all of them are refused: which one is meant must not depend on an order.
//!
//! [load] returns the very bytes it has checked, and the launcher starts those. [scan] lists a
//! folder of apps without reading the programs; it reports a bad one and goes on with the others.
//!
//! No I/O of its own: files are reached through [Source].
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{format, string::String, vec::Vec};
use core::{fmt, ops::Range};
use manifest::{AppId, Manifest};

/// What the name of an app's folder ends in.
pub const SUFFIX: &str = ".app";
/// Longest name of an app, without [SUFFIX].
pub const MAX_NAME: usize = 32;
/// Longest name of the file in `bin`.
pub const MAX_PROGRAM_NAME: usize = 32;
/// Largest program, in bytes (what the kernel accepts as an image).
pub const MAX_PROGRAM: u64 = 32 * 1024 * 1024;
/// Most files and folders below `assets`.
pub const MAX_ASSETS: usize = 256;
/// Levels of folders, `assets` itself being the first.
pub const MAX_ASSET_DEPTH: usize = 4;
/// Longest name of a file or folder below `assets`.
pub const MAX_ASSET_NAME: usize = 64;
/// Largest sum of the sizes of all assets.
pub const MAX_ASSET_BYTES: u64 = 64 * 1024 * 1024;
/// Most apps in one folder.
pub const MAX_APPS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Folder,
    Link,
    /// Anything else a file system may have.
    Special,
}

/// What is known about a file without opening it, or following it if it is a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The last part of the path.
    pub name: String,
    pub kind: Kind,
    pub size: u64,
    pub owner: u32,
    /// The permission bits, as in Unix.
    pub mode: u16,
}

/// Where the files are. Paths are the folder given to [load] or [scan] and names joined with '/'.
pub trait Source {
    type Error;
    /// `None` if there is nothing at `path`.
    fn stat(&mut self, path: &str) -> Result<Option<Entry>, Self::Error>;
    /// The entries of a folder, without "." and "..", in any order. If there are more than `max`, it
    /// may stop at `max` + 1.
    fn list(&mut self, path: &str, max: usize) -> Result<Vec<Entry>, Self::Error>;
    /// The contents of a file. If it is longer than `max` bytes, it may stop at `max` + 1.
    fn read(&mut self, path: &str, max: usize) -> Result<Vec<u8>, Self::Error>;
}

/// What the loader holds a bundle against.
#[derive(Debug, Clone)]
pub struct Rules {
    /// The user that everything belongs to (0 for `/apps`).
    pub owner: u32,
    /// The addresses the kernel loads programs at.
    pub window: Range<u64>,
}

/// What is wrong with a bundle. Every variant has a test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem<E> {
    /// The files could not be read.
    Source(E),
    Missing,
    /// The name breaks the rule for names at this place.
    BadName,
    /// Something the layout does not have.
    Unexpected,
    NotAFile,
    NotAFolder,
    Link,
    /// It belongs to this user, who is not the owner.
    Owner(u32),
    /// Others than the owner may write to it.
    Writable,
    /// The owner may not execute the program.
    NotExecutable,
    /// `bin` has more than one file.
    ManyPrograms,
    TooMany,
    TooDeep,
    TooLarge,
    /// The file has not the size it had a moment ago.
    Changed,
    Manifest(manifest::Error),
    Program(elf::Error),
    /// The program alone needs this many pages, more than the manifest's `limit.memory-pages`.
    OverItsLimit(u64),
    /// Another app has the same id.
    SameId(AppId),
    /// Another app has the same name, but for upper and lower case.
    SameName,
}

/// A problem and the path of what has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error<E> {
    pub path: String,
    pub problem: Problem<E>,
}

impl<E: fmt::Debug> fmt::Display for Error<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.path)?;
        match &self.problem {
            Problem::Source(e) => write!(f, "cannot be read: {e:?}"),
            Problem::Missing => f.write_str("missing"),
            Problem::BadName => f.write_str("not a valid name"),
            Problem::Unexpected => f.write_str("does not belong in an app"),
            Problem::NotAFile => f.write_str("not a file"),
            Problem::NotAFolder => f.write_str("not a folder"),
            Problem::Link => f.write_str("a link"),
            Problem::Owner(uid) => write!(f, "belongs to user {uid}"),
            Problem::Writable => f.write_str("others may write to it"),
            Problem::NotExecutable => f.write_str("not executable"),
            Problem::ManyPrograms => f.write_str("more than one program"),
            Problem::TooMany => f.write_str("too many files"),
            Problem::TooDeep => f.write_str("too many levels of folders"),
            Problem::TooLarge => f.write_str("too large"),
            Problem::Changed => f.write_str("changed while it was read"),
            Problem::Manifest(e) if e.line == 0 => write!(f, "{:?}", e.kind),
            Problem::Manifest(e) => write!(f, "line {}: {:?}", e.line, e.kind),
            Problem::Program(e) => write!(f, "not a program: {e:?}"),
            Problem::OverItsLimit(pages) => {
                write!(f, "needs {pages} pages, more than limit.memory-pages")
            }
            Problem::SameId(id) => write!(f, "another app has the id {}", id.as_str()),
            Problem::SameName => f.write_str("another app has this name"),
        }
    }
}

fn err<T, E>(path: &str, problem: Problem<E>) -> Result<T, Error<E>> {
    Err(Error {
        path: path.into(),
        problem,
    })
}

/// Names the path of what a [Source] failed at.
fn at<T, E>(path: &str, r: Result<T, E>) -> Result<T, Error<E>> {
    r.map_err(|e| Error {
        path: path.into(),
        problem: Problem::Source(e),
    })
}

/// A file below `assets`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    /// Relative to `assets`, such as "sounds/click".
    pub path: String,
    pub size: u64,
}

/// An app whose layout and manifest are good, and whose program has not been read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// The name people see: that of the folder, without [SUFFIX].
    pub name: String,
    /// The path of the folder.
    pub path: String,
    pub manifest: Manifest,
    /// The name of the file in `bin`.
    pub program: String,
    pub program_size: u64,
    /// Sorted by path.
    pub assets: Vec<Asset>,
}

/// An app that can be started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    pub info: Info,
    /// The checked contents of the file in `bin`: start these and do not read the file again.
    pub image: Vec<u8>,
}

/// The good apps of a folder, sorted by name, and what was wrong with each of the others.
#[derive(Debug)]
pub struct Catalog<E> {
    pub apps: Vec<Info>,
    pub refused: Vec<Error<E>>,
}

/// Whether `s` can be the name of an app.
pub fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=MAX_NAME).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b' ' | b'-'))
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && !s.contains("  ")
}

fn valid_program(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=MAX_PROGRAM_NAME).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0].is_ascii_lowercase()
}

fn valid_asset(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=MAX_ASSET_NAME).contains(&b.len())
        && b.iter().all(|c| matches!(c, b' '..=b'~') && *c != b'/')
        && b[0] != b'.'
}

fn join(dir: &str, name: &str) -> String {
    format!("{}/{name}", dir.trim_end_matches('/'))
}

struct Loader<'a, S> {
    source: &'a mut S,
    rules: &'a Rules,
}

impl<S: Source> Loader<'_, S> {
    /// The rules that hold for every file and folder.
    fn check(&self, path: &str, e: &Entry, kind: Kind) -> Result<(), Error<S::Error>> {
        let problem = match (e.kind, kind) {
            (Kind::Link, _) => Problem::Link,
            (is, want) if is != want && want == Kind::Folder => Problem::NotAFolder,
            (is, want) if is != want => Problem::NotAFile,
            _ if e.owner != self.rules.owner => Problem::Owner(e.owner),
            _ if e.mode & 0o022 != 0 => Problem::Writable,
            _ => return Ok(()),
        };
        err(path, problem)
    }

    fn list(&mut self, path: &str, max: usize) -> Result<Vec<Entry>, Error<S::Error>> {
        let mut v = at(path, self.source.list(path, max))?;
        if v.len() > max {
            return err(path, Problem::TooMany);
        }
        v.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(v)
    }

    fn read(&mut self, path: &str, size: u64, max: u64) -> Result<Vec<u8>, Error<S::Error>> {
        let Some(max) = usize::try_from(max).ok().filter(|_| size <= max) else {
            return err(path, Problem::TooLarge);
        };
        let data = at(path, self.source.read(path, max))?;
        if data.len() as u64 != size {
            return err(path, Problem::Changed);
        }
        Ok(data)
    }

    /// The folder of apps itself.
    fn root(&mut self, dir: &str) -> Result<(), Error<S::Error>> {
        match at(dir, self.source.stat(dir))? {
            Some(e) => self.check(dir, &e, Kind::Folder),
            None => err(dir, Problem::Missing),
        }
    }

    fn info(&mut self, dir: &str, folder: &Entry) -> Result<Info, Error<S::Error>> {
        let path = join(dir, &folder.name);
        let Some(name) = (folder.name.strip_suffix(SUFFIX)).filter(|n| valid_name(n)) else {
            return err(&path, Problem::BadName);
        };
        self.check(&path, folder, Kind::Folder)?;
        let (mut text, mut bin, mut assets) = (None, None, None);
        // three things belong here; one more is enough to name what does not
        let entries = at(&path, self.source.list(&path, 3))?;
        for e in &entries {
            let slot = match e.name.as_str() {
                "manifest" => &mut text,
                "bin" => &mut bin,
                "assets" => &mut assets,
                other => return err(&join(&path, other), Problem::Unexpected),
            };
            if slot.replace(e).is_some() {
                return err(&join(&path, &e.name), Problem::Unexpected);
            }
        }

        let at_text = join(&path, "manifest");
        let Some(e) = text else {
            return err(&at_text, Problem::Missing);
        };
        self.check(&at_text, e, Kind::File)?;
        let bytes = self.read(&at_text, e.size, manifest::MAX_BYTES as u64)?;
        let manifest = Manifest::parse(&bytes).map_err(|e| Error {
            path: at_text,
            problem: Problem::Manifest(e),
        })?;

        let at_bin = join(&path, "bin");
        let Some(e) = bin else {
            return err(&at_bin, Problem::Missing);
        };
        self.check(&at_bin, e, Kind::Folder)?;
        let programs = at(&at_bin, self.source.list(&at_bin, 1))?;
        let program = match programs.as_slice() {
            [] => return err(&at_bin, Problem::Missing),
            [one] => one,
            _ => return err(&at_bin, Problem::ManyPrograms),
        };
        let at_program = join(&at_bin, &program.name);
        if !valid_program(&program.name) {
            return err(&at_program, Problem::BadName);
        }
        self.check(&at_program, program, Kind::File)?;
        if program.mode & 0o100 == 0 {
            return err(&at_program, Problem::NotExecutable);
        }
        if program.size > MAX_PROGRAM {
            return err(&at_program, Problem::TooLarge);
        }

        let assets = match assets {
            Some(e) => {
                let at_assets = join(&path, "assets");
                self.check(&at_assets, e, Kind::Folder)?;
                self.assets(&at_assets)?
            }
            None => Vec::new(),
        };
        Ok(Info {
            name: name.into(),
            path,
            manifest,
            program: program.name.clone(),
            program_size: program.size,
            assets,
        })
    }

    fn assets(&mut self, top: &str) -> Result<Vec<Asset>, Error<S::Error>> {
        let (mut files, mut seen, mut bytes) = (Vec::new(), 0, 0u64);
        // folders still to be read: the path below `top`, and how deep it is
        let mut todo = alloc::vec![(String::new(), 1)];
        while let Some((folder, depth)) = todo.pop() {
            let here = if folder.is_empty() {
                String::from(top)
            } else {
                join(top, &folder)
            };
            for e in self.list(&here, MAX_ASSETS - seen)? {
                seen += 1;
                let path = join(&here, &e.name);
                if !valid_asset(&e.name) {
                    return err(&path, Problem::BadName);
                }
                let below = if folder.is_empty() {
                    e.name.clone()
                } else {
                    join(&folder, &e.name)
                };
                if e.kind == Kind::Folder {
                    self.check(&path, &e, Kind::Folder)?;
                    if depth == MAX_ASSET_DEPTH {
                        return err(&path, Problem::TooDeep);
                    }
                    todo.push((below, depth + 1));
                } else {
                    self.check(&path, &e, Kind::File)?;
                    bytes = bytes.saturating_add(e.size);
                    if bytes > MAX_ASSET_BYTES {
                        return err(top, Problem::TooLarge);
                    }
                    files.push(Asset {
                        path: below,
                        size: e.size,
                    });
                }
            }
        }
        files.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(files)
    }
}

/// Reads and checks the app `name` (without [SUFFIX]) of the folder `dir`. It does not look at the
/// other apps there, so the caller goes by a [scan] for whether the id is the app's alone.
pub fn load<S: Source>(
    source: &mut S,
    dir: &str,
    name: &str,
    rules: &Rules,
) -> Result<Bundle, Error<S::Error>> {
    let mut l = Loader { source, rules };
    let path = join(dir, &format!("{name}{SUFFIX}"));
    if !valid_name(name) {
        return err(&path, Problem::BadName);
    }
    l.root(dir)?;
    let Some(folder) = at(&path, l.source.stat(&path))? else {
        return err(&path, Problem::Missing);
    };
    let info = l.info(dir, &folder)?;
    let at_program = join(&join(&path, "bin"), &info.program);
    let image = l.read(&at_program, info.program_size, MAX_PROGRAM)?;
    let pages = match elf::parse(&image, rules.window.start, rules.window.end) {
        Ok(elf) => elf.pages(),
        Err(e) => return err(&at_program, Problem::Program(e)),
    };
    if pages > info.manifest.limits().memory_pages as u64 {
        return err(&at_program, Problem::OverItsLimit(pages));
    }
    Ok(Bundle { info, image })
}

/// Lists the apps of the folder `dir`. An error is one of the folder itself.
pub fn scan<S: Source>(
    source: &mut S,
    dir: &str,
    rules: &Rules,
) -> Result<Catalog<S::Error>, Error<S::Error>> {
    let mut l = Loader { source, rules };
    l.root(dir)?;
    let (mut found, mut refused) = (Vec::new(), Vec::new());
    for folder in l.list(dir, MAX_APPS)? {
        match l.info(dir, &folder) {
            Ok(info) => found.push(info),
            Err(e) => refused.push(e),
        }
    }
    let twin = |a: &Info| {
        let mut others = found.iter().filter(|b| b.path != a.path);
        others.find_map(|b| {
            if b.manifest.id() == a.manifest.id() {
                Some(Problem::SameId(a.manifest.id().clone()))
            } else if b.name.eq_ignore_ascii_case(&a.name) {
                Some(Problem::SameName)
            } else {
                None
            }
        })
    };
    let twins: Vec<_> = found.iter().map(twin).collect();
    let mut apps = Vec::new();
    for (info, problem) in found.into_iter().zip(twins) {
        match problem {
            Some(problem) => refused.push(Error {
                path: info.path,
                problem,
            }),
            None => apps.push(info),
        }
    }
    Ok(Catalog { apps, refused })
}
