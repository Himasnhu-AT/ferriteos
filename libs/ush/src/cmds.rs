//! The utility programs. Every command returns its exit status: 0 success, 1 failure, 2 misuse,
//! 127 not found (as in POSIX shells). Each runs as a process of its own (see [crate::run_util]) and
//! streams: nothing here holds a whole input in memory except where the text says so.
use crate::path::{basename, is_ancestor_or_same, join, resolve};
use crate::stdio::Stdio;
use crate::{BULK, CHUNK, E, ESRCH, Res, Sys, errmsg};
use alloc::{collections::VecDeque, format, string::String, vec::Vec};
use fsproto::wire::*;

/// Longest line grep, head and tail will hold in memory.
const LINE_MAX: usize = 64 * 1024;
/// Most bytes tail keeps of the input.
const TAIL_MAX: usize = 128 * 1024;
/// A line longer than [LINE_MAX] (reported as "file too large").
const ELINE: E = -27;

/// What a utility sees: the system, its working directory and its standard streams.
pub(crate) struct Cx<'a, S: Sys> {
    pub sys: &'a mut S,
    pub cwd: &'a str,
    io: Stdio<'a, S>,
    out_err: Option<E>,
}

impl<'a, S: Sys> Cx<'a, S> {
    pub(crate) fn new(sys: &'a mut S, cwd: &'a str, io: Stdio<'a, S>) -> Cx<'a, S> {
        Cx {
            sys,
            cwd,
            io,
            out_err: None,
        }
    }

    /// Ends the run: reports a failed write to standard output once, closes the redirect files,
    /// and returns the status the utility exits with.
    pub(crate) fn finish(mut self, name: &str, mut status: i32) -> i32 {
        if let Some(e) = self.out_err {
            self.io.write_err(
                &mut *self.sys,
                &format!("{name}: write error: {}\n", errmsg(e)),
            );
            status = 1;
        }
        if let Err(e) = self.io.close(&mut *self.sys) {
            self.io.write_err(
                &mut *self.sys,
                &format!("{name}: closing a file: {}\n", errmsg(e)),
            );
            status = 1;
        }
        status
    }

    /// Writes to standard output. Returns false (and the command should stop) after a failure; the
    /// failure is reported once when the command ends.
    pub fn put(&mut self, b: &[u8]) -> bool {
        if self.out_err.is_some() {
            return false;
        }
        match self.io.write_out(self.sys, b) {
            Ok(()) => true,
            Err(e) => {
                self.out_err = Some(e);
                false
            }
        }
    }

    pub fn put_str(&mut self, s: &str) -> bool {
        self.put(s.as_bytes())
    }

    /// Standard output has failed: the command has nothing left to do.
    pub fn failed(&self) -> bool {
        self.out_err.is_some()
    }

    /// Reads standard input; 0 at the end.
    pub fn read_in(&mut self, buf: &mut [u8]) -> Result<usize, E> {
        self.io.read_in(self.sys, buf)
    }

    /// Prints "who: msg" on standard error.
    pub fn err(&mut self, who: &str, msg: &str) {
        self.io.write_err(self.sys, &format!("{who}: {msg}\n"));
    }

    /// Prints "who: path: reason".
    pub fn err_path(&mut self, who: &str, path: &str, e: E) {
        self.err(who, &format!("{path}: {}", errmsg(e)));
    }
}

/// The utilities, in the order of their ids (the const parameter of `dispatch`).
pub(crate) const NAMES: [&str; 26] = [
    "echo", "cat", "ls", "cp", "mv", "rm", "mkdir", "rmdir", "touch", "pwd", "stat", "wc", "head",
    "tail", "grep", "ps", "kill", "sleep", "uptime", "true", "false", "ln", "readlink", "cksum",
    "df", "date",
];

/// The id of a utility, usable in constants.
pub const fn id_of(name: &str) -> Option<usize> {
    let mut i = 0;
    while i < NAMES.len() {
        let (a, b) = (NAMES[i].as_bytes(), name.as_bytes());
        if a.len() == b.len() {
            let mut j = 0;
            let mut same = true;
            while j < a.len() {
                if a[j] != b[j] {
                    same = false;
                }
                j += 1;
            }
            if same {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// Runs utility number `ID`. The id is a const parameter so a program that names its utility keeps
/// only that utility's code.
pub(crate) fn dispatch<S: Sys, const ID: usize>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    match ID {
        0 => echo(cx, args),
        1 => cat(cx, args),
        2 => ls(cx, args),
        3 => cp(cx, args),
        4 => mv(cx, args),
        5 => rm(cx, args),
        6 => mkdir(cx, args),
        7 => rmdir(cx, args),
        8 => touch(cx, args),
        9 => pwd(cx, args),
        10 => stat(cx, args),
        11 => wc(cx, args),
        12 => head_tail(cx, "head", args),
        13 => head_tail(cx, "tail", args),
        14 => grep(cx, args),
        15 => ps(cx, args),
        16 => kill(cx, args),
        17 => sleep(cx, args),
        18 => uptime(cx, args),
        19 => no_args(cx, "true", args, 0),
        20 => no_args(cx, "false", args, 1),
        21 => ln(cx, args),
        22 => readlink(cx, args),
        23 => cksum(cx, args),
        24 => df(cx, args),
        25 => date(cx, args),
        _ => {
            cx.err("sh", "not a utility");
            127
        }
    }
}

/// Where a text utility reads from: standard input or a file (absolute path).
enum Src<'p> {
    Stdin,
    File(&'p str),
}

/// Reads the source in chunks, handing each to `f`; stops early (Ok) when f returns false. A file
/// is read up to the size it had when it was opened, so a utility whose output is appended to the
/// same file (`cat f >> f`) ends instead of reading its own output.
fn for_chunks<S: Sys>(
    cx: &mut Cx<'_, S>,
    src: &Src<'_>,
    mut f: impl FnMut(&mut Cx<'_, S>, &[u8]) -> bool,
) -> Result<(), E> {
    // a file is read a transfer at a time; a stream hands over what it has
    let size = if matches!(src, Src::Stdin) {
        CHUNK
    } else {
        BULK
    };
    let mut buf = alloc::vec![0u8; size];
    let path = match src {
        Src::Stdin => loop {
            match cx.read_in(&mut buf)? {
                0 => return Ok(()),
                n => {
                    if !f(cx, &buf[..n]) {
                        return Ok(());
                    }
                }
            }
        },
        Src::File(p) => *p,
    };
    let fh = cx.sys.open(path, O_READ)?;
    let end = match cx.sys.stat(path) {
        Ok(st) => st.size,
        Err(e) => {
            let _ = cx.sys.close(fh);
            return Err(e);
        }
    };
    let mut off = 0u64;
    let res = loop {
        let want = usize::try_from(end - off).map_or(BULK, |left| left.min(BULK));
        if want == 0 {
            break Ok(());
        }
        match cx.sys.read(&fh, off, &mut buf[..want]) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                off += n as u64;
                if !f(cx, &buf[..n]) {
                    break Ok(());
                }
            }
            Err(e) => break Err(e),
        }
    };
    let closed = cx.sys.close(fh);
    res?;
    closed
}

/// Calls `f` with each line of the source, newline included when it has one (the last line may
/// not); stops early when f returns false. A line longer than [LINE_MAX] is an error.
fn for_lines<S: Sys>(
    cx: &mut Cx<'_, S>,
    src: &Src<'_>,
    mut f: impl FnMut(&mut Cx<'_, S>, &[u8]) -> bool,
) -> Result<(), E> {
    let mut carry: Vec<u8> = Vec::new();
    let (mut stopped, mut too_long) = (false, false);
    for_chunks(cx, src, |cx, chunk| {
        let mut rest = chunk;
        while let Some(i) = rest.iter().position(|&b| b == b'\n') {
            let (line, tail) = rest.split_at(i + 1);
            let go = if carry.is_empty() {
                if line.len() > LINE_MAX {
                    too_long = true;
                    return false;
                }
                f(cx, line)
            } else {
                if carry.len() + line.len() > LINE_MAX {
                    too_long = true;
                    return false;
                }
                carry.extend_from_slice(line);
                let go = f(cx, &carry);
                carry.clear();
                go
            };
            if !go {
                stopped = true;
                return false;
            }
            rest = tail;
        }
        if carry.len() + rest.len() > LINE_MAX {
            too_long = true;
            return false;
        }
        if !rest.is_empty() && carry.capacity() == 0 {
            // one allocation of the final size: growing by doubling needs the old and the new
            // buffer at once, which the small heap of a utility cannot spare
            carry.reserve_exact(LINE_MAX);
        }
        carry.extend_from_slice(rest);
        true
    })?;
    if too_long {
        return Err(ELINE);
    }
    if !stopped && !carry.is_empty() {
        f(cx, &carry);
    }
    Ok(())
}

/// Strict decimal: digits only (no sign, no spaces), no overflow.
pub(crate) fn num(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Leading options: each argument starting with '-' (and longer than "-") is a cluster of flags that
/// must all be in `allowed`; "--" ends them.
fn opts<'a>(args: &'a [String], allowed: &str) -> Result<(Vec<char>, &'a [String]), String> {
    let mut flags = Vec::new();
    let mut i = 0;
    while let Some(a) = args.get(i) {
        if a == "--" {
            i += 1;
            break;
        }
        if !a.starts_with('-') || a.len() == 1 {
            break;
        }
        for c in a[1..].chars() {
            if !allowed.contains(c) {
                return Err(format!("invalid option -- '{c}'"));
            }
            flags.push(c);
        }
        i += 1;
    }
    Ok((flags, &args[i..]))
}

macro_rules! parse_opts {
    ($cx:expr, $who:expr, $args:expr, $allowed:expr) => {
        match opts($args, $allowed) {
            Ok(v) => v,
            Err(m) => {
                $cx.err($who, &m);
                return 2;
            }
        }
    };
}

fn no_args<S: Sys>(cx: &mut Cx<'_, S>, who: &str, args: &[String], status: i32) -> i32 {
    no_args_then(cx, who, args, |_| true).max(status)
}

fn no_args_then<S: Sys>(
    cx: &mut Cx<'_, S>,
    who: &str,
    args: &[String],
    f: impl FnOnce(&mut Cx<'_, S>) -> bool,
) -> i32 {
    if !args.is_empty() {
        cx.err(who, "takes no arguments");
        return 2;
    }
    if f(cx) { 0 } else { 1 }
}

fn abs<S: Sys>(cx: &mut Cx<'_, S>, who: &str, arg: &str) -> Option<String> {
    match resolve(cx.cwd, arg) {
        Ok(p) => Some(p),
        Err(e) => {
            cx.err_path(who, arg, e);
            None
        }
    }
}

fn echo<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let (nl, rest) = match args.first().map(String::as_str) {
        Some("-n") => (false, &args[1..]),
        _ => (true, args),
    };
    let mut line = rest.join(" ");
    if nl {
        line.push('\n');
    }
    if cx.put_str(&line) { 0 } else { 1 }
}

fn pwd<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let line = format!("{}\n", cx.cwd);
    no_args_then(cx, "pwd", args, |cx| cx.put_str(&line))
}

fn perm(mode: u16) -> String {
    let mut s = String::new();
    for (i, c) in "rwxrwxrwx".chars().enumerate() {
        s.push(if mode & (0o400 >> i) != 0 { c } else { '-' });
    }
    s
}

fn ls<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let (flags, rest) = parse_opts!(cx, "ls", args, "l");
    let long = flags.contains(&'l');
    let dot = [String::from(".")];
    let targets = if rest.is_empty() { &dot[..] } else { rest };
    let mut status = 0;
    for (i, t) in targets.iter().enumerate() {
        let Some(p) = abs(cx, "ls", t) else {
            status = 1;
            continue;
        };
        // a long listing is about the name it was given; a plain one is about what that leads to
        let st = match if long {
            cx.sys.lstat(&p)
        } else {
            cx.sys.stat(&p)
        } {
            Ok(s) => s,
            // a link that leads nowhere is still a name that can be listed
            Err(e) => match cx.sys.lstat(&p) {
                Ok(s) if s.kind == b'l' => s,
                _ => {
                    cx.err_path("ls", t, e);
                    status = 1;
                    continue;
                }
            },
        };
        let mut ok = true;
        if st.kind != b'd' {
            let line = if long {
                match long_line(cx, &p, &st, t) {
                    Ok(line) => line,
                    Err(e) => {
                        cx.err_path("ls", t, e);
                        status = 1;
                        continue;
                    }
                }
            } else {
                format!("{t}\n")
            };
            ok = cx.put_str(&line);
        } else {
            if targets.len() > 1 {
                if i > 0 {
                    cx.put_str("\n");
                }
                cx.put_str(&format!("{t}:\n"));
            }
            // the file service lists names in order, so each is printed as it arrives: a whole
            // directory's names do not fit in a utility's heap
            for index in 0u32.. {
                let n = match cx.sys.read_dir(&p, index) {
                    Ok(Some(n)) => n,
                    Ok(None) => break,
                    Err(e) => {
                        cx.err_path("ls", t, e);
                        status = 1;
                        break;
                    }
                };
                let line = if long {
                    let child = join(&p, &n).and_then(|c| {
                        let s = cx.sys.lstat(&c)?;
                        long_line(cx, &c, &s, &n)
                    });
                    match child {
                        Ok(line) => line,
                        Err(e) => {
                            cx.err_path("ls", &n, e);
                            status = 1;
                            continue;
                        }
                    }
                } else {
                    format!("{n}\n")
                };
                if !cx.put_str(&line) {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            return 1;
        }
    }
    status
}

/// One line of `ls -l`: type, mode, size and name, and for a symbolic link what it names.
fn long_line<S: Sys>(cx: &mut Cx<'_, S>, path: &str, s: &StatInfo, name: &str) -> Res<String> {
    let head = format!("{}{} {:>8} {name}", s.kind as char, perm(s.mode), s.size);
    if s.kind == b'l' {
        return Ok(format!("{head} -> {}\n", cx.sys.readlink(path)?));
    }
    Ok(head + "\n")
}

fn cat<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let (_, rest) = parse_opts!(cx, "cat", args, "");
    let dash = [String::from("-")];
    let files = if rest.is_empty() { &dash[..] } else { rest };
    let mut status = 0;
    for f in files {
        let path: String;
        let src = if f == "-" {
            Src::Stdin
        } else {
            let Some(p) = abs(cx, "cat", f) else {
                status = 1;
                continue;
            };
            path = p;
            Src::File(&path)
        };
        if let Err(e) = for_chunks(cx, &src, |cx, c| cx.put(c)) {
            let what = if f == "-" {
                "standard input"
            } else {
                f.as_str()
            };
            cx.err_path("cat", what, e);
            status = 1;
        }
        if cx.failed() {
            return 1; // nobody can take the output: stop reading
        }
    }
    status
}

fn is_dir<S: Sys>(cx: &mut Cx<'_, S>, p: &str) -> bool {
    cx.sys.stat(p).is_ok_and(|s| s.kind == b'd')
}

/// Why one file was not copied.
enum CopyErr {
    Source(E),
    Target(E),
    /// The copy that would replace the target could not be set up beside it.
    Temp(E),
    /// Replacing the target would give it another owner or group.
    Owner(E),
    /// The target is a symbolic link.
    Link,
    /// The target is a file with more than one name.
    Shared,
}

/// Writes all of `src` into `dst` and closes `dst`, also on failure. The file passes through
/// one buffer of a transfer's size, however large it is.
fn copy_into<S: Sys>(cx: &mut Cx<'_, S>, src: &S::File, dst: S::File) -> Result<(), CopyErr> {
    let mut buf = alloc::vec![0u8; BULK];
    let mut off = 0u64;
    let res = loop {
        match cx.sys.read(src, off, &mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if let Err(e) = cx.sys.write(&dst, off, &buf[..n]) {
                    break Err(CopyErr::Target(e));
                }
                off += n as u64;
            }
            Err(e) => break Err(CopyErr::Source(e)),
        }
    };
    let closed = cx.sys.close(dst);
    res?;
    closed.map_err(CopyErr::Target)
}

/// Creates an empty file next to `to` under a name nothing else has: its path and the open file.
fn create_temp<S: Sys>(cx: &mut Cx<'_, S>, to: &str) -> Res<(String, S::File)> {
    let dir = &to[..to.len() - basename(to).len()]; // with its trailing slash
    // a path can be so close to the length limit that only a very short name fits beside it; the
    // target's own name fit, so one character always does
    let short = MAX_PATH - dir.len() < 5;
    for (i, c) in "0123456789~#%+=@".chars().enumerate() {
        let path = if short {
            format!("{dir}{c}")
        } else {
            format!("{dir}.cp~{i:x}")
        };
        match cx.sys.open(&path, O_WRITE | O_CREATE | O_EXCL | O_PRIVATE) {
            Ok(f) => return Ok((path, f)),
            Err(EEXIST) => {}
            Err(e) => return Err(e),
        }
    }
    Err(EEXIST)
}

/// Replaces the existing file `to` by a finished copy of `src`, renamed over it, so a full disk, a
/// read error or a power cut on the way leaves the old contents in place. The copy gets the mode,
/// owner and group of the file it replaces; when it cannot, nothing is replaced.
fn replace_file<S: Sys>(
    cx: &mut Cx<'_, S>,
    src: &S::File,
    to: &str,
    mode: u16,
) -> Result<(), CopyErr> {
    // a rename asks only about the directory: whether the file itself may be written is asked here
    let probe = cx.sys.open(to, O_WRITE).map_err(CopyErr::Target)?;
    cx.sys.close(probe).map_err(CopyErr::Target)?;
    let owner = cx.sys.owner(to).map_err(CopyErr::Target)?;
    let (tmp, dst) = create_temp(cx, to).map_err(CopyErr::Temp)?;
    // private until it is complete, whatever the mode of the file it will replace
    let mut ready = cx.sys.chmod(&tmp, 0o600).map_err(CopyErr::Temp);
    if ready.is_ok() {
        ready = match cx.sys.owner(&tmp) {
            Ok(o) if o == owner => Ok(()),
            Ok(_) => cx.sys.chown(&tmp, owner.0, owner.1).map_err(CopyErr::Owner),
            Err(e) => Err(CopyErr::Temp(e)),
        };
    }
    let res = match ready {
        Ok(()) => copy_into(cx, src, dst)
            .and_then(|()| cx.sys.chmod(&tmp, mode & 0o777).map_err(CopyErr::Temp))
            .and_then(|()| cx.sys.rename(&tmp, to).map_err(CopyErr::Target)),
        Err(e) => {
            let _ = cx.sys.close(dst);
            Err(e)
        }
    };
    if res.is_err() {
        // the failure being reported is the one that matters, not one of cleaning up
        let _ = cx.sys.unlink(&tmp);
    }
    res
}

/// Copies one file, whose mode is `src_mode`. A target that existed is untouched if the copy
/// fails, and one that did not exist does not exist afterwards.
fn copy_file<S: Sys>(
    cx: &mut Cx<'_, S>,
    from: &str,
    to: &str,
    src_mode: u16,
) -> Result<(), CopyErr> {
    // replacing works by renaming over the name, which would replace a link and not its file
    if cx.sys.lstat(to).is_ok_and(|st| st.kind == b'l') {
        return Err(CopyErr::Link);
    }
    let src = cx.sys.open(from, O_READ).map_err(CopyErr::Source)?;
    let res = match cx.sys.stat(to) {
        Ok(st) if st.kind == b'd' => Err(CopyErr::Target(EISDIR)),
        // the replacement would take over this name only, and leave the others the old contents
        Ok(st) if st.nlink > 1 => Err(CopyErr::Shared),
        Ok(st) => replace_file(cx, &src, to, st.mode),
        // private until it is complete, then readable by whoever could read the source
        Err(ENOENT) => match cx.sys.open(to, O_WRITE | O_CREATE | O_EXCL | O_PRIVATE) {
            Ok(dst) => copy_into(cx, &src, dst)
                .and_then(|()| cx.sys.chmod(to, src_mode & 0o755).map_err(CopyErr::Target))
                .inspect_err(|_| {
                    let _ = cx.sys.unlink(to);
                }),
            Err(e) => Err(CopyErr::Target(e)),
        },
        Err(e) => Err(CopyErr::Target(e)),
    };
    let closed = cx.sys.close(src);
    res?;
    closed.map_err(CopyErr::Source)
}

/// One cp/mv source: (as typed, absolute path, absolute target).
type Job = (String, String, String);

/// Splits "SRC... DST" and resolves where each source goes.
fn src_dst<S: Sys>(cx: &mut Cx<'_, S>, who: &str, rest: &[String]) -> Option<(Vec<Job>, bool)> {
    if rest.len() < 2 {
        cx.err(who, "usage: SRC... DST");
        return None;
    }
    let dst_arg = &rest[rest.len() - 1];
    let Some(dst) = abs(cx, who, dst_arg) else {
        return Some((Vec::new(), false));
    };
    let dst_dir = is_dir(cx, &dst);
    if rest.len() > 2 && !dst_dir {
        cx.err(who, &format!("{dst_arg}: not a directory"));
        return None;
    }
    let mut out = Vec::new();
    let mut ok = true;
    for s in &rest[..rest.len() - 1] {
        let Some(sp) = abs(cx, who, s) else {
            ok = false;
            continue;
        };
        let target = if dst_dir {
            match join(&dst, basename(&sp)) {
                Ok(t) => t,
                Err(e) => {
                    cx.err_path(who, s, e);
                    ok = false;
                    continue;
                }
            }
        } else {
            dst.clone()
        };
        out.push((s.clone(), sp, target));
    }
    Some((out, ok))
}

fn cp<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let (_, rest) = parse_opts!(cx, "cp", args, "");
    let Some((jobs, mut ok)) = src_dst(cx, "cp", rest) else {
        return 2;
    };
    for (arg, from, to) in jobs {
        let mode = match cx.sys.stat(&from) {
            Ok(s) if s.kind == b'd' => {
                cx.err(
                    "cp",
                    &format!("{arg}: is a directory (cp -r is not supported)"),
                );
                ok = false;
                continue;
            }
            Ok(s) => s.mode,
            Err(e) => {
                cx.err_path("cp", &arg, e);
                ok = false;
                continue;
            }
        };
        if from == to {
            cx.err("cp", &format!("{arg}: source and target are the same file"));
            ok = false;
            continue;
        }
        if let Err(why) = copy_file(cx, &from, &to, mode) {
            match why {
                CopyErr::Source(e) => cx.err_path("cp", &arg, e),
                CopyErr::Target(e) => cx.err_path("cp", &to, e),
                CopyErr::Temp(e) => cx.err(
                    "cp",
                    &format!(
                        "{to}: cannot write a temporary file beside it: {} (left as it was)",
                        errmsg(e)
                    ),
                ),
                CopyErr::Link => cx.err(
                    "cp",
                    &format!("{to}: is a symbolic link (copy onto what it names, or remove it)"),
                ),
                CopyErr::Shared => cx.err(
                    "cp",
                    &format!("{to}: has other names (hard links); remove it first"),
                ),
                CopyErr::Owner(e) => cx.err(
                    "cp",
                    &format!(
                        "{to}: replacing it would change its owner or group: {} (left as it was)",
                        errmsg(e)
                    ),
                ),
            }
            ok = false;
        }
    }
    if ok { 0 } else { 1 }
}

fn mv<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let (_, rest) = parse_opts!(cx, "mv", args, "");
    let Some((jobs, mut ok)) = src_dst(cx, "mv", rest) else {
        return 2;
    };
    for (arg, from, to) in jobs {
        if vfs::is_system_path(&from) {
            cx.err(
                "mv",
                &format!("refusing to move protected system path '{from}'"),
            );
            ok = false;
        } else if from == to {
            cx.err("mv", &format!("{arg}: source and target are the same file"));
            ok = false;
        } else if let Err(e) = cx.sys.rename(&from, &to) {
            err_refusable(cx, "mv", &arg, e);
            ok = false;
        }
    }
    if ok { 0 } else { 1 }
}

/// Reports a failed removal or move; EPERM from the file service is the system-path protection.
fn err_refusable<S: Sys>(cx: &mut Cx<'_, S>, who: &str, path: &str, e: E) {
    if e == EPERM {
        cx.err(
            who,
            &format!("{path}: protected system path ({})", errmsg(e)),
        );
    } else {
        cx.err_path(who, path, e);
    }
}

/// Removes a directory and everything below it that the file service allows. A symbolic link is
/// removed as the name it is and never entered. Each failure is reported on its own line and the
/// walk continues with the siblings (a refused entry stays, so the next index moves on past it).
/// Returns true when dir itself is gone. The walk keeps its own stack: a path can name far more
/// levels than a utility's call stack has room for.
fn remove_tree<S: Sys>(cx: &mut Cx<'_, S>, dir: &str) -> bool {
    if vfs::is_system_path(dir) {
        cx.err(
            "rm",
            &format!("refusing to remove protected system path '{dir}'"),
        );
        return false;
    }
    let mut path = String::from(dir);
    // the directories being emptied, outermost first: (length of its path, entries that stay)
    let mut open: Vec<(usize, u32)> = alloc::vec![(path.len(), 0)];
    while let Some(&mut (len, ref mut kept)) = open.last_mut() {
        path.truncate(len);
        let gone = match cx.sys.read_dir(&path, *kept) {
            Ok(Some(n)) => {
                let child = match join(&path, &n) {
                    Ok(c) => c,
                    Err(e) => {
                        err_refusable(cx, "rm", &path, e);
                        *kept += 1;
                        continue;
                    }
                };
                match cx.sys.lstat(&child) {
                    Err(e) => {
                        err_refusable(cx, "rm", &child, e);
                        *kept += 1;
                    }
                    Ok(st) if st.kind == b'd' => {
                        if vfs::is_system_path(&child) {
                            cx.err(
                                "rm",
                                &format!("refusing to remove protected system path '{child}'"),
                            );
                            *kept += 1;
                        } else {
                            path = child;
                            open.push((path.len(), 0));
                        }
                    }
                    Ok(_) => {
                        if let Err(e) = cx.sys.unlink(&child) {
                            err_refusable(cx, "rm", &child, e);
                            *kept += 1;
                        }
                    }
                }
                continue;
            }
            // with anything kept, the refusals were reported and the directory cannot be empty
            Ok(None) if *kept > 0 => false,
            Ok(None) => match cx.sys.rmdir(&path) {
                Ok(()) => true,
                Err(e) => {
                    err_refusable(cx, "rm", &path, e);
                    false
                }
            },
            Err(e) => {
                err_refusable(cx, "rm", &path, e);
                false
            }
        };
        open.pop();
        match open.last_mut() {
            None => return gone,
            Some((_, kept)) => *kept += u32::from(!gone),
        }
    }
    false
}

fn rm<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let (flags, rest) = parse_opts!(cx, "rm", args, "rf");
    let (recursive, force) = (flags.contains(&'r'), flags.contains(&'f'));
    if rest.is_empty() {
        if force {
            return 0;
        }
        cx.err("rm", "missing operand");
        return 2;
    }
    let mut status = 0;
    for a in rest {
        let Some(p) = abs(cx, "rm", a) else {
            status = 1;
            continue;
        };
        // -f never softens this
        if vfs::is_system_path(&p) {
            cx.err(
                "rm",
                &format!("refusing to remove protected system path '{p}' (given as '{a}')"),
            );
            status = 1;
            continue;
        }
        if is_ancestor_or_same(&p, cx.cwd) {
            cx.err(
                "rm",
                &format!("{a}: refusing to remove the current directory or one of its parents"),
            );
            status = 1;
            continue;
        }
        // the name itself: a symbolic link to a directory is removed, not emptied
        let st = match cx.sys.lstat(&p) {
            Ok(s) => s,
            Err(ENOENT) if force => continue,
            Err(e) => {
                cx.err_path("rm", a, e);
                status = 1;
                continue;
            }
        };
        let ok = if st.kind != b'd' {
            match cx.sys.unlink(&p) {
                Ok(()) => true,
                Err(e) => {
                    err_refusable(cx, "rm", &p, e);
                    false
                }
            }
        } else if recursive {
            remove_tree(cx, &p)
        } else {
            cx.err("rm", &format!("{a}: is a directory (use -r)"));
            false
        };
        if !ok {
            status = 1;
        }
    }
    status
}

fn mkdir<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let (flags, rest) = parse_opts!(cx, "mkdir", args, "p");
    if rest.is_empty() {
        cx.err("mkdir", "missing operand");
        return 2;
    }
    let parents = flags.contains(&'p');
    let mut status = 0;
    for a in rest {
        let Some(p) = abs(cx, "mkdir", a) else {
            status = 1;
            continue;
        };
        let res = if parents {
            mkdir_p(cx, &p)
        } else {
            cx.sys.mkdir(&p)
        };
        if let Err(e) = res {
            cx.err_path("mkdir", a, e);
            status = 1;
        }
    }
    status
}

fn mkdir_p<S: Sys>(cx: &mut Cx<'_, S>, path: &str) -> Result<(), E> {
    let mut cur = String::new();
    for comp in path.split('/').filter(|c| !c.is_empty()) {
        cur.push('/');
        cur.push_str(comp);
        match cx.sys.stat(&cur) {
            Ok(s) if s.kind == b'd' => {}
            Ok(_) => return Err(if cur == path { EEXIST } else { ENOTDIR }),
            Err(ENOENT) => cx.sys.mkdir(&cur)?,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn rmdir<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let (_, rest) = parse_opts!(cx, "rmdir", args, "");
    if rest.is_empty() {
        cx.err("rmdir", "missing operand");
        return 2;
    }
    let mut status = 0;
    for a in rest {
        let Some(p) = abs(cx, "rmdir", a) else {
            status = 1;
            continue;
        };
        if vfs::is_system_path(&p) {
            cx.err(
                "rmdir",
                &format!("refusing to remove protected system path '{p}'"),
            );
            status = 1;
            continue;
        }
        if let Err(e) = cx.sys.rmdir(&p) {
            err_refusable(cx, "rmdir", a, e);
            status = 1;
        }
    }
    status
}

/// Creates missing files, and sets the modification time of existing ones to now.
fn touch<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let (_, rest) = parse_opts!(cx, "touch", args, "");
    if rest.is_empty() {
        cx.err("touch", "missing operand");
        return 2;
    }
    let mut status = 0;
    for a in rest {
        let Some(p) = abs(cx, "touch", a) else {
            status = 1;
            continue;
        };
        let done = match cx.sys.stat(&p) {
            Ok(st) if st.kind == b'd' => Err(EISDIR),
            Ok(_) => cx.sys.touch(&p),
            Err(ENOENT) => cx
                .sys
                .open(&p, O_WRITE | O_CREATE)
                .and_then(|f| cx.sys.close(f)),
            Err(e) => Err(e),
        };
        if let Err(e) = done {
            cx.err_path("touch", a, e);
            status = 1;
        }
    }
    status
}

/// `ln TARGET NAME` makes a hard link, `ln -s TARGET NAME` a symbolic one. When NAME is a
/// directory the link is made inside it, under TARGET's own name.
fn ln<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let (flags, rest) = parse_opts!(cx, "ln", args, "s");
    let [target, name] = rest else {
        cx.err("ln", "usage: ln [-s] TARGET NAME");
        return 2;
    };
    let Some(mut link) = abs(cx, "ln", name) else {
        return 1;
    };
    if is_dir(cx, &link) {
        let last = basename(target.trim_end_matches('/'));
        if last.is_empty() || last == "." || last == ".." {
            cx.err("ln", &format!("{target}: has no name to give the link"));
            return 1;
        }
        link = match join(&link, last) {
            Ok(l) => l,
            Err(e) => {
                cx.err_path("ln", name, e);
                return 1;
            }
        };
    }
    let made = if flags.contains(&'s') {
        // stored as typed: a relative target is relative to the directory of the link
        if target.len() > MAX_PATH {
            Err(ENAMETOOLONG)
        } else {
            cx.sys.symlink(target, &link)
        }
    } else {
        let Some(from) = abs(cx, "ln", target) else {
            return 1;
        };
        match cx.sys.lstat(&from) {
            Ok(st) if st.kind == b'd' => {
                cx.err(
                    "ln",
                    &format!("{target}: a directory cannot have a second name"),
                );
                return 1;
            }
            Ok(_) => cx.sys.link(&from, &link),
            Err(e) => {
                cx.err_path("ln", target, e);
                return 1;
            }
        }
    };
    match made {
        Ok(()) => 0,
        Err(e) => {
            cx.err_path("ln", &link, e);
            1
        }
    }
}

/// `readlink NAME...` prints what each symbolic link names.
fn readlink<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let (_, rest) = parse_opts!(cx, "readlink", args, "");
    if rest.is_empty() {
        cx.err("readlink", "missing operand");
        return 2;
    }
    let mut status = 0;
    for a in rest {
        let Some(p) = abs(cx, "readlink", a) else {
            status = 1;
            continue;
        };
        match cx.sys.readlink(&p) {
            Ok(mut target) => {
                target.push('\n');
                if !cx.put_str(&target) {
                    return 1;
                }
            }
            Err(EINVAL) => {
                cx.err("readlink", &format!("{a}: not a symbolic link"));
                status = 1;
            }
            Err(e) => {
                cx.err_path("readlink", a, e);
                status = 1;
            }
        }
    }
    status
}

/// Seconds since the Unix epoch as a date and time: `2026-12-17 09:05:00 UTC`.
fn utc(secs: u64) -> String {
    let (days, time) = (secs / 86_400, secs % 86_400);
    // civil date from a day count, on years that start in March so the leap day comes last
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = era * 400 + yoe + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        time / 3600,
        time / 60 % 60,
        time % 60
    )
}

fn stat<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let (_, rest) = parse_opts!(cx, "stat", args, "");
    if rest.is_empty() {
        cx.err("stat", "missing operand");
        return 2;
    }
    let mut status = 0;
    for a in rest {
        let Some(p) = abs(cx, "stat", a) else {
            status = 1;
            continue;
        };
        match cx.sys.lstat(&p) {
            Ok(s) => {
                let kind = match s.kind {
                    b'd' => "directory",
                    b'l' => "symlink",
                    _ => "file",
                };
                if !cx.put_str(&format!(
                    "{p}: {kind}, {} bytes, mode {:o}, {} links, modified {}\n",
                    s.size,
                    s.mode,
                    s.nlink,
                    utc(s.mtime)
                )) {
                    return 1;
                }
            }
            Err(e) => {
                cx.err_path("stat", a, e);
                status = 1;
            }
        }
    }
    status
}

/// The source named by the single optional file operand, or standard input.
fn one_source<'p, S: Sys>(
    cx: &mut Cx<'_, S>,
    who: &str,
    rest: &[String],
    path: &'p mut String,
) -> Result<Src<'p>, i32> {
    match rest {
        [] => Ok(Src::Stdin),
        [f] => {
            *path = abs(cx, who, f).ok_or(1)?;
            Ok(Src::File(path))
        }
        _ => {
            cx.err(who, "only one file operand is supported");
            Err(2)
        }
    }
}

fn count_bytes(data: &[u8], c: &mut [u64; 3], in_word: &mut bool) {
    for &b in data {
        c[2] += 1;
        if b == b'\n' {
            c[0] += 1;
        }
        let ws = b.is_ascii_whitespace();
        if !ws && !*in_word {
            c[1] += 1;
        }
        *in_word = !ws;
    }
}

fn wc<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let (flags, rest) = parse_opts!(cx, "wc", args, "lwc");
    let all = flags.is_empty();
    let pick = |c: char| all || flags.contains(&c);
    let fmt = |c: &[u64; 3], name: &str| {
        let mut parts: Vec<String> = Vec::new();
        for (i, k) in ['l', 'w', 'c'].into_iter().enumerate() {
            if pick(k) {
                parts.push(format!("{}", c[i]));
            }
        }
        if !name.is_empty() {
            parts.push(name.into());
        }
        parts.join(" ") + "\n"
    };
    let mut status = 0;
    let mut total = [0u64; 3];
    if rest.is_empty() {
        let mut c = [0u64; 3];
        let mut in_word = false;
        if let Err(e) = for_chunks(cx, &Src::Stdin, |_, d| {
            count_bytes(d, &mut c, &mut in_word);
            true
        }) {
            cx.err_path("wc", "standard input", e);
            return 1;
        }
        return if cx.put_str(&fmt(&c, "")) { 0 } else { 1 };
    }
    for f in rest {
        let Some(p) = abs(cx, "wc", f) else {
            status = 1;
            continue;
        };
        let mut c = [0u64; 3];
        let mut in_word = false;
        if let Err(e) = for_chunks(cx, &Src::File(&p), |_, d| {
            count_bytes(d, &mut c, &mut in_word);
            true
        }) {
            cx.err_path("wc", f, e);
            status = 1;
            continue;
        }
        for i in 0..3 {
            total[i] += c[i];
        }
        if !cx.put_str(&fmt(&c, f)) {
            return 1;
        }
    }
    if rest.len() > 1 && !cx.put_str(&fmt(&total, "total")) {
        return 1;
    }
    status
}

/// `cksum FILE...`: the CRC32C and the size of each file, read in one bounded buffer.
fn cksum<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let (_, rest) = parse_opts!(cx, "cksum", args, "");
    if rest.is_empty() {
        cx.err("cksum", "usage: cksum FILE...");
        return 2;
    }
    let mut buf = alloc::vec![0u8; BULK];
    let mut status = 0;
    for f in rest {
        let Some(p) = abs(cx, "cksum", f) else {
            status = 1;
            continue;
        };
        match sum_file(cx, &p, &mut buf) {
            Ok((crc, size)) => {
                if !cx.put_str(&format!("{crc:08x} {size} {f}\n")) {
                    return 1;
                }
            }
            Err(e) => {
                cx.err_path("cksum", f, e);
                status = 1;
            }
        }
    }
    status
}

fn sum_file<S: Sys>(cx: &mut Cx<'_, S>, path: &str, buf: &mut [u8]) -> Res<(u32, u64)> {
    let fh = cx.sys.open(path, O_READ)?;
    let mut crc = ffs::Crc32c::new();
    let mut off = 0u64;
    let res = loop {
        match cx.sys.read(&fh, off, buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                crc.update(&buf[..n]);
                off += n as u64;
            }
            Err(e) => break Err(e),
        }
    };
    let closed = cx.sys.close(fh);
    res?;
    closed?;
    Ok((crc.finish(), off))
}

/// `df`: how full the disk is, and what the page cache in front of it has done.
fn df<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    if !args.is_empty() {
        cx.err("df", "usage: df");
        return 2;
    }
    let text = match cx.sys.statfs() {
        Ok(None) => String::from("files are in memory only: there is no disk\n"),
        Ok(Some((s, read_only))) => {
            let kib = |blocks: u64| blocks.saturating_mul(s.block_size) / 1024;
            format!(
                "disk: {} KiB, {} KiB free, {}, generation {}\n\
                 cache: {} blocks from memory, {} read from disk, {} written\n",
                kib(s.total_blocks),
                kib(s.free_blocks),
                if read_only { "read-only" } else { "read-write" },
                s.generation,
                s.cache_hits,
                s.device_reads,
                s.device_writes
            )
        }
        Err(e) => {
            cx.err("df", errmsg(e));
            return 1;
        }
    };
    if cx.put_str(&text) { 0 } else { 1 }
}

/// The last `n` lines seen so far, back to back in one buffer of [TAIL_MAX] bytes that never grows:
/// an allocation per line would cost many times the lines themselves when they are short, and a
/// utility has a small heap.
struct TailWindow {
    n: usize,
    lines: usize,
    bytes: VecDeque<u8>,
}

impl TailWindow {
    fn new(n: usize) -> TailWindow {
        TailWindow {
            n,
            lines: 0,
            bytes: VecDeque::with_capacity(if n == 0 { 0 } else { TAIL_MAX }),
        }
    }

    /// Takes the next line of the input. False when the lines to keep no longer fit.
    fn push(&mut self, l: &[u8]) -> bool {
        if self.n == 0 {
            return true;
        }
        if self.lines == self.n {
            // only the last line of the input can lack its newline, so the oldest has one
            let end = self
                .bytes
                .iter()
                .position(|&b| b == b'\n')
                .map_or(self.bytes.len(), |i| i + 1);
            self.bytes.drain(..end);
            self.lines -= 1;
        }
        if self.bytes.len() + l.len() > TAIL_MAX {
            return false;
        }
        self.bytes.extend(l.iter().copied());
        self.lines += 1;
        true
    }
}

fn head_tail<S: Sys>(cx: &mut Cx<'_, S>, who: &str, args: &[String]) -> i32 {
    let (n, rest) = match args {
        [flag, n, rest @ ..] if flag == "-n" => {
            match num(n).and_then(|v| usize::try_from(v).ok()) {
                Some(v) => (v, rest),
                None => {
                    cx.err(who, &format!("invalid number of lines: '{n}'"));
                    return 2;
                }
            }
        }
        [flag] if flag == "-n" => {
            cx.err(who, "option requires an argument -- 'n'");
            return 2;
        }
        _ => (10, args),
    };
    if rest
        .first()
        .is_some_and(|a| a.starts_with('-') && a.len() > 1)
    {
        cx.err(who, &format!("invalid option -- '{}'", &rest[0][1..]));
        return 2;
    }
    let mut path = String::new();
    let src = match one_source(cx, who, rest, &mut path) {
        Ok(s) => s,
        Err(st) => return st,
    };
    let res = if who == "head" {
        if n == 0 {
            return 0;
        }
        let mut seen = 0usize;
        // stops reading as soon as it has its lines: whoever feeds it learns of that at once
        for_lines(cx, &src, |cx, l| {
            if !cx.put(l) {
                return false;
            }
            seen += 1;
            seen < n
        })
    } else {
        let mut keep = TailWindow::new(n);
        let mut too_big = false;
        let r = for_lines(cx, &src, |_, l| {
            too_big = !keep.push(l);
            !too_big
        });
        if r.is_ok() && too_big {
            cx.err(
                who,
                &format!("the last {n} lines do not fit in {TAIL_MAX} bytes"),
            );
            return 1;
        }
        if r.is_ok() {
            let (a, b) = keep.bytes.as_slices();
            for part in [a, b] {
                if !part.is_empty() && !cx.put(part) {
                    return 1;
                }
            }
        }
        r
    };
    match res {
        Ok(()) => 0,
        Err(e) => {
            let what = match &src {
                Src::Stdin => "standard input",
                Src::File(_) => rest[0].as_str(),
            };
            cx.err_path(who, what, e);
            1
        }
    }
}

fn grep<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let (flags, rest) = parse_opts!(cx, "grep", args, "vcn");
    let Some((pat, files)) = rest.split_first() else {
        cx.err(
            "grep",
            "usage: grep [-vcn] PATTERN [FILE]  (fixed string, no regular expressions)",
        );
        return 2;
    };
    let mut path = String::new();
    let src = match one_source(cx, "grep", files, &mut path) {
        Ok(s) => s,
        Err(_) => return 2,
    };
    let (invert, count, number) = (
        flags.contains(&'v'),
        flags.contains(&'c'),
        flags.contains(&'n'),
    );
    let pat = pat.as_bytes();
    let (mut matched, mut lineno) = (0u64, 0u64);
    let res = for_lines(cx, &src, |cx, l| {
        lineno += 1;
        let body = l.strip_suffix(b"\n").unwrap_or(l);
        let hit = pat.is_empty() || body.windows(pat.len()).any(|w| w == pat);
        if hit == invert {
            return true;
        }
        matched += 1;
        if count {
            return true;
        }
        let mut out = Vec::new();
        if number {
            out.extend_from_slice(format!("{lineno}:").as_bytes());
        }
        out.extend_from_slice(body);
        out.push(b'\n');
        cx.put(&out)
    });
    if let Err(e) = res {
        let what = match &src {
            Src::Stdin => "standard input",
            Src::File(_) => files[0].as_str(),
        };
        cx.err_path("grep", what, e);
        return 2;
    }
    if cx.failed() {
        return 2;
    }
    if count && !cx.put_str(&format!("{matched}\n")) {
        return 2;
    }
    if matched > 0 { 0 } else { 1 }
}

fn ps<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    if !args.is_empty() {
        cx.err("ps", "takes no arguments");
        return 2;
    }
    let list = match cx.sys.ps() {
        Ok(l) => l,
        Err(e) => {
            cx.err("ps", errmsg(e));
            return 1;
        }
    };
    let mut out = String::from("  PID S   TICKS NAME\n");
    for p in list {
        let cut = if p.flags & psinfo::FLAG_NAME_CUT != 0 {
            "+"
        } else {
            ""
        };
        out.push_str(&format!(
            "{:>5} {} {:>7} {}{cut}\n",
            p.pid,
            p.state_char(),
            p.ticks,
            p.name()
        ));
    }
    if cx.put_str(&out) { 0 } else { 1 }
}

fn pid_arg<S: Sys>(cx: &mut Cx<'_, S>, who: &str, args: &[String]) -> Option<u64> {
    match args {
        [a] => match num(a) {
            Some(p) => Some(p),
            None => {
                cx.err(who, &format!("{a}: not a process id"));
                None
            }
        },
        _ => {
            cx.err(who, "usage: PID");
            None
        }
    }
}

fn kill<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let Some(pid) = pid_arg(cx, "kill", args) else {
        return 2;
    };
    match cx.sys.kill(pid) {
        Ok(()) => 0,
        Err(ESRCH) => {
            cx.err(
                "kill",
                &format!(
                    "{pid}: not a child of this shell (only processes it started can be killed)"
                ),
            );
            1
        }
        Err(e) => {
            cx.err("kill", &format!("{pid}: {}", errmsg(e)));
            1
        }
    }
}

fn sleep<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let [ms] = args else {
        cx.err("sleep", "usage: sleep MILLISECONDS");
        return 2;
    };
    let Some(ms) = num(ms) else {
        cx.err("sleep", &format!("{ms}: not a number of milliseconds"));
        return 2;
    };
    match cx.sys.sleep_ms(ms) {
        Ok(()) => 0,
        Err(e) => {
            cx.err("sleep", errmsg(e));
            1
        }
    }
}

/// Prints the date and time, like `stat` prints a modification time: `2026-12-17 09:05:00 UTC`. A machine
/// without a real-time clock says so instead of printing 1970.
fn date<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let secs = cx.sys.unix_time();
    no_args_then(cx, "date", args, |cx| {
        if secs == 0 {
            cx.err("date", "this machine has no real-time clock");
            return false;
        }
        cx.put_str(&format!("{}\n", utc(secs)))
    })
}

fn uptime<S: Sys>(cx: &mut Cx<'_, S>, args: &[String]) -> i32 {
    let ms = cx.sys.uptime_ms();
    no_args_then(cx, "uptime", args, |cx| {
        cx.put_str(&format!("up {ms} ms\n"))
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates() {
        for (secs, want) in [
            (0, "1970-01-01 00:00:00 UTC"),
            (86_399, "1970-01-01 23:59:59 UTC"),
            (951_782_400, "2000-02-29 00:00:00 UTC"),
            (951_868_800, "2000-03-01 00:00:00 UTC"),
            (1_700_000_000, "2023-11-14 22:13:20 UTC"),
            (1_798_761_599, "2026-12-31 23:59:59 UTC"),
            (1_798_761_600, "2027-01-01 00:00:00 UTC"),
            (4_107_542_400, "2100-03-01 00:00:00 UTC"),
        ] {
            assert_eq!(super::utc(secs), want);
        }
    }

    use super::*;

    fn text(w: &TailWindow) -> Vec<u8> {
        w.bytes.iter().copied().collect()
    }

    #[test]
    fn tail_keeps_short_lines_without_growing() {
        for (n, line) in [(100_000, &b"\n"[..]), (60_000, b"x\n"), (3, b"abc\n")] {
            let mut w = TailWindow::new(n);
            let cap = w.bytes.capacity();
            assert!(cap < TAIL_MAX + TAIL_MAX / 8);
            for _ in 0..150_000 {
                assert!(w.push(line));
            }
            assert_eq!(
                w.bytes.capacity(),
                cap,
                "nothing was allocated after the start"
            );
            assert_eq!(text(&w), line.repeat(n));
        }
    }

    #[test]
    fn tail_window_drops_whole_lines() {
        let mut w = TailWindow::new(2);
        for l in [&b"a\n"[..], b"bb\n", b"ccc\n", b"d"] {
            assert!(w.push(l));
        }
        assert_eq!(text(&w), b"ccc\nd");
        let mut none = TailWindow::new(0);
        assert!(none.push(b"a\n"));
        assert_eq!((none.bytes.capacity(), text(&none)), (0, Vec::new()));
    }

    #[test]
    fn tail_window_refuses_what_does_not_fit() {
        let mut w = TailWindow::new(3);
        let line = [b'z'; 50_000];
        assert!(w.push(&line) && w.push(&line));
        assert!(!w.push(&line));
    }
}
