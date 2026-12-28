//! The files of a Linux process: its descriptors, its working directory and the calls on them.
//!
//! What a path names is either one of the files the kernel makes up ([linuxabi::tree]) or in the file
//! service, which decides who may do what there: every request goes out over the session capability
//! that the process was started with, as the user it was bound to. Without that capability a process
//! has no files but the kernel's own.
//!
//! An open file belongs to all descriptors that were made from it, also in forked processes. It is
//! closed when the last one is gone, which can be the end of a process, so closing never waits.
use super::here;
use super::session::{Handle, Session, Turn};
use super::{Ret, in_process, may, put};
use crate::ipc::{self, Obj};
use crate::sched;
use crate::syscall::{self, user_read, user_write};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use fsproto::wire::{self, BUF_PAGES, BUF_SIZE, Entries, MAX_PATH, Request};
use linuxabi::calls::ferrite;
use linuxabi::errno::*;
use linuxabi::files::{self, Dirents, Kind as Entry, Table};
use linuxabi::layout::{self, Stat};
use linuxabi::tree::{self, Link, Node, Place};
use spin::Mutex;

/// Descriptors of a process.
pub const MAX_FILES: usize = 256;
/// How many links of /proc one path can lead through.
const MAX_THROUGH: usize = 8;

/// The descriptor that stands for the working directory.
const AT_FDCWD: u32 = -100i32 as u32;

/// An open file, which descriptors refer to.
pub struct Open {
    kind: Kind,
    how: Mutex<files::Open>,
    at: Mutex<Position>,
    /// The absolute path it was opened by, for /proc. It is not followed when the file is renamed.
    name: String,
}

enum Kind {
    /// The console, for output.
    Console,
    /// A regular file.
    File(Handle),
    /// A directory. `top` says that it is "/": it has the kernel's own directories too, and cannot
    /// become another one.
    Dir { handle: Handle, top: bool },
    /// Something that is only named (O_PATH) and is no directory.
    Name(Handle),
    /// One of the kernel's own.
    Here(Node),
}

#[derive(Clone, Default)]
struct Position {
    /// Of a file: bytes. Of a directory: the number of its next entry.
    offset: u64,
    /// The last name read from a directory of the service, and which part of it comes next.
    after: String,
    part: Part,
    /// Entries before this one are passed over: the program moved to it.
    skip: u64,
}

impl Position {
    /// Adds a directory's next entry to a listing, unless it is one to pass over. False: it does not
    /// fit any more.
    fn add(&mut self, out: &mut Dirents, ino: u64, kind: Entry, name: &str) -> Result<bool, Errno> {
        let next = self.offset + 1;
        if self.offset >= self.skip && !out.push(ino, next, kind, name.as_bytes())? {
            return Ok(false);
        }
        self.offset = next;
        Ok(true)
    }
}

/// The parts of a directory listing.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Part {
    #[default]
    Itself,
    Parent,
    Entries,
    /// The kernel's own directories in "/", from this one on.
    Top(usize),
}

impl Open {
    fn new(kind: Kind, how: files::Open, name: String) -> Arc<Open> {
        Arc::new(Open {
            kind,
            how: Mutex::new(how),
            at: Mutex::new(Position::default()),
            name,
        })
    }

    fn how(&self) -> files::Open {
        *self.how.lock()
    }

    fn handle(&self) -> Option<&Handle> {
        match &self.kind {
            Kind::File(h) | Kind::Dir { handle: h, .. } | Kind::Name(h) => Some(h),
            Kind::Console | Kind::Here(_) => None,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Takes back that these last bytes were read: they could not be handed over. The memory of a
    /// program is not touched while the position is held, so another process that read from the same
    /// open file in between loses its place too, as two readers without a lock do anyway.
    fn unread(&self, bytes: u64) {
        if !matches!(self.kind, Kind::Here(Node::Device(_))) {
            let mut at = self.at.lock();
            at.offset = at.offset.saturating_sub(bytes);
        }
    }

    fn is_dir(&self) -> bool {
        match &self.kind {
            Kind::Dir { .. } => true,
            Kind::Here(node) => node.is_dir(),
            _ => false,
        }
    }
}

/// The session of a process.
#[derive(Clone, Default)]
enum Service {
    /// The process may hold a capability for one and has not needed it yet.
    #[default]
    Unasked,
    /// One of its threads is opening it.
    Opening,
    /// It has none.
    None,
    Open(Arc<Session>),
}

#[derive(Clone, Default)]
enum Cwd {
    /// "/", also without a session.
    #[default]
    Top,
    Dir(Arc<Open>),
    /// The directory it was started in could not be opened.
    Gone,
}

/// What a process has of files.
pub struct Files {
    table: Table<Arc<Open>>,
    service: Service,
    cwd: Cwd,
    /// Permission bits that new files do not get.
    umask: u16,
    /// The directory to start in: what the variable PWD said.
    start: Option<String>,
}

impl Files {
    /// The files of a new program: 1 and 2 are the console, for output; 0 is closed, because nothing
    /// gives the process an input.
    pub fn new(start: Option<&str>) -> Files {
        let how = files::Open {
            write: true,
            ..Default::default()
        };
        let console = Open::new(Kind::Console, how, String::from("/dev/console"));
        let mut table = Table::new(MAX_FILES);
        for fd in [1, 2] {
            // both are free in a new table
            let _ = table.insert(console.clone(), fd, false);
        }
        Files {
            table,
            service: Service::Unasked,
            cwd: Cwd::Top,
            umask: 0o022,
            start: start.map(String::from),
        }
    }

    /// The files of a forked process. None: no memory.
    pub fn fork(&self) -> Option<Files> {
        Some(Files {
            table: self.table.fork()?,
            service: self.service.clone(),
            cwd: self.cwd.clone(),
            umask: self.umask,
            start: self.start.clone(),
        })
    }

    /// The open descriptors in order.
    pub fn descriptors(&self) -> Vec<u32> {
        self.table.open().map(|fd| fd as u32).collect()
    }

    fn cwd_name(&self) -> Option<&str> {
        match &self.cwd {
            Cwd::Top => Some("/"),
            Cwd::Dir(dir) => Some(&dir.name),
            Cwd::Gone => None,
        }
    }
}

fn get(fd: u64) -> Result<Arc<Open>, Errno> {
    in_process(|p| p.files.table.get(fd).cloned())
}

// ---- the session

/// The session of the calling process. The first call opens it: it takes the capability out of the
/// process's table, so that nothing the process starts gets it unless it is handed over on purpose.
/// ENOENT: the process has none.
fn session() -> Result<Arc<Session>, Errno> {
    may(ferrite::SEND)?;
    may(ferrite::RECV)?;
    loop {
        let known = in_process(|p| Ok(p.files.service.clone()))?;
        match known {
            Service::Open(s) => return Ok(s),
            Service::None => return Err(ENOENT),
            Service::Opening => {
                if sched::killed_user() {
                    return Err(EINTR);
                }
                sched::yield_now();
            }
            Service::Unasked => {
                if sched::with_process(|t| t.caps.get(0).is_none()) {
                    return Err(ENOENT);
                }
                // first, because it can fail: the capability is only taken when it is used
                let buffer = super::shared_memory(BUF_PAGES)?;
                let mine = in_process(|p| {
                    let mine = matches!(p.files.service, Service::Unasked);
                    if mine {
                        p.files.service = Service::Opening;
                    }
                    Ok(mine)
                })?;
                if mine {
                    return open_session(buffer);
                }
            }
        }
    }
}

fn open_session(buffer: Arc<crate::mm::uspace::Shm>) -> Result<Arc<Session>, Errno> {
    let cap = sched::with_process(|t| {
        let is_session = t.caps.get(0).is_some_and(|c| {
            matches!(c.obj, Obj::Endpoint(_)) && c.rights & ipc::R_SEND != 0 && c.badge != 0
        });
        is_session.then(|| t.caps.remove(0)).flatten()
    });
    let opened = match cap {
        None => Err(ENOENT),
        Some(cap) => Session::open(cap, buffer).map(Arc::new),
    };
    let start = in_process(|p| {
        p.files.service = match &opened {
            Ok(s) => Service::Open(s.clone()),
            Err(_) => Service::None,
        };
        Ok(p.files.start.take())
    })?;
    let session = opened?;
    if let Some(start) = start.filter(|s| s != "/") {
        let cwd = match open_dir(&session, &start) {
            Ok(dir) => Cwd::Dir(dir),
            Err(_) => Cwd::Gone,
        };
        in_process(|p| {
            p.files.cwd = cwd;
            Ok(())
        })?;
    }
    Ok(session)
}

/// Opens the session if there is one to open: before a process is forked, because its child shares it,
/// and before anything depends on the directory the process was started in.
pub fn prepare() -> Result<(), Errno> {
    match session() {
        // without a capability, or without the authority to use it, there is nothing to share
        Ok(_) | Err(ENOENT) | Err(EPERM) => Ok(()),
        Err(e) => Err(e),
    }
}

/// A directory by its absolute path, as a place to be in.
fn open_dir(session: &Arc<Session>, path: &str) -> Result<Arc<Open>, Errno> {
    let how = files::Open {
        path: true,
        directory: true,
        ..Default::default()
    };
    let mut turn = session.turn()?;
    let path = start_at(&mut turn, None, path)?;
    let kind = open_node(&mut turn, session, path, how)?;
    let name = match &kind {
        Kind::Dir { handle, .. } => turn.path(handle)?,
        _ => return Err(ENOTDIR),
    };
    Ok(Open::new(kind, how, name))
}

// ---- paths

/// Where a path leads.
enum Where {
    /// To the file service: as this path, which starts in this directory if it is relative.
    Service {
        session: Arc<Session>,
        start: Option<Arc<Open>>,
        path: String,
    },
    Here(Node),
    /// To something the process has open.
    Open(Arc<Open>),
}

/// The path a program passed.
fn path_at(at: u64) -> Result<String, Errno> {
    let mut path = Vec::new();
    // up to the end of a page at a time: the next one may not be there
    while path.len() < MAX_PATH {
        let from = at.wrapping_add(path.len() as u64);
        let n = (4096 - from % 4096).min((MAX_PATH - path.len()) as u64);
        let part = user_read(from, n).ok_or(EFAULT)?;
        let end = part.iter().position(|b| *b == 0);
        path.extend_from_slice(&part[..end.unwrap_or(part.len())]);
        if end.is_some() {
            // the names of files are text here
            return String::from_utf8(path).map_err(|_| EILSEQ);
        }
    }
    Err(ENAMETOOLONG)
}

/// The directory that `fd` stands for in a call with a path; None is "/".
fn base(fd: u64) -> Result<Option<Arc<Open>>, Errno> {
    if fd as u32 != AT_FDCWD {
        return get(fd).map(Some);
    }
    prepare()?;
    in_process(|p| match &p.files.cwd {
        Cwd::Top => Ok(None),
        Cwd::Dir(dir) => Ok(Some(dir.clone())),
        Cwd::Gone => Err(ENOENT),
    })
}

/// Finds out where a path leads that starts at `fd`. `follow` says whether a link at its end is
/// followed, as far as the kernel's own links are concerned.
fn locate(fd: u64, path: &str, follow: bool) -> Result<Where, Errno> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    let mut start = if path.starts_with('/') {
        None
    } else {
        base(fd)?
    };
    let mut path = String::from(path);
    let me = 500 + sched::current_pid();
    for _ in 0..MAX_THROUGH {
        let relative = !path.starts_with('/');
        if relative && start.as_ref().is_some_and(|s| !s.is_dir()) {
            return Err(ENOTDIR);
        }
        let from = match start.as_ref().map(|s| (s, &s.kind)) {
            None | Some((_, Kind::Dir { top: true, .. })) => Some(String::from("/")),
            Some((dir, Kind::Here(_))) => Some(dir.name.clone()),
            Some((_, Kind::Dir { handle, .. })) if relative && tree::needs_start(&path) => {
                Some(turn(handle.session())?.path(handle)?)
            }
            _ => None,
        };
        match tree::walk(from.as_deref(), &path, follow, me)? {
            Place::Here(node) => return Ok(Where::Here(node)),
            Place::Service(to) => {
                return Ok(Where::Service {
                    session: session()?,
                    path: match &start {
                        None if !to.starts_with('/') => alloc::format!("/{to}"),
                        _ => to.into_owned(),
                    },
                    start,
                });
            }
            Place::Through(pid, link, on) => {
                if pid != me {
                    // where another process is and what it has open is its own business
                    here::exists(Node::Process(pid))?;
                    return Err(EACCES);
                }
                let target = match link {
                    Link::Cwd => base(u64::from(AT_FDCWD))?,
                    Link::Fd(fd) => Some(get(u64::from(fd)).map_err(|_| ENOENT)?),
                    Link::Exe if on.is_empty() => {
                        path = in_process(|p| Ok(String::from(&*p.exe)))?;
                        start = None;
                        continue;
                    }
                    Link::Exe => return Err(ENOTDIR),
                };
                match target {
                    Some(open) if on.is_empty() => return Ok(Where::Open(open)),
                    target => {
                        start = target;
                        path = if on.is_empty() { String::from("/") } else { on };
                    }
                }
            }
        }
    }
    Err(ELOOP)
}

/// A turn at the session, for a process that may use one.
fn turn(session: &Session) -> Result<Turn<'_>, Errno> {
    may(ferrite::SEND)?;
    may(ferrite::RECV)?;
    session.turn()
}

/// Makes the requests of this turn start in `start`, and gives back the path as the service wants it.
fn start_at<'p>(
    turn: &mut Turn<'_>,
    start: Option<&Open>,
    path: &'p str,
) -> Result<&'p str, Errno> {
    let (dir, path) = as_wanted(turn, start, path);
    turn.start_in([dir, None])?;
    Ok(path)
}

/// The directory a path starts in and the path, as the service wants them. In a confined session an
/// absolute path is one from the directory the session is confined to.
fn as_wanted<'a, 'p>(
    turn: &Turn<'_>,
    start: Option<&'a Open>,
    path: &'p str,
) -> (Option<&'a Handle>, &'p str) {
    if !path.starts_with('/') {
        return (start.and_then(Open::handle), path);
    }
    let inside = path.trim_start_matches('/');
    match turn.confined() {
        false => (None, path),
        true if inside.is_empty() => (None, "."),
        true => (None, inside),
    }
}

/// Runs `f` in a turn in which the path is the service's business. EXDEV or what `here` says for the
/// kernel's own files, which cannot be changed.
fn at_service<R>(
    fd: u64,
    path: &str,
    here: Errno,
    f: impl FnOnce(&mut Turn<'_>, &Arc<Session>, &str) -> Result<R, Errno>,
) -> Result<R, Errno> {
    match locate(fd, path, false)? {
        Where::Service {
            session,
            start,
            path,
        } => {
            let mut turn = turn(&session)?;
            let path = start_at(&mut turn, start.as_deref(), &path)?;
            f(&mut turn, &session, path)
        }
        Where::Here(_) | Where::Open(_) => Err(here),
    }
}

// ---- open and close

/// Opens a name for what can be done with a name, or a directory for listing.
fn open_node(
    turn: &mut Turn<'_>,
    session: &Arc<Session>,
    path: &str,
    how: files::Open,
) -> Result<Kind, Errno> {
    let list = !how.path;
    let handle = turn.open(
        session,
        &Request::OpenNode {
            path,
            follow: !how.nofollow,
            list,
        },
    )?;
    if !list {
        let handle_number = handle.number();
        let attr = turn.attr(&Request::Fattr {
            handle: handle_number,
        })?;
        if attr.kind != b'd' {
            return if how.directory {
                Err(ENOTDIR)
            } else {
                Ok(Kind::Name(handle))
            };
        }
    }
    let top = turn.path(&handle)? == "/";
    Ok(Kind::Dir { handle, top })
}

pub fn openat(fd: u64, path: u64, flags: u64, mode: u64) -> Ret {
    let how = files::open(flags)?;
    let path = path_at(path)?;
    let open = open(fd, &path, how, mode as u16)?;
    install(open, 0, how.cloexec)
}

fn install(open: Arc<Open>, from: u64, cloexec: bool) -> Ret {
    let r = in_process(|p| Ok(p.files.table.insert(open, from, cloexec)))?;
    // the file comes back with the error, to be closed here, outside the lock
    r.map_err(|(e, _open)| e)
}

fn open(fd: u64, path: &str, how: files::Open, mode: u16) -> Result<Arc<Open>, Errno> {
    let named = locate(fd, path, !how.nofollow && !how.new)?;
    let umask = in_process(|p| Ok(p.files.umask))?;
    match named {
        Where::Here(node) => {
            here::exists(node)?;
            let kind = here_open(node, how)?;
            Ok(Open::new(kind, how, here::path(node)))
        }
        // another descriptor of the same open file: opening it anew needs a name, which it need not
        // have any more
        Where::Open(open) => {
            let has = open.how();
            if how.write && !has.write || how.read && !has.read && !open.is_dir() {
                return Err(EACCES);
            }
            Ok(open)
        }
        Where::Service {
            session,
            start,
            path,
        } => {
            let mut turn = turn(&session)?;
            let to = start_at(&mut turn, start.as_deref(), &path)?;
            let kind = if how.path || how.directory {
                if how.write {
                    return Err(EISDIR);
                }
                open_node(&mut turn, &session, to, how)?
            } else {
                match turn.open(
                    &session,
                    &Request::Open {
                        flags: open_flags(how, mode & !umask),
                        path: to,
                    },
                ) {
                    Ok(handle) => Kind::File(handle),
                    // reading a directory is listing it
                    Err(EISDIR) if !how.write && !how.create => {
                        open_node(&mut turn, &session, to, how)?
                    }
                    Err(e) => return Err(e),
                }
            };
            drop(turn);
            let name = match &start {
                _ if path.starts_with('/') => path,
                Some(dir) if dir.name != "/" => alloc::format!("{}/{path}", dir.name),
                _ => alloc::format!("/{path}"),
            };
            Ok(Open::new(kind, how, name))
        }
    }
}

fn here_open(node: Node, how: files::Open) -> Result<Kind, Errno> {
    if how.new {
        return Err(EEXIST);
    }
    if node.is_link() && !how.path {
        return Err(ELOOP); // only with O_NOFOLLOW
    }
    if how.directory && !node.is_dir() {
        return Err(ENOTDIR);
    }
    if how.write {
        match node {
            Node::Device(_) => {}
            n if n.is_dir() => return Err(EISDIR),
            _ => return Err(EACCES),
        }
    }
    if !how.path {
        here::may_read(node)?;
    }
    Ok(Kind::Here(node))
}

fn open_flags(how: files::Open, mode: u16) -> u32 {
    let bit = |on, flag| if on { flag } else { 0 };
    bit(how.read, wire::O_READ)
        | bit(how.write, wire::O_WRITE)
        | bit(how.create, wire::create_mode(mode))
        | bit(how.new, wire::O_EXCL)
        | bit(how.truncate, wire::O_TRUNC)
        | bit(how.append, wire::O_APPEND)
        | bit(how.nofollow, wire::O_NOFOLLOW)
}

pub fn close(fd: u64) -> Ret {
    // dropped here, outside the lock
    let _open = in_process(|p| p.files.table.close(fd))?;
    Ok(0)
}

pub fn dup(fd: u64, from: u64, cloexec: bool) -> Ret {
    let open = get(fd)?;
    install(open, from, cloexec)
}

pub fn dup3(from: u64, to: u64, flags: u64) -> Ret {
    let how = files::open(flags)?;
    if flags as u32 != 0 && !how.cloexec {
        return Err(EINVAL);
    }
    let _old = in_process(|p| p.files.table.dup(from, to, how.cloexec))?;
    Ok(u64::from(to as u32))
}

pub fn fcntl(fd: u64, command: u64, arg: u64) -> Ret {
    const DUPFD: u32 = 0;
    const GETFD: u32 = 1;
    const SETFD: u32 = 2;
    const GETFL: u32 = 3;
    const SETFL: u32 = 4;
    const DUPFD_CLOEXEC: u32 = 1030;
    match command as u32 {
        DUPFD => dup(fd, arg, false),
        DUPFD_CLOEXEC => dup(fd, arg, true),
        GETFD => in_process(|p| p.files.table.cloexec(fd)).map(u64::from),
        SETFD => in_process(|p| p.files.table.set_cloexec(fd, arg & 1 != 0)).map(|()| 0),
        GETFL => get(fd).map(|f| f.how().status()),
        SETFL => {
            let f = get(fd)?;
            let want = files::open(arg & !3)?;
            let mut how = f.how.lock();
            // where the service puts what is written was decided when the file was opened
            if want.append != how.append && matches!(f.kind, Kind::File(_)) {
                return Err(EINVAL);
            }
            how.append = want.append;
            how.nonblock = want.nonblock;
            Ok(0)
        }
        _ => get(fd).and(Err(EINVAL)),
    }
}

/// Is this an open descriptor?
pub fn opened(fd: u64) -> Result<(), Errno> {
    get(fd).map(drop)
}

// ---- reading and writing

/// The pieces of memory of a readv or writev, and their length together.
fn pieces(at: u64, count: u64) -> Result<(Vec<(u64, u64)>, u64), Errno> {
    if count > layout::IOV_MAX {
        return Err(EINVAL);
    }
    let list = user_read(at, count * layout::IOVEC as u64).ok_or(EFAULT)?;
    let word = |b: &[u8]| b.iter().rev().fold(0u64, |w, b| w << 8 | u64::from(*b));
    let list = list.chunks_exact(layout::IOVEC);
    let list: Vec<(u64, u64)> = list.map(|e| (word(&e[..8]), word(&e[8..]))).collect();
    // the lengths are signed, and so is their sum
    let total = list.iter().try_fold(0u64, |sum, (_, len)| {
        sum.checked_add(*len).filter(|s| *s <= i64::MAX as u64)
    });
    Ok((list, total.ok_or(EINVAL)?))
}

/// The parts of the pieces that hold bytes `from` to `from + len` of them together.
fn window(list: &[(u64, u64)], from: u64, len: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
    let mut skip = from;
    let mut left = len;
    list.iter().filter_map(move |(at, n)| {
        let skipped = skip.min(*n);
        skip -= skipped;
        let part = (n - skipped).min(left);
        left -= part;
        (part > 0).then(|| (at.wrapping_add(skipped), part))
    })
}

/// Where a transfer happens.
#[derive(Clone, Copy)]
enum Offset {
    /// At the file's position, which moves along.
    Position,
    At(u64),
}

pub fn read(fd: u64, at: u64, len: u64) -> Ret {
    read_to(fd, &[(at, len)], len, Offset::Position)
}
pub fn readv(fd: u64, at: u64, count: u64) -> Ret {
    let (list, total) = pieces(at, count)?;
    read_to(fd, &list, total, Offset::Position)
}
pub fn pread(fd: u64, at: u64, len: u64, offset: u64) -> Ret {
    read_to(fd, &[(at, len)], len, offset_of(offset)?)
}
pub fn write(fd: u64, at: u64, len: u64) -> Ret {
    write_from(fd, &[(at, len)], len, Offset::Position)
}
pub fn writev(fd: u64, at: u64, count: u64) -> Ret {
    let (list, total) = pieces(at, count)?;
    write_from(fd, &list, total, Offset::Position)
}
pub fn pwrite(fd: u64, at: u64, len: u64, offset: u64) -> Ret {
    write_from(fd, &[(at, len)], len, offset_of(offset)?)
}

fn offset_of(offset: u64) -> Result<Offset, Errno> {
    i64::try_from(offset).map_err(|_| EINVAL)?;
    Ok(Offset::At(offset))
}

fn read_to(fd: u64, list: &[(u64, u64)], total: u64, offset: Offset) -> Ret {
    let f = get(fd)?;
    if !f.how().read {
        return Err(EBADF);
    }
    if f.is_dir() {
        return Err(EISDIR);
    }
    let mut done = 0;
    while done < total {
        let (len, _io) = crate::mm::heap::io_len((total - done).min(BUF_SIZE as u64));
        let step = match offset {
            Offset::At(o) => Offset::At(o.saturating_add(done)),
            o => o,
        };
        let data = match read_once(&f, step, len as usize) {
            Ok(data) => data,
            // what has been read is not lost: the error comes again next time
            Err(_) if done > 0 => break,
            Err(e) => return Err(e),
        };
        let mut rest = &data[..];
        for (at, n) in window(list, done, data.len() as u64) {
            let (part, more) = rest.split_at(n as usize);
            if !user_write(at, part) {
                if let Offset::Position = offset {
                    f.unread(rest.len() as u64);
                }
                done += (data.len() - rest.len()) as u64;
                return if done > 0 { Ok(done) } else { Err(EFAULT) };
            }
            rest = more;
        }
        done += data.len() as u64;
        if (data.len() as u64) < len {
            break;
        }
    }
    Ok(done)
}

fn read_once(f: &Open, offset: Offset, len: usize) -> Result<Vec<u8>, Errno> {
    match &f.kind {
        Kind::File(handle) => {
            // the position is kept under the turn: processes that share it do not read twice
            let mut turn = turn(handle.session())?;
            let from = match offset {
                Offset::Position => f.at.lock().offset,
                Offset::At(o) => o,
            };
            let data = turn.read(handle.number(), from, len)?;
            if let Offset::Position = offset {
                f.at.lock().offset = from + data.len() as u64;
            }
            Ok(data)
        }
        Kind::Here(node) => {
            let from = match offset {
                Offset::Position => f.at.lock().offset,
                Offset::At(o) => o,
            };
            let data = here::read(*node, from, len)?;
            if let Offset::Position = offset {
                f.at.lock().offset = from.saturating_add(data.len() as u64);
            }
            Ok(data)
        }
        Kind::Dir { .. } => Err(EISDIR),
        Kind::Console | Kind::Name(_) => Err(EBADF),
    }
}

fn write_from(fd: u64, list: &[(u64, u64)], total: u64, offset: Offset) -> Ret {
    let f = get(fd)?;
    if !f.how().write {
        return Err(EBADF);
    }
    if let (Kind::Console, Offset::At(_)) = (&f.kind, offset) {
        return Err(ESPIPE);
    }
    writable(&f)?;
    let mut done = 0;
    while done < total {
        let (len, _io) = crate::mm::heap::io_len((total - done).min(BUF_SIZE as u64));
        let mut data = Vec::new();
        data.try_reserve_exact(len as usize).map_err(|_| ENOMEM)?;
        for (at, n) in window(list, done, len) {
            match user_read(at, n) {
                Some(part) => data.extend_from_slice(&part),
                None => break,
            }
        }
        // what lies before a bad part is written, and the count says how much that was
        if data.is_empty() {
            return if done > 0 { Ok(done) } else { Err(EFAULT) };
        }
        let step = match offset {
            Offset::At(o) => Offset::At(o.saturating_add(done)),
            o => o,
        };
        match write_once(&f, step, &data) {
            Ok(n) => done += n as u64,
            Err(_) if done > 0 => break,
            Err(e) => return Err(e),
        }
        if (data.len() as u64) < len {
            break;
        }
    }
    Ok(done)
}

/// May the process write there at all? Asked before its memory is looked at.
fn writable(f: &Open) -> Result<(), Errno> {
    if let Kind::Console = f.kind {
        may(ferrite::WRITE)?;
        // a confined process writes only to what it was given
        if syscall::confined() {
            return Err(EPERM);
        }
    }
    Ok(())
}

fn write_once(f: &Open, offset: Offset, data: &[u8]) -> Result<usize, Errno> {
    match &f.kind {
        Kind::Console => {
            crate::console::write_bytes(data);
            Ok(data.len())
        }
        Kind::File(handle) => {
            let mut turn = turn(handle.session())?;
            let from = match offset {
                Offset::Position => f.at.lock().offset,
                Offset::At(o) => o,
            };
            let (n, end) = turn.write(handle.number(), from, data)?;
            if let Offset::Position = offset {
                f.at.lock().offset = end;
            }
            Ok(n)
        }
        Kind::Here(node) => here::write(*node, data.len()),
        Kind::Dir { .. } | Kind::Name(_) => Err(EBADF),
    }
}

pub fn lseek(fd: u64, offset: u64, whence: u64) -> Ret {
    let f = get(fd)?;
    match &f.kind {
        Kind::Console => Err(ESPIPE),
        Kind::Name(_) => Err(EBADF),
        Kind::File(handle) => {
            let mut turn = turn(handle.session())?;
            let handle = handle.number();
            let at = f.at.lock().offset;
            let size = turn.attr(&Request::Fattr { handle })?.size;
            let to = files::seek(at, size, offset, whence)?;
            f.at.lock().offset = to;
            Ok(to)
        }
        // a device has no position, as on Linux
        Kind::Here(Node::Device(_)) => Ok(0),
        Kind::Here(_) | Kind::Dir { .. } => {
            let mut at = f.at.lock();
            // the size of these is not known: SEEK_END is refused rather than answered wrongly
            if whence as u32 > 1 {
                return Err(EINVAL);
            }
            let to = files::seek(at.offset, 0, offset, whence)?;
            if to != at.offset {
                *at = if f.is_dir() {
                    // from the start again, up to that entry
                    Position {
                        skip: to,
                        ..Default::default()
                    }
                } else {
                    Position {
                        offset: to,
                        ..Default::default()
                    }
                };
            }
            Ok(to)
        }
    }
}

pub fn ftruncate(fd: u64, len: u64) -> Ret {
    let f = get(fd)?;
    i64::try_from(len).map_err(|_| EINVAL)?;
    match &f.kind {
        Kind::File(handle) if f.how().write => {
            let handle_number = handle.number();
            turn(handle.session())?.ask(&Request::Truncate {
                handle: handle_number,
                len,
            })?;
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

/// What was written is on the disk before the write returns, so there is nothing to wait for.
pub fn fsync(fd: u64) -> Ret {
    match get(fd)?.kind {
        Kind::File(_) | Kind::Dir { .. } => Ok(0),
        _ => Err(EINVAL),
    }
}

// ---- attributes

fn stat_of(attr: &wire::Attr) -> Stat {
    let kind = match attr.kind {
        b'd' => layout::S_IFDIR,
        b'l' => layout::S_IFLNK,
        _ => layout::S_IFREG,
    };
    Stat {
        dev: layout::makedev(0, 1),
        // a confined session does not see the numbers; 0 would mean that there is no such file
        ino: attr.id.max(1),
        mode: kind | u32::from(attr.mode),
        nlink: attr.nlink,
        uid: attr.uid,
        gid: attr.gid,
        rdev: 0,
        size: attr.size,
        blksize: 4096,
        blocks: attr.size.div_ceil(512),
        atime: attr.mtime,
        mtime: attr.mtime,
        ctime: attr.ctime,
    }
}

fn stat_open(f: &Open) -> Result<Stat, Errno> {
    match &f.kind {
        Kind::Console => Ok(here::console()),
        Kind::Here(node) => here::stat(*node),
        Kind::File(h) | Kind::Dir { handle: h, .. } | Kind::Name(h) => {
            let handle = h.number();
            let attr = turn(h.session())?.attr(&Request::Fattr { handle })?;
            Ok(stat_of(&attr))
        }
    }
}

pub fn fstat(fd: u64, at: u64) -> Ret {
    put(at, &stat_open(&*get(fd)?)?.encode())
}

pub fn newfstatat(fd: u64, path: u64, at: u64, flags: u64) -> Ret {
    let known = layout::AT_EMPTY_PATH | layout::AT_NO_AUTOMOUNT | layout::AT_SYMLINK_NOFOLLOW;
    if flags & !known != 0 {
        return Err(EINVAL);
    }
    let path = path_at(path)?;
    let follow = flags & layout::AT_SYMLINK_NOFOLLOW == 0;
    let stat = if path.is_empty() && flags & layout::AT_EMPTY_PATH != 0 {
        match base(fd)? {
            Some(f) => stat_open(&f)?,
            None => stat_path(fd, "/", follow)?,
        }
    } else {
        stat_path(fd, &path, follow)?
    };
    put(at, &stat.encode())
}

fn stat_path(fd: u64, path: &str, follow: bool) -> Result<Stat, Errno> {
    match locate(fd, path, follow)? {
        Where::Here(node) => here::stat(node),
        Where::Open(open) => stat_open(&open),
        Where::Service {
            session,
            start,
            path,
        } => {
            let mut turn = turn(&session)?;
            let path = start_at(&mut turn, start.as_deref(), &path)?;
            let attr = turn.attr(&Request::Attr { path, follow })?;
            Ok(stat_of(&attr))
        }
    }
}

pub fn faccessat(fd: u64, path: u64, mode: u64) -> Ret {
    if mode as u32 > 7 {
        return Err(EINVAL);
    }
    let want = mode as u8;
    let path = path_at(path)?;
    let check = |bits: u32| {
        // the kernel's files say the same to everybody who can see them
        if bits & u32::from(want) == u32::from(want) {
            Ok(0)
        } else {
            Err(EACCES)
        }
    };
    match locate(fd, &path, true)? {
        Where::Here(node) => check(here::stat(node)?.mode & 7),
        Where::Open(open) => match open.handle() {
            None => check(stat_open(&open)?.mode >> 6 & 7),
            Some(h) => {
                let handle = h.number();
                turn(h.session())?.ask(&Request::Access { handle, want })?;
                Ok(0)
            }
        },
        Where::Service {
            session,
            start,
            path,
        } => {
            let mut turn = turn(&session)?;
            let path = start_at(&mut turn, start.as_deref(), &path)?;
            let node = turn.open(
                &session,
                &Request::OpenNode {
                    path,
                    follow: true,
                    list: false,
                },
            )?;
            let handle = node.number();
            turn.ask(&Request::Access { handle, want })?;
            Ok(0)
        }
    }
}

pub fn readlinkat(fd: u64, path: u64, at: u64, len: u64) -> Ret {
    if len as i32 <= 0 {
        return Err(EINVAL);
    }
    let path = path_at(path)?;
    let target = match locate(fd, &path, false)? {
        Where::Here(node) => here::target(node)?.into_bytes(),
        Where::Open(_) => return Err(EINVAL),
        Where::Service {
            session,
            start,
            path,
        } => {
            let mut turn = turn(&session)?;
            let path = start_at(&mut turn, start.as_deref(), &path)?;
            let r = turn.ask(&Request::Readlink { path })?;
            turn.string(&r)?
        }
    };
    // cut without a word if the program has less room, as on Linux
    let n = target.len().min(len as u32 as usize);
    put(at, &target[..n])?;
    Ok(n as u64)
}

/// Where a link in /proc that belongs to the calling process leads, in words.
pub fn link_target(link: Link) -> Result<String, Errno> {
    in_process(|p| match link {
        Link::Cwd => p.files.cwd_name().map(String::from).ok_or(ENOENT),
        Link::Exe => Ok(String::from(&*p.exe)),
        Link::Fd(fd) => {
            let open = p.files.table.get(u64::from(fd)).map_err(|_| ENOENT)?;
            Ok(String::from(open.name()))
        }
    })
}

// ---- directories

pub fn getdents64(fd: u64, at: u64, len: u64) -> Ret {
    let f = get(fd)?;
    if !f.is_dir() {
        return Err(ENOTDIR);
    }
    if !f.how().read {
        return Err(EBADF);
    }
    let (room, _io) = crate::mm::heap::io_len(len.min(BUF_SIZE as u64));
    let mut out = Dirents::new(room as usize);
    let before = f.at.lock().clone();
    let after = match &f.kind {
        Kind::Dir { handle, top } => list_service(handle, *top, before.clone(), &mut out)?,
        Kind::Here(node) => {
            let mut at = before.clone();
            for (ino, kind, name) in here::entries(*node)?.iter().skip(at.offset as usize) {
                if !at.add(&mut out, *ino, *kind, name)? {
                    break;
                }
            }
            at
        }
        _ => return Err(ENOTDIR),
    };
    *f.at.lock() = after;
    if put(at, out.bytes()).is_err() {
        *f.at.lock() = before;
        return Err(EFAULT);
    }
    Ok(out.bytes().len() as u64)
}

/// Fills `out` with the entries of a directory of the service from `at` on, and says where the next
/// call goes on. The place is a name and not a number: a program that removes what it has read, as rm
/// does, must not miss what has moved up.
fn list_service(
    dir: &Handle,
    top: bool,
    mut at: Position,
    out: &mut Dirents,
) -> Result<Position, Errno> {
    let mut turn = turn(dir.session())?;
    let handle = dir.number();
    loop {
        match at.part {
            Part::Itself | Part::Parent => {
                let itself = at.part == Part::Itself;
                let attr = if itself || top {
                    turn.attr(&Request::Fattr { handle })
                } else {
                    turn.start_in([Some(dir), None])?;
                    turn.attr(&Request::Attr {
                        path: "..",
                        follow: true,
                    })
                };
                let ino = match attr {
                    Ok(a) => a.id.max(1),
                    // the parent can be out of the caller's sight, but it is there
                    Err(EACCES) if !itself => 1,
                    Err(e) => return Err(e),
                };
                let (name, next) = if itself {
                    (".", Part::Parent)
                } else {
                    ("..", Part::Entries)
                };
                if !at.add(out, ino, Entry::Directory, name)? {
                    return Ok(at);
                }
                at.part = next;
            }
            Part::Entries => {
                let bytes = turn.list(dir, &at.after)?;
                if bytes.is_empty() {
                    at.part = Part::Top(if top { 0 } else { usize::MAX });
                    continue;
                }
                for e in Entries(&bytes) {
                    let e = e.map_err(|_| EIO)?;
                    // names must go up, or the listing would never end
                    if e.name <= at.after.as_str() {
                        return Err(EIO);
                    }
                    let hidden = top && tree::top().any(|(name, _)| name == e.name);
                    let kind = match e.kind {
                        b'd' => Entry::Directory,
                        b'l' => Entry::Link,
                        _ => Entry::File,
                    };
                    if !hidden && !at.add(out, e.id.max(1), kind, e.name)? {
                        return Ok(at);
                    }
                    at.after.clear();
                    at.after.push_str(e.name);
                }
            }
            Part::Top(n) => {
                let Some((name, node)) = tree::top().nth(n) else {
                    return Ok(at);
                };
                if !at.add(out, node.ino(), Entry::Directory, name)? {
                    return Ok(at);
                }
                at.part = Part::Top(n + 1);
            }
        }
    }
}

pub fn chdir(path: u64) -> Ret {
    let path = path_at(path)?;
    let how = files::Open {
        path: true,
        directory: true,
        ..Default::default()
    };
    let dir = open(u64::from(AT_FDCWD), &path, how, 0)?;
    enter(dir)
}

pub fn fchdir(fd: u64) -> Ret {
    enter(get(fd)?)
}

fn enter(dir: Arc<Open>) -> Ret {
    let dir = match &dir.kind {
        Kind::Here(node) if node.is_dir() => dir,
        Kind::Dir { handle, .. } => {
            let mut turn = turn(handle.session())?;
            let number = handle.number();
            turn.ask(&Request::Access {
                handle: number,
                want: 1,
            })?;
            // by its own name, whatever links led to it
            let name = turn.path(handle)?;
            drop(turn);
            if name == dir.name {
                dir
            } else {
                open_dir(handle.session(), &name)?
            }
        }
        _ => return Err(ENOTDIR),
    };
    let _old = in_process(|p| Ok(core::mem::replace(&mut p.files.cwd, Cwd::Dir(dir))))?;
    Ok(0)
}

pub fn getcwd(at: u64, len: u64) -> Ret {
    let mut path = match base(u64::from(AT_FDCWD))? {
        None => String::from("/"),
        Some(dir) => match &dir.kind {
            Kind::Dir { handle, .. } => turn(handle.session())?.path(handle)?,
            _ => dir.name.clone(),
        },
    };
    path.push('\0');
    if path.len() as u64 > len {
        return Err(ERANGE);
    }
    put(at, path.as_bytes())?;
    Ok(path.len() as u64)
}

pub fn umask(mask: u64) -> Ret {
    in_process(|p| {
        let old = core::mem::replace(&mut p.files.umask, mask as u16 & 0o777);
        Ok(u64::from(old))
    })
}

// ---- changing the tree

pub fn mkdirat(fd: u64, path: u64, mode: u64) -> Ret {
    let path = path_at(path)?;
    let umask = in_process(|p| Ok(p.files.umask))?;
    let mode = mode as u16 & 0o777 & !umask;
    at_service(fd, &path, EEXIST, |turn, _, path| {
        turn.ask(&Request::MkdirMode { path, mode }).map(|_| 0)
    })
}

pub fn unlinkat(fd: u64, path: u64, flags: u64) -> Ret {
    const AT_REMOVEDIR: u64 = 0x200;
    if flags & !AT_REMOVEDIR != 0 {
        return Err(EINVAL);
    }
    let path = path_at(path)?;
    at_service(fd, &path, EPERM, |turn, _, path| {
        let req = if flags & AT_REMOVEDIR != 0 {
            Request::Rmdir { path }
        } else {
            Request::Unlink { path }
        };
        turn.ask(&req).map(|_| 0)
    })
}

pub fn symlinkat(target: u64, fd: u64, path: u64) -> Ret {
    let target = path_at(target)?;
    let path = path_at(path)?;
    at_service(fd, &path, EEXIST, |turn, _, path| {
        let target = &target;
        turn.ask(&Request::Symlink { target, path }).map(|_| 0)
    })
}

/// A request with two paths, each from its own directory.
fn two(
    (from_fd, from): (u64, &str),
    (to_fd, to): (u64, &str),
    f: impl FnOnce(&mut Turn<'_>, &str, &str) -> Result<(), Errno>,
) -> Ret {
    let from = locate(from_fd, from, false)?;
    let to = locate(to_fd, to, false)?;
    let (
        Where::Service {
            session,
            start: a,
            path: from,
        },
        Where::Service {
            start: b, path: to, ..
        },
    ) = (from, to)
    else {
        // one of them is on the other side of a mount
        return Err(EXDEV);
    };
    let mut turn = turn(&session)?;
    let (a, from) = as_wanted(&turn, a.as_deref(), &from);
    let (b, to) = as_wanted(&turn, b.as_deref(), &to);
    turn.start_in([a, b])?;
    f(&mut turn, from, to).map(|()| 0)
}

pub fn renameat2(from_fd: u64, from: u64, to_fd: u64, to: u64, flags: u64) -> Ret {
    const RENAME_NOREPLACE: u32 = 1;
    let new = match flags as u32 {
        0 => false,
        RENAME_NOREPLACE => true,
        _ => return Err(EINVAL),
    };
    let (from, to) = (path_at(from)?, path_at(to)?);
    two((from_fd, &from), (to_fd, &to), |turn, from, to| {
        let req = if new {
            Request::RenameNew { from, to }
        } else {
            Request::Rename { from, to }
        };
        turn.ask(&req).map(drop)
    })
}

pub fn linkat(from_fd: u64, from: u64, to_fd: u64, to: u64, flags: u64) -> Ret {
    // following a link in the last place, or a file without a name, is not to be had
    if flags != 0 {
        return Err(EINVAL);
    }
    let (from, to) = (path_at(from)?, path_at(to)?);
    two((from_fd, &from), (to_fd, &to), |turn, from, to| {
        turn.ask(&Request::Link { from, to }).map(drop)
    })
}

/// What a chmod, chown or utimensat changes.
#[derive(Clone, Copy)]
pub struct Change {
    pub mode: Option<u16>,
    pub uid: u32,
    pub gid: u32,
    pub mtime: Option<u64>,
}

impl Change {
    pub const NOTHING: Change = Change {
        mode: None,
        uid: wire::NO_ID,
        gid: wire::NO_ID,
        mtime: None,
    };

    fn request(self, handle: u32) -> Request<'static> {
        Request::SetAttr {
            handle,
            mode: self.mode.unwrap_or(wire::NO_MODE),
            uid: self.uid,
            gid: self.gid,
            mtime: self.mtime.unwrap_or(wire::NO_TIME),
        }
    }
}

/// Changes what a path names, or with a null or empty path (`empty`) what the descriptor stands for.
pub fn change_at(fd: u64, path: u64, follow: bool, empty: bool, change: Change) -> Ret {
    let path = if path == 0 && empty {
        String::new()
    } else {
        path_at(path)?
    };
    if path.is_empty() && empty {
        return match base(fd)? {
            Some(f) => change_open(&f, change),
            None => change_path(fd, "/", follow, change),
        };
    }
    change_path(fd, &path, follow, change)
}

pub fn change(fd: u64, change: Change) -> Ret {
    let f = get(fd)?;
    if f.how().path {
        return Err(EBADF);
    }
    change_open(&f, change)
}

fn change_open(f: &Open, change: Change) -> Ret {
    let handle = f.handle().ok_or(EPERM)?;
    turn(handle.session())?.ask(&change.request(handle.number()))?;
    Ok(0)
}

fn change_path(fd: u64, path: &str, follow: bool, change: Change) -> Ret {
    match locate(fd, path, follow)? {
        Where::Here(_) => Err(EPERM),
        Where::Open(open) => change_open(&open, change),
        Where::Service {
            session,
            start,
            path,
        } => {
            let mut turn = turn(&session)?;
            let path = start_at(&mut turn, start.as_deref(), &path)?;
            let list = false;
            let node = turn.open(&session, &Request::OpenNode { path, follow, list })?;
            turn.ask(&change.request(node.number()))?;
            Ok(0)
        }
    }
}

/// The group of the process's user: only the file service knows it.
pub fn gid() -> Result<u32, Errno> {
    match session() {
        Ok(s) => Ok(s.gid()),
        // without files nothing depends on the group
        Err(ENOENT) | Err(EPERM) => Ok(sched::with_current(|t| t.ident.uid)),
        Err(e) => Err(e),
    }
}
