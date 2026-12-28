//! Client of the file service: connects over IPC and moves bulk data through shared memory.
//!
//! One request is in flight at a time per client. Every call has a timeout, so a dead or stuck
//! server surfaces as an error instead of hanging the caller. An answer that comes after that is not
//! taken for the answer to the next request: see [Fs::reattach], which that request begins with.
use crate::*;
use core::cell::Cell;
use fsproto::wire::*;

/// A negative status from the server or the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsError(pub i32);

pub type Res<T> = Result<T, FsError>;

/// Errors that come from encoding a request locally.
const E_ENCODE: i32 = EINVAL;

pub struct Fs {
    ep: u64,
    reply: Cell<u64>,
    /// The transfer buffer, kept to attach it again (see [Fs::reattach]).
    shm: u64,
    /// Where the transfer buffer is mapped.
    buffer: u64,
    /// The last request was sent and its answer not received: the service can still be busy with it,
    /// and with the buffer.
    owed: Cell<bool>,
    /// The service's number for this client's session.
    number: Cell<u64>,
    /// Counts the sessions the service had for this client: a file is open in one of them.
    session: Cell<u16>,
    /// The time ([uptime_ms]) after which no answer is waited for any more, see [Fs::hurry].
    until: Cell<u64>,
}

fn wire(e: WireError) -> FsError {
    match e {
        WireError::TooLong => FsError(ENAMETOOLONG),
        // every other local encoding failure is an invalid argument for the caller
        _ => FsError(E_ENCODE),
    }
}

impl Fs {
    /// Connects through `ep`, a send capability whose badge identifies this client to the server.
    pub fn connect(ep: u64) -> Res<Fs> {
        Fs::connect_at(ep, SHM_BASE)
    }

    /// [Fs::connect] for a session next to the one that has its transfer buffer at the usual address:
    /// this one has it at `buffer`, which must be free for [BUF_SIZE] bytes of shared memory.
    pub fn connect_at(ep: u64, buffer: u64) -> Res<Fs> {
        let reply = ep_create();
        if reply < 0 {
            return Err(FsError(reply as i32));
        }
        let mut fs = Fs {
            ep,
            reply: Cell::new(reply as u64),
            shm: NO_CAP,
            buffer,
            owed: Cell::new(false),
            number: Cell::new(0),
            session: Cell::new(0),
            until: Cell::new(u64::MAX),
        };
        match fs.attach() {
            Ok(()) => Ok(fs),
            Err(e) => {
                // the next attempt needs the address, and handles
                fs.close();
                Err(e)
            }
        }
    }

    /// Gives the service an endpoint to answer on, then the transfer buffer.
    fn attach(&mut self) -> Res<()> {
        self.number.set(self.attach_reply(self.reply.get())?);
        let shm = shm_create(BUF_PAGES as u64);
        if shm < 0 {
            return Err(FsError(shm as i32));
        }
        let m = shm_map(shm as u64, self.buffer);
        if m < 0 {
            cap_close(shm as u64);
            return Err(FsError(m as i32));
        }
        self.shm = shm as u64;
        self.attach_buffer()
    }

    fn attach_buffer(&self) -> Res<()> {
        let tx = cap_derive(self.shm, R_MAP | R_WRITE | R_GRANT);
        if tx < 0 {
            return Err(FsError(tx as i32));
        }
        let r = self.call_with(
            Request::AttachShm {
                pages: BUF_PAGES as u32,
            },
            tx as u64,
        );
        cap_close(tx as u64);
        r.map(|_| ())
    }

    /// For after a call whose answer was not received: the service gets a new endpoint to answer on, so
    /// that the answer to that call, if it still comes, is not taken for the answer to a later one.
    /// The service takes requests in order, so once this has succeeded it is done with the earlier
    /// call; a file that call opened is closed, and a session it delegated is ended. Every request does
    /// this first when it is needed: the service drops a session that sends anything else while an
    /// answer is owed. It also drops one that lets an answer wait for as long as a call can take, and
    /// makes a new one here (its number tells); the files that were open in the old one are closed then,
    /// and using one is EBADF. The service is given the buffer again in any case: it lets go of the old one
    /// when it gets a new endpoint, so it never works on a buffer that is not this one.
    pub fn reattach(&self) -> Res<()> {
        let reply = ep_create();
        if reply < 0 {
            return Err(FsError(reply as i32));
        }
        let reply = reply as u64;
        let number = match self.attach_reply(reply) {
            Ok(n) => n,
            Err(e) => {
                cap_close(reply);
                return Err(e);
            }
        };
        // only now: a service that finds nobody at the old one gives the session up
        cap_close(self.reply.replace(reply));
        self.owed.set(false);
        if self.number.replace(number) != number {
            self.session.set(self.session.get().wrapping_add(1));
        }
        let r = self.attach_buffer();
        // without the buffer the session is of no use: the next request starts over
        self.owed.set(r.is_err());
        r
    }

    /// Gives the service `reply` to answer on. Returns the number of the session.
    fn attach_reply(&self, reply: u64) -> Res<u64> {
        let tx = cap_derive(reply, R_SEND | R_GRANT);
        if tx < 0 {
            return Err(FsError(tx as i32));
        }
        let mut m = [0u8; MAX_MSG];
        let r = Request::AttachReply
            .encode(&mut m)
            .map_err(wire)
            .and_then(|n| {
                Ok(exchange(
                    self.ep,
                    reply,
                    &m[..n],
                    tx as u64,
                    self.until.get(),
                )?)
            });
        cap_close(tx as u64);
        r.map(|(r, _)| r.a)
    }

    /// For a program that is about to end: all requests from now on have `ms` together, instead of
    /// [CALL_TIMEOUT_MS] each. When the time is up they are not sent any more, and fail with ETIMEDOUT.
    pub fn hurry(&self, ms: u64) {
        self.until.set(uptime_ms().saturating_add(ms));
    }

    /// Makes sure that the service is done with the last request, before the buffer is used for the
    /// next one.
    fn ready(&self) -> Res<()> {
        if self.owed.get() {
            self.reattach()
        } else {
            Ok(())
        }
    }

    /// Ends the client side of the session: the transfer buffer is unmapped (so another session
    /// can be opened in this process) and the reply endpoint is closed. The caller ends the identity
    /// at the service (unbind or revoke) and closes the capability it connected with.
    pub fn close(self) {
        // without a buffer of its own there may be another session's at that address
        if self.shm != NO_CAP {
            shm_unmap(self.buffer);
            cap_close(self.shm);
        }
        cap_close(self.reply.get());
    }

    fn call(&self, req: Request) -> Res<Reply> {
        self.call_with(req, NO_CAP)
    }

    /// Any request at all, with a capability to go with it, for tests of what a session may ask for.
    /// The capability is copied, not given away.
    pub fn request(&self, req: Request, xfer: u64) -> Res<Reply> {
        self.call_with(req, xfer)
    }

    fn call_with(&self, req: Request, xfer: u64) -> Res<Reply> {
        let (r, cap) = self.call_cap(req, xfer)?;
        if cap >= 0 {
            cap_close(cap as u64); // only Delegate is answered with a capability
        }
        Ok(r)
    }

    /// One request of the session and its reply, with the capability that came with the reply
    /// (-1 = none). Strings too long for the message are put into the shared buffer first.
    fn call_cap(&self, req: Request, xfer: u64) -> Res<(Reply, i64)> {
        let mut m = [0u8; MAX_MSG];
        let mut spill = [0u8; 2 * MAX_PATH];
        let (n, spilled) = req.encode_with(&mut m, &mut spill).map_err(wire)?;
        self.ready()?;
        if spilled > 0 {
            if self.shm == NO_CAP {
                return Err(FsError(EPROTO));
            }
            self.fill_buffer(&spill[..spilled]);
        }
        let until = self.until.get();
        exchange(self.ep, self.reply.get(), &m[..n], xfer, until).map_err(|f| {
            if matches!(f, Failed::Unanswered(_)) {
                self.owed.set(true);
            }
            f.into()
        })
    }

    /// Asks the service for a session of its own for a child process, with this session's identity.
    /// Returns (a send capability to give the child, its badge); the child attaches with
    /// [Fs::connect]. The badge is needed to [Fs::revoke] the session when the child is gone.
    pub fn delegate(&self) -> Res<(u64, u64)> {
        let (r, cap) = self.call_cap(Request::Delegate, NO_CAP)?;
        if cap < 0 {
            return Err(FsError(EPROTO)); // the service answered OK without the capability
        }
        Ok((cap as u64, r.a))
    }

    /// Ends a session made by [Fs::delegate]; the service closes its files and frees its buffer.
    pub fn revoke(&self, badge: u64) -> Res<()> {
        self.call(Request::Revoke { badge }).map(|_| ())
    }

    /// Takes back an open file that was given up with [File::into_handle].
    pub fn file(&self, handle: u32) -> File<'_> {
        File {
            fs: self,
            h: handle,
        }
    }

    pub fn open(&self, path: &str, flags: u32) -> Res<File<'_>> {
        let r = self.call(Request::Open { flags, path })?;
        let h = u16::try_from(r.a).map_err(|_| FsError(EPROTO))?;
        Ok(File {
            fs: self,
            h: u32::from(self.session.get()) << 16 | u32::from(h),
        })
    }
    pub fn mkdir(&self, path: &str) -> Res<()> {
        self.call(Request::Mkdir { path }).map(|_| ())
    }
    pub fn unlink(&self, path: &str) -> Res<()> {
        self.call(Request::Unlink { path }).map(|_| ())
    }
    pub fn rmdir(&self, path: &str) -> Res<()> {
        self.call(Request::Rmdir { path }).map(|_| ())
    }
    pub fn rename(&self, from: &str, to: &str) -> Res<()> {
        self.call(Request::Rename { from, to }).map(|_| ())
    }
    /// Like [Fs::rename], but EEXIST instead of replacing anything at `to`.
    pub fn rename_new(&self, from: &str, to: &str) -> Res<()> {
        self.call(Request::RenameNew { from, to }).map(|_| ())
    }
    /// Gives the existing file `to` the contents of the file `from` and removes `from`, in one
    /// step. `to` keeps its owner, group and mode.
    pub fn replace_from(&self, from: &str, to: &str) -> Res<()> {
        self.call(Request::ReplaceFrom { from, to }).map(|_| ())
    }
    /// [Fs::replace_from], only while `to` is still the file [Fs::ident] gave as `(ino, uid)`
    /// (ESTALE otherwise).
    pub fn replace_from_if(&self, from: &str, to: &str, (ino, uid): (u64, u32)) -> Res<()> {
        let r = Request::ReplaceFromIf { from, to, ino, uid };
        self.call(r).map(|_| ())
    }
    /// (file id, owning uid) of the file a path names (see [Request::Ident]).
    pub fn ident(&self, path: &str) -> Res<(u64, u32)> {
        let r = self.call(Request::Ident { path })?;
        Ok((r.a, r.b as u32))
    }
    pub fn chmod(&self, path: &str, mode: u16) -> Res<()> {
        self.call(Request::Chmod { path, mode }).map(|_| ())
    }
    /// Changes owner and/or group; None leaves it as it is.
    pub fn chown(&self, path: &str, uid: Option<u32>, gid: Option<u32>) -> Res<()> {
        let r = Request::Chown {
            path,
            uid: uid.unwrap_or(NO_ID),
            gid: gid.unwrap_or(NO_ID),
        };
        self.call(r).map(|_| ())
    }
    /// (uid, gid) this session acts as, as the file service sees it.
    pub fn whoami(&self) -> Res<(u32, u32)> {
        let r = self.call(Request::Whoami)?;
        Ok((r.a as u32, r.b as u32))
    }
    /// Size and activity of the disk behind the file service (None without one), and whether it is
    /// read-only.
    pub fn statfs(&self) -> Res<Option<(FsStat, bool)>> {
        let r = self.call(Request::StatFs)?;
        match r.a as usize {
            0 => Ok(None),
            FsStat::BYTES => {
                let mut b = [0u8; FsStat::BYTES];
                self.take_buffer(&mut b);
                Ok(Some((FsStat::from_bytes(&b), r.b == 1)))
            }
            _ => Err(FsError(EPROTO)),
        }
    }
    /// (uid, gid) owning a file.
    pub fn owner(&self, path: &str) -> Res<(u32, u32)> {
        let r = self.call(Request::Owner { path })?;
        Ok((r.a as u32, r.b as u32))
    }
    pub fn stat(&self, path: &str) -> Res<StatInfo> {
        Ok(StatInfo::from_reply(&self.call(Request::Stat { path })?))
    }
    /// The index-th entry name of a directory, or None past the end.
    pub fn read_dir(&self, path: &str, index: u32) -> Res<Option<Name>> {
        let r = self.call(Request::ReadDir { path, index })?;
        if r.status == END {
            return Ok(None);
        }
        let Some(len) = r.buffered() else {
            return Ok(Some(Name::new(r.name())));
        };
        if len <= INLINE_MAX || len > MAX_NAME {
            return Err(FsError(EPROTO));
        }
        let mut name = Name {
            buf: [0u8; MAX_NAME],
            len,
        };
        self.take_buffer(&mut name.buf[..len]);
        check_string(&name.buf[..len])?;
        Ok(Some(name))
    }
}

/// The target of a symbolic link (fixed capacity, no allocation).
pub struct LinkTarget {
    buf: [u8; MAX_PATH],
    len: usize,
}

impl LinkTarget {
    pub fn as_str(&self) -> &str {
        // checked to be UTF-8 when it was received
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl Fs {
    /// Makes a symbolic link at `path` naming `target`, which is stored as given.
    pub fn symlink(&self, target: &str, path: &str) -> Res<()> {
        self.call(Request::Symlink { target, path }).map(|_| ())
    }

    /// Gives the file `from` the second name `to`.
    pub fn link(&self, from: &str, to: &str) -> Res<()> {
        self.call(Request::Link { from, to }).map(|_| ())
    }

    /// Sets the modification time of what `path` names to now.
    pub fn touch(&self, path: &str) -> Res<()> {
        self.call(Request::Touch { path }).map(|_| ())
    }

    /// Like stat, but of the name itself when it is a symbolic link.
    pub fn lstat(&self, path: &str) -> Res<StatInfo> {
        Ok(StatInfo::from_reply(&self.call(Request::Lstat { path })?))
    }

    pub fn readlink(&self, path: &str) -> Res<LinkTarget> {
        let r = self.call(Request::Readlink { path })?;
        let mut t = LinkTarget {
            buf: [0; MAX_PATH],
            len: 0,
        };
        match r.buffered() {
            Some(len) if len > INLINE_MAX && len <= MAX_PATH => {
                self.take_buffer(&mut t.buf[..len]);
                t.len = len;
            }
            Some(_) => return Err(FsError(EPROTO)),
            None => {
                let name = r.name().as_bytes();
                t.buf[..name.len()].copy_from_slice(name);
                t.len = name.len();
            }
        }
        check_string(&t.buf[..t.len])?;
        Ok(t)
    }
}

impl Fs {
    /// Copies the answer to the last request out of the buffer shared with the file service.
    fn take_buffer(&self, out: &mut [u8]) {
        assert!(self.shm != NO_CAP && out.len() <= BUF_SIZE);
        // SAFETY: the transfer buffer of BUF_SIZE bytes is mapped at this address since `shm` was set
        // and until the session is closed, out fits it, and the server is idle until the next request.
        unsafe {
            core::ptr::copy_nonoverlapping(self.buffer as *const u8, out.as_mut_ptr(), out.len())
        };
    }

    /// Puts the data of the next request into the buffer shared with the file service.
    fn fill_buffer(&self, data: &[u8]) {
        assert!(self.shm != NO_CAP && data.len() <= BUF_SIZE);
        // SAFETY: as in take_buffer: the buffer is mapped, and the data fits it.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), self.buffer as *mut u8, data.len())
        };
    }
}

/// A string the service answered with: anything but UTF-8 without NUL is a protocol error.
fn check_string(b: &[u8]) -> Res<&str> {
    match core::str::from_utf8(b) {
        Ok(s) if !b.contains(&0) => Ok(s),
        _ => Err(FsError(EPROTO)),
    }
}

impl fsproto::sysfs::SystemFs for Fs {
    fn size(&mut self, path: &str) -> Result<Option<u64>, i32> {
        match self.stat(path) {
            Ok(st) => Ok(Some(st.size)),
            Err(FsError(ENOENT)) => Ok(None),
            Err(e) => Err(e.0),
        }
    }
    fn read_all(&mut self, path: &str, buf: &mut [u8]) -> Result<Option<usize>, i32> {
        let f = match self.open(path, O_READ) {
            Ok(f) => f,
            Err(FsError(ENOENT)) => return Ok(None),
            Err(e) => return Err(e.0),
        };
        let n = f.read(0, buf).map_err(|e| e.0)?;
        // a full buffer may be all of the file or not
        if n == buf.len() && f.read(n as u64, &mut [0]).map_err(|e| e.0)? != 0 {
            return Err(EINVAL);
        }
        f.close().map_err(|e| e.0)?;
        Ok(Some(n))
    }
    fn mkdir(&mut self, path: &str) -> Result<(), i32> {
        Fs::mkdir(self, path).map_err(|e| e.0)
    }
    fn chmod(&mut self, path: &str, mode: u16) -> Result<(), i32> {
        Fs::chmod(self, path, mode).map_err(|e| e.0)
    }
    fn chown(&mut self, path: &str, uid: u32, gid: u32) -> Result<(), i32> {
        Fs::chown(self, path, Some(uid), Some(gid)).map_err(|e| e.0)
    }
    fn write_new(&mut self, path: &str, data: &[u8]) -> Result<(), i32> {
        let f = self
            .open(path, O_WRITE | O_CREATE | O_EXCL | O_PRIVATE)
            .map_err(|e| e.0)?;
        if f.write(0, data).map_err(|e| e.0)? != data.len() {
            return Err(ENOSPC);
        }
        f.close().map_err(|e| e.0)
    }
    fn rename(&mut self, from: &str, to: &str) -> Result<(), i32> {
        Fs::rename(self, from, to).map_err(|e| e.0)
    }
    fn unlink(&mut self, path: &str) -> Result<(), i32> {
        Fs::unlink(self, path).map_err(|e| e.0)
    }
    fn replace(&mut self, path: &str, data: &[u8]) -> Result<(), i32> {
        let f = self.open(path, O_WRITE).map_err(|e| e.0)?;
        f.replace(data).map_err(|e| e.0)?;
        f.close().map_err(|e| e.0)
    }
    fn volume(&mut self) -> Result<Option<u64>, i32> {
        let stat = self.statfs().map_err(|e| e.0)?;
        Ok(stat.map(|(s, _)| s.block_size.saturating_mul(s.total_blocks)))
    }
}

/// A directory entry name (fixed capacity, no allocation).
#[derive(Clone, Copy)]
pub struct Name {
    buf: [u8; MAX_NAME],
    len: usize,
}

impl Name {
    fn new(s: &str) -> Name {
        let mut buf = [0u8; MAX_NAME];
        buf[..s.len()].copy_from_slice(s.as_bytes());
        Name { buf, len: s.len() }
    }
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

/// Bytes of one shared-memory object (the kernel's limit): a larger shared mapping is made of several.
const MAP_CHUNK: u64 = 1024 * PAGE_SIZE;

/// A file's bytes in memory, made with [File::map]. The files live in a service in user space and not
/// in the kernel, so a mapping is filled when it is made (not page by page as it is touched), and
/// writes to a shared one reach the file when [FileMap::sync] or [FileMap::unmap] is called.
pub struct FileMap<'a, 'f> {
    file: &'a File<'f>,
    addr: u64,
    /// Bytes of the file behind the mapping, from `offset`.
    len: usize,
    mapped: u64,
    offset: u64,
    write_back: bool,
}

impl FileMap<'_, '_> {
    pub fn addr(&self) -> u64 {
        self.addr
    }

    pub fn bytes(&self) -> &[u8] {
        // SAFETY: [addr, addr + len) is mapped readable for as long as this value lives.
        unsafe { core::slice::from_raw_parts(self.addr as *const u8, self.len) }
    }

    /// The bytes, writable. Only for a mapping made with `writable` (else the write is refused by the
    /// kernel).
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: as in [FileMap::bytes]; &mut self keeps it the only view through this value.
        unsafe { core::slice::from_raw_parts_mut(self.addr as *mut u8, self.len) }
    }

    /// Writes a shared, writable mapping back to the file (msync). Nothing to do for any other.
    pub fn sync(&self) -> Res<()> {
        if !self.write_back {
            return Ok(());
        }
        match self.file.write(self.offset, self.bytes()) {
            Ok(n) if n == self.len => Ok(()),
            Ok(_) => Err(FsError(ENOSPC)),
            Err(e) => Err(e),
        }
    }

    /// [FileMap::sync], then unmaps.
    pub fn unmap(self) -> Res<()> {
        let r = self.sync();
        munmap(self.addr, self.mapped);
        r
    }
}

impl<'f> File<'f> {
    /// Maps `len` bytes of the file from `offset` (mmap of a file). The range must be inside the
    /// file. `shared`: processes forked from this one see each other's writes, and a writable mapping
    /// is written back to the file by [FileMap::sync]; a private one never changes the file.
    pub fn map<'a>(
        &'a self,
        offset: u64,
        len: usize,
        writable: bool,
        shared: bool,
    ) -> Res<FileMap<'a, 'f>> {
        if len == 0 {
            return Err(FsError(EINVAL));
        }
        let mapped = (len as u64).next_multiple_of(PAGE_SIZE);
        let rw = PROT_READ | PROT_WRITE;
        // the room is found (and, for a private mapping, made) as anonymous memory
        let addr = mmap_anon(mapped, rw);
        if addr < 0 {
            return Err(FsError(addr as i32));
        }
        let addr = addr as u64;
        let fail = |e: FsError| {
            munmap(addr, mapped);
            e
        };
        if shared {
            munmap(addr, mapped);
            let mut at = 0;
            while at < mapped {
                let part = MAP_CHUNK.min(mapped - at);
                let shm = shm_create(part / PAGE_SIZE);
                if shm < 0 {
                    return Err(fail(FsError(shm as i32)));
                }
                let m = mmap(addr + at, part, rw | MAP_SHARED | MAP_FIXED, shm as u64, 0);
                // the mapping keeps the object alive
                cap_close(shm as u64);
                if m < 0 {
                    return Err(fail(FsError(m as i32)));
                }
                at += part;
            }
        }
        // SAFETY: [addr, addr + len) was just mapped writable and nothing else refers to it.
        let buf = unsafe { core::slice::from_raw_parts_mut(addr as *mut u8, len) };
        let mut done = 0;
        while done < len {
            match self.read(offset + done as u64, &mut buf[done..]) {
                Ok(0) => return Err(fail(FsError(EINVAL))),
                Ok(n) => done += n,
                Err(e) => return Err(fail(e)),
            }
        }
        if !writable {
            let p = mprotect(addr, mapped, PROT_READ);
            if p < 0 {
                return Err(fail(FsError(p as i32)));
            }
        }
        Ok(FileMap {
            file: self,
            addr,
            len,
            mapped,
            offset,
            write_back: writable && shared,
        })
    }
}

/// An open file. Closed on drop (errors on that implicit close are ignored, as with std::fs::File);
/// call `close` to see them.
pub struct File<'a> {
    fs: &'a Fs,
    /// The service's handle, below the count of the session it is open in.
    h: u32,
}

impl File<'_> {
    pub fn handle(&self) -> u32 {
        self.h
    }

    /// The service's handle for the next request, once the service is done with the last one. EBADF if
    /// the session that the file was open in is gone.
    fn ready(&self) -> Res<u32> {
        self.fs.ready()?;
        if self.h >> 16 != u32::from(self.fs.session.get()) {
            return Err(FsError(EBADF));
        }
        Ok(self.h & 0xffff)
    }

    fn request_close(&self) -> Res<()> {
        let handle = self.ready()?;
        self.fs.call(Request::Close { handle }).map(|_| ())
    }

    /// Takes an advisory lock on the file, shared or exclusive, if it can be had now. False while
    /// another open file holds a lock that conflicts. Closing the file gives the lock up, and so
    /// does the death of the process.
    pub fn try_lock(&self, exclusive: bool) -> Res<bool> {
        let handle = self.ready()?;
        match self.fs.call(Request::Lock { handle, exclusive }) {
            Ok(_) => Ok(true),
            Err(FsError(EAGAIN)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Takes an advisory lock on the file, waiting for as long as somebody else's is in the way.
    /// The file service never waits, so this asks again with growing pauses; waiters are not
    /// served in any order.
    ///
    /// The lock is gone without a word if the service ended the session, which it does when an answer
    /// is not taken in time (see [Fs::reattach]): this file then gives EBADF, while requests that
    /// name a path go on as before.
    pub fn lock(&self, exclusive: bool) -> Res<()> {
        let mut pause = 5;
        while !self.try_lock(exclusive)? {
            sleep_ms(pause);
            pause = (pause * 2).min(100);
        }
        Ok(())
    }

    /// Gives up the lock taken through this file, if there is one.
    pub fn unlock(&self) -> Res<()> {
        let handle = self.ready()?;
        self.fs.call(Request::Unlock { handle }).map(|_| ())
    }

    /// Keeps the file open beyond this value, for a caller that holds it across other uses of the
    /// session. [Fs::file] takes it back.
    pub fn into_handle(self) -> u32 {
        let h = self.h;
        core::mem::forget(self);
        h
    }

    /// [Fs::ident] of the file that is open, whatever its name stands for by now.
    pub fn ident(&self) -> Res<(u64, u32)> {
        let handle = self.ready()?;
        let r = self.fs.call(Request::Fident { handle })?;
        Ok((r.a, r.b as u32))
    }

    /// Reads at offset; returns the number of bytes (0 at end of file). Large reads are chunked
    /// through the shared buffer.
    pub fn read(&self, offset: u64, buf: &mut [u8]) -> Res<usize> {
        let handle = self.ready()?;
        let mut done = 0;
        while done < buf.len() {
            let want = (buf.len() - done).min(BUF_SIZE);
            let r = self.fs.call(Request::Read {
                handle,
                offset: offset + done as u64,
                len: want as u32,
            })?;
            let n = r.a as usize;
            if n > want {
                return Err(FsError(EPROTO));
            }
            self.fs.take_buffer(&mut buf[done..done + n]);
            done += n;
            if n < want {
                break; // end of file
            }
        }
        Ok(done)
    }

    /// Writes all of data at offset (chunked through the shared buffer).
    pub fn write(&self, offset: u64, data: &[u8]) -> Res<usize> {
        let handle = self.ready()?;
        let mut done = 0;
        while done < data.len() {
            let n = (data.len() - done).min(BUF_SIZE);
            self.fs.fill_buffer(&data[done..done + n]);
            let r = self.fs.call(Request::Write {
                handle,
                offset: offset + done as u64,
                len: n as u32,
            })?;
            if r.a as usize != n {
                return Err(FsError(EPROTO));
            }
            done += n;
        }
        Ok(done)
    }

    /// Makes `data` the whole contents of the file, in one step: a failure or a power cut leaves
    /// the old contents. At most [BUF_SIZE] bytes (EINVAL otherwise): it is a single request.
    pub fn replace(&self, data: &[u8]) -> Res<()> {
        if data.len() > BUF_SIZE {
            return Err(FsError(EINVAL));
        }
        let handle = self.ready()?;
        self.fs.fill_buffer(data);
        self.fs
            .call(Request::Replace {
                handle,
                len: data.len() as u32,
            })
            .map(|_| ())
    }

    pub fn truncate(&self, len: u64) -> Res<()> {
        let handle = self.ready()?;
        self.fs.call(Request::Truncate { handle, len }).map(|_| ())
    }
    pub fn stat(&self) -> Res<StatInfo> {
        let handle = self.ready()?;
        Ok(StatInfo::from_reply(
            &self.fs.call(Request::Fstat { handle })?,
        ))
    }
    pub fn close(self) -> Res<()> {
        let r = self.request_close();
        core::mem::forget(self);
        r
    }
}

impl Drop for File<'_> {
    fn drop(&mut self) {
        let _ = self.request_close();
    }
}

/// The control channel of the file service: the unbadged capability. Whoever holds it decides which
/// user each badge acts as.
pub struct Control {
    ep: u64,
    reply: u64,
}

impl Control {
    /// Connects through `ep`, a send capability without a badge.
    pub fn connect(ep: u64) -> Res<Control> {
        let reply = ep_create();
        if reply < 0 {
            return Err(FsError(reply as i32));
        }
        let c = Control {
            ep,
            reply: reply as u64,
        };
        let tx = cap_derive(c.reply, R_SEND | R_GRANT);
        let r = if tx < 0 {
            Err(FsError(tx as i32))
        } else {
            let r = c.call(Request::AttachReply, tx as u64);
            cap_close(tx as u64);
            r
        };
        if r.is_err() {
            cap_close(c.reply);
        }
        r.map(|_| c)
    }

    fn call(&self, req: Request, xfer: u64) -> Res<Reply> {
        rpc(self.ep, self.reply, req, xfer)
    }

    /// Makes sessions arriving with `badge` act as this user.
    pub fn bind(&self, badge: u64, uid: u32, gid: u32, groups: &[u32]) -> Res<()> {
        let mut g = [0u32; MAX_GROUPS];
        if groups.len() > MAX_GROUPS {
            return Err(FsError(EINVAL));
        }
        g[..groups.len()].copy_from_slice(groups);
        let r = Request::Bind {
            badge,
            uid,
            gid,
            groups: g,
            ngroups: groups.len() as u8,
        };
        self.call(r, NO_CAP).map(|_| ())
    }

    /// Like [Control::bind], but sessions with this badge can only name things beneath `root` (an
    /// absolute directory path): the sandbox's private root. Never uid 0.
    pub fn bind_confined(
        &self,
        badge: u64,
        uid: u32,
        gid: u32,
        groups: &[u32],
        root: &str,
    ) -> Res<()> {
        let r = confined_request(badge, uid, gid, groups, root)?;
        self.call(r, NO_CAP).map(|_| ())
    }

    /// Like [Control::bind_confined], but sessions with this badge can only add to the end of files
    /// that exist beneath `root`.
    pub fn bind_append(&self, badge: u64, uid: u32, gid: u32, root: &str) -> Res<()> {
        let r = Request::BindAppend {
            badge,
            uid,
            gid,
            root,
        };
        self.call(r, NO_CAP).map(|_| ())
    }

    pub fn unbind(&self, badge: u64) -> Res<()> {
        self.call(Request::Unbind { badge }, NO_CAP).map(|_| ())
    }
}

/// The applications' control channel: a capability with the badge [CONTROL_APPS], which starts and
/// ends sessions of sandboxed applications and can do nothing else. A service that starts
/// applications gets this one and not the unbadged capability.
pub struct AppControl(Control);

impl AppControl {
    /// Connecting starts anew: sessions that were started over the channel before end.
    pub fn connect(ep: u64) -> Res<AppControl> {
        Control::connect(ep).map(AppControl)
    }

    /// A session for an application: its ids and groups (all from 10000 up; EPERM for any other) and
    /// the directory it cannot leave, which its uid must own (else EPERM too). EMFILE when half of the
    /// service's bindings are applications'. Returns (the capability to give it, the badge to end it with).
    pub fn open(&self, uid: u32, gid: u32, groups: &[u32], root: &str) -> Res<(u64, u64)> {
        let (r, cap) = rpc_cap(
            self.0.ep,
            self.0.reply,
            confined_request(0, uid, gid, groups, root)?,
            NO_CAP,
        )?;
        if cap < 0 {
            return Err(FsError(EPROTO)); // the service answered OK without the capability
        }
        Ok((cap as u64, r.a))
    }

    /// Ends a session that [AppControl::open] started, and what it delegated.
    pub fn end(&self, badge: u64) -> Res<()> {
        self.0.unbind(badge)
    }
}

fn confined_request<'a>(
    badge: u64,
    uid: u32,
    gid: u32,
    groups: &[u32],
    root: &'a str,
) -> Res<Request<'a>> {
    let mut g = [0u32; MAX_GROUPS];
    if groups.len() > MAX_GROUPS {
        return Err(FsError(EINVAL));
    }
    g[..groups.len()].copy_from_slice(groups);
    Ok(Request::BindConfined {
        badge,
        uid,
        gid,
        groups: g,
        ngroups: groups.len() as u8,
        root,
    })
}

impl Drop for Control {
    fn drop(&mut self) {
        cap_close(self.reply);
    }
}

/// One request and its reply, with timeouts on both halves. A capability that arrives with the
/// reply is closed: only [rpc_cap] callers expect one.
fn rpc(ep: u64, reply: u64, req: Request, xfer: u64) -> Res<Reply> {
    let (r, cap) = rpc_cap(ep, reply, req, xfer)?;
    if cap >= 0 {
        cap_close(cap as u64);
    }
    Ok(r)
}

/// Like [rpc], also returning the handle of the capability that came with the reply (-1 = none).
/// For requests without a buffer: a string too long for a message is ENAMETOOLONG.
fn rpc_cap(ep: u64, reply: u64, req: Request, xfer: u64) -> Res<(Reply, i64)> {
    let mut m = [0u8; MAX_MSG];
    let n = req.encode(&mut m).map_err(wire)?;
    Ok(exchange(ep, reply, &m[..n], xfer, u64::MAX)?)
}

/// Why a request came to nothing.
enum Failed {
    /// It was not sent: the service knows nothing of it.
    Unsent(FsError),
    /// There is no answer, whatever the reason (too late, no room for a capability). The service may have
    /// the request all the same: then it does it, and still owes the answer.
    Unanswered(FsError),
    /// What the service answered, or EPROTO if that is not an answer.
    Answered(FsError),
}

impl From<Failed> for FsError {
    fn from(f: Failed) -> FsError {
        match f {
            Failed::Unsent(e) | Failed::Unanswered(e) | Failed::Answered(e) => e,
        }
    }
}

/// Sends the request `m` and waits for its answer, for [CALL_TIMEOUT_MS] each but not beyond `until`. Signals
/// do not lengthen that: a call that one has ended is made again only within the time for the first.
fn exchange(ep: u64, reply: u64, m: &[u8], xfer: u64, until: u64) -> Result<(Reply, i64), Failed> {
    let mut b = [0u8; 256];
    let until = until.min(uptime_ms().saturating_add(2 * CALL_TIMEOUT_MS));
    let (n, cap) = loop {
        // [call] can take this long to send and then again to receive
        let patience = CALL_TIMEOUT_MS.min(until.saturating_sub(uptime_ms()) / 2);
        if patience == 0 {
            return Err(Failed::Unsent(FsError(ETIMEDOUT as i32)));
        }
        match call(ep, m, xfer, reply, &mut b, patience) {
            // a signal that this program handles can only end the call before the service has the request
            (errno::EINTR, _) => {}
            // over the job's rate until the time was up; EAGAIN from a file call means a lock is held
            (errno::EAGAIN, _) => return Err(Failed::Unsent(FsError(ETIMEDOUT as i32))),
            r => break r,
        }
    };
    // ETIMEDOUT does not tell whether the service has taken the request
    if n < 0 {
        return Err(Failed::Unanswered(FsError(n as i32)));
    }
    let r = match Reply::decode(&b[..n as usize]) {
        Ok(r) => r,
        Err(_) => {
            if cap >= 0 {
                cap_close(cap as u64);
            }
            return Err(Failed::Answered(FsError(EPROTO)));
        }
    };
    if r.status < 0 {
        if cap >= 0 {
            cap_close(cap as u64);
        }
        return Err(Failed::Answered(FsError(r.status)));
    }
    Ok((r, cap))
}
