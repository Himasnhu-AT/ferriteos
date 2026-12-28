//! The kernel's client of the file service, for Linux processes.
//!
//! A Ferrite program talks to the file service itself, over the session capability it was given. A
//! Linux program makes calls, so the kernel holds the session and talks for it. The processes that come
//! from one another by fork share the session, and with it the files that are open, as Linux wants it.
//! It carries one request at a time: threads take turns ([Turns]) and sleep while they wait. No spin
//! lock is held over a request.
//!
//! The service is not trusted with more than files: its answers are copied once and then checked. A
//! service that has died is EIO at once and for ever; one that is alive is waited for as long as a slow
//! disk can take. A kill ends every wait, and what the thread had asked is then dealt with by the next
//! one that has a turn.
use crate::ipc::{self, Cap, EpRef, Inbox, IpcError, Msg, Obj};
use crate::mm::uspace::Shm;
use crate::sched;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use fsproto::wire::{
    Attr, BUF_PAGES, BUF_SIZE, END, MAX_MSG, MAX_PATH, NO_HANDLE, OK, Reply, Request, WireError,
};
use linuxabi::errno::*;
use linuxabi::turns::{Entry, Owed, Turns};
use spin::Mutex;

/// How long the service can take for one request. The driver gives up on a disk request after 10 s, and
/// a request can need several.
const PATIENCE_MS: u64 = 60_000;

/// Numbers for [Handle::serial]. 0 stands for no handle.
static SERIALS: AtomicU64 = AtomicU64::new(1);

/// Something the service has open for a session, until it is dropped.
pub struct Handle {
    session: Arc<Session>,
    number: u32,
    /// Tells it from another handle that gets the same number later.
    serial: u64,
}

impl Handle {
    pub fn number(&self) -> u32 {
        self.number
    }
    pub fn session(&self) -> &Arc<Session> {
        &self.session
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // without waiting: this can be the end of a process
        self.session.post(&Request::Forget {
            handle: self.number,
        });
    }
}

pub struct Session {
    service: EpRef,
    badge: u64,
    /// The group of the session's user.
    gid: u32,
    /// The session sees one directory as its whole world, and names what is in it by relative paths.
    confined: bool,
    /// The serials of the handles that relative paths start in ([Request::From]); None while that is
    /// not known. Only whoever has the turn looks at it.
    starts: Mutex<Option<[u64; 2]>>,
    answers: Inbox,
    /// The data of requests and answers, which the service has mapped.
    buffer: Arc<Shm>,
    turns: Mutex<Turns>,
}

impl Session {
    /// Opens the session that `cap` stands for, with this buffer of [BUF_PAGES] pages.
    pub fn open(cap: Cap, buffer: Arc<Shm>) -> Result<Session, Errno> {
        let Obj::Endpoint(service) = cap.obj else {
            return Err(EBADF);
        };
        if cap.rights & ipc::R_SEND == 0 || cap.badge == 0 {
            return Err(EBADF);
        }
        let (answers, answer) = Inbox::new();
        let mut s = Session {
            service,
            badge: cap.badge,
            gid: 0,
            confined: false,
            // the program that had the capability before may have used the session
            starts: Mutex::new(None),
            answers,
            buffer: buffer.clone(),
            turns: Mutex::new(Turns::new()),
        };
        let mut t = s.turn()?;
        t.request(&Request::AttachReply, Some(answer))?;
        let window = Cap {
            obj: Obj::Shm(buffer),
            rights: ipc::R_MAP | ipc::R_WRITE,
            badge: 0,
        };
        let pages = BUF_PAGES as u32;
        t.request(&Request::AttachShm { pages }, Some(window))?;
        let who = t.ask(&Request::Whoami)?;
        // only a confined session has no use for an absolute path
        let confined = match t.ask(&Request::Stat { path: "/" }) {
            Err(EINVAL) => true,
            r => r.map(|_| false)?,
        };
        drop(t);
        s.gid = u32::try_from(who.b).map_err(|_| EIO)?;
        s.confined = confined;
        Ok(s)
    }

    pub fn gid(&self) -> u32 {
        self.gid
    }

    /// Waits until it is the caller's turn. The error is for a process that was killed meanwhile.
    /// Memory of the process must not be touched during a turn: reaching it can need a turn too.
    pub fn turn(&self) -> Result<Turn<'_>, Errno> {
        let me = sched::with_current(|t| t.id);
        loop {
            let d = sched::irq_save();
            let mut turns = self.turns.lock();
            let entry = turns.enter(me);
            let killed = entry == Entry::Wait && sched::killed_user();
            if killed {
                turns.leave(me);
            } else if entry == Entry::Wait {
                // under the lock: a turn that is handed on now wakes this thread
                sched::set_blocked_through_signals(None);
            }
            drop(turns);
            if entry == Entry::Wait && !killed {
                sched::block();
            }
            sched::irq_restore(d);
            match entry {
                Entry::Wait if killed => return Err(EINTR),
                Entry::Wait => {}
                Entry::Nested => {
                    debug_assert!(false, "a turn within a turn");
                    return Err(EDEADLK);
                }
                Entry::Yours => {
                    let mut turn = Turn { session: self, me };
                    turn.settle()?;
                    return Ok(turn);
                }
            }
        }
    }

    /// Sends a request that gets no answer, without waiting for it to be taken.
    fn post(&self, req: &Request) {
        let mut m = [0; MAX_MSG];
        // neither of the two requests without an answer can fail to encode
        if let Ok(n) = req.encode(&mut m) {
            ipc::post(&self.service, self.message(&m[..n], None));
        }
    }

    fn message(&self, data: &[u8], cap: Option<Cap>) -> Msg {
        Msg {
            data: data.to_vec(),
            cap,
            badge: self.badge,
        }
    }

    fn with_turns<R>(&self, f: impl FnOnce(&mut Turns) -> R) -> R {
        let d = sched::irq_save();
        let r = f(&mut self.turns.lock());
        sched::irq_restore(d);
        r
    }
}

impl Drop for Session {
    /// The last process that had the session is gone, however it ended.
    fn drop(&mut self) {
        self.post(&Request::Detach);
    }
}

/// The right to use the session, until it is dropped.
pub struct Turn<'a> {
    session: &'a Session,
    me: u32,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if let Some(next) = self.session.with_turns(|t| t.leave(self.me)) {
            sched::wake(next);
        }
    }
}

impl Turn<'_> {
    /// Waits for the answer to what a killed thread had asked, and drops it: it must not be taken for
    /// the answer to the next request, nor its data for that one's.
    fn settle(&mut self) -> Result<(), Errno> {
        let Some(owed) = self.session.with_turns(|t| t.owed()) else {
            return Ok(());
        };
        let r = self.answer()?;
        if owed == Owed::File
            && r.status == OK
            && let Ok(handle) = u32::try_from(r.a)
        {
            self.session.post(&Request::Forget { handle });
        }
        Ok(())
    }

    fn answer(&mut self) -> Result<Reply, Errno> {
        let deadline = sched::deadline_after_ms(PATIENCE_MS);
        let m = self.session.answers.take(Some(deadline)).map_err(|e| {
            if e == IpcError::Timeout {
                static SAID: AtomicBool = AtomicBool::new(false);
                if !SAID.swap(true, Ordering::Relaxed) {
                    crate::println!("linux: the file service took more than 60 s to answer");
                }
            }
            errno(e)
        })?;
        self.session.with_turns(|t| t.answered());
        Reply::decode(&m.data).map_err(|_| EIO)
    }

    fn request(&mut self, req: &Request, cap: Option<Cap>) -> Result<Reply, Errno> {
        let mut m = [0; MAX_MSG];
        let mut long = Vec::new();
        let n = match req.encode(&mut m) {
            // a path too long for the message goes through the buffer
            Err(WireError::TooLong) => {
                long.try_reserve_exact(2 * MAX_PATH).map_err(|_| ENOMEM)?;
                long.resize(2 * MAX_PATH, 0);
                let (n, spilled) = req.encode_with(&mut m, &mut long).map_err(encoding)?;
                self.session.buffer.copy_in(&long[..spilled]);
                n
            }
            r => r.map_err(encoding)?,
        };
        let msg = self.session.message(&m[..n], cap);
        let deadline = sched::deadline_after_ms(PATIENCE_MS);
        ipc::send_through_signals(&self.session.service, msg, Some(deadline)).map_err(errno)?;
        let owed = match req {
            Request::Open { .. } | Request::OpenNode { .. } => Owed::File,
            _ => Owed::Answer,
        };
        // the service has the request, and nothing between its taking it and here can end this thread
        self.session.with_turns(|t| t.asked(owed));
        let r = self.answer()?;
        if r.status < 0 {
            return Err(Errno::of_ret(i64::from(r.status) as u64).unwrap_or(EIO));
        }
        Ok(r)
    }

    /// Sends a request and waits for the answer. An error of the service is an error here.
    pub fn ask(&mut self, req: &Request) -> Result<Reply, Errno> {
        self.request(req, None)
    }

    pub fn confined(&self) -> bool {
        self.session.confined
    }

    /// Sends a request that opens something.
    pub fn open(&mut self, session: &Arc<Session>, req: &Request) -> Result<Handle, Errno> {
        debug_assert!(core::ptr::eq(self.session, &**session));
        let r = self.ask(req)?;
        Ok(Handle {
            session: session.clone(),
            number: u32::try_from(r.a).map_err(|_| EIO)?,
            serial: SERIALS.fetch_add(1, Ordering::Relaxed),
        })
    }

    /// Says where the relative paths of this turn's requests start: the first path of each, and the
    /// second. The service is asked only if that is not how it is already.
    pub fn start_in(&mut self, dirs: [Option<&Handle>; 2]) -> Result<(), Errno> {
        let want = dirs.map(|d| d.map_or(0, |d| d.serial));
        if *self.session.starts.lock() == Some(want) {
            return Ok(());
        }
        // if this thread dies before the answer comes, the next one has to ask again
        *self.session.starts.lock() = None;
        let [first, second] = dirs.map(|d| d.map_or(NO_HANDLE, |d| d.number));
        self.ask(&Request::From { first, second })?;
        *self.session.starts.lock() = Some(want);
        Ok(())
    }

    /// The path of an open directory as it is now, always absolute.
    pub fn path(&mut self, dir: &Handle) -> Result<String, Errno> {
        let r = self.ask(&Request::Path { handle: dir.number })?;
        let path = String::from_utf8(self.string(&r)?).map_err(|_| EIO)?;
        Ok(if self.session.confined {
            alloc::format!("/{path}")
        } else {
            path
        })
    }

    /// The answer to a request for attributes.
    pub fn attr(&mut self, req: &Request) -> Result<Attr, Errno> {
        let r = self.ask(req)?;
        let bytes = self.data(r.a, Attr::BYTES)?;
        let bytes = bytes.first_chunk().ok_or(EIO)?;
        Ok(Attr::from_bytes(bytes))
    }

    /// The entries of a directory after a name, as [Entries] reads them; empty at the end.
    pub fn list(&mut self, dir: &Handle, after: &str) -> Result<Vec<u8>, Errno> {
        let handle = dir.number;
        let r = self.ask(&Request::List { handle, after })?;
        if r.status == END {
            return Ok(Vec::new());
        }
        self.data(r.a, BUF_SIZE)
    }

    /// Reads up to a buffer full; fewer bytes than asked for are the end of the file.
    pub fn read(&mut self, handle: u32, offset: u64, len: usize) -> Result<Vec<u8>, Errno> {
        let len = len.min(BUF_SIZE);
        let r = self.ask(&Request::Read {
            handle,
            offset,
            len: len as u32,
        })?;
        self.data(r.a, len)
    }

    /// Writes up to a buffer full and says how much was written, and where in the file that ended.
    pub fn write(&mut self, handle: u32, offset: u64, data: &[u8]) -> Result<(usize, u64), Errno> {
        let data = &data[..data.len().min(BUF_SIZE)];
        self.session.buffer.copy_in(data);
        let r = self.ask(&Request::Write {
            handle,
            offset,
            len: data.len() as u32,
        })?;
        let n = usize::try_from(r.a).map_err(|_| EIO)?;
        if n > data.len() {
            Err(EIO)
        } else {
            Ok((n, r.b))
        }
    }

    /// The string an answer carries, or points to in the buffer.
    pub fn string(&mut self, r: &Reply) -> Result<Vec<u8>, Errno> {
        match r.buffered() {
            None => Ok(r.name().as_bytes().to_vec()),
            Some(n) => self.data(n as u64, MAX_PATH),
        }
    }

    /// The first `n` bytes of the buffer, which the service says it filled; more than `most` is a lie.
    fn data(&self, n: u64, most: usize) -> Result<Vec<u8>, Errno> {
        let n = usize::try_from(n).ok().filter(|n| *n <= most).ok_or(EIO)?;
        let mut out = Vec::new();
        out.try_reserve_exact(n).map_err(|_| ENOMEM)?;
        out.resize(n, 0);
        self.session.buffer.copy_out(&mut out);
        Ok(out)
    }
}

fn errno(e: IpcError) -> Errno {
    match e {
        // the thread ends before anybody sees this
        IpcError::Killed => EINTR,
        IpcError::Timeout | IpcError::PeerDead | IpcError::TooMany => EIO,
    }
}

fn encoding(e: WireError) -> Errno {
    match e {
        WireError::TooLong => ENAMETOOLONG,
        _ => EINVAL,
    }
}
