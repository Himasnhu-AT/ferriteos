//! Terminals: a pair of capabilities, the master for the program that shows the screen and reads the
//! keys (login on the serial console, deskd in a window), the slave for the programs of a session.
//! What happens to the bytes and who may do what is decided in the host-tested [tty] crate; this
//! module has the waiting, the signals and the limits.
//!
//! - Bytes are moved with SYS_STREAM_READ and SYS_STREAM_WRITE, everything else is SYS_TTY_CONTROL.
//! - Work under the lock of a terminal (interrupts are off then) is done in pieces of [PIECE] bytes, and
//!   between two of them interrupts are let in; a read by a program copies at most the 4 KiB that can wait
//!   there. Waiting threads are woken and signals sent when the lock is free again, except for SIGTTIN and
//!   SIGTTOU, which are sent under it.
//! - The order of the locks: [SESSIONS], then a terminal, then the scheduler's or that of an address
//!   space.
//! - A wait can be ended by a signal, by a kill, and by the other side closing. A process that was
//!   stopped while it waited takes nothing and leaves nothing behind: it asks again when it continues.
//! - A side is closed when the last capability for it is gone. Without a master the programs read the end
//!   of the input and cannot write (EIO), and the first process of the session gets SIGHUP. When that
//!   process ends, the group in the foreground gets SIGHUP and what was typed and not read is thrown away.
//!   The settings stay as they are, so who starts sessions makes a new terminal for each.
use crate::ipc::{R_CONTROL, R_RECV, R_SEND};
use crate::sched::{self, irq_restore, irq_save, without_irq};
use crate::signal;
use crate::syscall::{
    EFAULT, EINTR, EINVAL, EIO, EMFILE, ENOMEM, ENOTTY, EPERM, ETIMEDOUT, EUSERS, id_of, user_read,
    user_write,
};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use pipe::WaitList;
use spin::Mutex;
use tty::{
    Access, Caller, Flush, HungUp, Owner, Read, Refused, Taken, Termios, Tty, Typed, Use, Winsize,
};

/// Most bytes that are worked on in one hold of a terminal's lock.
const PIECE: usize = 256;
const SIGWINCH: u64 = 28;

/// The (job, uid) of each terminal that an unprivileged process made and that still exists.
static HELD: Mutex<Vec<(u32, u32)>> = Mutex::new(Vec::new());
/// The terminal of each session that has one. The entry goes when the session gives it up or its first
/// process ends.
static SESSIONS: Mutex<Vec<(u32, Weak<Shared>)>> = Mutex::new(Vec::new());

/// A terminal's place in [HELD]; none for one that a system process made.
struct Place(Option<(u32, u32)>);

impl Drop for Place {
    fn drop(&mut self) {
        without_irq(|| {
            let mut held = HELD.lock();
            if let Some(i) = held.iter().position(|&h| Some(h) == self.0) {
                held.swap_remove(i);
            }
        });
    }
}

#[cfg(feature = "selftest")]
static LIVE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Terminals that exist; 0 once every process is gone.
#[cfg(feature = "selftest")]
pub fn live() -> usize {
    LIVE.load(core::sync::atomic::Ordering::Relaxed)
}

/// A thread that asked for the terminal can get to it just after the first process of its session has
/// ended, a moment that ttycheck does not meet reliably. The terminal must not go to the dead session.
#[cfg(feature = "selftest")]
pub fn dead_session_selftest() {
    let Ok((_master, slave)) = create(80, 24) else {
        panic!("no terminal")
    };
    let gone = u32::MAX; // no process has this id
    let late = Caller {
        id: gone,
        group: gone,
        session: gone,
        system: false,
        parents: None,
    };
    assert_eq!(slave.become_controlling(late), Err(EPERM));
    without_irq(|| assert!(SESSIONS.lock().iter().all(|(s, _)| *s != gone)));
}

#[cfg(feature = "selftest")]
impl Drop for Shared {
    fn drop(&mut self) {
        LIVE.fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
    }
}

struct State {
    tty: Tty,
    owner: Owner,
    /// The threads that wait on each side.
    slaves: WaitList,
    masters: WaitList,
}

struct Shared {
    state: Mutex<State>,
    _place: Place,
}

/// One side of a terminal, shared by every capability for it.
pub struct End {
    shared: Arc<Shared>,
    master: bool,
}

enum Error {
    /// A signal, a stop or the end of the process. The call is made again if no handler runs (see
    /// [signal::leave_kernel]).
    Interrupted,
    Timeout,
    HungUp,
    /// The process is in the background and nobody could bring it to the foreground.
    Background,
}

impl Error {
    fn code(self) -> u64 {
        match self {
            Error::Interrupted => EINTR,
            Error::Timeout => ETIMEDOUT,
            Error::HungUp | Error::Background => EIO,
        }
    }
}

impl From<HungUp> for Error {
    fn from(_: HungUp) -> Error {
        Error::HungUp
    }
}

/// What a call finds when it looks at the terminal.
enum Step<T> {
    Done(T),
    /// Nothing yet; look again when something changes or at this time (ms).
    Wait(Option<u64>),
}

/// Milliseconds since the start, in the steps of the timer that ends waits.
fn now_ms() -> u64 {
    crate::irq::ticks() * 1000 / crate::irq::HZ
}

fn tick_of_ms(ms: u64) -> u64 {
    ms.saturating_mul(crate::irq::HZ).div_ceil(1000)
}

fn me() -> Caller {
    let (p, parents) = sched::own_place_and_parents();
    Caller {
        id: p.id,
        group: p.group,
        session: p.session,
        parents,
        system: sched::with_current(|t| t.ident.class == sandbox::Class::System),
    }
}

/// Sends `sig` to every process of `group` that is in `session`. No lock but that of a terminal may be held.
fn signal_group(session: u32, group: u32, sig: u64) {
    for id in sched::members(session, group) {
        signal::raise(id, sig);
    }
}

/// SYS_TTY_OPEN: a new terminal of the given size as (master, slave).
pub fn create(columns: u16, rows: u16) -> Result<(Arc<End>, Arc<End>), u64> {
    let place = without_irq(|| -> Result<Place, u64> {
        let (job, ident) = sched::with_current(|t| (t.job, t.ident));
        if ident.class == sandbox::Class::System {
            return Ok(Place(None));
        }
        let mut held = HELD.lock();
        sandbox::terminal_check(&held, job, ident.uid).map_err(|why| match why {
            sandbox::NoTerminal::JobFull => EMFILE,
            sandbox::NoTerminal::NoneLeft => ENOMEM,
        })?;
        held.push((job, ident.uid));
        Ok(Place(Some((job, ident.uid))))
    })?;
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            tty: Tty::new(Winsize {
                rows,
                columns,
                ..Winsize::default()
            }),
            owner: Owner::default(),
            slaves: WaitList::default(),
            masters: WaitList::default(),
        }),
        _place: place,
    });
    #[cfg(feature = "selftest")]
    LIVE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let end = |master| {
        Arc::new(End {
            shared: shared.clone(),
            master,
        })
    };
    Ok((end(true), end(false)))
}

impl Drop for End {
    fn drop(&mut self) {
        let (woken, first) = without_irq(|| {
            let mut s = self.shared.state.lock();
            let first = if self.master {
                s.tty.close_master();
                s.owner.session()
            } else {
                s.tty.close_slave();
                None
            };
            (everybody(&mut s), first)
        });
        for id in woken {
            sched::wake(id);
        }
        if let Some(first) = first {
            signal::raise(first, signal::SIGHUP);
            signal::raise(first, jobctl::SIGCONT);
        }
    }
}

/// The first process of a session has ended: the terminal is nobody's, and the group in the foreground is
/// told. No lock may be held.
pub fn session_ended(session: u32) {
    let shared = without_irq(|| {
        let mut all = SESSIONS.lock();
        let i = all.iter().position(|(s, _)| *s == session)?;
        all.swap_remove(i).1.upgrade()
    });
    let Some(shared) = shared else {
        return;
    };
    let left = without_irq(|| {
        let mut s = shared.state.lock();
        let group = s.owner.leave(session)?;
        // it was typed for this session
        s.tty.flush(Flush::Input);
        Some((group, everybody(&mut s)))
    });
    if let Some((group, woken)) = left {
        for id in woken {
            sched::wake(id);
        }
        signal_group(session, group, signal::SIGHUP);
        signal_group(session, group, jobctl::SIGCONT);
    }
}

/// A program of `session` put itself from the group `old` in one of its own, `new` ([Owner::founded]). No lock
/// may be held.
pub fn group_founded(session: u32, old: u32, new: u32) {
    let shared = without_irq(|| {
        let all = SESSIONS.lock();
        all.iter().find(|(s, _)| *s == session)?.1.upgrade()
    });
    if let Some(shared) = shared {
        without_irq(|| shared.state.lock().owner.founded(old, new));
    }
}

/// Takes the threads that wait on either side.
fn everybody(s: &mut State) -> Vec<u32> {
    let mut all = s.slaves.take_all();
    all.extend(s.masters.take_all());
    all
}

/// Lets interrupts in between two pieces of a long call. False: the caller was killed.
fn next_piece() -> bool {
    sched::preempt_point();
    !sched::killed_user()
}

impl End {
    /// Does `step` until it is done or the wait is over. For the slave side `what` says what the call
    /// needs; a process in the background may be stopped instead. A call that is done wakes whoever waits,
    /// on its own side too: what is typed is echoed to a reader of the master, ^Q lets it go on, and input
    /// that is thrown away makes room for another one who types.
    fn run<T>(
        &self,
        what: Option<Use>,
        deadline: Option<u64>,
        mut step: impl FnMut(&mut State) -> Result<Step<T>, Error>,
    ) -> Result<T, Error> {
        let thread = sched::with_current(|t| t.id);
        loop {
            let d = irq_save();
            let mut s = self.shared.state.lock();
            // the one it was woken from has forgotten it, the others are left here
            self.list(&mut s).remove(thread);
            // a stopped process takes nothing from the one that runs in its place, and nobody does anything
            // with a handle that was taken back
            let looked = if sched::taken_back() || !self.master && sched::stopping() {
                Err(Error::Interrupted)
            } else {
                match self.background(&s, what) {
                    None => step(&mut s),
                    Some(Ok(sig)) => {
                        // under the lock: whoever brings the group to the foreground now continues it after
                        // this, and it would otherwise stop with nobody to know
                        let p = sched::own_place();
                        signal_group(p.session, p.group, sig);
                        Err(Error::Interrupted)
                    }
                    Some(Err(e)) => Err(e),
                }
            };
            let until = match looked {
                Ok(Step::Done(t)) => {
                    let woken = everybody(&mut s);
                    drop(s);
                    for id in woken {
                        sched::wake(id);
                    }
                    irq_restore(d);
                    return Ok(t);
                }
                Ok(Step::Wait(until)) => until.map(tick_of_ms),
                Err(e) => {
                    drop(s);
                    irq_restore(d);
                    return Err(e);
                }
            };
            let over = if sched::interrupted() {
                Some(Error::Interrupted)
            } else if sched::deadline_passed(deadline) {
                Some(Error::Timeout)
            } else {
                None
            };
            if let Some(e) = over {
                drop(s);
                irq_restore(d);
                return Err(e);
            }
            self.list(&mut s).add(thread);
            // under the lock of the terminal: no wake-up can be lost
            sched::set_blocked(deadline.into_iter().chain(until).min());
            drop(s);
            sched::block();
            irq_restore(d);
        }
    }

    fn list<'a>(&self, s: &'a mut State) -> &'a mut WaitList {
        if self.master {
            &mut s.masters
        } else {
            &mut s.slaves
        }
    }

    /// Looks at the terminal, unless the handle was taken back.
    fn look<T>(&self, f: impl FnOnce(&State) -> T) -> Result<T, u64> {
        without_irq(|| {
            let s = self.shared.state.lock();
            if sched::taken_back() {
                return Err(EINTR);
            }
            Ok(f(&s))
        })
    }

    /// The signal for the caller's group, or the refusal, if it is in the background and may not do that.
    fn background(&self, s: &State, what: Option<Use>) -> Option<Result<u64, Error>> {
        if self.master {
            return None;
        }
        let what = match what? {
            Use::Write { .. } => Use::Write {
                tostop: s.tty.settings().local & tty::lflag::TOSTOP != 0,
            },
            what => what,
        };
        let me = me();
        let orphaned = || sched::is_orphaned(me.group);
        match s.owner.access(&me, what, signal::unheard, orphaned) {
            Access::Go => None,
            Access::Stop(sig) => Some(Ok(sig)),
            Access::Refused => Some(Err(Error::Background)),
        }
    }

    /// SYS_STREAM_READ: at least one byte, or none at the end of the input.
    pub fn read(&self, out: &mut [u8], deadline: Option<u64>) -> Result<usize, u64> {
        if !self.master {
            // in one piece: a read ends where the line does, and there is never more than [tty::INPUT]
            let since = now_ms();
            let step = |s: &mut State| {
                Ok(match s.tty.read(out, since, now_ms()) {
                    Read::Data(k) => Step::Done(k),
                    Read::Wait(until) => Step::Wait(until),
                })
            };
            return self
                .run(Some(Use::Read), deadline, step)
                .map_err(Error::code);
        }
        let mut n = 0;
        for part in out.chunks_mut(PIECE) {
            let first = n == 0;
            let got = self.run(None, deadline, |s| {
                Ok(match s.tty.take(part) {
                    Taken::Data(k) => Step::Done(k),
                    Taken::Empty if first => Step::Wait(None),
                    Taken::Empty | Taken::Closed => Step::Done(0),
                })
            });
            match got {
                Ok(k) => {
                    n += k;
                    // the next bytes belong right behind these, not into the next piece
                    if k < part.len() || !next_piece() {
                        break;
                    }
                }
                Err(_) if n > 0 => break,
                Err(e) => return Err(e.code()),
            }
        }
        Ok(n)
    }

    /// SYS_STREAM_WRITE: at least one byte of `data`, which is not empty.
    pub fn write(&self, data: &[u8], deadline: Option<u64>) -> Result<usize, u64> {
        if self.master {
            return self.type_in(data, deadline).map_err(Error::code);
        }
        let mut n = 0;
        for part in data.chunks(PIECE) {
            let first = n == 0;
            let what = Use::Write { tostop: false };
            let r = self.run(Some(what), deadline, |s| {
                Ok(match s.tty.write(part)? {
                    0 if first => Step::Wait(None),
                    k => Step::Done(k),
                })
            });
            match r {
                Ok(k) => {
                    n += k;
                    if k < part.len() || !next_piece() {
                        break;
                    }
                }
                Err(_) if n > 0 => break,
                Err(e) => return Err(e.code()),
            }
        }
        Ok(n)
    }

    fn type_in(&self, data: &[u8], deadline: Option<u64>) -> Result<usize, Error> {
        let mut n = 0;
        for part in data.chunks(PIECE) {
            let step = |tty: &mut Tty| tty.type_in(part, now_ms());
            let k = match self.type_piece(false, None, step) {
                Ok(k) => k,
                Err(_) if n > 0 => return Ok(n),
                Err(e) => return Err(e),
            };
            n += k;
            if k < part.len() || !next_piece() {
                break;
            }
        }
        if n == data.len() {
            return Ok(n);
        }
        // no room for the next byte: a ^C further on must not wait for a program that does not read
        let mut literal = None;
        let mut at = n;
        for part in data[n..].chunks(PIECE) {
            let step = |tty: &mut Tty| tty.type_behind(part, &mut literal, now_ms());
            match self.type_piece(false, None, step) {
                Ok(0) if !next_piece() => break,
                Ok(0) => at += part.len(),
                Ok(k) => return Ok(at + k),
                Err(_) if n > 0 => break,
                Err(e) => return Err(e),
            }
        }
        if n > 0 {
            return Ok(n);
        }
        let first = &data[..data.len().min(PIECE)];
        self.type_piece(true, deadline, |tty| tty.type_in(first, now_ms()))
    }

    /// Lets `step` type something and sends the signals. With `wait`, until something was taken.
    fn type_piece(
        &self,
        wait: bool,
        deadline: Option<u64>,
        mut step: impl FnMut(&mut Tty) -> Result<Typed, HungUp>,
    ) -> Result<usize, Error> {
        let (typed, to) = self.run(None, deadline, |s| {
            let typed = step(&mut s.tty)?;
            Ok(if typed.taken == 0 && wait {
                Step::Wait(None)
            } else {
                let to = s.owner.session().zip(s.owner.foreground());
                Step::Done((typed, to))
            })
        })?;
        if let Some((session, group)) = to {
            for sig in (1..64).filter(|sig| typed.signals >> sig & 1 != 0) {
                signal_group(session, group, sig);
            }
        }
        Ok(typed.taken)
    }

    /// SYS_TTY_CONTROL with a handle that carries `rights`.
    pub fn control(&self, rights: u8, request: u64, arg: u64) -> u64 {
        let Some(request) = Request::find(request) else {
            return ENOTTY;
        };
        if rights & request.needs() != request.needs() {
            return EPERM;
        }
        self.answer(request, arg).unwrap_or_else(|e| e)
    }

    fn answer(&self, request: Request, arg: u64) -> Result<u64, u64> {
        // what concerns a session is asked for with the side that sessions hold
        let slave_only = || if self.master { Err(ENOTTY) } else { Ok(()) };
        match request {
            Request::GetSettings => {
                let set = self.look(|s| s.tty.settings())?;
                give(arg, &set.encode())
            }
            Request::Set { drain, flush } => {
                slave_only()?;
                let set = Termios::decode(&fetch(arg)?);
                self.change(|s| {
                    if drain && !s.tty.drained() {
                        return Step::Wait(None);
                    }
                    if flush {
                        s.tty.flush(Flush::Input);
                    }
                    s.tty.set_settings(set);
                    Step::Done(())
                })
            }
            Request::Flush => {
                let what = match arg {
                    0 => Flush::Input,
                    1 => Flush::Output,
                    2 => Flush::Both,
                    _ => return Err(EINVAL),
                };
                self.change(|s| {
                    s.tty.flush(what);
                    Step::Done(())
                })
            }
            Request::GetSize => {
                let size = self.look(|s| s.tty.size())?;
                give(arg, &size.encode())
            }
            Request::SetSize => {
                let size = Winsize::decode(&fetch(arg)?);
                let set = |s: &mut State| {
                    let changed = s.tty.set_size(size);
                    let to = s.owner.session().zip(s.owner.foreground());
                    Step::Done(to.filter(|_| changed))
                };
                let to = self
                    .run(Some(Use::Resize), None, |s| Ok(set(s)))
                    .map_err(Error::code)?;
                if let Some((session, group)) = to {
                    signal_group(session, group, SIGWINCH);
                }
                Ok(0)
            }
            Request::TakeSession => {
                slave_only()?;
                // 1 would take it away from another session
                if arg != 0 {
                    return Err(EPERM);
                }
                self.become_controlling(me())
            }
            Request::LeaveSession => {
                slave_only()?;
                let me = me();
                let owner = self.look(|s| s.owner.session())?;
                match owner {
                    Some(s) if s == me.session && me.id == s => {
                        session_ended(s);
                        Ok(0)
                    }
                    Some(s) if s == me.session => Err(EPERM),
                    _ => Err(ENOTTY),
                }
            }
            Request::GetForeground | Request::GetSession => {
                let me = me();
                let owned = self.look(|s| s.owner.session().zip(s.owner.foreground()))?;
                let (session, group) = owned
                    .filter(|(s, _)| self.master || *s == me.session)
                    .ok_or(ENOTTY)?;
                let id = if request == Request::GetSession {
                    session
                } else {
                    group
                };
                give(arg, &(500 + id).to_le_bytes())
            }
            Request::SetForeground => {
                slave_only()?;
                let id = u32::from_le_bytes(fetch(arg)?);
                let group = id_of(id.into()).ok_or(EINVAL)?;
                let me = me();
                let exists = sched::has_group(group);
                // the newest process is asked for under the lock: no other change comes in between
                let set = |s: &mut State| {
                    let newest = sched::newest_id();
                    Step::Done(s.owner.set_foreground(&me, group, exists, newest))
                };
                match self.run(Some(Use::Change), None, |s| Ok(set(s))) {
                    Ok(Ok(())) => Ok(0),
                    Ok(Err(Refused::NotYours)) => Err(ENOTTY),
                    Ok(Err(Refused::NotPermitted)) => Err(EPERM),
                    Ok(Err(Refused::TooDeep)) => Err(EUSERS),
                    Err(e) => Err(e.code()),
                }
            }
        }
    }

    /// Changes the terminal, as a program in the background may not.
    fn change(&self, mut step: impl FnMut(&mut State) -> Step<()>) -> Result<u64, u64> {
        self.run(Some(Use::Change), None, |s| Ok(step(s)))
            .map(|()| 0)
            .map_err(Error::code)
    }

    fn become_controlling(&self, me: Caller) -> Result<u64, u64> {
        without_irq(|| {
            let mut all = SESSIONS.lock();
            let here = Arc::as_ptr(&self.shared);
            all.retain(|(_, t)| t.strong_count() > 0);
            let has_one = all
                .iter()
                .any(|(session, t)| *session == me.session && !core::ptr::eq(t.as_ptr(), here));
            // another thread may ask while the first process ends. [session_ended] comes after that end and
            // takes the same lock, so it finds what is entered here before
            if !sched::is_alive(me.session) {
                return Err(EPERM);
            }
            let mut s = self.shared.state.lock();
            if sched::taken_back() {
                return Err(EINTR);
            }
            let had = s.owner.session();
            s.owner.take(&me, has_one).map_err(|_| EPERM)?;
            if had.is_none() {
                all.push((me.session, Arc::downgrade(&self.shared)));
            }
            Ok(0)
        })
    }
}

fn fetch<const N: usize>(from: u64) -> Result<[u8; N], u64> {
    let data = user_read(from, N as u64).ok_or(EFAULT)?;
    data.try_into().map_err(|_| EFAULT)
}

fn give(to: u64, data: &[u8]) -> Result<u64, u64> {
    if user_write(to, data) {
        Ok(0)
    } else {
        Err(EFAULT)
    }
}

/// The requests of SYS_TTY_CONTROL, with the numbers they have on Linux. There is none that types for the
/// user (TIOCSTI).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Request {
    GetSettings,
    /// `drain`: once the output was read; `flush`: without what was typed before.
    Set {
        drain: bool,
        flush: bool,
    },
    Flush,
    TakeSession,
    GetForeground,
    SetForeground,
    GetSize,
    SetSize,
    LeaveSession,
    GetSession,
}

impl Request {
    fn find(number: u64) -> Option<Request> {
        let set = |drain, flush| Request::Set { drain, flush };
        Some(match number {
            0x5401 => Request::GetSettings, // TCGETS
            0x5402 => set(false, false),    // TCSETS
            0x5403 => set(true, false),     // TCSETSW
            0x5404 => set(true, true),      // TCSETSF
            0x540b => Request::Flush,       // TCFLSH
            0x540e => Request::TakeSession, // TIOCSCTTY
            0x540f => Request::GetForeground,
            0x5410 => Request::SetForeground,
            0x5413 => Request::GetSize,
            0x5414 => Request::SetSize,
            0x5422 => Request::LeaveSession, // TIOCNOTTY
            0x5429 => Request::GetSession,
            _ => return None,
        })
    }

    /// Looking takes any right and changing something the right to control: a program that has the
    /// terminal as its output must not switch the echo on while another one reads a password. Becoming
    /// the terminal of a session takes all three.
    fn needs(self) -> u8 {
        match self {
            Request::GetSettings
            | Request::GetSize
            | Request::GetForeground
            | Request::GetSession => 0,
            Request::TakeSession => R_RECV | R_SEND | R_CONTROL,
            _ => R_CONTROL,
        }
    }
}
