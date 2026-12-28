//! Linux programs: static aarch64 executables that make Linux system calls.
//!
//! A Linux process is an ordinary process whose address space carries a [Process]. It has a class, a
//! uid, a job with quotas and a syscall filter like any other, and every call is checked against the
//! Ferrite call that does the same thing ([admit]) before its handler runs. What differs is only what
//! the numbers in x8 mean, how the program is loaded ([load]) and the state kept here.
//!
//! The call numbers, structure layouts and argument rules are in the `linuxabi` crate, where they are
//! tested on the host.
use crate::mm::uspace::{
    AddrSpace, Backing, PROT_READ, PROT_WRITE, Shm, ShmError, USER_BASE, USER_END, USER_HI,
    USER_LO, VmError,
};
use crate::sched;
use crate::syscall::{self, Frame, user_read, user_write};
use alloc::sync::Arc;
use files::{Change as Attributes, Files};
use linuxabi::calls::{Call, Needs, Seen, ferrite};
use linuxabi::errno::*;
use linuxabi::mem::{Change, Heap, Place};
use linuxabi::time::{self, Clock, NSEC};
use linuxabi::{layout, mem};

mod files;
mod here;
pub mod load;
mod session;

/// The addresses a program can use, for the rules in [linuxabi::mem].
const AREA: (u64, u64) = (USER_LO as u64, USER_HI as u64);
/// Most bytes one read or write moves; a longer one is a short count, which every program expects.
const IO_MAX: u64 = 64 * 1024;
/// Length of a scheduler tick.
const TICK_NS: u64 = NSEC / crate::irq::HZ;

const LIMITS: layout::Limits = layout::Limits {
    stack: load::STACK_BYTES as u64,
    processes: sandbox::MAX_JOB_PROCS as u64,
    files: files::MAX_FILES as u64,
};

type Ret = Result<u64, Errno>;

/// What a process has because it runs a Linux program. It lives in the address space: a program that
/// is executed in its place leaves it behind.
pub struct Process {
    heap: Heap,
    files: Files,
    /// The arguments it was started with, each with a NUL at its end.
    cmdline: Arc<[u8]>,
    /// The absolute path of the program.
    exe: Arc<str>,
}

impl Process {
    fn new(heap: Heap, exe: &str, cmdline: &[u8], start: Option<&str>) -> Process {
        Process {
            heap,
            files: Files::new(start),
            cmdline: cmdline.into(),
            exe: exe.into(),
        }
    }

    /// The state of a forked process. None: no memory.
    pub fn fork(&self) -> Option<Process> {
        Some(Process {
            heap: self.heap,
            files: self.files.fork()?,
            cmdline: self.cmdline.clone(),
            exe: self.exe.clone(),
        })
    }
}

/// Handles a system call of a Linux process. Only x0 changes, as on Linux.
pub fn dispatch(f: &mut Frame) {
    // the number is an int: the upper half of the register means nothing
    let number = f.x[8] as u32;
    let r = match Call::from_number(number) {
        Some(call) => admit(call).and_then(|()| run(call, f)),
        None => Err(unsupported(number)),
    };
    f.x[0] = r.unwrap_or_else(Errno::ret);
}

/// The answer to a call that does not exist here. Each number is reported once, by whichever program
/// makes it first, so that a missing call shows in the log and a loop does not fill it.
fn unsupported(number: u32) -> Errno {
    static SEEN: Seen = Seen::new();
    if SEEN.first(number) {
        let (pid, name) = sched::with_process(|t| (500 + t.id, t.name.clone()));
        crate::println!("linux: call {number} is not supported (first made by pid {pid}, {name})");
    }
    ENOSYS
}

/// Lets a call through if the process may make the Ferrite call it corresponds to.
fn admit(call: Call) -> Result<(), Errno> {
    match call.needs() {
        Needs::Nothing | Needs::Handler(_) => Ok(()),
        Needs::Call(n) => may(n),
    }
}

/// The checks every Ferrite call goes through before it is looked at: the filter, the heap reserve
/// and the authority table.
fn may(call: u64) -> Result<(), Errno> {
    syscall::admit(call).map_err(|e| Errno::of_ret(e).unwrap_or(EPERM))
}

fn run(call: Call, f: &Frame) -> Ret {
    let x = &f.x;
    match call {
        Call::Getcwd => files::getcwd(x[0], x[1]),
        Call::Dup => files::dup(x[0], 0, false),
        Call::Dup3 => files::dup3(x[0], x[1], x[2]),
        Call::Fcntl => files::fcntl(x[0], x[1], x[2]),
        Call::Ioctl => files::opened(x[0]).and(Err(ENOTTY)),
        Call::Mkdirat => files::mkdirat(x[0], x[1], x[2]),
        Call::Unlinkat => files::unlinkat(x[0], x[1], x[2]),
        Call::Symlinkat => files::symlinkat(x[0], x[1], x[2]),
        Call::Linkat => files::linkat(x[0], x[1], x[2], x[3], x[4]),
        Call::Renameat => files::renameat2(x[0], x[1], x[2], x[3], 0),
        Call::Renameat2 => files::renameat2(x[0], x[1], x[2], x[3], x[4]),
        Call::Ftruncate => files::ftruncate(x[0], x[1]),
        Call::Faccessat => files::faccessat(x[0], x[1], x[2]),
        Call::Chdir => files::chdir(x[0]),
        Call::Fchdir => files::fchdir(x[0]),
        Call::Fchmod => files::change(x[0], mode_change(x[1])),
        Call::Fchmodat => files::change_at(x[0], x[1], true, false, mode_change(x[2])),
        Call::Fchown => files::change(x[0], owner_change(x[1], x[2])),
        Call::Fchownat => {
            let (follow, empty) = at_flags(x[4])?;
            files::change_at(x[0], x[1], follow, empty, owner_change(x[2], x[3]))
        }
        Call::Utimensat => {
            let (follow, empty) = at_flags(x[3])?;
            // without a path it is about the descriptor
            files::change_at(x[0], x[1], follow, empty || x[1] == 0, time_change(x[2])?)
        }
        Call::Openat => files::openat(x[0], x[1], x[2], x[3]),
        Call::Close => files::close(x[0]),
        Call::Getdents64 => files::getdents64(x[0], x[1], x[2]),
        Call::Lseek => files::lseek(x[0], x[1], x[2]),
        Call::Read => files::read(x[0], x[1], x[2]),
        Call::Write => files::write(x[0], x[1], x[2]),
        Call::Readv => files::readv(x[0], x[1], x[2]),
        Call::Writev => files::writev(x[0], x[1], x[2]),
        Call::Pread64 => files::pread(x[0], x[1], x[2], x[3]),
        Call::Pwrite64 => files::pwrite(x[0], x[1], x[2], x[3]),
        Call::Readlinkat => files::readlinkat(x[0], x[1], x[2], x[3]),
        Call::Newfstatat => files::newfstatat(x[0], x[1], x[2], x[3]),
        Call::Fstat => files::fstat(x[0], x[1]),
        Call::Sync => Ok(0),
        Call::Fsync | Call::Fdatasync => files::fsync(x[0]),
        Call::Umask => files::umask(x[0]),
        Call::Getgid | Call::Getegid => files::gid().map(u64::from),
        Call::Clone => clone(f),
        Call::Kill => kill(x[0], x[1]),
        Call::Wait4 => wait4(x[0], x[1], x[2], x[3]),
        // a process has one thread
        Call::Exit | Call::ExitGroup => syscall::exit(x[0] & 0xff),
        Call::SetTidAddress => Ok(500
            + sched::with_current(|t| {
                t.clear_tid = x[0];
                u64::from(t.id)
            })),
        // The list says which locks to release if this thread dies holding them, for the threads and
        // processes it shares them with. It has none, so there is nothing to keep.
        Call::SetRobustList if x[1] == layout::ROBUST_LIST_HEAD => Ok(0),
        Call::SetRobustList => Err(EINVAL),
        Call::Nanosleep => {
            let ns = timespec_at(x[0])?;
            sleep(ns).or_else(|left| interrupted(left, x[1]))
        }
        Call::ClockGettime => {
            let ns = now(Clock::from_id(x[0] as u32)?)?;
            put(x[1], &time::timespec(ns))
        }
        Call::ClockGetres => {
            let step = Clock::from_id(x[0] as u32)?.resolution(TICK_NS);
            put_opt(x[1], &time::timespec(step))
        }
        Call::ClockNanosleep => clock_nanosleep(x[0], x[1], x[2], x[3]),
        Call::SchedYield => {
            sched::yield_now();
            Ok(0)
        }
        Call::Uname => put(x[0], &layout::utsname()),
        Call::Gettimeofday => {
            put_opt(x[0], &time::timeval(crate::sys::unix_time_ns()))?;
            // the time zone has always been zero
            put_opt(x[1], &[0; 8])
        }
        Call::Getpid => Ok(500 + u64::from(sched::current_pid())),
        Call::Getppid => Ok(sched::with_process(|t| t.parent).map_or(0, |p| 500 + u64::from(p))),
        Call::Getuid | Call::Geteuid => Ok(sched::with_current(|t| t.ident.uid).into()),
        Call::Gettid => Ok(500 + sched::with_current(|t| u64::from(t.id))),
        Call::Brk => brk(x[0]),
        Call::Munmap => match mem::munmap(x[0], x[1], AREA)? {
            None => Ok(0),
            Some((at, pages)) => in_space(|s| {
                let r = s.munmap(at as usize, pages as usize);
                r.map(|()| 0).map_err(vm_errno)
            }),
        },
        Call::Mmap => mmap(x),
        Call::Mprotect => match mem::mprotect(x[0], x[1], x[2], AREA)? {
            None => Ok(0),
            Some((at, pages, prot)) => in_space(|s| {
                let r = s.mprotect(at as usize, pages as usize, prot);
                r.map(|()| 0).map_err(vm_errno)
            }),
        },
        Call::Prlimit64 => prlimit64(x[0], x[1], x[2], x[3]),
        Call::Getrandom => getrandom(x[0], x[1], x[2]),
    }
}

/// Runs `f` on the process's address space.
fn in_space<R>(f: impl FnOnce(&mut AddrSpace) -> Result<R, Errno>) -> Result<R, Errno> {
    let space = syscall::current_space().ok_or(ENOMEM)?;
    let mut space = space.lock();
    f(&mut space)
}

/// Runs `f` on the process's Linux state.
fn in_process<R>(f: impl FnOnce(&mut Process) -> Result<R, Errno>) -> Result<R, Errno> {
    in_space(|s| f(s.linux.as_mut().ok_or(ENOSYS)?))
}

fn vm_errno(e: VmError) -> Errno {
    match e {
        VmError::Invalid => EINVAL,
        VmError::NoSpace | VmError::NotMapped => ENOMEM,
        VmError::Exists => EEXIST,
    }
}

/// Copies a result to the program.
fn put(at: u64, bytes: &[u8]) -> Ret {
    if user_write(at, bytes) {
        Ok(0)
    } else {
        Err(EFAULT)
    }
}

/// The same for a result the program may not want: a null pointer.
fn put_opt(at: u64, bytes: &[u8]) -> Ret {
    if at == 0 { Ok(0) } else { put(at, bytes) }
}

// ---- attributes

fn mode_change(mode: u64) -> Attributes {
    Attributes {
        // the bits above the permissions do not exist here, and are refused where they are asked for
        mode: Some(mode as u16 & 0o7777),
        ..Attributes::NOTHING
    }
}

fn owner_change(uid: u64, gid: u64) -> Attributes {
    // -1 leaves an id as it is, as it does for the file service
    Attributes {
        uid: uid as u32,
        gid: gid as u32,
        ..Attributes::NOTHING
    }
}

/// The new modification time. When a file was last read is not kept.
fn time_change(at: u64) -> Result<Attributes, Errno> {
    let mtime = if at == 0 {
        Some(fsproto::wire::NOW)
    } else {
        let times = user_read(at, 32).ok_or(EFAULT)?;
        let modified = times[16..].try_into().map_err(|_| EFAULT)?;
        match time::from_utime(modified)? {
            time::Stamp::Now => Some(fsproto::wire::NOW),
            time::Stamp::Leave => None,
            time::Stamp::At(secs) => Some(secs),
        }
    };
    Ok(Attributes {
        mtime,
        ..Attributes::NOTHING
    })
}

/// The flags of fchownat and utimensat: whether a link at the end is followed, and whether an empty
/// path stands for the descriptor.
fn at_flags(flags: u64) -> Result<(bool, bool), Errno> {
    if flags & !(layout::AT_SYMLINK_NOFOLLOW | layout::AT_EMPTY_PATH) != 0 {
        return Err(EINVAL);
    }
    let has = |f| flags & f != 0;
    Ok((
        !has(layout::AT_SYMLINK_NOFOLLOW),
        has(layout::AT_EMPTY_PATH),
    ))
}

// ---- processes

/// A copy of the process, as fork makes it. The other things clone can make are not here.
fn clone(f: &Frame) -> Ret {
    let x = &f.x;
    let ids = linuxabi::process::fork_flags(x[0], x[1])?;
    files::prepare()?;
    let child = syscall::fork_process(
        f,
        if ids.set_child { x[4] } else { 0 },
        if ids.clear_child { x[4] } else { 0 },
    );
    if let Some(e) = Errno::of_ret(child) {
        return Err(e);
    }
    if ids.set_parent {
        // as on Linux the child exists whether this can be written or not
        let _ = put(x[2], &(child as u32).to_le_bytes());
    }
    Ok(child)
}

/// Sends a signal to a process that Ferrite's rules let the caller end: itself or its child.
fn kill(pid: u64, sig: u64) -> Ret {
    // groups of processes come with the terminal
    let pid = u32::try_from(pid as i32).ok().filter(|p| *p != 0);
    let pid = pid.ok_or(EINVAL)?;
    let sig = u64::from(sig as u32);
    if sig >= crate::signal::NSIG as u64 {
        return Err(EINVAL);
    }
    let id = pid.checked_sub(500).ok_or(ESRCH)?;
    let me = sched::current_pid();
    if !sched::may_signal(me, id) {
        // whether there is one that may not be ended is told only to those who may see it
        let there = may(ferrite::PS).is_ok() && !sched::visible(Some(id)).is_empty();
        return Err(if there { EPERM } else { ESRCH });
    }
    match sig {
        0 => {}
        crate::signal::SIGKILL if id == me => sched::exit_process(sched::End::KILLED),
        crate::signal::SIGKILL => {
            if !sched::kill_child(me, id) {
                return Err(ESRCH); // it has ended meanwhile
            }
        }
        // there is nothing that would let it go on
        crate::signal::SIGSTOP => return Err(EINVAL),
        _ => crate::signal::raise(id, sig),
    }
    Ok(0)
}

fn wait4(pid: u64, status: u64, options: u64, usage: u64) -> Ret {
    let (child, poll) = linuxabi::process::wait_for(pid, options)?;
    let me = 500 + sched::current_pid();
    let child = match child {
        // a process is a group of its own, and its children are not in it
        Some(pid) if pid == me => return Err(ECHILD),
        Some(pid) => Some(pid.checked_sub(500).ok_or(ECHILD)?),
        None => None,
    };
    let deadline = poll.then_some(0);
    match sched::wait_child_of(child, deadline) {
        Ok((id, end)) => {
            let word = match end {
                sched::End::Exit(code) => linuxabi::process::exited(code),
                sched::End::Signal(sig) => linuxabi::process::ended_by(sig),
            };
            put_opt(status, &word.to_le_bytes())?;
            put_opt(usage, &[0; layout::RUSAGE])?;
            Ok(500 + u64::from(id))
        }
        Err(sched::WaitError::NoChild) => Err(ECHILD),
        Err(sched::WaitError::Killed) => Err(EINTR),
        Err(sched::WaitError::Timeout) => Ok(0),
    }
}

// ---- memory

/// Moves the break and returns where it is. That is also the only way to say no: the caller compares
/// the answer with what it asked for, and would take an error number for an address.
fn brk(want: u64) -> Ret {
    let (map, unmap) = (may(ferrite::MMAP).is_ok(), may(ferrite::MUNMAP).is_ok());
    in_space(|s| {
        let mut p = s.linux.take().ok_or(ENOSYS)?;
        let done = match p.heap.change(want) {
            None => false,
            Some(Change::None) => true,
            Some(Change::Map { from, to }) => {
                let rw = PROT_READ | PROT_WRITE;
                map && s.grow(from as usize, to as usize, rw).is_ok()
            }
            Some(Change::Unmap { from, to }) => {
                let pages = (to - from) as usize / 4096;
                unmap && s.munmap(from as usize, pages).is_ok()
            }
        };
        if done {
            p.heap.set(want);
        }
        let end = p.heap.end();
        s.linux = Some(p);
        Ok(end)
    })
}

fn mmap(x: &[u64; 31]) -> Ret {
    may(ferrite::MMAP)?;
    let m = mem::mmap((x[0], x[1], x[2], x[3], x[5]), AREA)?;
    if !m.anonymous {
        // files cannot be mapped yet
        return files::opened(x[4]).and(Err(ENODEV));
    }
    let pages = m.pages as usize;
    let backing = if m.shared {
        may(ferrite::SHM_CREATE)?;
        Backing::Shm {
            shm: shared_memory(pages)?,
            first: 0,
            shared: true,
        }
    } else {
        Backing::Anon
    };
    // Ferrite's image window is not part of a Linux program's memory
    let outside = |at: u64| {
        let end = at + m.pages * 4096;
        (at >= USER_END as u64 || end <= USER_BASE as u64)
            .then_some(at as usize)
            .ok_or(ENOMEM)
    };
    in_space(|s| {
        let at = match m.place {
            Place::Anywhere(None) => s.mmap(None, pages, m.prot, backing),
            Place::Anywhere(Some(hint)) => {
                match s.mmap(Some(hint as usize), pages, m.prot, backing.clone()) {
                    Err(VmError::Exists) => s.mmap(None, pages, m.prot, backing),
                    r => r,
                }
            }
            Place::Replace(at) => {
                let at = outside(at)?;
                s.munmap(at, pages).map_err(vm_errno)?;
                s.mmap(Some(at), pages, m.prot, backing)
            }
            Place::Free(at) => s.mmap(Some(outside(at)?), pages, m.prot, backing),
        };
        at.map(|a| a as u64).map_err(vm_errno)
    })
}

/// Memory for a shared mapping without a file. All of it is charged to the job at once.
fn shared_memory(pages: usize) -> Result<Arc<Shm>, Errno> {
    if pages as u64 > syscall::SHM_MAX_PAGES {
        return Err(ENOMEM);
    }
    let (meter, reserve) =
        sched::with_current(|t| (t.meter.clone(), t.ident.class != sandbox::Class::System));
    Shm::new(pages, &meter, reserve)
        .map(Arc::new)
        .map_err(|e| match e {
            ShmError::Quota(_) | ShmError::NoMemory => ENOMEM,
        })
}

// ---- time

fn now(clock: Clock) -> Ret {
    match clock {
        Clock::Real => may(ferrite::CLOCK).map(|()| crate::sys::unix_time_ns()),
        Clock::Monotonic => may(ferrite::UPTIME).map(|()| crate::desktop::uptime_ns()),
        Clock::Cpu => {
            may(ferrite::UPTIME).map(|()| sched::with_current(|t| t.ticks).saturating_mul(TICK_NS))
        }
    }
}

fn timespec_at(at: u64) -> Result<u64, Errno> {
    let b = user_read(at, 16).ok_or(EFAULT)?;
    time::from_timespec(&b.try_into().map_err(|_| EFAULT)?)
}

/// Sleeps for at least this long. Err: a signal came (or the process was killed) with this many
/// nanoseconds left.
fn sleep(ns: u64) -> Result<u64, u64> {
    let until = crate::desktop::uptime_ns().saturating_add(ns);
    loop {
        let left = until.saturating_sub(crate::desktop::uptime_ns());
        if left == 0 {
            return Ok(0);
        }
        if sched::interrupted() {
            return Err(left);
        }
        // in pieces, so that no length overflows the tick count
        sched::sleep_ms(left.div_ceil(1_000_000).min(60_000));
    }
}

/// The end of a sleep that was cut short: says how much was left if the program wants to know.
fn interrupted(left: u64, at: u64) -> Ret {
    put_opt(at, &time::timespec(left))?;
    Err(EINTR)
}

fn clock_nanosleep(clock: u64, flags: u64, at: u64, left_at: u64) -> Ret {
    const TIMER_ABSTIME: u64 = 1;
    let clock = Clock::for_sleep(clock as u32)?;
    let time = timespec_at(at)?;
    // other flags have never meant anything and are not refused
    if flags & TIMER_ABSTIME != 0 {
        // the program knows the time it waits for, so nothing is written
        return sleep(time.saturating_sub(now(clock)?)).map_err(|_| EINTR);
    }
    sleep(time).or_else(|left| interrupted(left, left_at))
}

// ---- the rest

fn prlimit64(pid: u64, resource: u64, new: u64, old: u64) -> Ret {
    let limit = layout::rlimit(resource as u32, &LIMITS)?;
    let pid = pid as u32;
    if pid != 0 && pid != 500 + sched::current_pid() {
        return Err(ESRCH);
    }
    let limit = layout::rlimit_encode(limit);
    // the limits are the job's, and a process cannot change them
    if new != 0 && user_read(new, 16).ok_or(EFAULT)? != limit {
        return Err(EPERM);
    }
    put_opt(old, &limit)
}

fn getrandom(at: u64, len: u64, flags: u64) -> Ret {
    layout::getrandom_flags(flags)?;
    let len = len.min(IO_MAX);
    let mut buf = [0u8; crate::entropy::MAX];
    let mut done = 0;
    let r = loop {
        if done == len {
            break Ok(len);
        }
        let n = (len - done).min(buf.len() as u64);
        let part = &mut buf[..n as usize];
        // without an entropy source the pool will never be ready: waiting for it would be for ever
        if crate::entropy::fill(part).is_err() {
            let later = flags & layout::GRND_NONBLOCK != 0;
            break Err(if later { EAGAIN } else { EIO });
        }
        if !user_write(at.wrapping_add(done), part) {
            break Err(EFAULT);
        }
        done += n;
    };
    buf.fill(0);
    core::hint::black_box(&buf);
    r
}
