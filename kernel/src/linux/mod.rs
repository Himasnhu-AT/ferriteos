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
use alloc::vec::Vec;
use linuxabi::calls::{Call, Needs, Seen, ferrite};
use linuxabi::errno::*;
use linuxabi::mem::{Change, Heap, Place};
use linuxabi::time::{self, Clock, NSEC};
use linuxabi::{layout, mem};

pub mod load;

/// The addresses a program can use, for the rules in [linuxabi::mem].
const AREA: (u64, u64) = (USER_LO as u64, USER_HI as u64);
/// Most bytes one read or write moves; a longer one is a short count, which every program expects.
const IO_MAX: u64 = 64 * 1024;
/// Length of a scheduler tick.
const TICK_NS: u64 = NSEC / crate::irq::HZ;

const LIMITS: layout::Limits = layout::Limits {
    stack: load::STACK_BYTES as u64,
    processes: sandbox::MAX_JOB_PROCS as u64,
    files: 3,
};

type Ret = Result<u64, Errno>;

/// What a process has because it runs a Linux program. It lives in the address space: a program that
/// is executed in its place leaves it behind.
#[derive(Clone)]
pub struct Process {
    heap: Heap,
    /// Which of the descriptors 0 to 2 are open, as bits. 1 and 2 are the console, for output, with
    /// the authority of Ferrite's WRITE; 0 is closed, because nothing gives the process an input.
    open: u8,
}

impl Process {
    fn new(heap: Heap) -> Process {
        Process { heap, open: 0b110 }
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
        Call::Ioctl => opened(x[0]).and(Err(ENOTTY)),
        Call::Close => close(x[0]),
        // nothing that can be open is open for reading
        Call::Read | Call::Readv => Err(EBADF),
        Call::Write => write(x[0], x[1], x[2]),
        Call::Writev => writev(x[0], x[1], x[2]),
        Call::Newfstatat => newfstatat(x[0], x[1], x[2], x[3]),
        Call::Fstat => fstat(x[0], x[1]),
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

// ---- descriptors

/// Is this an open descriptor? They are ints: the upper half of the register means nothing.
fn opened(fd: u64) -> Result<(), Errno> {
    let fd = fd as u32;
    in_process(|p| {
        if fd < 8 && p.open & 1 << fd != 0 {
            Ok(())
        } else {
            Err(EBADF)
        }
    })
}

fn close(fd: u64) -> Ret {
    opened(fd)?;
    in_process(|p| {
        p.open &= !(1 << fd as u32);
        Ok(0)
    })
}

/// May the process write to `fd`, which is the console?
fn writable(fd: u64) -> Result<(), Errno> {
    opened(fd)?;
    // a confined process writes only to what it was given
    if syscall::confined() {
        return Err(EPERM);
    }
    Ok(())
}

fn write(fd: u64, at: u64, len: u64) -> Ret {
    writable(fd)?;
    let (len, _io) = crate::mm::heap::io_len(len.min(IO_MAX));
    let data = user_read(at, len).ok_or(EFAULT)?;
    crate::console::write_bytes(&data);
    Ok(len)
}

fn writev(fd: u64, at: u64, count: u64) -> Ret {
    writable(fd)?;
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
    let (room, _io) = crate::mm::heap::io_len(total.ok_or(EINVAL)?.min(IO_MAX));
    let mut data = Vec::new();
    for (at, len) in list {
        let len = len.min(room - data.len() as u64);
        match user_read(at, len) {
            Some(part) => data.extend_from_slice(&part),
            // what lies before the bad part is written, and the count says how much that was
            None if data.is_empty() => return Err(EFAULT),
            None => break,
        }
    }
    crate::console::write_bytes(&data);
    Ok(data.len() as u64)
}

fn fstat(fd: u64, at: u64) -> Ret {
    opened(fd)?;
    let console = layout::Stat {
        dev: 5,
        ino: 1,
        mode: layout::S_IFCHR | 0o620,
        nlink: 1,
        rdev: layout::makedev(5, 1),
        blksize: 4096,
        ..Default::default()
    };
    put(at, &console.encode())
}

/// Only the form that names an open descriptor (which is how C libraries spell fstat); there are no
/// files yet that a path could name.
fn newfstatat(fd: u64, path: u64, at: u64, flags: u64) -> Ret {
    let known = layout::AT_EMPTY_PATH | layout::AT_NO_AUTOMOUNT | layout::AT_SYMLINK_NOFOLLOW;
    if flags & !known != 0 {
        return Err(EINVAL);
    }
    let first = user_read(path, 1).ok_or(EFAULT)?;
    if first != [0] {
        return Err(ENOSYS);
    }
    if flags & layout::AT_EMPTY_PATH == 0 {
        return Err(ENOENT);
    }
    fstat(fd, at)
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
        // the console cannot be mapped, and nothing else can be open
        return opened(x[4]).and(Err(ENODEV));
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
