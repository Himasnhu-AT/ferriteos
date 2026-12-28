//! System calls (svc #0 from EL0): number in x8, arguments in x0..x5, result in x0.
use crate::ipc::{self, Cap, Obj};
use crate::mm::uspace::{AddrSpace, MapError, Shm};
use crate::sched;
use crate::signal;
use alloc::sync::Arc;
use audit::Kind;
#[cfg(feature = "selftest")]
use core::sync::atomic::{AtomicU32, Ordering};
use sandbox::authority;
use sandbox::report::Shown;

pub const SYS_WRITE: u64 = 1;
pub const SYS_EXIT: u64 = 2;
pub const SYS_YIELD: u64 = 3;
pub const SYS_GETPID: u64 = 4;
pub const SYS_UPTIME: u64 = 5;
pub const SYS_EP_CREATE: u64 = 6;
pub const SYS_SEND: u64 = 7;
pub const SYS_RECV: u64 = 8;
pub const SYS_SHM_CREATE: u64 = 9;
pub const SYS_SHM_MAP: u64 = 10;
pub const SYS_CAP_CLOSE: u64 = 11;
pub const SYS_CAP_DERIVE: u64 = 12;
pub const SYS_SPAWN: u64 = 13;
pub const SYS_WAIT: u64 = 14;
pub const SYS_SLEEP: u64 = 15;
pub const SYS_KILL: u64 = 16;
pub const SYS_PS: u64 = 17;
pub const SYS_CONSOLE_READ: u64 = 18;
pub const SYS_NET_INFO: u64 = 19;
pub const SYS_NET_PING: u64 = 20;
/// a0 = 0: the caller's sandbox identity, x0 = class (sandbox::Class number), x1 = uid | spawn depth
/// << 32. a0 = 1: x0 = pages the caller's job holds, x1 = the job's limit. a0 = 2: the syscall filter
/// of the caller's child with pid a1, x0 = 0, x1 = calls 0 to 63, x2 = calls 64 to 127. a0 = 4: x0 =
/// live processes that run as the uid a1 (EPERM unless the caller is a system process).
pub const SYS_SANDBOX_INFO: u64 = 21;
pub const SYS_PIPE: u64 = 22;
pub const SYS_STREAM_READ: u64 = 23;
pub const SYS_STREAM_WRITE: u64 = 24;
pub const SYS_CONSOLE_CAP: u64 = 25;
pub const SYS_SPAWN_CAPS: u64 = 26;
pub const SYS_SHM_UNMAP: u64 = 27;
/// Block device access for the file service (60 to 63): open (claim) the disk, read, write and flush
/// one 4096-byte block. Only the program `vfsd` may use them, and only one live process at a time.
pub const SYS_BLK_OPEN: u64 = 60;
pub const SYS_BLK_READ: u64 = 61;
pub const SYS_BLK_WRITE: u64 = 62;
pub const SYS_BLK_FLUSH: u64 = 63;
/// The service registry. a0 = the operation, a1 = a capability for the registry, a2/a3 = a service name.
/// 0 registers the name for the caller until it ends; a4 = an endpoint capability with the send,
/// receive and grant rights, a copy of which clients get, to send only (needs R_RECV on a1; EEXIST if a live process has the
/// name, EPERM for a reserved name unless the caller is a system process). 1 returns a capability to
/// send to the service (needs R_SEND; ENOENT if there is none), which can be passed on if a1 can.
/// 2 returns a copy of a1 that is good for this name only (needs R_GRANT). EPERM for a name a1 is not
/// good for and for a right it lacks, EBADF if a1 is no registry or a4 no endpoint, EINVAL for a name that
/// is none or another operation, EFAULT if the name cannot be read, ENOMEM if there is no place for the
/// name or the caller's job provides as many services as it may, EMFILE if the caller's table is full.
pub const SYS_SERVICE: u64 = 104;
/// Lends a capability and takes it back. a0 = the operation. 0 lends: a1 = the capability, a2 = the
/// rights of the copy, a3 = the badge to stamp or NONE, as for SYS_CAP_DERIVE; returns the copy in x0
/// and in x1 a capability to take it back with. 1 takes back: a1 = that capability. From then on the copy
/// and whatever was made from it (copies, a narrower registry, connections accepted from a listener) are
/// closed handles wherever they are, a call that waits with one ends with EBADF, and a message that
/// carries one arrives without it. Doing it again changes nothing; closing the capability in x1 instead
/// makes the loan a gift. EBADF if a1 is no capability (no loan, for 1), EPERM for a right it lacks or a
/// badge it cannot get, EMFILE without two free handles, ENOMEM if the caller or its job has too many
/// kernel objects, EINVAL for another operation, for shared memory (it stays mapped where it was
/// mapped, so it could not be taken back) and for more than loans::MAX_DEPTH loans under each other.
pub const SYS_LEND: u64 = 106;
/// Lowers the limits of the caller's job for good. a0 = the pages it may hold, a1 = the live processes it
/// may have, NONE to leave one as it is; a number that is not lower changes nothing. What the job has
/// already stays. EPERM unless the caller heads its job, EINVAL for 0.
pub const SYS_JOB_LOWER: u64 = 107;
/// Leaves a record about a unit for the audit log. a0 = 1 if its process was started, 0 if it has ended,
/// a1/a2 = the unit's name, a3 = that process's id in the low half and its uid in the high half, a4 = the
/// login session that asked for it or NONE. EINVAL for a name that is no service name. Only for the
/// program `svcd`.
pub const SYS_UNIT_RECORD: u64 = 108;
/// Takes records of what was refused (see libs/audit), oldest first. a0 = buffer, a1 = its size in
/// bytes (room for 1 to [AUDIT_MAX] records), a2 = the longest time to wait for one in milliseconds
/// (FOREVER = no limit). Returns how many records it wrote, and in x1 how many were lost since the last
/// call because nobody took them in time. Only for the program `auditd`.
pub const SYS_AUDIT: u64 = 105;
/// Like SYS_SPAWN, but the child runs as a given uid. a3 = rights mask in its low 8 bits, option
/// bits in bits 8..32 (only [SPAWN_USER_NO_NET] is defined, any other bit is EINVAL) and the uid in
/// bits 32..64. Only a system process may use it (EPERM otherwise).
pub const SYS_SPAWN_USER: u64 = 28;
/// SYS_SPAWN_USER option: the child (and everything it starts) has no network access.
pub const SPAWN_USER_NO_NET: u64 = 1 << 8;
/// a0 = shared-memory capability, a1 = address, a2 = pages, a3 = 0 (map read-only) or 1 (map
/// writable). Maps the object only if it has exactly a2 pages (EINVAL otherwise) and, for a writable
/// mapping, the capability has R_WRITE (EPERM otherwise). For servers that map a client's buffer:
/// the size and writability they rely on are checked by the kernel, not declared by the client.
pub const SYS_SHM_MAP_EXACT: u64 = 29;
/// a0 = pid. Kills every live process of the job that pid heads: the child a system process started
/// and everything that descends from it (except what a system process among them started). Only the
/// process that started the head may do this (ESRCH for anyone else, and for a job with no live
/// process). The pid stays the job's handle after the head has exited, for as long as any process of
/// the job lives; pids are not reused. Returns how many processes were newly marked killed.
pub const SYS_KILL_JOB: u64 = 30;
/// Like SYS_SPAWN_CAPS (a0..a4 are the same), but the child runs as a given uid. a5 = number of
/// capability pairs in bits 0..8, option bits in bits 8..32 (only [SPAWN_USER_NO_NET] is defined, any
/// other bit is EINVAL) and the uid in bits 32..64. Only a system process may use it (EPERM otherwise).
pub const SYS_SPAWN_CAPS_USER: u64 = 31;
/// Like SYS_RECV (same arguments and results), for a client waiting for the answer to a request: it
/// also ends, with EPIPE, as soon as no process but the caller holds a capability to send on the
/// endpoint, because then no answer can come.
pub const SYS_RECV_REPLY: u64 = 32;
/// Narrows the system calls the caller may make (see [sandbox::filter]). a0 = mask of
/// calls 0 to 63 (bit n allows call n), a1 = 0 for the caller and what it starts from now on, 1 for
/// only what it starts, a2 = mask of calls 64 to 127 (bit n allows call 64 + n; a caller that passes
/// none, 0, gives all of them up). The mask is intersected with the one in force; returns 0, and the
/// mask now in force for that scope in x1 (low half) and x2 (high half). Any other a1 is EINVAL and
/// changes nothing. Allowed whatever the filter says, like SYS_EXIT.
pub const SYS_FILTER: u64 = 33;
/// Starts a program from an executable in the caller's memory (a file it has read). a0/a1 = the ELF
/// image (at most spawnargs::MAX_IMAGE bytes), a2/a3 = a spawnargs blob whose first string is the
/// absolute path of the program (it becomes the process name) and whose remaining strings are the
/// arguments the program receives, a4 = capability to give the child as
/// handle 0 (or -1), a5 = rights mask in its low 8 bits and [SPAWN_NO_NET]. The child is what
/// SYS_SPAWN would start for the same caller: same policy, uid, quotas and confinement.
pub const SYS_SPAWN_IMAGE: u64 = 35;
/// a0 = the address (when bit 8 of a2 asks for exactly it; else 0), a1 = length in bytes, a2 =
/// protection (bit 0 read, 1 write, 2 execute) | [MAP_FIXED] | [MAP_SHARED], a3 = a shared-memory
/// capability to map pages of (NONE: zeroed memory), a4 = offset into the object in bytes. The pages
/// get frames when they are first touched. Returns the address, or the negative error. Memory that can be
/// written and run, and shared memory (with [MAP_SHARED]) that can be run, are EINVAL.
pub const SYS_MMAP: u64 = 34;
/// a0 = address, a1 = length (both multiples of the page size): unmaps what `mmap` mapped there.
/// What is not mapped is skipped.
pub const SYS_MUNMAP: u64 = 36;
/// a0 = address, a1 = length, a2 = protection: changes it for pages `mmap` mapped.
pub const SYS_MPROTECT: u64 = 37;
/// Threads of the calling process. a0 = the operation: 0 = start a thread at the entry point a1 with
/// the stack pointer a2 (16-byte aligned) and the argument a3 in x0; a4 = an address that is set to 0
/// and woken (see futexes) when the thread ends, or 0. Returns its id. 1 = end this thread (not
/// allowed for the first thread, which ends the process with SYS_EXIT). 2 = this thread's id. 3 =
/// send the signal a2 (not SIGKILL or SIGSTOP) to the thread a1 of this process.
pub const SYS_THREAD: u64 = 38;
/// Futexes. a0 = the operation: 0 = wait on the 4-byte word at a1 while it holds a2, at most a3
/// milliseconds (FOREVER = no limit): returns 0 when woken, EAGAIN if the word did not hold a2,
/// ETIMEDOUT; 1 = wake at most a2 of the threads waiting on the word at a1, returns how many.
pub const SYS_FUTEX: u64 = 39;
/// Starts a copy of the calling process: the same memory (copy-on-write), registers and capabilities.
/// Returns the child's pid in the parent and 0 in the child.
pub const SYS_FORK: u64 = 53;
/// Replaces the calling process's program: a0/a1 = the image in memory (length 0: the embedded
/// program named by the first argument), a2/a3 = the arguments as for SYS_SPAWN_IMAGE (the first is
/// the program's name). The process keeps its pid, capabilities and place in its job, and starts
/// the new program with x0/x1 = the argument block. Not for a process that has other threads.
pub const SYS_EXEC: u64 = 54;
/// Signals. a0 = the signal (1..31), a1 = the handler (0 = the default action, 1 = ignore, else a
/// function the signal is delivered to: it gets the signal number in x0 and a pointer to the saved
/// state in x1), a2 = the restorer, code that calls SYS_SIGRETURN and which the handler returns to,
/// a3 = signals to block while the handler runs. Returns the previous handler. SIGKILL (9) and
/// SIGSTOP (19) cannot be caught.
pub const SYS_SIGACTION: u64 = 55;
/// Ends a signal handler: restores what was interrupted. Only for the restorer.
pub const SYS_SIGRETURN: u64 = 56;
/// a0 = 0 block, 1 unblock, 2 set the blocked signals to the set a1 (bit n = signal n). Returns the
/// previous set.
pub const SYS_SIGPROCMASK: u64 = 57;
/// a0 = lowest address, a1 = size of the calling thread's alternate signal stack (0 = none).
pub const SYS_SIGALTSTACK: u64 = 58;
/// SYS_MMAP flag: map at exactly the address (never over something that is mapped).
pub const MAP_FIXED: u64 = 1 << 8;
/// SYS_MMAP flag: with a shared-memory capability, writes reach the object (else the mapping is
/// private and copy-on-write).
pub const MAP_SHARED: u64 = 1 << 9;
/// a0 = 0 for a TCP socket, 1 for a UDP socket; returns its handle. A UDP socket is used with the
/// same calls: SYS_BIND, SYS_CONNECT (notes the peer, and drops what others sent before),
/// SYS_SOCK_SEND, SYS_SOCK_RECV; the others (listen, accept, shutdown) are -ENOTSUP.
pub const SYS_SOCKET: u64 = 40;
pub const SYS_CONNECT: u64 = 41;
pub const SYS_BIND: u64 = 42;
pub const SYS_LISTEN: u64 = 43;
pub const SYS_ACCEPT: u64 = 44;
/// a0 = socket, a1/a2 = data, a3 = timeout. TCP: returns how many bytes were taken, at least 1. UDP:
/// one datagram, which may be empty and is sent whole (-EMSGSIZE if it is too long); a4 = where to
/// (IPv4 address << 16 | port), or 0 for the peer. Naming a destination takes what SYS_CONNECT takes:
/// the connect right, network access and a syscall filter that allows SYS_CONNECT.
pub const SYS_SOCK_SEND: u64 = 45;
/// a0 = socket, a1/a2 = buffer, a3 = timeout; returns the bytes received. TCP: 0 is the end of the
/// stream. UDP: one datagram; a4 = where to put 12 bytes about it, or 0: the sender's IPv4 address
/// (4 bytes), its port (u16), 2 zero bytes and the length of the datagram (u32), of which the part
/// that does not fit in the buffer is lost.
pub const SYS_SOCK_RECV: u64 = 46;
pub const SYS_SHUTDOWN: u64 = 47;
pub const SYS_RESOLVE: u64 = 48;
pub const SYS_NET_DROP: u64 = 49;
/// a0 = user buffer, a1 = length (1..=256); fills it with random bytes from the virtio-rng-seeded
/// CSPRNG and returns the length. -ENOTSUP when the kernel has no entropy source (no fallback),
/// -EINVAL for a bad length, -EFAULT for a bad buffer. Open to every process (it grants no authority).
pub const SYS_GETRANDOM: u64 = 50;

/// Returns the wall-clock time in whole seconds since the Unix epoch (UTC), from the PL031
/// real-time clock. Open to every process (it grants no authority).
pub const SYS_CLOCK: u64 = 51;

/// a0 = an endpoint held with the send right. Returns 1 if every process that received on the
/// endpoint has exited, or the provider that offered it as a service has and nobody else came to receive
/// on it (a send would fail), 0 otherwise. Nothing is sent: a service asks this about
/// a client's reply endpoint to learn that the client died while holding something.
pub const SYS_PEER_DEAD: u64 = 52;

/// Process groups and sessions, named by pids. a0 = the operation: 0 = the group of the process a1,
/// 1 = its session (a1 = 0: the caller's); 2 = put the process a1 (0 = the caller) into the group a2
/// (0 = one of its own), as POSIX's setpgid; 3 = start a session, returns its name; 4 = choose the
/// group of the children the caller spawns from now on: a1 = 0 the caller's, 1 a new one for each,
/// or the group to join, which a spawn looks for again (EPERM: it is gone). Children that fork makes
/// start in the caller's.
///
/// ESRCH: no such process, or not one the caller may name; EACCES: the child runs a program of its
/// own already; EPERM: another session's process or group, or the first process of a session.
pub const SYS_PROCESS_GROUP: u64 = 120;
/// Sends the signal a1 (0 = none, only look) to every process of the group a0 that SYS_KILL would let
/// the caller signal: itself, its children and, for SIGCONT alone, every process of its session that is
/// in its job (unless the caller is confined). ESRCH if there is none.
pub const SYS_KILL_GROUP: u64 = 121;
/// SYS_SEND and then SYS_RECV_REPLY in one call: a0 to a3 and x4 as for SYS_SEND, x5 = the endpoint
/// the answer comes to, x6 = a buffer of 256 bytes for it (apart from the message), x7 = how long to
/// wait for it. Returns what SYS_RECV_REPLY does. Once the request is taken, the answer is taken too
/// or the time is up before anything else happens to the process: it stops then, and its signal
/// handlers run then. Between two calls it would leave the server waiting. Only what ends the process
/// ends the wait, or taking back one of the capabilities (SYS_LEND: EBADF, and the server may have the
/// request). EINTR: a handler ran before the request was taken, which is withdrawn.
pub const SYS_CALL: u64 = 122;
/// Makes a terminal of a0 columns and a1 rows (0 = not known). Returns the master side in x0, for
/// whoever shows it and types, and the slave side in x1, for the programs of a session. Bytes are moved
/// with SYS_STREAM_READ and SYS_STREAM_WRITE. EMFILE: the job has 16 or no handle is free; ENOMEM: there
/// are too many.
pub const SYS_TTY_OPEN: u64 = 123;
/// The ioctl of a terminal: a0 = one of its sides, a1 = the request and a2 = its argument, with the
/// numbers and structures of Linux on aarch64: TCGETS, TCSETS, TCSETSW, TCSETSF, TCFLSH, TIOCGWINSZ,
/// TIOCSWINSZ, TIOCSCTTY, TIOCNOTTY, TIOCGPGRP, TIOCSPGRP and TIOCGSID. Every handle can look,
/// changing something takes the right to control, and TIOCSCTTY that to send and to receive as well; a
/// system process cannot make it. ENOTTY: no terminal, not that of the caller's session, or
/// another request.
pub const SYS_TTY_CONTROL: u64 = 124;

// the numbers the filter rules are written in
const _: () = {
    use sandbox::filter as f;
    assert!(f::EXIT == SYS_EXIT && f::YIELD == SYS_YIELD && f::GETPID == SYS_GETPID);
    assert!(f::UPTIME == SYS_UPTIME && f::EP_CREATE == SYS_EP_CREATE);
    assert!(f::SEND == SYS_SEND && f::RECV == SYS_RECV && f::RECV_REPLY == SYS_RECV_REPLY);
    assert!(f::SHM_CREATE == SYS_SHM_CREATE && f::SHM_MAP == SYS_SHM_MAP);
    assert!(f::SHM_UNMAP == SYS_SHM_UNMAP);
    assert!(f::CAP_CLOSE == SYS_CAP_CLOSE && f::CAP_DERIVE == SYS_CAP_DERIVE);
    assert!(f::SLEEP == SYS_SLEEP && f::KILL == SYS_KILL && f::PS == SYS_PS);
    assert!(f::SANDBOX_INFO == SYS_SANDBOX_INFO && f::FILTER == SYS_FILTER);
    assert!(f::STREAM_READ == SYS_STREAM_READ && f::STREAM_WRITE == SYS_STREAM_WRITE);
    assert!(f::SPAWN_IMAGE == SYS_SPAWN_IMAGE && f::CLOCK == SYS_CLOCK && f::CALL == SYS_CALL);
    assert!(f::KILL_GROUP == SYS_KILL_GROUP);
    assert!(f::TTY_CONTROL == SYS_TTY_CONTROL);
    assert!(f::CONNECT == SYS_CONNECT);
};

// every call is declared in the authority table, under its name: an undeclared number is never
// dispatched. And every call is one a filter covers: a number past the mask would not be filtered
const _: () = {
    macro_rules! declared {
        ($($call:ident),* $(,)?) => {
            $(
                assert!(sandbox::authority::declares($call, stringify!($call)));
                assert!($call < sandbox::filter::LIMIT);
            )*
        };
    }
    declared!(
        SYS_WRITE,
        SYS_EXIT,
        SYS_YIELD,
        SYS_GETPID,
        SYS_UPTIME,
        SYS_EP_CREATE,
        SYS_SEND,
        SYS_RECV,
        SYS_SHM_CREATE,
        SYS_SHM_MAP,
        SYS_CAP_CLOSE,
        SYS_CAP_DERIVE,
        SYS_SPAWN,
        SYS_WAIT,
        SYS_SLEEP,
        SYS_KILL,
        SYS_PS,
        SYS_CONSOLE_READ,
        SYS_NET_INFO,
        SYS_NET_PING,
        SYS_SANDBOX_INFO,
        SYS_PIPE,
        SYS_STREAM_READ,
        SYS_STREAM_WRITE,
        SYS_CONSOLE_CAP,
        SYS_SPAWN_CAPS,
        SYS_SHM_UNMAP,
        SYS_SPAWN_USER,
        SYS_SHM_MAP_EXACT,
        SYS_KILL_JOB,
        SYS_SPAWN_CAPS_USER,
        SYS_RECV_REPLY,
        SYS_FILTER,
        SYS_SPAWN_IMAGE,
        SYS_MMAP,
        SYS_MUNMAP,
        SYS_MPROTECT,
        SYS_THREAD,
        SYS_FUTEX,
        SYS_FORK,
        SYS_EXEC,
        SYS_SIGACTION,
        SYS_SIGRETURN,
        SYS_SIGPROCMASK,
        SYS_SIGALTSTACK,
        SYS_SOCKET,
        SYS_CONNECT,
        SYS_BIND,
        SYS_LISTEN,
        SYS_ACCEPT,
        SYS_SOCK_SEND,
        SYS_SOCK_RECV,
        SYS_SHUTDOWN,
        SYS_RESOLVE,
        SYS_NET_DROP,
        SYS_GETRANDOM,
        SYS_CLOCK,
        SYS_PEER_DEAD,
        SYS_PROCESS_GROUP,
        SYS_KILL_GROUP,
        SYS_CALL,
        SYS_TTY_OPEN,
        SYS_TTY_CONTROL,
        SYS_BLK_OPEN,
        SYS_BLK_READ,
        SYS_BLK_WRITE,
        SYS_BLK_FLUSH,
        SYS_SERVICE,
        SYS_AUDIT,
        SYS_LEND,
        SYS_JOB_LOWER,
        SYS_UNIT_RECORD,
    );
};

/// SYS_SPAWN: bit 32 of the rights argument withholds network access from the child.
pub const SPAWN_NO_NET: u64 = 1 << 32;
/// SYS_SPAWN_IMAGE: the caller is done with the image. Once the kernel has its copy, the whole pages
/// of the buffer that are private anonymous `mmap` memory are given back (they read as zeros), so a
/// program does not count twice against the job that starts it.
pub const SPAWN_DISCARD: u64 = 1 << 33;
/// Most bytes one socket send or receive call moves.
const SOCK_IO_MAX: u64 = 64 * 1024;

pub const ENOSYS: u64 = (-38i64) as u64;
pub const EFAULT: u64 = (-14i64) as u64;
pub const EINVAL: u64 = (-22i64) as u64;

/// Counters used by the boot self-test.
#[cfg(feature = "selftest")]
pub static EXITS_OK: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "selftest")]
/// A self-test that must know how one particular program ended puts its id here; [WATCHED_OK] is set
/// if that process itself exits with status 0 (what its children do does not count).
pub static WATCHED: AtomicU32 = AtomicU32::new(u32::MAX);
#[cfg(feature = "selftest")]
pub static WATCHED_OK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "selftest")]
pub static USER_FAULTS: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "selftest")]
/// Spawns the sandbox policy refused, by reason ([sandbox::Deny]).
pub static SPAWN_DENIALS: [AtomicU32; sandbox::Deny::COUNT] =
    [const { AtomicU32::new(0) }; sandbox::Deny::COUNT];
#[cfg(feature = "selftest")]
/// Process images and shared-memory objects the job quota refused.
pub static QUOTA_DENIALS: AtomicU32 = AtomicU32::new(0);

#[repr(C)]
pub struct Frame {
    pub x: [u64; 31],
    pub elr: u64,
    pub spsr: u64,
    _pad: u64,
}

fn current_id() -> u32 {
    sched::with_current(|t| t.id)
}

pub const EPERM: u64 = (-1i64) as u64;
const ENOENT: u64 = (-2i64) as u64;
const E2BIG: u64 = (-7i64) as u64;
const EBADF: u64 = (-9i64) as u64;
const EACCES: u64 = (-13i64) as u64;
pub const ENOMEM: u64 = (-12i64) as u64;
const EAGAIN: u64 = (-11i64) as u64;
pub const EINTR: u64 = (-4i64) as u64;
const ECHILD: u64 = (-10i64) as u64;
pub const ETIMEDOUT: u64 = (-110i64) as u64;
const ESRCH: u64 = (-3i64) as u64;
const ERANGE: u64 = (-34i64) as u64;
pub const EIO: u64 = (-5i64) as u64;
pub const ENOTTY: u64 = (-25i64) as u64;
const EBUSY: u64 = (-16i64) as u64;
const EEXIST: u64 = (-17i64) as u64;
const ENODEV: u64 = (-19i64) as u64;
const EROFS: u64 = (-30i64) as u64;
/// The capability table is full.
pub const EMFILE: u64 = (-24i64) as u64;
const EMSGSIZE: u64 = (-90i64) as u64;
/// Writing to a pipe nobody reads.
const EPIPE: u64 = (-32i64) as u64;
/// Console input was lost since the last read.
const EOVERFLOW: u64 = (-75i64) as u64;
const ENOTSUP: u64 = (-95i64) as u64;

/// Most records one audit call returns.
const AUDIT_MAX: usize = 64;

/// Most bytes one console_read call can be asked for.
const CONSOLE_READ_MAX: u64 = 4096;

/// Longest time a process may sleep or wait in one call.
const MAX_TIMEOUT_MS: u64 = 60_000;

/// Decodes a user timeout argument: u64::MAX means wait forever.
fn deadline_arg(ms: u64) -> Result<Option<u64>, u64> {
    match ms {
        NONE => Ok(None),
        0..=MAX_TIMEOUT_MS => Ok(Some(sched::deadline_after_ms(ms))),
        _ => Err(EINVAL),
    }
}
const NONE: u64 = u64::MAX;

/// Most capabilities one spawn can hand to the child.
const MAX_SPAWN_CAPS: u64 = 8;

/// Says on the console that the caller was refused something, or was ended for what it did. A program
/// can bring that about as often as it likes, so a job gets only so many lines
/// ([sandbox::report::Reports]); the next one that is printed says how many are missing. A name in
/// `what` that came from a program goes through [Shown], and no colon follows it: on a terminal where the
/// line wraps, the name `/xxxlogin` and a colon would make a row that begins with a prompt.
pub(crate) fn report(what: core::fmt::Arguments) {
    let meter = sched::with_current(|t| t.meter.clone());
    match meter.reports().admit(crate::desktop::uptime_ms()) {
        Some(0) => crate::println!("{what}"),
        Some(n) => crate::println!("{what} ({n} earlier messages about this job not shown)"),
        None => {}
    }
}

/// Starts a program and records its parent. A table that cannot hold the capabilities, or too many
/// processes, are errors.
fn start_program(
    name: &str,
    image: &[u8],
    caps: alloc::vec::Vec<Cap>,
    args: &[u8],
    net_ok: bool,
    origin: sched::Origin,
) -> u64 {
    match crate::proc::spawn_elf(name, image, caps, args, origin, net_ok) {
        Ok(id) => {
            if let sched::Origin::ProcessAs(uid) = origin {
                crate::println!(
                    "sandbox: pid {} started {} as pid {id} with uid {uid}",
                    current_id(),
                    Shown(name)
                );
            }
            500 + id as u64
        }
        Err(e) => spawn_error(name, e),
    }
}

/// The error number for a program that was not started. A refusal by the policy or the quota is
/// also counted and reported on the console ([report]).
fn spawn_error(name: &str, e: crate::proc::SpawnError) -> u64 {
    match e {
        crate::proc::SpawnError::Denied(d) => {
            let n = sched::with_current(|t| (t.id, t.ident));
            #[cfg(feature = "selftest")]
            SPAWN_DENIALS[d as usize].fetch_add(1, Ordering::Relaxed);
            crate::audit::record(Kind::Spawn, SYS_SPAWN, d as u64);
            report(format_args!(
                "sandbox: pid {} (class {:?}, uid {}, depth {}) may not start {} ({d})",
                n.0,
                n.1.class,
                n.1.uid,
                n.1.depth,
                Shown(name)
            ));
            match d {
                sandbox::Deny::SystemProgram | sandbox::Deny::SetUid | sandbox::Deny::Manager => {
                    EPERM
                }
                sandbox::Deny::BadUid => EINVAL,
                _ => EAGAIN,
            }
        }
        crate::proc::SpawnError::Quota(r) => {
            #[cfg(feature = "selftest")]
            QUOTA_DENIALS.fetch_add(1, Ordering::Relaxed);
            crate::audit::record(Kind::Memory, SYS_SPAWN, 0);
            let id = current_id();
            report(format_args!(
                "sandbox: pid {id} may not start {} (job memory quota: {r:?})",
                Shown(name)
            ));
            ENOMEM
        }
        crate::proc::SpawnError::NoMemory | crate::proc::SpawnError::Map(_) => ENOMEM,
        crate::proc::SpawnError::TooManyProcesses => EAGAIN,
        crate::proc::SpawnError::Killed => EINTR,
        crate::proc::SpawnError::NoGroup => EPERM,
        _ => EINVAL,
    }
}

/// SYS_SPAWN_IMAGE (see the constant). A caller that may not start a program as things are is told
/// so before the image is copied; otherwise the image is copied before anything looks at it: the caller's
/// memory can be shared with a process that changes it on another CPU.
fn spawn_image(f: &Frame) -> u64 {
    let (ptr, len, args_ptr, args_len, handle, a5) =
        (f.x[0], f.x[1], f.x[2], f.x[3], f.x[4], f.x[5]);
    if a5 & !(0xff | SPAWN_NO_NET | SPAWN_DISCARD) != 0 {
        return EINVAL;
    }
    if len > spawnargs::MAX_IMAGE as u64 || args_len > spawnargs::MAX_BYTES as u64 {
        return E2BIG;
    }
    let Some(args) = user_read(args_ptr, args_len) else {
        return EFAULT;
    };
    let Some(name) = spawnargs::parse(&args)
        .ok()
        .and_then(|a| spawnargs::image_name(&a))
    else {
        return EINVAL;
    };
    let caps: alloc::vec::Vec<Cap> = if handle == NONE {
        alloc::vec::Vec::new()
    } else {
        match cap_of(handle) {
            Some(c) if c.rights & ipc::R_GRANT != 0 => match c.derive(a5 as u8, None) {
                Ok(d) => alloc::vec![d],
                Err(_) => return EPERM,
            },
            Some(_) => return EPERM,
            None => return EBADF,
        }
    };
    // the image is up to a megabyte: do not copy it for a spawn that would be refused anyway (an
    // image that cannot be read is still EFAULT). The scheduler decides again when it creates the child.
    if let Err(why) = sched::spawn_precheck(name, sched::Origin::Process) {
        if !user_readable(ptr, len) {
            return EFAULT;
        }
        return spawn_error(
            name,
            match why {
                sched::SpawnFail::Full => crate::proc::SpawnError::TooManyProcesses,
                sched::SpawnFail::NoMemory => crate::proc::SpawnError::NoMemory,
                sched::SpawnFail::Denied(d) => crate::proc::SpawnError::Denied(d),
                sched::SpawnFail::Quota(r) => crate::proc::SpawnError::Quota(r),
                sched::SpawnFail::Killed => crate::proc::SpawnError::Killed,
                sched::SpawnFail::NoGroup => crate::proc::SpawnError::NoGroup,
            },
        );
    }
    let system = sched::with_current(|t| t.ident.class == sandbox::Class::System);
    let Some(_permit) = crate::mm::heap::admit_copy(len as usize, system) else {
        return ENOMEM;
    };
    let Some(image) = user_read(ptr, len) else {
        // the range was checked above, so what failed is the copy: there is no room for it
        return if user_readable(ptr, len) {
            ENOMEM
        } else {
            EFAULT
        };
    };
    if a5 & SPAWN_DISCARD != 0
        && let Some(space) = current_space()
    {
        space.lock().discard(ptr as usize, len as usize);
    }
    let net = child_net_ok(name, a5 & SPAWN_NO_NET != 0);
    // the program sees the arguments after its path, as an embedded program sees those after its name
    let rest = &args[name.len() + 1..];
    start_program(name, &image, caps, rest, net, sched::Origin::Process)
}

/// Like [deadline_arg], but 0 means "only look": the deadline has already passed, so a socket call
/// tries once and reports ETIMEDOUT instead of waiting for the next scheduler tick.
fn net_deadline(ms: u64) -> Result<Option<u64>, u64> {
    if ms == 0 {
        Ok(Some(0))
    } else {
        deadline_arg(ms)
    }
}

/// The block-device calls are for the file service only: the program must be `vfsd` (itself a system
/// program, so only a system process can have started it) and must hold the device ([blk_open]).
fn blk_caller() -> Result<u32, u64> {
    sched::with_current(|t| {
        if t.name == "vfsd" {
            Ok(t.id)
        } else {
            Err(EPERM)
        }
    })
}

fn blk_err(e: blkdev::BlkError) -> u64 {
    match e {
        blkdev::BlkError::OutOfRange => ERANGE,
        blkdev::BlkError::ReadOnly => EROFS,
        _ => EIO,
    }
}

/// Claims the block device for the caller: its size in blocks, and whether it is read-only.
fn blk_open() -> Result<crate::virtio_blk::Claim, u64> {
    let id = blk_caller()?;
    let alive = |other: u32| {
        sched::snapshot()
            .iter()
            .any(|t| t.0 == other && t.2 != sched::State::Dead)
    };
    match crate::virtio_blk::claim(id, alive) {
        Ok(claim) => Ok(claim),
        Err(crate::virtio_blk::ClaimError::NoDevice) => Err(ENODEV),
        Err(crate::virtio_blk::ClaimError::Unusable) => Err(EIO),
        Err(crate::virtio_blk::ClaimError::Busy) => Err(EBUSY),
    }
}

/// Looks up a capability of the calling process.
fn cap_of(h: u64) -> Option<Cap> {
    sched::held(|caps| caps.get(h))
}

/// The charge for a new endpoint, pipe or loan, or the error number: too many of them.
fn charge_object(call: u64) -> Result<ipc::ObjectCharge, u64> {
    sched::charge_object().map_err(|why| {
        crate::audit::record(Kind::Objects, call, why as u64);
        ENOMEM
    })
}

/// The calling process's address space. Only the process itself locks it, so work on it (copies of
/// up to 64 KiB and their allocations) runs outside the scheduler lock.
fn current_space() -> Option<Arc<spin::Mutex<AddrSpace>>> {
    sched::with_current(|t| t.space.clone())
}

/// Overwrites what went through a stream: it may have been a password on its way from a terminal.
fn wipe(data: &mut [u8]) {
    data.fill(0);
    core::hint::black_box(&data);
}

pub fn user_read(ptr: u64, len: u64) -> Option<alloc::vec::Vec<u8>> {
    current_space()?.lock().read(ptr as usize, len as usize)
}

/// Whether every page of the range is mapped for the process, which is what [user_read] needs.
fn user_readable(ptr: u64, len: u64) -> bool {
    let (Some(space), Some(end)) = (current_space(), ptr.checked_add(len)) else {
        return false;
    };
    let mut space = space.lock();
    len == 0 || space.ensure(ptr as usize, len as usize, false) && end > ptr
}

/// Whether the caller could write `len` bytes at `ptr` now.
fn user_writable(ptr: u64, len: u64) -> bool {
    let (Some(space), Some(end)) = (current_space(), ptr.checked_add(len)) else {
        return false;
    };
    let mut space = space.lock();
    len == 0 || space.ensure(ptr as usize, len as usize, true) && end > ptr
}

pub fn user_write(ptr: u64, data: &[u8]) -> bool {
    current_space().is_some_and(|s| s.lock().write(ptr as usize, data))
}

/// Maps a shared-memory object into the calling process; the page tables it needs are charged to
/// the process's job. Returns 0 or the negative error.
fn map_shm_for_caller(va: u64, shm: &Arc<Shm>, writable: bool) -> u64 {
    let (space, meter, reserve) = sched::with_current(|t| {
        (
            t.space.clone(),
            t.meter.clone(),
            t.ident.class != sandbox::Class::System,
        )
    });
    let Some(space) = space else { return EINVAL };
    let r = space
        .lock()
        .map_shm(va as usize, shm, writable, &meter, reserve);
    match r {
        Ok(()) => 0,
        Err(MapError::Quota(r)) => {
            crate::audit::record(Kind::Memory, SYS_SHM_MAP, 0);
            let id = current_id();
            report(format_args!(
                "sandbox: pid {id} may not map shared memory: job memory quota ({r:?})"
            ));
            ENOMEM
        }
        Err(MapError::OutOfMemory) => ENOMEM,
        Err(_) => EINVAL,
    }
}

/// May the calling process create sockets, resolve names and query the interface?
fn net_allowed() -> bool {
    sched::with_process(|t| t.net_ok)
}

/// Whether a child started by the calling process gets network access. Network access is never
/// ambient: the child has it only if the spawner has it, the spawner is not a confined utility
/// (which acts only through the capabilities it was given), the program is not itself a utility
/// (they work on files and streams and need no network) and the spawner did not withhold it.
fn child_net_ok(name: &str, withheld: bool) -> bool {
    net_allowed() && !confined() && !utilspec::is_utility(name) && !withheld
}

/// SYS_LEND (see the constant).
fn lend(f: &mut Frame) -> u64 {
    let (op, a1, a2, a3) = (f.x[0], f.x[1], f.x[2], f.x[3]);
    match op {
        0 => {
            let Some(c) = cap_of(a1) else {
                return EBADF;
            };
            if matches!(c.obj, Obj::Shm(_)) {
                return EINVAL;
            }
            if !c.allows(a2) {
                return EPERM;
            }
            let badge = if a3 == NONE { None } else { Some(a3) };
            let Ok(mut copy) = c.derive(a2 as u8, badge) else {
                return EPERM;
            };
            let charge = match charge_object(SYS_LEND) {
                Ok(c) => c,
                Err(e) => return e,
            };
            let Ok(loan) = ipc::Loan::new(copy.loan.as_deref(), charge) else {
                return EINVAL;
            };
            copy.loan = Some(loan.clone());
            let end = Cap::new(Obj::Loan(loan), ipc::R_GRANT);
            // what is not stored stays in here and is dropped outside the scheduler lock
            let mut pair = Some((copy, end));
            match sched::with_process(|t| t.caps.insert_both(&mut pair)) {
                Some((copy, end)) => {
                    f.x[1] = end;
                    copy
                }
                // what it was made from was taken back
                None if pair.is_some_and(|(copy, _)| copy.is_dead()) => EBADF,
                None => EMFILE,
            }
        }
        1 => {
            let Some(Cap {
                obj: Obj::Loan(loan),
                ..
            }) = cap_of(a1)
            else {
                return EBADF;
            };
            sched::end_loan(&loan);
            0
        }
        _ => EINVAL,
    }
}

/// The socket behind a handle, if the capability is a socket with the rights `need`.
fn sock_cap(h: u64, need: u8) -> Result<alloc::sync::Arc<crate::netdev::SockHandle>, u64> {
    match cap_of(h) {
        Some(Cap {
            obj: Obj::Socket(s),
            rights,
            ..
        }) => {
            if rights & need == need {
                Ok(s)
            } else {
                Err(EPERM)
            }
        }
        Some(_) | None => Err(EBADF),
    }
}

/// A capability for a new socket, with every socket right that is also in `limit`.
fn socket_cap(s: alloc::sync::Arc<crate::netdev::SockHandle>, limit: u8) -> Cap {
    let all = ipc::R_SEND | ipc::R_RECV | ipc::R_GRANT | ipc::R_CONNECT;
    Cap::new(Obj::Socket(s), all & limit)
}

/// Stores a capability: its handle, `full` if there is no place, EBADF if it was taken back meanwhile
/// (what it was made from is then a closed handle too).
fn store_cap(c: Cap, full: u64) -> u64 {
    // one that is not stored comes back and is dropped here, outside the scheduler lock
    match sched::with_process(|t| t.caps.insert(c)) {
        Ok(h) => h,
        Err(c) if c.is_dead() => EBADF,
        Err(_) => full,
    }
}

fn add_cap(c: Cap) -> u64 {
    store_cap(c, ENOMEM)
}

/// Like [add_cap], but a full table is EMFILE.
fn add_cap_emfile(c: Cap) -> u64 {
    store_cap(c, EMFILE)
}

/// SYS_SERVICE (see the constant).
fn service(op: u64, registry: u64, (ptr, len): (u64, u64), offer: u64) -> u64 {
    use sandbox::services::{MAX_NAME, Name, Refused};
    let need = match op {
        0 => ipc::R_RECV,
        1 => ipc::R_SEND,
        2 => ipc::R_GRANT,
        _ => return EINVAL,
    };
    let Some(Cap {
        obj: Obj::Registry(scope),
        rights,
        loan,
        ..
    }) = cap_of(registry)
    else {
        return EBADF;
    };
    if rights & need == 0 {
        return EPERM;
    }
    if len > MAX_NAME as u64 {
        return EINVAL;
    }
    let Some(raw) = user_read(ptr, len) else {
        return EFAULT;
    };
    let Some(name) = Name::new(&raw) else {
        return EINVAL;
    };
    let refused = |why| match why {
        Refused::Scope | Refused::Reserved => EPERM,
        Refused::Taken => EEXIST,
        Refused::Full => ENOMEM,
        Refused::Unknown => ENOENT,
    };
    match op {
        0 => {
            let Some(cap) = cap_of(offer) else {
                return EBADF;
            };
            if !matches!(cap.obj, Obj::Endpoint(_)) {
                return EBADF;
            }
            // who cannot receive on it serves nobody: a client could register what it connected to, and
            // keep it from being dead when its provider ends
            let provider = ipc::R_SEND | ipc::R_RECV | ipc::R_GRANT;
            if cap.rights & provider != provider {
                return EPERM;
            }
            // the registry keeps what is offered for as long as the provider lives, whoever wants it back
            if cap.loan.is_some() {
                return EINVAL;
            }
            let Ok(offer) = cap.derive(ipc::R_SEND, None) else {
                return EPERM;
            };
            let class = sched::with_process(|t| t.ident.class);
            match crate::service::register(&scope, class, name, offer) {
                Ok(()) => 0,
                Err(why) => {
                    if why == Refused::Reserved {
                        report(format_args!(
                            "sandbox: pid {} (class {class:?}) may not register the service {}",
                            current_id(),
                            core::str::from_utf8(name.as_bytes()).unwrap_or("?")
                        ));
                    }
                    refused(why)
                }
            }
        }
        1 => match crate::service::connect(
            &scope,
            sched::with_process(|t| t.ident.class),
            &name,
            rights & ipc::R_GRANT != 0,
        ) {
            Ok(cap) => add_cap_emfile(Cap { loan, ..cap }),
            Err(why) => refused(why),
        },
        _ => match scope.narrowed(name) {
            Some(scope) => add_cap_emfile(Cap {
                loan,
                ..Cap::new(Obj::Registry(scope), rights)
            }),
            None => EPERM,
        },
    }
}

fn confined() -> bool {
    sched::with_process(|t| t.confined)
}

/// Timeout argument of the stream calls: 0 only looks (the deadline is already past), u64::MAX waits
/// without limit.
fn stream_deadline(ms: u64) -> Result<Option<u64>, u64> {
    if ms == 0 {
        Ok(Some(0))
    } else {
        deadline_arg(ms)
    }
}

/// Most bytes one stream write or read moves per call.
const STREAM_MAX: u64 = 64 * 1024;
/// Pages of one shared-memory object (4 MiB): its frame list is one allocation in the kernel heap.
const SHM_MAX_PAGES: u64 = 1024;

/// SYS_SEND: `ep` = endpoint, `ptr`/`len` = message, `xfer` = capability to transfer (or -1).
/// `call` is the system call that this is for.
fn send_message(call: u64, ep: u64, ptr: u64, len: u64, xfer: u64, timeout: u64) -> u64 {
    let Some(Cap {
        obj: Obj::Endpoint(ep),
        rights,
        badge,
        ..
    }) = cap_of(ep)
    else {
        return EBADF;
    };
    if rights & ipc::R_SEND == 0 {
        return EPERM;
    }
    if len as usize > ipc::MAX_MSG {
        return E2BIG;
    }
    // over the job's rate the send is refused at once, whatever the timeout: it never waits for its
    // turn, and the receiver is not bothered
    if !sched::may_send() {
        crate::audit::record(Kind::Rate, call, 0);
        return EAGAIN;
    }
    let Some(data) = user_read(ptr, len) else {
        return EFAULT;
    };
    let cap = if xfer == NONE {
        None
    } else {
        match cap_of(xfer) {
            Some(c) => match c.handed_over() {
                None => return EPERM,
                handed => handed,
            },
            None => return EBADF,
        }
    };
    let deadline = match timeout {
        // not even until the next tick: a service answers a client that may never receive
        0 => Some(0),
        ms => match deadline_arg(ms) {
            Ok(d) => d,
            Err(e) => return e,
        },
    };
    match ipc::send(&ep, current_id(), ipc::Msg { data, cap, badge }, deadline) {
        Ok(()) => 0,
        Err(ipc::IpcError::Killed) => EINTR,
        Err(ipc::IpcError::Timeout) => ETIMEDOUT,
        Err(ipc::IpcError::PeerDead) => EPIPE,
        Err(ipc::IpcError::TooMany) => ENOMEM, // only when receiving
    }
}

/// Checks everything a receive needs before it waits: the endpoint, the buffer, the timeout, and room
/// for a capability. Returns the endpoint and the deadline.
fn receiver(ep: u64, buf: u64, len: u64, timeout: u64) -> Result<(ipc::EpRef, Option<u64>), u64> {
    let Some(Cap {
        obj: Obj::Endpoint(ep),
        rights,
        ..
    }) = cap_of(ep)
    else {
        return Err(EBADF);
    };
    if rights & ipc::R_RECV == 0 {
        return Err(EPERM);
    }
    // The buffer must hold the largest possible message: nothing is ever truncated.
    if (len as usize) < ipc::MAX_MSG {
        return Err(EINVAL);
    }
    // A transferred capability needs a slot; reserve it before blocking so it cannot be lost.
    if !sched::with_process(|t| t.caps.has_free()) {
        return Err(ENOMEM);
    }
    // check the buffer is writable before blocking
    if !user_write(buf, &[0u8; ipc::MAX_MSG]) {
        return Err(EFAULT);
    }
    Ok((ep, deadline_arg(timeout)?))
}

/// SYS_RECV and SYS_RECV_REPLY (`reply`): sets x1 and x2 and returns x0. For `glance` see [ipc::recv].
fn receive_message(
    f: &mut Frame,
    ep: u64,
    buf: u64,
    len: u64,
    timeout: u64,
    reply: bool,
    glance: bool,
) -> u64 {
    let (ep, deadline) = match receiver(ep, buf, len, timeout) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let ipc::Msg { data, cap, badge } = match ipc::recv(&ep, current_id(), deadline, reply, glance)
    {
        Ok(m) => m,
        Err(ipc::IpcError::Killed) => return EINTR,
        Err(ipc::IpcError::Timeout) => return ETIMEDOUT,
        Err(ipc::IpcError::PeerDead) => return EPIPE, // only for a reply
        Err(ipc::IpcError::TooMany) => return ENOMEM,
    };
    if !user_write(buf, &data) {
        return EFAULT; // the buffer was unmapped while we slept (cannot happen yet)
    }
    f.x[1] = match cap.map(add_cap) {
        None | Some(EBADF) => NONE, // also if it was taken back on the way
        Some(h) => h,
    };
    f.x[2] = badge;
    data.len() as u64
}

/// The kernel's id for the pid `pid` a program names.
pub fn id_of(pid: u64) -> Option<u32> {
    pid.checked_sub(500).and_then(|i| u32::try_from(i).ok())
}

/// SYS_PROCESS_GROUP (see the constant).
fn process_group(op: u64, a: u64, b: u64) -> u64 {
    use jobctl::{ChildGroup, Refused};
    let named = |pid| {
        if pid == 0 {
            Some(sched::current_pid())
        } else {
            id_of(pid)
        }
    };
    let refusal = |why| match why {
        Refused::NotYours => ESRCH,
        Refused::Running => EACCES,
        Refused::NotPermitted => EPERM,
    };
    match op {
        0 | 1 => match named(a).and_then(sched::group_of) {
            Some((group, session)) => 500 + u64::from(if op == 0 { group } else { session }),
            None => ESRCH,
        },
        2 => {
            let Some(target) = named(a) else {
                return ESRCH;
            };
            let group = if b == 0 { Some(target) } else { id_of(b) };
            match group.map(|g| sched::set_group(target, g)) {
                Some(Some(Ok(()))) => 0,
                Some(Some(Err(why))) => refusal(why),
                Some(None) => ESRCH,
                None => EINVAL,
            }
        }
        3 => match sched::start_session() {
            Ok(id) => 500 + u64::from(id),
            Err(why) => refusal(why),
        },
        4 => {
            let choice = match a {
                0 => ChildGroup::Parents,
                1 => ChildGroup::New,
                _ => match id_of(a) {
                    Some(g) => ChildGroup::Join(g),
                    None => return EINVAL,
                },
            };
            if sched::set_child_group(choice) {
                0
            } else {
                EPERM
            }
        }
        _ => EINVAL,
    }
}

/// SYS_KILL_GROUP (see the constant).
fn kill_group(group: u64, sig: u64) -> u64 {
    if sig >= signal::NSIG as u64 {
        return EINVAL;
    }
    let me = sched::current_pid();
    let targets =
        id_of(group).map_or_else(alloc::vec::Vec::new, |g| sched::signal_targets(me, g, sig));
    if targets.is_empty() {
        return ESRCH;
    }
    // the caller is the last one: it may not come back from its own signal
    for id in targets {
        match sig {
            0 => {}
            signal::SIGKILL if id != me => {
                sched::kill(id);
            }
            _ => signal::raise(id, sig),
        }
    }
    0
}

/// Dispatches a syscall; sets x0 (and x1 for calls that return two values).
///
/// What a call requires of its caller is declared in [sandbox::authority::TABLE]. The part that
/// depends on the caller alone is enforced here; the arms check the rest (and keep their own checks
/// of the first part).
fn dispatch(f: &mut Frame) {
    let (a0, a1, a2, a3) = (f.x[0], f.x[1], f.x[2], f.x[3]);
    let call = f.x[8];
    #[cfg(feature = "selftest")]
    assert!(
        !sched::with_process(|t| t.confined && t.caps.console_output(0).is_some()),
        "a confined process holds console output"
    );
    let (unfiltered, admitted) = sched::with_process(|t| {
        let caller = authority::Caller {
            confined: t.confined,
            network: t.net_ok,
            program: &t.name,
        };
        (
            sandbox::filter::allows(t.filter, call),
            authority::admit(call, &caller),
        )
    });
    // the one place the caller's syscall filter is enforced, before any call looks at anything
    if !unfiltered {
        return f.x[0] = EPERM;
    }
    if crate::mm::heap::refuses(call) {
        return f.x[0] = ENOMEM;
    }
    // after the one above, whose error come first also for a number that is no call
    match admitted {
        Ok(()) => {}
        Err(authority::Refusal::Undeclared) => return f.x[0] = ENOSYS,
        Err(authority::Refusal::NotPermitted) => return f.x[0] = EPERM,
    }
    f.x[0] = match f.x[8] {
        SYS_FILTER => {
            let given = sandbox::filter::from_halves(a0, a2);
            let mask = sched::with_process(|t| match a1 {
                0 => {
                    t.filter &= given;
                    t.child_filter &= t.filter;
                    Some(t.filter)
                }
                1 => {
                    t.child_filter &= given;
                    Some(t.child_filter)
                }
                _ => None,
            });
            match mask {
                Some(m) => {
                    (f.x[1], f.x[2]) = sandbox::filter::halves(m);
                    0
                }
                None => EINVAL,
            }
        }
        SYS_WRITE => {
            let (fd, ptr, len) = (a0, a1, a2);
            if fd != 1 && fd != 2 || len > 64 * 1024 {
                return f.x[0] = EINVAL;
            }
            // console output is never ambient: the caller must hold it. What is confined never does
            // and writes only to the streams it was given
            if sched::with_process(|t| t.caps.console_output(ipc::R_SEND).is_none()) {
                return f.x[0] = EPERM;
            }
            let (len, _io) = crate::mm::heap::io_len(len);
            match user_read(ptr, len) {
                Some(d) => {
                    crate::console::write_bytes(&d);
                    len
                }
                None => EFAULT,
            }
        }
        SYS_EXIT => {
            // the self-test counts its demo programs; the utilities the shell starts are not among them
            #[cfg(feature = "selftest")]
            if a0 == 0 && !confined() {
                EXITS_OK.fetch_add(1, Ordering::Relaxed);
            }
            #[cfg(feature = "selftest")]
            if a0 == 0 && WATCHED.load(Ordering::Relaxed) == current_id() {
                WATCHED_OK.store(true, Ordering::Relaxed);
            }
            sched::exit_process(a0)
        }
        SYS_YIELD => {
            sched::yield_now();
            0
        }
        SYS_GETPID => 500 + sched::with_current(|t| t.tgid) as u64,
        SYS_UPTIME => crate::desktop::uptime_ms(),
        SYS_CLOCK => crate::sys::unix_time(),
        SYS_PEER_DEAD => {
            let Some(Cap {
                obj: Obj::Endpoint(ep),
                rights,
                ..
            }) = cap_of(a0)
            else {
                return f.x[0] = EBADF;
            };
            if rights & ipc::R_SEND == 0 {
                return f.x[0] = EPERM;
            }
            u64::from(ipc::peer_is_dead(&ep))
        }
        SYS_EP_CREATE => match charge_object(call) {
            Ok(charge) => add_cap(Cap::new_endpoint(charge)),
            Err(e) => e,
        },
        SYS_LEND => lend(f),
        SYS_JOB_LOWER => {
            let limit = |n: u64| (n != NONE).then(|| usize::try_from(n).unwrap_or(usize::MAX));
            if a0 == 0 || a1 == 0 {
                return f.x[0] = EINVAL;
            }
            // its programs cannot do this to the job of the process that started them
            let me = sched::current_pid();
            sched::with_process(|t| {
                if t.job != me {
                    return EPERM;
                }
                t.meter.lower(limit(a0), limit(a1));
                0
            })
        }
        SYS_SEND => send_message(SYS_SEND, a0, a1, a2, a3, f.x[4]),
        // a0 = endpoint, a1/a2 = buffer; returns length in x0, received capability handle (or -1) in
        // x1 and the badge of the capability the sender used in x2
        SYS_RECV | SYS_RECV_REPLY => {
            receive_message(f, a0, a1, a2, a3, call == SYS_RECV_REPLY, a3 == 0)
        }
        SYS_CALL => {
            let (reply, buf, wait) = (f.x[5], f.x[6], f.x[7]);
            let len = ipc::MAX_MSG as u64;
            // what is wrong with the second half must be known before the request is out
            let (ep, _) = match receiver(reply, buf, len, wait) {
                Ok(r) => r,
                Err(e) => return f.x[0] = e,
            };
            let Some(new) = ipc::serve(&ep, current_id()) else {
                return f.x[0] = ENOMEM;
            };
            let sent = send_message(SYS_CALL, a0, a1, a2, a3, f.x[4]);
            if sent != 0 {
                if new {
                    ipc::serves_no_more(&ep, current_id());
                }
                return f.x[0] = sent;
            }
            drop(ep);
            sched::owed_an_answer(true);
            let got = receive_message(f, reply, buf, len, wait, true, false);
            sched::owed_an_answer(false);
            // the process ends, unless another thread has just installed a handler for the signal that
            // ended the wait: then the answer is missing as after a timeout, and nothing is made again
            if got == EINTR { ETIMEDOUT } else { got }
        }
        SYS_SHM_CREATE => {
            if a0 == 0 || a0 > SHM_MAX_PAGES {
                return f.x[0] = EINVAL;
            }
            let (meter, reserve) =
                sched::with_current(|t| (t.meter.clone(), t.ident.class != sandbox::Class::System));
            match Shm::new(a0 as usize, &meter, reserve) {
                Ok(s) => add_cap(Cap::new(
                    Obj::Shm(Arc::new(s)),
                    ipc::R_MAP | ipc::R_WRITE | ipc::R_GRANT,
                )),
                Err(crate::mm::uspace::ShmError::Quota(r)) => {
                    #[cfg(feature = "selftest")]
                    QUOTA_DENIALS.fetch_add(1, Ordering::Relaxed);
                    crate::audit::record(Kind::Memory, SYS_SHM_CREATE, a0);
                    report(format_args!(
                        "sandbox: pid {} may not create shared memory: job memory quota ({r:?})",
                        current_id()
                    ));
                    ENOMEM
                }
                Err(crate::mm::uspace::ShmError::NoMemory) => ENOMEM,
            }
        }
        SYS_SHM_MAP => {
            let Some(Cap {
                obj: Obj::Shm(shm),
                rights,
                ..
            }) = cap_of(a0)
            else {
                return f.x[0] = EBADF;
            };
            if rights & ipc::R_MAP == 0 {
                return f.x[0] = EPERM;
            }
            map_shm_for_caller(a1, &shm, rights & ipc::R_WRITE != 0)
        }
        SYS_MMAP => {
            let (a4, prot) = (f.x[4], (a2 & 7) as u8);
            if a1 == 0 || a1 > (1 << 38) || a2 & !(7 | MAP_FIXED | MAP_SHARED) != 0 {
                return f.x[0] = EINVAL;
            }
            if !a4.is_multiple_of(4096) || (a2 & MAP_FIXED == 0 && a0 != 0) {
                return f.x[0] = EINVAL;
            }
            let backing = if a3 == NONE {
                if a2 & MAP_SHARED != 0 || a4 != 0 {
                    return f.x[0] = EINVAL;
                }
                crate::mm::uspace::Backing::Anon
            } else {
                let Some(Cap {
                    obj: Obj::Shm(shm),
                    rights,
                    ..
                }) = cap_of(a3)
                else {
                    return f.x[0] = EBADF;
                };
                let shared = a2 & MAP_SHARED != 0;
                if rights & ipc::R_MAP == 0 || shared && prot & 2 != 0 && rights & ipc::R_WRITE == 0
                {
                    return f.x[0] = EPERM;
                }
                crate::mm::uspace::Backing::Shm {
                    shm,
                    first: (a4 / 4096) as usize,
                    shared,
                }
            };
            let Some(space) = current_space() else {
                return f.x[0] = EINVAL;
            };
            let fixed = (a2 & MAP_FIXED != 0).then_some(a0 as usize);
            let r = space
                .lock()
                .mmap(fixed, a1.div_ceil(4096) as usize, prot, backing);
            match r {
                Ok(at) => at as u64,
                Err(e) => vm_errno(e),
            }
        }
        SYS_MUNMAP | SYS_MPROTECT => {
            if !a0.is_multiple_of(4096) || a1 == 0 || a1 > (1 << 38) {
                return f.x[0] = EINVAL;
            }
            let Some(space) = current_space() else {
                return f.x[0] = EINVAL;
            };
            let pages = a1.div_ceil(4096) as usize;
            let r = if call == SYS_MUNMAP {
                space.lock().munmap(a0 as usize, pages)
            } else {
                space.lock().mprotect(a0 as usize, pages, (a2 & 7) as u8)
            };
            match r {
                Ok(()) => 0,
                Err(e) => vm_errno(e),
            }
        }
        SYS_THREAD => thread_call(f),
        SYS_FUTEX => futex_call(f),
        SYS_FORK => fork_current(f),
        SYS_EXEC => exec_current(f),
        SYS_CAP_CLOSE => {
            // the capability is dropped here, after the scheduler lock is released. One that was taken back
            // names nothing from that moment on, also while it is still on its way out of this table
            if sched::with_process(|t| t.caps.remove(a0)).is_some_and(|c| !c.is_dead()) {
                0
            } else {
                EBADF
            }
        }
        SYS_CAP_DERIVE => {
            // a0 = capability, a1 = the rights of the copy, a2 = badge to stamp (NONE = keep the
            // current badge). Asking for a right the capability does not have is EPERM, not a copy
            // with fewer rights than asked for.
            let Some(c) = cap_of(a0) else {
                return f.x[0] = EBADF;
            };
            if !c.allows(a1) {
                return f.x[0] = EPERM;
            }
            let badge = if a2 == NONE { None } else { Some(a2) };
            match c.derive(a1 as u8, badge) {
                Ok(d) => add_cap(d),
                Err(_) => EPERM,
            }
        }
        SYS_CONSOLE_READ => {
            // a0/a1 = buffer, a2 = timeout in ms (u64::MAX = wait forever, 0 = do not wait). Returns
            // the number of bytes (at least 1), ETIMEDOUT, EINTR or EOVERFLOW (input was lost since
            // the last call: nothing is consumed, call again).
            if a1 == 0 || a1 > CONSOLE_READ_MAX {
                return f.x[0] = EINVAL;
            }
            // console input is never ambient: the caller must hold a capability for it (the login
            // and its session's shell do). A utility reads it only as a stream it was given.
            if confined() || sched::held(|caps| caps.console_input(ipc::R_RECV)).is_none() {
                return f.x[0] = EPERM;
            }
            // The whole buffer must be writable before anything is taken from the input: a byte
            // consumed and then not delivered would be lost.
            if !user_write(a0, &alloc::vec![0u8; a1 as usize]) {
                return f.x[0] = EFAULT;
            }
            let deadline = match deadline_arg(a2) {
                Ok(d) => d,
                Err(e) => return f.x[0] = e,
            };
            let mut data = alloc::vec![0u8; a1 as usize];
            let n = match crate::console::read(&mut data, deadline) {
                Ok(n) => n,
                Err(crate::console::ReadError::Lost) => return f.x[0] = EOVERFLOW,
                Err(crate::console::ReadError::Timeout) => return f.x[0] = ETIMEDOUT,
                Err(crate::console::ReadError::Killed) => return f.x[0] = EINTR,
            };
            if !user_write(a0, &data[..n]) {
                return f.x[0] = EFAULT; // the buffer was unmapped while we slept (cannot happen yet)
            }
            n as u64
        }
        SYS_SPAWN | SYS_SPAWN_USER => {
            // a0/a1 = program name, a2 = capability to give the child as handle 0 (or -1), a3 = rights
            // mask, a4/a5 = arguments (spawnargs blob; length 0 = none, the pointer is then ignored).
            // SYS_SPAWN_USER: a3 also carries the child's uid in bits 32..64 (see the constant).
            let origin = if f.x[8] == SYS_SPAWN_USER {
                if a3 & 0x0000_0000_ffff_fe00 != 0 {
                    return f.x[0] = EINVAL;
                }
                sched::Origin::ProcessAs((a3 >> 32) as u32)
            } else {
                sched::Origin::Process
            };
            if a1 > 64 {
                return f.x[0] = EINVAL;
            }
            let (a4, a5) = (f.x[4], f.x[5]);
            if a5 > spawnargs::MAX_BYTES as u64 {
                return f.x[0] = E2BIG;
            }
            let args = if a5 == 0 {
                alloc::vec::Vec::new()
            } else {
                match user_read(a4, a5) {
                    Some(b) => b,
                    None => return f.x[0] = EFAULT,
                }
            };
            if spawnargs::parse(&args).is_err() {
                return f.x[0] = EINVAL;
            }
            let Some(raw) = user_read(a0, a1) else {
                return f.x[0] = EFAULT;
            };
            let Ok(name) = core::str::from_utf8(&raw) else {
                return f.x[0] = EINVAL;
            };
            let Some(image) = crate::proc::find_program(name) else {
                return f.x[0] = ENOENT;
            };
            let boot: alloc::vec::Vec<Cap> = if a2 == NONE {
                alloc::vec::Vec::new()
            } else {
                match cap_of(a2) {
                    Some(c) if c.rights & ipc::R_GRANT != 0 => {
                        c.derive(a3 as u8, None).ok().into_iter().collect()
                    }
                    Some(_) => return f.x[0] = EPERM,
                    None => return f.x[0] = EBADF,
                }
            };
            // the child inherits network access unless the spawner withholds it (SPAWN_NO_NET); a
            // confined utility never passes it on, and a utility program never gets it
            let withheld = match f.x[8] {
                SYS_SPAWN => a3 & SPAWN_NO_NET != 0,
                _ => a3 & SPAWN_USER_NO_NET != 0,
            };
            let child_net = child_net_ok(name, withheld);
            start_program(name, image, boot, &args, child_net, origin)
        }
        SYS_SPAWN_CAPS | SYS_SPAWN_CAPS_USER => {
            // a0/a1 = program name, a2/a3 = arguments (spawnargs blob), a4 = pointer to a5 pairs of
            // (capability handle, rights mask) as u64s; the child's capability table starts with
            // these, in this order, as handles 0, 1, 2, ... SYS_SPAWN_CAPS_USER: a5 also carries
            // options and the child's uid (see the constant).
            if a1 > 64 {
                return f.x[0] = EINVAL;
            }
            let ptr = f.x[4];
            let (count, withheld, origin) = if f.x[8] == SYS_SPAWN_CAPS_USER {
                let a5 = f.x[5];
                if a5 & 0x0000_0000_ffff_fe00 != 0 {
                    return f.x[0] = EINVAL;
                }
                let uid = (a5 >> 32) as u32;
                (
                    a5 & 0xff,
                    a5 & SPAWN_USER_NO_NET != 0,
                    sched::Origin::ProcessAs(uid),
                )
            } else {
                (f.x[5], false, sched::Origin::Process)
            };
            if count > MAX_SPAWN_CAPS {
                return f.x[0] = E2BIG;
            }
            if a3 > spawnargs::MAX_BYTES as u64 {
                return f.x[0] = E2BIG;
            }
            let args = if a3 == 0 {
                alloc::vec::Vec::new()
            } else {
                match user_read(a2, a3) {
                    Some(b) => b,
                    None => return f.x[0] = EFAULT,
                }
            };
            if spawnargs::parse(&args).is_err() {
                return f.x[0] = EINVAL;
            }
            let Some(raw) = user_read(a0, a1) else {
                return f.x[0] = EFAULT;
            };
            let Ok(name) = core::str::from_utf8(&raw) else {
                return f.x[0] = EINVAL;
            };
            let Some(image) = crate::proc::find_program(name) else {
                return f.x[0] = ENOENT;
            };
            let mut caps = alloc::vec::Vec::new();
            if count > 0 {
                let Some(list) = user_read(ptr, count * 16) else {
                    return f.x[0] = EFAULT;
                };
                for pair in list.chunks_exact(16) {
                    let h = u64::from_le_bytes(pair[..8].try_into().expect("8 bytes"));
                    let mask = u64::from_le_bytes(pair[8..].try_into().expect("8 bytes"));
                    let Ok(mask) = u8::try_from(mask) else {
                        return f.x[0] = EINVAL;
                    };
                    match cap_of(h) {
                        Some(c) if c.rights & ipc::R_GRANT != 0 => match c.derive(mask, None) {
                            Ok(d) => caps.push(d),
                            Err(_) => return f.x[0] = EPERM,
                        },
                        Some(_) => return f.x[0] = EPERM,
                        None => return f.x[0] = EBADF,
                    }
                }
            }
            // SYS_SPAWN_CAPS has no argument left for SPAWN_NO_NET: its child has network access only
            // when the spawner has it, is not confined, and the program is not a utility (see
            // child_net_ok)
            start_program(
                name,
                image,
                caps,
                &args,
                child_net_ok(name, withheld),
                origin,
            )
        }
        SYS_SPAWN_IMAGE => spawn_image(f),
        SYS_PIPE => {
            // returns the read end in x0 and the write end in x1; both need a free slot
            if sched::with_process(|t| t.caps.free_slots()) < 2 {
                return f.x[0] = EMFILE;
            }
            let charge = match charge_object(call) {
                Ok(c) => c,
                Err(e) => return f.x[0] = e,
            };
            let Some((r, w)) = crate::pipe::create(charge) else {
                return f.x[0] = ENOMEM;
            };
            let r = Cap::new(Obj::Pipe(r), ipc::R_RECV | ipc::R_GRANT);
            let w = Cap::new(Obj::Pipe(w), ipc::R_SEND | ipc::R_GRANT);
            // if another thread took the last place they stay in here and are dropped outside the
            // scheduler lock
            let mut pair = Some((r, w));
            match sched::with_process(|t| t.caps.insert_both(&mut pair)) {
                Some((r, w)) => {
                    f.x[1] = w;
                    r
                }
                None => EMFILE,
            }
        }
        SYS_TTY_OPEN => {
            let (Ok(columns), Ok(rows)) = (u16::try_from(a0), u16::try_from(a1)) else {
                return f.x[0] = EINVAL;
            };
            if sched::with_process(|t| t.caps.free_slots()) < 2 {
                return f.x[0] = EMFILE;
            }
            let (master, slave) = match crate::tty::create(columns, rows) {
                Ok(pair) => pair,
                Err(e) => return f.x[0] = e,
            };
            let all = ipc::R_SEND | ipc::R_RECV | ipc::R_GRANT | ipc::R_CONTROL;
            let side = |end| Cap::new(Obj::Tty(end), all);
            // as for a pipe
            let mut pair = Some((side(master), side(slave)));
            match sched::with_process(|t| t.caps.insert_both(&mut pair)) {
                Some((master, slave)) => {
                    f.x[1] = slave;
                    master
                }
                None => EMFILE,
            }
        }
        SYS_TTY_CONTROL => match cap_of(a0) {
            Some(Cap {
                obj: Obj::Tty(end),
                rights,
                ..
            }) if rights & (ipc::R_SEND | ipc::R_RECV | ipc::R_CONTROL) != 0 => {
                end.control(rights, a1, a2)
            }
            Some(_) => ENOTTY,
            None => EBADF,
        },
        SYS_CONSOLE_CAP => {
            // a0 = 0 for input, 1 for output. Neither can be made from nothing: the result is a copy
            // of a capability for it that the caller already holds and may pass on (R_GRANT), and
            // EPERM without one. The copy has a handle, to be given to a child as a stream.
            if confined() {
                return f.x[0] = EPERM;
            }
            let (input, output) = (ipc::R_RECV | ipc::R_GRANT, ipc::R_SEND | ipc::R_GRANT);
            let held = match a0 {
                0 => sched::held(|caps| caps.console_input(input)),
                1 => sched::held(|caps| caps.console_output(output)),
                _ => return f.x[0] = EINVAL,
            };
            match held {
                Some(c) => add_cap_emfile(c),
                None => EPERM,
            }
        }
        SYS_STREAM_WRITE => {
            // a0 = stream capability (pipe write end, terminal or console output), a1/a2 = data, a3 = timeout
            // in ms (0 = do not wait, u64::MAX = forever). Returns how many bytes were taken (at
            // least 1 for a non-empty write; a pipe may take less than offered) or a negative error:
            // EPIPE when nobody reads the pipe any more.
            let Some(cap) = cap_of(a0) else {
                return f.x[0] = EBADF;
            };
            if cap.rights & ipc::R_SEND == 0 {
                return f.x[0] = EPERM;
            }
            if a2 > STREAM_MAX {
                return f.x[0] = EINVAL;
            }
            let deadline = match stream_deadline(a3) {
                Ok(d) => d,
                Err(e) => return f.x[0] = e,
            };
            let (a2, _io) = crate::mm::heap::io_len(a2);
            let Some(mut data) = user_read(a1, a2) else {
                return f.x[0] = EFAULT;
            };
            let r = match &cap.obj {
                Obj::Pipe(end) if end.is_write() => {
                    if data.is_empty() {
                        return f.x[0] = 0;
                    }
                    match crate::pipe::write(end, current_id(), &data, deadline) {
                        Ok(n) => n as u64,
                        Err(crate::pipe::PipeError::Killed) => EINTR,
                        Err(crate::pipe::PipeError::Timeout) => ETIMEDOUT,
                        Err(crate::pipe::PipeError::Broken) => EPIPE,
                        Err(crate::pipe::PipeError::Closed) => EBADF,
                    }
                }
                Obj::Tty(_) if data.is_empty() => 0,
                Obj::Tty(end) => end.write(&data, deadline).map_or_else(|e| e, |n| n as u64),
                Obj::Console(ipc::Console::Out) => {
                    crate::console::write_bytes(&data);
                    a2
                }
                _ => EBADF,
            };
            wipe(&mut data);
            r
        }
        SYS_STREAM_READ => {
            // a0 = stream capability (pipe read end, terminal or console input), a1/a2 = buffer, a3 =
            // timeout. Returns the number of bytes, 0 at end of file (not for the console), or a
            // negative error.
            let Some(cap) = cap_of(a0) else {
                return f.x[0] = EBADF;
            };
            if cap.rights & ipc::R_RECV == 0 {
                return f.x[0] = EPERM;
            }
            if a2 == 0 || a2 > CONSOLE_READ_MAX {
                return f.x[0] = EINVAL;
            }
            let deadline = match stream_deadline(a3) {
                Ok(d) => d,
                Err(e) => return f.x[0] = e,
            };
            // the buffer must be writable before anything is taken from the stream
            if !user_write(a1, &alloc::vec![0u8; a2 as usize]) {
                return f.x[0] = EFAULT;
            }
            let mut data = alloc::vec![0u8; a2 as usize];
            let n = match &cap.obj {
                Obj::Pipe(end) if !end.is_write() => {
                    match crate::pipe::read(end, current_id(), &mut data, deadline) {
                        Ok(n) => n,
                        Err(crate::pipe::PipeError::Killed) => return f.x[0] = EINTR,
                        Err(crate::pipe::PipeError::Timeout) => return f.x[0] = ETIMEDOUT,
                        Err(_) => return f.x[0] = EBADF,
                    }
                }
                Obj::Tty(end) => match end.read(&mut data, deadline) {
                    Ok(n) => n,
                    Err(e) => return f.x[0] = e,
                },
                Obj::Console(ipc::Console::In) => match crate::console::read(&mut data, deadline) {
                    Ok(n) => n,
                    Err(crate::console::ReadError::Lost) => return f.x[0] = EOVERFLOW,
                    Err(crate::console::ReadError::Timeout) => return f.x[0] = ETIMEDOUT,
                    Err(crate::console::ReadError::Killed) => return f.x[0] = EINTR,
                },
                _ => return f.x[0] = EBADF,
            };
            let copied = user_write(a1, &data[..n]);
            wipe(&mut data);
            if copied { n as u64 } else { EFAULT }
        }
        SYS_SHM_MAP_EXACT => {
            let Some(Cap {
                obj: Obj::Shm(shm),
                rights,
                ..
            }) = cap_of(a0)
            else {
                return f.x[0] = EBADF;
            };
            if a3 > 1 || a2 != shm.frames.len() as u64 {
                return f.x[0] = EINVAL;
            }
            let need = if a3 == 1 {
                ipc::R_MAP | ipc::R_WRITE
            } else {
                ipc::R_MAP
            };
            if rights & need != need {
                return f.x[0] = EPERM;
            }
            map_shm_for_caller(a1, &shm, a3 == 1)
        }
        SYS_SHM_UNMAP => {
            // a0 = the address a shared-memory object was mapped at in this process
            let ok = current_space().is_some_and(|s| s.lock().unmap_shm(a0 as usize));
            if ok { 0 } else { EINVAL }
        }
        SYS_WAIT => {
            // a0 = the timeout (0 only looks); a1 = flags: 2 (WUNTRACED) for stopped and 8
            // (WCONTINUED) for continued children too; a2 = which children: 0 = any, a pid, or
            // minus a group. Returns the child's pid in x0 and its exit status in x1. With flags x2
            // says what happened: 0 = it ended, 1 = it stopped (x1 = the signal), 2 = it continued.
            let deadline = match stream_deadline(a0) {
                Ok(d) => d,
                Err(e) => return f.x[0] = e,
            };
            if a1 & !(jobctl::WUNTRACED | jobctl::WCONTINUED) != 0 {
                return f.x[0] = EINVAL;
            }
            let which = match a2 as i64 {
                0 => Some(jobctl::Which::Any),
                pid @ 1.. => id_of(pid as u64).map(jobctl::Which::Process),
                group => id_of(group.unsigned_abs()).map(jobctl::Which::Group),
            };
            let Some(which) = which else {
                return f.x[0] = ECHILD;
            };
            match sched::wait_child(deadline, a1, which) {
                Ok((id, event)) => {
                    use jobctl::Change;
                    let (value, kind) = match event {
                        sched::Event::Ended(code) => (code, 0),
                        sched::Event::Changed(Change::Stopped(sig)) => (sig, 1),
                        sched::Event::Changed(Change::Continued) => (0, 2),
                    };
                    f.x[1] = value;
                    if a1 != 0 {
                        f.x[2] = kind;
                    }
                    500 + id as u64
                }
                Err(sched::WaitError::NoChild) => ECHILD,
                Err(sched::WaitError::Killed) => EINTR,
                Err(sched::WaitError::Timeout) => ETIMEDOUT,
            }
        }
        SYS_SLEEP => {
            if a0 > MAX_TIMEOUT_MS {
                return f.x[0] = EINVAL;
            }
            // A signal that arrives meanwhile ends the sleep: the handler runs on the way out. A process
            // that is stopped before it has seen the signal sleeps on until it continues
            let until = sched::deadline_after_ms(a0);
            loop {
                if sched::interrupted() {
                    break EINTR;
                }
                if sched::deadline_passed(Some(until)) {
                    break 0;
                }
                sched::sleep_until(until);
            }
        }
        SYS_KILL => {
            // a0 = pid of a process this one spawned, a1 = the signal: 0 or 9 ends the process (it
            // cannot refuse); another signal (1..31) is sent to it, and may be sent to the caller
            // itself. SIGCONT may be sent to every process of the caller's session and job
            let Some(id) = id_of(a0) else {
                return f.x[0] = ESRCH;
            };
            match a1 {
                0 | signal::SIGKILL => {
                    if sched::kill_child(sched::current_pid(), id) {
                        0
                    } else {
                        ESRCH
                    }
                }
                s if s < signal::NSIG as u64 => {
                    if sched::may_signal(sched::current_pid(), id, s) {
                        signal::raise(id, s);
                        0
                    } else {
                        ESRCH
                    }
                }
                _ => EINVAL,
            }
        }
        SYS_PROCESS_GROUP => process_group(a0, a1, a2),
        SYS_KILL_GROUP => kill_group(a0, a1),
        SYS_SIGACTION => match signal::set_action(a0, a1, a2, a3, f.x[4]) {
            Ok(old) => old,
            Err(_) => EINVAL,
        },
        SYS_SIGRETURN => signal::sigreturn(f),
        SYS_SIGALTSTACK => match signal::set_stack(a0, a1) {
            Ok(()) => 0,
            Err(_) => EINVAL,
        },
        SYS_SIGPROCMASK => match signal::set_mask(a0, a1) {
            Ok(old) => old,
            Err(_) => EINVAL,
        },
        SYS_KILL_JOB => {
            // a0 = pid of the head of a job this process started
            let Some(id) = a0.checked_sub(500).and_then(|i| u32::try_from(i).ok()) else {
                return f.x[0] = ESRCH;
            };
            match sched::kill_job(sched::current_pid(), id) {
                Some(n) => n as u64,
                None => ESRCH,
            }
        }
        SYS_PS => {
            // a0 = buffer, a1 = its size in bytes. Writes one psinfo record per user process the
            // caller may see (all of them for a system process, those of its own uid otherwise) and
            // returns how many; a buffer that cannot hold them all is an error (nothing is written).
            let procs = sched::user_snapshot();
            let need = procs.len() * psinfo::RECORD_SIZE;
            if a1 < need as u64 {
                return f.x[0] = ERANGE;
            }
            let mut out = alloc::vec![0u8; need];
            for (rec, (id, name, state, ticks, stopped)) in
                out.chunks_exact_mut(psinfo::RECORD_SIZE).zip(&procs)
            {
                let st = match state {
                    _ if *stopped => psinfo::STATE_STOPPED,
                    sched::State::Running => psinfo::STATE_RUNNING,
                    sched::State::Sleeping(_) => psinfo::STATE_SLEEPING,
                    sched::State::Blocked => psinfo::STATE_BLOCKED,
                    sched::State::Ready | sched::State::Dead => psinfo::STATE_READY,
                };
                if psinfo::PsEntry::new(500 + *id as u64, st, *ticks, name)
                    .encode(rec)
                    .is_err()
                {
                    return f.x[0] = EINVAL;
                }
            }
            if !user_write(a0, &out) {
                return f.x[0] = EFAULT;
            }
            procs.len() as u64
        }
        SYS_NET_INFO if !net_allowed() => EPERM,
        SYS_NET_PING if !net_allowed() => EPERM,
        SYS_NET_INFO => {
            // a0 = buffer, a1 = its size (at least net::INFO_LEN): ip, mask, gateway, dns, mac
            if a1 < crate::netdev::INFO_LEN as u64 {
                return f.x[0] = EINVAL;
            }
            match crate::netdev::info() {
                Ok(i) if user_write(a0, &i.encode()) => 0,
                Ok(_) => EFAULT,
                Err(e) => e as u64,
            }
        }
        SYS_NET_PING => {
            // a0 = IPv4 address as a big-endian u32, a1 = timeout in ms (1..=10000);
            // returns the round-trip time in ms or a negative errno
            match (u32::try_from(a0), a1) {
                (Ok(ip), 1..=10_000) => match crate::netdev::ping(ip.to_be_bytes(), a1) {
                    Ok(rtt) => rtt,
                    Err(e) => e as u64,
                },
                _ => EINVAL,
            }
        }
        SYS_SANDBOX_INFO => match a0 {
            0 => {
                let id = sched::with_current(|t| t.ident);
                f.x[1] = id.uid as u64 | (id.depth as u64) << 32;
                id.class.as_u64()
            }
            // pages the caller's job holds, and the job's limit
            1 => {
                let (used, limit) = sched::with_current(|t| (t.meter.used(), t.meter.limit()));
                f.x[1] = limit as u64;
                used as u64
            }
            // the syscall filter of a child of the caller: a1 = its pid, the mask comes back in
            // x1 (calls 0 to 63) and x2 (64 to 127)
            2 => {
                let mask = a1
                    .checked_sub(500)
                    .and_then(|i| u32::try_from(i).ok())
                    .and_then(|id| sched::filter_of_child(sched::current_pid(), id));
                match mask {
                    Some(m) => {
                        (f.x[1], f.x[2]) = sandbox::filter::halves(m);
                        0
                    }
                    None => ESRCH,
                }
            }
            // for the boot test, which compares them around what it runs: x0 = free frames, x1 = live
            // endpoints, x2 = live shared-memory objects
            #[cfg(feature = "selftest")]
            3 if sched::with_current(|t| t.ident.class == sandbox::Class::System) => {
                let (endpoints, shm) = ipc::live_objects();
                (f.x[1], f.x[2]) = (endpoints as u64, shm as u64);
                crate::mm::frame::free_count() as u64
            }
            // live processes that run as the uid a1, for the service that deletes accounts
            4 => match u32::try_from(a1) {
                _ if sched::with_current(|t| t.ident.class != sandbox::Class::System) => EPERM,
                Ok(uid) => sched::live_with_uid(uid) as u64,
                Err(_) => EINVAL,
            },
            _ => EINVAL,
        },
        // x0 = size in blocks, x1 = 1 for a read-only device
        SYS_BLK_OPEN => match blk_open() {
            Ok(claim) => {
                f.x[1] = u64::from(claim.read_only);
                claim.blocks
            }
            Err(e) => e,
        },
        SYS_SERVICE => service(a0, a1, (a2, a3), f.x[4]),
        SYS_UNIT_RECORD => {
            if a0 > 1 || a2 > sandbox::services::MAX_NAME as u64 {
                return f.x[0] = EINVAL;
            }
            let Some(raw) = user_read(a1, a2) else {
                return f.x[0] = EFAULT;
            };
            let name = sandbox::services::Name::new(&raw);
            let Some(name) = name.and(core::str::from_utf8(&raw).ok()) else {
                return f.x[0] = EINVAL;
            };
            crate::audit::unit(a0 == 1, name, a3 as u32, (a3 >> 32) as u32, f.x[4]);
            0
        }
        SYS_AUDIT => {
            let max = a1 as usize / audit::Event::SIZE;
            if !(1..=AUDIT_MAX).contains(&max) {
                return f.x[0] = EINVAL;
            }
            let deadline = match deadline_arg(a2) {
                Ok(d) => d,
                Err(e) => return f.x[0] = e,
            };
            // a record that is taken is gone, so the buffer is looked at first
            if !user_writable(a0, a1) {
                return f.x[0] = EFAULT;
            }
            let (events, lost) = crate::audit::take(max, deadline);
            let bytes: alloc::vec::Vec<u8> = events.iter().flat_map(|e| e.encode()).collect();
            if !user_write(a0, &bytes) {
                return f.x[0] = EFAULT;
            }
            f.x[1] = lost;
            events.len() as u64
        }
        SYS_BLK_READ | SYS_BLK_WRITE | SYS_BLK_FLUSH => {
            // a0 = first block, a1 = user buffer of a2 blocks of 4096 bytes, 1 <= a2 <= 16 (flush
            // takes no arguments)
            match blk_caller() {
                Ok(id) if crate::virtio_blk::holds(id) => {}
                Ok(_) => return f.x[0] = EPERM,
                Err(e) => return f.x[0] = e,
            }
            let bytes = match f.x[8] {
                SYS_BLK_FLUSH => 0,
                _ => match f.x[2] {
                    n @ 1..=16 => n as usize * blkdev::BLOCK_SIZE,
                    _ => return f.x[0] = EINVAL,
                },
            };
            match f.x[8] {
                SYS_BLK_FLUSH => match crate::virtio_blk::flush() {
                    Ok(()) => 0,
                    Err(e) => blk_err(e),
                },
                SYS_BLK_READ => {
                    let mut buf = alloc::vec![0u8; bytes];
                    match crate::virtio_blk::read_blocks(a0, &mut buf) {
                        Ok(()) if user_write(a1, &buf) => 0,
                        Ok(()) => EFAULT,
                        Err(e) => blk_err(e),
                    }
                }
                _ => match user_read(a1, bytes as u64) {
                    Some(d) => match crate::virtio_blk::write_blocks(a0, &d) {
                        Ok(()) => 0,
                        Err(e) => blk_err(e),
                    },
                    None => EFAULT,
                },
            }
        }
        SYS_NET_DROP => {
            // gives up the right to create sockets, resolve names and query the interface, for this
            // process and everything it spawns from now on; sockets it already holds keep moving
            // data but can no longer connect, bind or listen
            sched::with_process(|t| {
                t.net_ok = false;
                t.caps.strip_socket_rights(ipc::R_CONNECT);
            });
            0
        }
        SYS_SOCKET => {
            if !net_allowed() {
                return f.x[0] = EPERM;
            }
            // reserve the capability slot first: a socket that cannot be handed out is not created
            if !sched::with_process(|t| t.caps.has_free()) {
                return f.x[0] = ENOMEM;
            }
            let new = match a0 {
                0 => crate::netdev::sock_open(),
                1 => crate::netdev::sock_open_udp(),
                _ => return f.x[0] = EINVAL,
            };
            match new {
                Ok(s) => add_cap(socket_cap(s, u8::MAX)),
                Err(e) => e as u64,
            }
        }
        SYS_CONNECT | SYS_BIND => {
            // a0 = socket, a1 = IPv4 address (big-endian u32), a2 = port, a3 = timeout (connect only)
            let s = match sock_cap(a0, ipc::R_CONNECT) {
                Ok(s) => s,
                Err(e) => return f.x[0] = e,
            };
            // also for a capability received or inherited: reaching out needs network access
            if !net_allowed() {
                return f.x[0] = EPERM;
            }
            let (Ok(ip), Ok(port)) = (u32::try_from(a1), u16::try_from(a2)) else {
                return f.x[0] = EINVAL;
            };
            if f.x[8] == SYS_BIND {
                return f.x[0] = match crate::netdev::sock_bind(&s, ip.to_be_bytes(), port) {
                    Ok(()) => 0,
                    Err(e) => e as u64,
                };
            }
            let deadline = match net_deadline(a3) {
                Ok(d) => d,
                Err(e) => return f.x[0] = e,
            };
            match crate::netdev::sock_connect(&s, (ip.to_be_bytes(), port), deadline) {
                Ok(()) => 0,
                Err(e) => e as u64,
            }
        }
        SYS_LISTEN => {
            let s = match sock_cap(a0, ipc::R_CONNECT) {
                Ok(s) => s,
                Err(e) => return f.x[0] = e,
            };
            if !net_allowed() {
                return f.x[0] = EPERM;
            }
            match crate::netdev::sock_listen(&s, a1 as usize) {
                Ok(()) => 0,
                Err(e) => e as u64,
            }
        }
        SYS_ACCEPT => {
            // a0 = listener, a1 = timeout; returns the new socket's handle, its peer address in x1
            // (big-endian u32) and port in x2
            let s = match sock_cap(a0, ipc::R_RECV) {
                Ok(s) => s,
                Err(e) => return f.x[0] = e,
            };
            // the connection's socket gets no right the listener capability does not have, and if that was
            // lent goes back with it
            let Some(listener) = cap_of(a0) else {
                return f.x[0] = EBADF; // closed by another thread just now
            };
            if !sched::with_process(|t| t.caps.has_free()) {
                return f.x[0] = ENOMEM;
            }
            let deadline = match net_deadline(a1) {
                Ok(d) => d,
                Err(e) => return f.x[0] = e,
            };
            match crate::netdev::sock_accept(&s, deadline) {
                Ok((c, (ip, port))) => {
                    f.x[1] = u64::from(u32::from_be_bytes(ip));
                    f.x[2] = u64::from(port);
                    add_cap(Cap {
                        loan: listener.loan,
                        ..socket_cap(c, listener.rights)
                    })
                }
                Err(e) => e as u64,
            }
        }
        SYS_SOCK_SEND => {
            let s = match sock_cap(a0, ipc::R_SEND) {
                Ok(s) => s,
                Err(e) => return f.x[0] = e,
            };
            if (a2 == 0 && !s.is_udp()) || a2 > SOCK_IO_MAX {
                return f.x[0] = EINVAL;
            }
            // a datagram is not sent in parts
            if s.is_udp() && a2 > net::udp_sock::MAX_DATA as u64 {
                return f.x[0] = EMSGSIZE;
            }
            let to = match f.x[4] {
                0 => None,
                v if v >> 48 == 0 => Some((((v >> 16) as u32).to_be_bytes(), v as u16)),
                _ => return f.x[0] = EINVAL,
            };
            // to choose where a datagram goes is to reach out, as SYS_CONNECT is: who may not make
            // that call may not do it this way either
            let may_connect =
                || sched::with_process(|t| sandbox::filter::allows(t.filter, SYS_CONNECT));
            if to.is_some()
                && (sock_cap(a0, ipc::R_CONNECT).is_err() || !net_allowed() || !may_connect())
            {
                return f.x[0] = EPERM;
            }
            let (a2, _io) = crate::mm::heap::io_len(a2);
            let Some(data) = user_read(a1, a2) else {
                return f.x[0] = EFAULT;
            };
            let deadline = match net_deadline(a3) {
                Ok(d) => d,
                Err(e) => return f.x[0] = e,
            };
            match crate::netdev::sock_send(&s, &data, to, deadline) {
                Ok(n) => n as u64,
                Err(e) => e as u64,
            }
        }
        SYS_SOCK_RECV => {
            let s = match sock_cap(a0, ipc::R_RECV) {
                Ok(s) => s,
                Err(e) => return f.x[0] = e,
            };
            if a2 == 0 || a2 > SOCK_IO_MAX {
                return f.x[0] = EINVAL;
            }
            // no datagram is longer: the rest of the buffer stays as it is
            let a2 = if s.is_udp() {
                a2.min(net::udp_sock::MAX_DATA as u64)
            } else {
                a2
            };
            let (a2, _io) = crate::mm::heap::io_len(a2);
            // the buffers must be writable before anything is consumed
            let about = f.x[4];
            if !user_write(a1, &alloc::vec![0u8; a2 as usize])
                || (about != 0 && !user_write(about, &[0; 12]))
            {
                return f.x[0] = EFAULT;
            }
            let deadline = match net_deadline(a3) {
                Ok(d) => d,
                Err(e) => return f.x[0] = e,
            };
            let mut buf = alloc::vec![0u8; a2 as usize];
            match crate::netdev::sock_recv(&s, &mut buf, deadline) {
                Ok((n, r)) => {
                    let mut b = [0u8; 12];
                    if let Some(r) = r {
                        b[..4].copy_from_slice(&r.from.0);
                        b[4..6].copy_from_slice(&r.from.1.to_le_bytes());
                        b[8..].copy_from_slice(&(r.len as u32).to_le_bytes());
                    }
                    if user_write(a1, &buf[..n]) && (about == 0 || user_write(about, &b)) {
                        n as u64
                    } else {
                        EFAULT // another thread unmapped it meanwhile
                    }
                }
                Err(e) => e as u64,
            }
        }
        SYS_SHUTDOWN => match sock_cap(a0, ipc::R_SEND) {
            Ok(s) => match crate::netdev::sock_shutdown(&s) {
                Ok(()) => 0,
                Err(e) => e as u64,
            },
            Err(e) => e,
        },
        SYS_GETRANDOM => {
            let mut buf = [0u8; crate::entropy::MAX];
            let len = a1 as usize;
            if a1 == 0 || len > buf.len() {
                return f.x[0] = EINVAL;
            }
            let r = match crate::entropy::fill(&mut buf[..len]) {
                Ok(()) if user_write(a0, &buf[..len]) => a1,
                Ok(()) => EFAULT,
                Err(net::rng::EntropyError::NoSource) => ENOTSUP,
                Err(_) => EINVAL,
            };
            buf.fill(0);
            core::hint::black_box(&buf);
            r
        }
        SYS_RESOLVE => {
            // a0/a1 = host name, a2 = timeout; returns the IPv4 address as a big-endian u32
            if !net_allowed() {
                return f.x[0] = EPERM;
            }
            if a1 == 0 || a1 > 253 {
                return f.x[0] = EINVAL;
            }
            let Some(raw) = user_read(a0, a1) else {
                return f.x[0] = EFAULT;
            };
            let Ok(name) = core::str::from_utf8(&raw) else {
                return f.x[0] = EINVAL;
            };
            let deadline = match net_deadline(a2) {
                Ok(d) => d,
                Err(e) => return f.x[0] = e,
            };
            match crate::netdev::sock_resolve(name, deadline) {
                Ok(ip) => u64::from(u32::from_be_bytes(ip)),
                Err(e) => e as u64,
            }
        }
        _ => ENOSYS,
    };
}

fn spawn_fail_errno(name: &str, why: sched::SpawnFail) -> u64 {
    spawn_error(
        name,
        match why {
            sched::SpawnFail::Full => crate::proc::SpawnError::TooManyProcesses,
            sched::SpawnFail::NoMemory => crate::proc::SpawnError::NoMemory,
            sched::SpawnFail::Denied(d) => crate::proc::SpawnError::Denied(d),
            sched::SpawnFail::Quota(r) => crate::proc::SpawnError::Quota(r),
            sched::SpawnFail::Killed => crate::proc::SpawnError::Killed,
            sched::SpawnFail::NoGroup => crate::proc::SpawnError::NoGroup,
        },
    )
}

/// SYS_THREAD (see the constant).
fn thread_call(f: &Frame) -> u64 {
    let (op, a1, a2, a3, a4) = (f.x[0], f.x[1], f.x[2], f.x[3], f.x[4]);
    match op {
        0 => {
            let in_user = |a: u64| {
                (crate::mm::uspace::USER_LO as u64..crate::mm::uspace::USER_HI as u64).contains(&a)
            };
            if !in_user(a1) || !in_user(a2) || !a2.is_multiple_of(16) || a1 % 4 != 0 {
                return EINVAL;
            }
            let Some(space) = current_space() else {
                return EINVAL;
            };
            // the word that is cleared at the end must be writable now: an error there is the caller's
            if a4 != 0 && (!a4.is_multiple_of(4) || !space.lock().ensure(a4 as usize, 4, true)) {
                return EFAULT;
            }
            let (name, net_ok) = sched::with_process(|t| (t.name.clone(), t.net_ok));
            match sched::spawn_thread(
                &name,
                sched::UserInit {
                    entry: a1 as usize,
                    sp: a2 as usize,
                    args: (a3 as usize, 0),
                    net_ok,
                    share: Some(space),
                    clear_tid: a4,
                    ..Default::default()
                },
            ) {
                Ok(id) => 500 + id as u64,
                Err(sched::SpawnFail::Full | sched::SpawnFail::Denied(_)) => EAGAIN,
                Err(sched::SpawnFail::Killed) => EINTR,
                Err(_) => ENOMEM,
            }
        }
        1 => {
            if !sched::with_current(|t| t.is_thread) {
                return EINVAL;
            }
            sched::exit_current(0)
        }
        2 => 500 + current_id() as u64,
        // a1 = a thread of this process, a2 = the signal (1..31, not SIGKILL or SIGSTOP)
        3 => {
            if !(1..signal::NSIG as u64).contains(&a2)
                || matches!(a2, signal::SIGKILL | signal::SIGSTOP)
            {
                return EINVAL;
            }
            let id = a1.checked_sub(500).and_then(|i| u32::try_from(i).ok());
            if id.is_some_and(|id| signal::raise_thread(id, a2)) {
                0
            } else {
                ESRCH
            }
        }
        _ => EINVAL,
    }
}

/// SYS_FUTEX (see the constant).
fn futex_call(f: &Frame) -> u64 {
    let (op, addr, v, timeout) = (f.x[0], f.x[1] as usize, f.x[2], f.x[3]);
    let Some(space) = current_space() else {
        return EINVAL;
    };
    match op {
        0 => {
            let deadline = match deadline_arg(timeout) {
                Ok(d) => d,
                Err(e) => return e,
            };
            match crate::futex::wait(&space, addr, v as u32, deadline) {
                Ok(()) => 0,
                Err(crate::futex::WaitError::Fault) => EFAULT,
                Err(crate::futex::WaitError::Changed) => EAGAIN,
                Err(crate::futex::WaitError::TimedOut) => ETIMEDOUT,
                Err(crate::futex::WaitError::Killed) => EINTR,
                Err(crate::futex::WaitError::Full) => ENOMEM,
            }
        }
        1 => match crate::futex::wake(&space, addr, v.min(u32::MAX as u64) as usize) {
            Some(n) => n as u64,
            None => EFAULT,
        },
        _ => EINVAL,
    }
}

/// SYS_FORK (see the constant). The child goes through the same checks as a spawn: the spawn policy,
/// the job's limits, and its memory is charged to the job like a new image.
fn fork_current(f: &Frame) -> u64 {
    let name = sched::with_current(|t| t.name.clone());
    if let Err(why) = sched::spawn_precheck(&name, sched::Origin::Process) {
        return spawn_fail_errno(&name, why);
    }
    let Some(space) = current_space() else {
        return EINVAL;
    };
    let Some(child) = space.lock().fork() else {
        return ENOMEM;
    };
    let mut ctx = alloc::boxed::Box::new(sched::UserCtx {
        x: [0; 31],
        elr: f.elr,
        spsr: f.spsr,
        sp_el0: 0,
        tpidr_el0: 0,
        fp: sched::FpState::ZERO,
    });
    ctx.x.copy_from_slice(&f.x);
    ctx.x[0] = 0;
    // SAFETY: reads the user stack pointer and thread pointer registers of the calling thread.
    unsafe {
        core::arch::asm!("mrs {}, sp_el0", out(reg) ctx.sp_el0, options(nomem, nostack));
        core::arch::asm!("mrs {}, tpidr_el0", out(reg) ctx.tpidr_el0, options(nomem, nostack));
    }
    sched::fp_capture(&mut ctx.fp);
    let (net_ok, table) = sched::with_process(|t| (t.net_ok, t.caps.duplicate()));
    let pages = child.owned_pages();
    match sched::spawn_user(
        &name,
        alloc::boxed::Box::new(child),
        sched::UserInit {
            net_ok,
            image_pages: pages,
            ctx: Some(ctx),
            table: Some(table),
            ..Default::default()
        },
        alloc::vec::Vec::new(),
        sched::Origin::Process,
    ) {
        Ok(id) => 500 + id as u64,
        Err(why) => spawn_fail_errno(&name, why),
    }
}

/// SYS_EXEC (see the constant).
fn exec_current(f: &mut Frame) -> u64 {
    let (ptr, len, args_ptr, args_len) = (f.x[0], f.x[1], f.x[2], f.x[3]);
    if len > spawnargs::MAX_IMAGE as u64 || args_len > spawnargs::MAX_BYTES as u64 {
        return E2BIG;
    }
    let Some(args) = user_read(args_ptr, args_len) else {
        return EFAULT;
    };
    // an image from memory is named by an absolute path, which keeps it from claiming the name of an
    // embedded program; an embedded program is named by its own name
    let parsed = spawnargs::parse(&args).ok();
    let name = if len == 0 {
        parsed
            .as_ref()
            .and_then(|a| a.get(0))
            .filter(|n| !n.is_empty() && !n.chars().any(char::is_control))
    } else {
        parsed.as_ref().and_then(spawnargs::image_name)
    };
    let Some(name) = name else {
        return EINVAL;
    };
    let system = sched::with_current(|t| t.ident.class == sandbox::Class::System);
    if sandbox::is_system_program(name) && !system {
        return EPERM;
    }
    // under another name it would not be held to what it may start
    if sched::with_process(|t| t.name == sandbox::SERVICE_MANAGER) {
        return EPERM;
    }
    let _permit = match crate::mm::heap::admit_copy(len as usize, system) {
        Some(p) => p,
        None => return ENOMEM,
    };
    let image;
    let data: &[u8] = if len == 0 {
        match crate::proc::find_program(name) {
            Some(d) => d,
            None => return ENOENT,
        }
    } else {
        match user_read(ptr, len) {
            Some(i) => {
                image = i;
                &image
            }
            None => {
                return if user_readable(ptr, len) {
                    ENOMEM
                } else {
                    EFAULT
                };
            }
        }
    };
    let rest = &args[name.len() + 1..];
    let elf = match crate::proc::parse_image(data) {
        Ok(e) => e,
        Err(e) => return spawn_error(name, e),
    };
    let mut img = match crate::proc::build_image(&elf, rest, sched::Origin::Process) {
        Ok(i) => i,
        Err(e) => return spawn_error(name, e),
    };
    // the exact size of the new image replaces the old one's charge
    let (meter, class) = sched::with_current(|t| (t.meter.clone(), t.ident.class));
    let charge = match sandbox::quota::Charge::new(
        meter,
        img.pages,
        crate::mm::frame::free_count(),
        class != sandbox::Class::System,
    ) {
        Ok(c) => c,
        Err(r) => return spawn_error(name, crate::proc::SpawnError::Quota(r)),
    };
    img.hold = None;
    // the new program is built: now the other threads, which run in the old space, are ended
    if !sched::become_only_thread() {
        return EINTR;
    }
    let filter = utilspec::is_utility(name).then(|| sandbox::filter::for_utility(name));
    let crate::proc::Image {
        space,
        sp,
        args,
        entry,
        ..
    } = img;
    let old = sched::replace_image(space, name, Some(charge), filter);
    // the return enters the new program, with the argument block in x0 and x1 and nothing else
    f.x = [0; 31];
    f.x[1] = args.1 as u64;
    f.elr = entry as u64;
    f.spsr = 0;
    // SAFETY: sets the user stack pointer the return will use; sp is in the new, mapped stack.
    unsafe { core::arch::asm!("msr sp_el0, {}", in(reg) sp as u64, options(nomem, nostack)) };
    drop(old);
    args.0 as u64
}

fn vm_errno(e: crate::mm::uspace::VmError) -> u64 {
    use crate::mm::uspace::VmError;
    match e {
        VmError::Invalid => EINVAL,
        VmError::NoSpace => ENOMEM,
        VmError::Exists => EEXIST,
        VmError::NotMapped => ENOMEM,
    }
}

/// Tries to answer a fault of the current process by mapping the page it touched (see
/// [crate::mm::uspace::AddrSpace::resolve]); true if the instruction can run again.
fn resolve_fault(ec: u64, esr: u64, far: u64) -> bool {
    use crate::mm::uspace::Access;
    // a translation fault (0b0001xx) or a permission fault (0b0011xx), and for data aborts what it was
    let dfsc = esr & 0x3f;
    if dfsc & 0x3c != 0x04 && dfsc & 0x3c != 0x0c {
        return false;
    }
    let acc = match ec {
        0x20 => Access::Exec,
        0x24 if esr & (1 << 6) != 0 => Access::Write,
        0x24 => Access::Read,
        _ => return false,
    };
    let Some(space) = current_space() else {
        return false;
    };
    let done = space.lock().resolve(far as usize, acc);
    if !done {
        audit_page(&space, 0);
    }
    done
}

/// Leaves a record if the process touched a page that its job has no quota left for, itself, by a buffer
/// it gave to the call `call`, or by a signal whose frame goes there.
pub fn audit_page(space: &spin::Mutex<AddrSpace>, call: u64) {
    let refused = space.lock().take_refused();
    if let Some(page) = refused {
        crate::audit::record(Kind::Memory, call, page as u64);
    }
}

/// Called from the vector of interrupts taken in user mode, after the interrupt was handled, with the
/// registers it saved: a signal that arrived for a program that makes no system calls runs now.
#[unsafe(no_mangle)]
extern "C" fn lower_irq_tail(f: *mut Frame) {
    // SAFETY: the vector stub passes a pointer to the register frame it just saved on this stack.
    let f = unsafe { &mut *f };
    signal::leave_kernel(f, None);
}

/// System calls that are made again after a handler with SA_RESTART cut them short: those that wait
/// for somebody else and have changed nothing when they fail with EINTR.
fn restartable(call: u64) -> bool {
    matches!(
        call,
        SYS_SEND
            | SYS_RECV
            | SYS_RECV_REPLY
            | SYS_CALL
            | SYS_WAIT
            | SYS_STREAM_READ
            | SYS_STREAM_WRITE
            | SYS_CONSOLE_READ
            | SYS_ACCEPT
            | SYS_SOCK_SEND
            | SYS_SOCK_RECV
            | SYS_TTY_CONTROL
    )
}

/// Leaves a record if the call `call` with the first argument `a0` was refused for want of authority.
/// The one place for that, whichever check refused it. (Quotas and refused spawns are recorded where they
/// are found, since their error numbers have other causes too; a spawn that is EPERM leaves both records.)
fn audit_refusal(call: u64, a0: u64, result: u64) {
    match result {
        // no result of its own: x0 is what the interrupted code had there
        _ if call == SYS_SIGRETURN => {}
        EFAULT => {
            if let Some(space) = current_space() {
                audit_page(&space, call);
            }
        }
        EPERM => {
            let allowed = sched::with_process(|t| sandbox::filter::allows(t.filter, call));
            let kind = if allowed {
                Kind::Denied
            } else {
                Kind::Filtered
            };
            crate::audit::record(kind, call, 0);
        }
        // a process that is there, but not the caller's to end; one that has ended is no refusal
        ESRCH if matches!(call, SYS_KILL | SYS_KILL_JOB) => {
            if id_of(a0).is_some_and(sched::is_live_process) {
                crate::audit::record(Kind::Kill, call, a0);
            }
        }
        ESRCH if call == SYS_KILL_GROUP => {
            if id_of(a0).is_some_and(sched::is_live_group) {
                crate::audit::record(Kind::Kill, call, a0);
            }
        }
        _ => {}
    }
}

/// Called from the lower-EL synchronous vector with a pointer to the saved registers.
#[unsafe(no_mangle)]
extern "C" fn lower_sync_handler(f: *mut Frame) {
    // SAFETY: the vector stub passes a pointer to the register frame it just saved on this stack.
    let f = unsafe { &mut *f };
    let esr: u64;
    // SAFETY: reading ESR_EL1 has no side effects.
    unsafe { core::arch::asm!("mrs {}, esr_el1", out(reg) esr, options(nomem, nostack)) };
    let ec = esr >> 26;
    if ec == 0x15 {
        let (call, a0) = (f.x[8], f.x[0]);
        dispatch(f);
        // the wait of a call ends early for a signal, which is EINTR, and for a capability that was taken
        // back, which has been a closed handle since. SYS_CALL makes a missing answer of both
        let ended = f.x[0] == EINTR || call == SYS_CALL && f.x[0] == ETIMEDOUT;
        if sched::done_with_caps() && ended {
            f.x[0] = EBADF;
        }
        audit_refusal(call, a0, f.x[0]);
        // a futex wait without a timeout as well (one with a timeout would start it afresh)
        let again = restartable(call) || call == SYS_FUTEX && a0 == 0 && f.x[3] == u64::MAX;
        let restart = (f.x[0] == EINTR && again).then_some(a0);
        // a process killed while it waited exits here, with its kernel stack fully unwound
        signal::leave_kernel(f, restart);
        return;
    }
    let far: u64;
    // SAFETY: reading FAR_EL1 has no side effects.
    unsafe { core::arch::asm!("mrs {}, far_el1", out(reg) far, options(nomem, nostack)) };
    // for any other exception the register still holds the address of an earlier fault
    let far = if matches!(ec, 0x20 | 0x24) { far } else { 0 };
    if resolve_fault(ec, esr, far) {
        signal::leave_kernel(f, None);
        return;
    }
    // an access the program's memory does not allow (or that there is no memory left for) is its
    // SIGSEGV handler's business, if it has one
    if matches!(ec, 0x20 | 0x24) && signal::deliver_fault(f, far) {
        signal::leave_kernel(f, None);
        return;
    }
    report(format_args!(
        "user fault in pid {}: EC={:#x} ESR={:#x} ELR={:#x} FAR={:#x} - process killed",
        500 + sched::current_pid(),
        ec,
        esr,
        f.elr,
        far
    ));
    if let Some(space) = current_space() {
        audit_page(&space, 0); // no memory for a signal handler's frame
    }
    crate::audit::record(Kind::Fault, 0, far);
    #[cfg(feature = "selftest")]
    USER_FAULTS.fetch_add(1, Ordering::Relaxed);
    sched::exit_process(sched::EXIT_FAULT)
}
