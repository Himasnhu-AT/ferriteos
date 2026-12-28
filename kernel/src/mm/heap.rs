//! Kernel heap exhaustion as an error.
//!
//! The kernel's own allocations are infallible: one that fails is a panic. So unprivileged
//! processes are stopped well before the heap is empty. While less than [RESERVE] is free, the
//! system calls that create something that lives on in the heap fail with ENOMEM for every process
//! that is not a system process. System processes and kernel threads keep the reserve.
//!
//! What unprivileged processes can still take once that has happened, at most. There are at most
//! [crate::sched::MAX_UNPRIVILEGED] = 128 of them (the scheduler refuses the 129th, whatever the jobs
//! hold: a job has at most sandbox::MAX_JOB_PROCS = 32 processes but the number of jobs is not limited
//! by itself), each with 64 capability slots, so fewer than 8500 live objects between them. They have
//! fewer than [crate::sched::MAX_THREADS] = 1024 threads between them, which share the capability table
//! of their process:
//! - a call that was admitted just before, on each of the 8 CPUs: about 1 MiB of bookkeeping (a
//!   program image copied from the caller is counted below);
//! - one I/O buffer per thread that is inside a read, write, send or receive: 4 KiB each, 4 MiB, and
//!   8 MiB for all the larger ones together ([io_len], [io_datagram]). A thread that waits for a socket
//!   has none;
//! - per thread, the endpoints it has received on: 256 entries of 8 bytes, 2 MiB for all, and as many
//!   entries of 4 bytes in two lists of the endpoints (at most four times what is in use): 8 MiB;
//! - the queues of waiting threads of pipes and endpoints: a thread waits in one at a time, and a queue
//!   gives memory back as it empties, so 1024 entries of under 100 bytes, four times over: under 1 MiB;
//! - thread records, capability tables, exit records (64 per process) and messages in flight: 3 MiB;
//! - a program image copied from the caller (up to 32 MiB), which is [admit_copy]ed: it is only
//!   made while its size and all the copies in progress still leave the reserve free.
//!
//! That is under 28 MiB besides the image copies. The one structure that grew with neither a
//! capability slot nor a quota page was an address space's list of shared-memory mappings, which is
//! why those are limited ([super::uspace::MAX_SHM_MAPPINGS]: 128 unprivileged processes x 1024
//! mappings x 16 bytes = 2 MiB). The same holds for the address space's list of memory regions
//! ([super::uspace::MAX_REGIONS], 256 entries of a few tens of bytes per process) and a thread's
//! saved state (one box of under 1 KiB).
//!
//! The socket tables are not in that sum: 288 TCP sockets with their buffers (9 MiB) and 64 UDP
//! sockets with their queues (4 MiB), and the room for 8 packets that arrive in fragments (512 KiB),
//! are allocated once, at boot, and neither programs nor peers can make them grow (see netdev). What a
//! socket adds is one handle, which is an object behind a capability slot like the others. Who may
//! have how many sockets is limited by process and by job (sandbox::quota).
//!
//! Free bytes are not contiguous bytes. Buffers whose size a caller chooses above 64 KiB (user
//! memory copied in, program images) are therefore allocated fallibly as well.
use crate::syscall;
use core::sync::atomic::AtomicUsize;
use core::sync::atomic::Ordering::AcqRel;

/// Free heap that only system processes and the kernel may eat into.
pub const RESERVE: usize = 32 * 1024 * 1024;

/// Bytes of program images being copied for unprivileged callers right now.
static COPYING: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Permission to copy `len` bytes into the heap, held while they are there. Dropping it gives the
/// bytes back to the count.
pub struct CopyPermit(usize);

impl Drop for CopyPermit {
    fn drop(&mut self) {
        COPYING.fetch_sub(self.0, core::sync::atomic::Ordering::AcqRel);
    }
}

/// Lets a copy of `len` bytes (a program image from a caller) go ahead if the heap can take it and
/// all the copies already under way and still keep the [RESERVE] free; a system process may use the
/// reserve. The count is raised before the check, so that copies started together on several CPUs
/// cannot each find room for themselves and together eat the reserve.
pub fn admit_copy(len: usize, system: bool) -> Option<CopyPermit> {
    use core::sync::atomic::Ordering::AcqRel;
    let total = COPYING.fetch_add(len, AcqRel).saturating_add(len);
    let permit = CopyPermit(len);
    if system || crate::ALLOC.free() >= RESERVE.saturating_add(total) {
        Some(permit)
    } else {
        None // dropped: the count goes back
    }
}

/// I/O buffers up to this size need no permission: one per thread is under 4 MiB in all.
const IO_SMALL: usize = 4096;
/// Bytes of larger I/O buffers that unprivileged threads can hold together, for reads and writes that
/// can be done in part ([io_len]) and for datagrams, which cannot ([io_datagram]). They are counted
/// apart: a write may wait for a long time with its buffer, a datagram has one only while it is copied.
const IO_LARGE_MAX: usize = 7 * 1024 * 1024;
pub const IO_DATAGRAM_MAX: usize = 1024 * 1024;
static IO_LARGE: AtomicUsize = AtomicUsize::new(0);
static IO_DATAGRAM: AtomicUsize = AtomicUsize::new(0);

/// The share a system call holds while its buffer exists. Keep it as long as the buffer.
pub struct IoPermit {
    of: &'static AtomicUsize,
    bytes: usize,
}

impl IoPermit {
    const NONE: IoPermit = IoPermit {
        of: &IO_LARGE,
        bytes: 0,
    };

    fn take(of: &'static AtomicUsize, most: usize, bytes: usize) -> Option<IoPermit> {
        let permit = IoPermit { of, bytes };
        // dropped if it is too much: the count goes back
        (of.fetch_add(bytes, AcqRel) + bytes <= most).then_some(permit)
    }
}

impl Drop for IoPermit {
    fn drop(&mut self) {
        self.of.fetch_sub(self.bytes, AcqRel);
    }
}

/// Whether the buffers of the current process are not counted: those of system processes. Takes the
/// scheduler lock.
pub fn io_exempt() -> bool {
    crate::sched::with_current(|t| t.ident.class == sandbox::Class::System)
}

/// How much of a read or write of `len` bytes the current thread may do in one go: all of it, or, when
/// the large buffers of unprivileged threads take up their share of the heap, [IO_SMALL] bytes (a short
/// count, which these calls may return at any time).
pub fn io_len(len: u64) -> (u64, IoPermit) {
    if len <= IO_SMALL as u64 {
        return (len, IoPermit::NONE);
    }
    io_len_for(len, io_exempt())
}

/// [io_len] for a caller that asked [io_exempt] before, because it holds a lock now.
pub fn io_len_for(len: u64, exempt: bool) -> (u64, IoPermit) {
    if len <= IO_SMALL as u64 || exempt {
        return (len, IoPermit::NONE);
    }
    match IoPermit::take(&IO_LARGE, IO_LARGE_MAX, len as usize) {
        Some(p) => (len, p),
        None => (IO_SMALL as u64, IoPermit::NONE),
    }
}

/// A share for a datagram of `len` bytes; `None` while others have too much. They give it back soon,
/// so the caller waits, without a share of its own.
pub fn io_datagram(len: usize, exempt: bool) -> Option<IoPermit> {
    if len <= IO_SMALL || exempt {
        return Some(IoPermit::NONE);
    }
    IoPermit::take(&IO_DATAGRAM, IO_DATAGRAM_MAX, len)
}

/// Bytes of large I/O buffers that exist now.
#[cfg(feature = "selftest")]
pub fn io_in_use() -> usize {
    use core::sync::atomic::Ordering::Acquire;
    IO_LARGE.load(Acquire) + IO_DATAGRAM.load(Acquire)
}

/// System calls that leave something new on the heap: endpoints, shared memory and its mappings,
/// processes, pipes, terminals and sockets.
fn creates(call: u64) -> bool {
    matches!(
        call,
        syscall::SYS_EP_CREATE
            | syscall::SYS_SHM_CREATE
            | syscall::SYS_SHM_MAP
            | syscall::SYS_SHM_MAP_EXACT
            | syscall::SYS_SPAWN
            | syscall::SYS_SPAWN_USER
            | syscall::SYS_SPAWN_CAPS
            | syscall::SYS_SPAWN_CAPS_USER
            | syscall::SYS_SPAWN_IMAGE
            | syscall::SYS_THREAD
            | syscall::SYS_FORK
            | syscall::SYS_PIPE
            | syscall::SYS_TTY_OPEN
            | syscall::SYS_SOCKET
            | syscall::SYS_ACCEPT
    )
}

/// Must system call `call` of the current process fail with ENOMEM to keep the reserve?
pub fn refuses(call: u64) -> bool {
    creates(call)
        && crate::ALLOC.free() < RESERVE
        && crate::sched::with_current(|t| t.ident.class != sandbox::Class::System)
}

/// Boot self-test: the heap is filled with ballast until little more than the reserve is free, and
/// heap-probe then uses up the rest from EL0. It checks what fails, what keeps working and that
/// everything works again once it has let go; reaching the end means the kernel did not panic.
#[cfg(feature = "selftest")]
pub fn selftest() {
    use alloc::vec::Vec;
    use core::sync::atomic::Ordering::Relaxed;
    /// What is left above the reserve for the probe to use up: about 30 pipes.
    const HEADROOM: usize = 160 * 1024;
    let mut ballast: Vec<Vec<u8>> = Vec::with_capacity(1024);
    for chunk in [1024 * 1024, 16 * 1024] {
        while crate::ALLOC.free() > RESERVE + HEADROOM + chunk {
            let mut block: Vec<u8> = Vec::new();
            if block.try_reserve_exact(chunk).is_err() || ballast.len() == ballast.capacity() {
                break;
            }
            ballast.push(block);
        }
    }
    let free = crate::ALLOC.free();
    assert!(
        (RESERVE..RESERVE + HEADROOM + 64 * 1024).contains(&free),
        "heap self-test: {free} bytes free after the ballast"
    );
    let ok0 = syscall::EXITS_OK.load(Relaxed);
    let id =
        crate::proc::spawn_demo("heap-probe").unwrap_or_else(|e| panic!("spawn heap-probe: {e}"));
    wait_exit(id);
    // and once more as a system process, with less than the reserve free
    while crate::ALLOC.free() >= RESERVE && ballast.len() < ballast.capacity() {
        let mut block: Vec<u8> = Vec::new();
        if block.try_reserve_exact(HEADROOM + 64 * 1024).is_err() {
            break;
        }
        ballast.push(block);
    }
    assert!(
        crate::ALLOC.free() < RESERVE,
        "heap self-test: still above the reserve"
    );
    let id = crate::proc::spawn_program_args("heap-probe", &["below"])
        .unwrap_or_else(|e| panic!("spawn heap-probe: {e}"));
    wait_exit(id);
    drop(ballast);
    // the probe, its unprivileged half and the probe below the reserve
    assert_eq!(
        syscall::EXITS_OK.load(Relaxed),
        ok0 + 3,
        "the heap probe failed (see its output above)"
    );
    crate::println!(
        "selftest: kernel heap exhaustion OK (ENOMEM for a user process at the {} MiB reserve, system processes unaffected, mappings limited)",
        RESERVE >> 20
    );
}

#[cfg(feature = "selftest")]
fn wait_exit(id: u32) {
    let t0 = crate::desktop::uptime_ms();
    while crate::sched::snapshot()
        .iter()
        .any(|t| t.0 == id && t.2 != crate::sched::State::Dead)
    {
        assert!(
            crate::desktop::uptime_ms() < t0 + 30_000,
            "the heap probe did not finish"
        );
        crate::sched::yield_now();
        crate::irq::wait();
    }
}
