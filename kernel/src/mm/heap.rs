//! Kernel heap exhaustion as an error.
//!
//! The kernel's own allocations are infallible: one that fails is a panic. So unprivileged
//! processes are stopped well before the heap is empty. While less than [RESERVE] is free, the
//! system calls that create something that lives on in the heap fail with ENOMEM for every process
//! that is not a system process. System processes and kernel threads keep the reserve.
//!
//! What unprivileged processes can still take once that has happened, at most (with 128
//! unprivileged processes of 64 capability slots each, so fewer than 8500 live objects: an
//! unprivileged process lives in a job that a system process started, and a job has at most
//! sandbox::MAX_JOB_PROCS = 32 processes, so this is four full jobs; the scheduler itself holds
//! MAX_THREADS = 1024, the rest being system processes, which keep the reserve):
//! - a call that was admitted just before, on each of the 8 CPUs: the largest is a spawn from a
//!   file, the 1 MiB image plus bookkeeping: about 9 MiB (and the image copy is fallible);
//! - one I/O buffer of at most 64 KiB per process that is inside a read, write, send or receive:
//!   8 MiB;
//! - per process, the list of endpoints it has received on: 8500 entries of 8 bytes, 7 MiB for all;
//! - per pipe or endpoint, its queue of waiting processes: 128 entries of 4 bytes, 4 MiB for all
//!   (the queue of waiting senders is given back when it empties, see [crate::ipc]);
//! - capability tables, exit records (64 per process) and messages in flight: under 1 MiB.
//!
//! That is under 30 MiB. The one structure that grew with neither a capability slot nor a quota
//! page was an address space's list of shared-memory mappings, which is why those are limited
//! ([super::uspace::MAX_SHM_MAPPINGS]: 128 unprivileged processes x 1024 mappings x 16 bytes = 2 MiB).
//!
//! Free bytes are not contiguous bytes. Buffers whose size a caller chooses above 64 KiB (user
//! memory copied in, program images) are therefore allocated fallibly as well.
use crate::syscall;

/// Free heap that only system processes and the kernel may eat into.
pub const RESERVE: usize = 32 * 1024 * 1024;

/// System calls that leave something new on the heap: endpoints, shared memory and its mappings,
/// processes, pipes and sockets.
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
