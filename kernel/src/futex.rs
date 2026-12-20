//! Futexes: a word in user memory that threads wait on and are woken from.
//!
//! `wait(addr, expected)` sleeps only if the word still holds `expected` when the kernel looks, and the
//! look and the registration as a waiter happen under one lock; `wake(addr, n)` takes that lock to
//! remove waiters. So a wake that comes after the word was changed cannot be missed by a thread that
//! saw the old value: either it registered before the wake took the lock, and is woken, or it looks
//! after the change and does not sleep.
//!
//! What a word is called depends on what it lives in. A page of shared memory (mapped from a
//! shared-memory capability) is named by its physical address, so two processes that map the object
//! find each other. Anything else is named by the address space and the address: a page that is
//! shared copy-on-write after a fork changes its frame at the first write, and a word named by its
//! frame would be lost then.
use crate::mm::{PAGE, phys_to_virt, uspace::AddrSpace};
use crate::sched;
use alloc::{sync::Arc, vec::Vec};
use spin::Mutex;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Key {
    /// A word in memory two processes can share, by its physical address.
    Phys(usize),
    /// A word in one address space: (the space, the address).
    Private(usize, usize),
}

struct Waiter {
    key: Key,
    thread: u32,
}

/// Threads waiting, oldest first. Taken with interrupts masked, because a wake can come from a
/// thread that was preempted holding nothing else but is not allowed to be preempted holding this.
static WAITERS: Mutex<Vec<Waiter>> = Mutex::new(Vec::new());

/// Most threads that may wait at once: they live on the kernel heap.
pub const MAX_WAITERS: usize = sched::MAX_THREADS;

fn with_waiters<R>(f: impl FnOnce(&mut Vec<Waiter>) -> R) -> R {
    sched::without_irq(|| f(&mut WAITERS.lock()))
}

/// The name of the word at `addr` and where it is in memory right now (the page is mapped first).
fn key_of(space: &Arc<Mutex<AddrSpace>>, addr: usize) -> Option<(Key, usize)> {
    if !addr.is_multiple_of(4) {
        return None;
    }
    let mut s = space.lock();
    let pa = s.pa_of(addr, false)?;
    let key = if s.is_shared_page(addr & !(PAGE - 1)) {
        Key::Phys(pa)
    } else {
        Key::Private(Arc::as_ptr(space) as usize, addr)
    };
    Some((key, pa))
}

/// Why a wait ended without the word being woken.
#[derive(Debug, PartialEq, Eq)]
pub enum WaitError {
    /// The address is not a mapped, aligned word.
    Fault,
    /// The word did not hold the expected value.
    Changed,
    /// The time ran out.
    TimedOut,
    /// The process was killed.
    Killed,
    /// Too many waiters.
    Full,
}

/// Sleeps while the word at `addr` holds `expected`, until woken or until `deadline` (a tick count).
pub fn wait(
    space: &Arc<Mutex<AddrSpace>>,
    addr: usize,
    expected: u32,
    deadline: Option<u64>,
) -> Result<(), WaitError> {
    let (key, pa) = key_of(space, addr).ok_or(WaitError::Fault)?;
    let me = sched::with_current(|t| t.id);
    // pa is the address of the word itself (translation keeps the offset in the page)
    let word = phys_to_virt(pa) as *const u32;
    // the registration: look at the word and become a waiter in one hold of the lock
    let registered = with_waiters(|w| {
        // SAFETY: word is inside a mapped user frame (RAM in the kernel's linear map), 4-byte aligned.
        let now = unsafe { word.read_volatile() };
        // pairs with the release store of whoever changed it before waking
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        if now != expected {
            return Err(WaitError::Changed);
        }
        if w.len() >= MAX_WAITERS || w.try_reserve(1).is_err() {
            return Err(WaitError::Full);
        }
        // blocked before the lock is let go: a wake that removes the entry finds this thread asleep
        // (and a signal that is already waiting means no wait at all)
        if !sched::set_blocked_unless_signal(deadline) {
            return Err(WaitError::Killed);
        }
        w.push(Waiter { key, thread: me });
        Ok(())
    });
    registered?;
    loop {
        sched::block();
        // woken (the entry is gone), or not: time, a kill or an unrelated wake-up
        let state = with_waiters(|w| {
            let Some(i) = w.iter().position(|x| x.thread == me && x.key == key) else {
                return Some(Ok(()));
            };
            if sched::killed_user() || crate::signal::pending() {
                w.remove(i);
                return Some(Err(WaitError::Killed));
            }
            if sched::deadline_passed(deadline) {
                w.remove(i);
                return Some(Err(WaitError::TimedOut));
            }
            if !sched::set_blocked_unless_signal(deadline) {
                w.remove(i);
                return Some(Err(WaitError::Killed));
            }
            None
        });
        if let Some(r) = state {
            return r;
        }
    }
}

/// Wakes at most `count` threads waiting on the word at `addr`; returns how many, or None if the
/// address is not a mapped, aligned word.
pub fn wake(space: &Arc<Mutex<AddrSpace>>, addr: usize, count: usize) -> Option<usize> {
    let (key, _) = key_of(space, addr)?;
    let woken: Vec<u32> = with_waiters(|w| {
        let mut out = Vec::new();
        let mut i = 0;
        while i < w.len() && out.len() < count {
            if w[i].key == key {
                out.push(w.remove(i).thread);
            } else {
                i += 1;
            }
        }
        out
    });
    for &t in &woken {
        sched::wake(t);
    }
    Some(woken.len())
}

/// A thread that is joined has ended: its word gets 0 and the thread that waits on it wakes.
pub fn thread_ended(space: &Arc<Mutex<AddrSpace>>, addr: usize) {
    if addr.is_multiple_of(4) && space.lock().write(addr, &0u32.to_le_bytes()) {
        wake(space, addr, usize::MAX);
    }
}

/// Number of threads waiting (boot test).
#[cfg(feature = "selftest")]
pub fn waiting() -> usize {
    with_waiters(|w| w.len())
}
