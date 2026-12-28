//! Kernel pipes: a bounded byte stream between processes, held by two capabilities (a read end and
//! a write end). The rules (ordering, backpressure, end of file, broken pipe) are the host-tested
//! [pipe::Pipe] state machine; this module only parks and wakes processes around it.
//!
//! An end is closed when the last capability that refers to it is gone: the creator's copy, the
//! copies handed to children at spawn, and the ones that died with their process. So a reader sees
//! end of file exactly when every writer process has exited or closed its copy, and a writer gets
//! "broken pipe" exactly when every reader is gone. Closing happens in [End]'s Drop, which takes
//! the scheduler lock to wake the peer: a capability must therefore never be dropped while the
//! scheduler lock is held (the capability table hands capabilities back instead of dropping them).
use crate::ipc::ObjectCharge;
use crate::sched;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use pipe::{Pipe, ReadOutcome, WaitList, WriteOutcome};
use spin::Mutex;

/// Bytes a pipe buffers before a writer has to wait.
pub const CAPACITY: usize = 4096;

static LIVE_PIPES: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "selftest")]
/// Pipes that exist (both ends not yet closed everywhere); 0 once every process is gone.
pub fn live() -> usize {
    LIVE_PIPES.load(Ordering::Relaxed)
}

struct State {
    pipe: Pipe,
    readers: WaitList,
    writers: WaitList,
}

struct Shared {
    state: Mutex<State>,
    _charge: ObjectCharge,
}

impl Drop for Shared {
    fn drop(&mut self) {
        LIVE_PIPES.fetch_sub(1, Ordering::Relaxed);
    }
}

/// One end of a pipe; shared (through `Arc`) by every capability copy that refers to it.
pub struct End {
    shared: Arc<Shared>,
    write: bool,
}

impl End {
    pub fn is_write(&self) -> bool {
        self.write
    }
}

impl Drop for End {
    fn drop(&mut self) {
        let d = sched::irq_save();
        let waiting = {
            let mut s = self.shared.state.lock();
            if self.write {
                s.pipe.close_write();
                s.readers.take_all()
            } else {
                s.pipe.close_read();
                s.writers.take_all()
            }
        };
        for id in waiting {
            sched::wake(id);
        }
        sched::irq_restore(d);
    }
}

/// Creates a pipe; returns (read end, write end).
pub fn create(charge: ObjectCharge) -> Option<(Arc<End>, Arc<End>)> {
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            pipe: Pipe::new(CAPACITY)?,
            readers: WaitList::default(),
            writers: WaitList::default(),
        }),
        _charge: charge,
    });
    LIVE_PIPES.fetch_add(1, Ordering::Relaxed);
    Some((
        Arc::new(End {
            shared: shared.clone(),
            write: false,
        }),
        Arc::new(End {
            shared,
            write: true,
        }),
    ))
}

#[derive(Debug, PartialEq, Eq)]
pub enum PipeError {
    Killed,
    Timeout,
    /// The read end is closed everywhere.
    Broken,
    /// The write end was closed (cannot happen through a live capability; reported, not assumed).
    Closed,
}

/// Reads at least one byte (blocking until the deadline), or returns 0 at end of file.
pub fn read(end: &End, me: u32, out: &mut [u8], deadline: Option<u64>) -> Result<usize, PipeError> {
    debug_assert!(!end.write);
    let d = sched::irq_save();
    let r = read_masked(end, me, out, deadline);
    sched::irq_restore(d);
    r
}

fn read_masked(
    end: &End,
    me: u32,
    out: &mut [u8],
    deadline: Option<u64>,
) -> Result<usize, PipeError> {
    let mut s = end.shared.state.lock();
    loop {
        // a reader whose process is stopped takes nothing: what is in the pipe then is for another one, as
        // the next line typed is for the shell. The call is made again when it continues.
        // Nor does one whose capability was taken back, whatever has come for others since.
        if sched::stopping() || sched::taken_back() {
            s.readers.remove(me);
            return Err(PipeError::Killed);
        }
        match s.pipe.read(out) {
            ReadOutcome::Data(n) => {
                let w = s.writers.take_all();
                drop(s);
                for id in w {
                    sched::wake(id);
                }
                return Ok(n);
            }
            ReadOutcome::Eof => return Ok(0),
            ReadOutcome::Empty => {
                if sched::interrupted() {
                    s.readers.remove(me);
                    return Err(PipeError::Killed);
                }
                if sched::deadline_passed(deadline) {
                    s.readers.remove(me);
                    return Err(PipeError::Timeout);
                }
                s.readers.add(me);
                sched::set_blocked(deadline); // under the pipe lock: no wake-up can be lost
                drop(s);
                sched::block();
                s = end.shared.state.lock();
            }
        }
    }
}

/// What a read that never waits found.
#[derive(Debug, PartialEq, Eq)]
pub enum Poll {
    Data(usize),
    Empty,
    Eof,
}

/// Reads what is buffered without ever parking the caller (for the kernel's own use: the desktop
/// loop must not wait on a process).
pub fn try_read(end: &End, out: &mut [u8]) -> Poll {
    debug_assert!(!end.write);
    let d = sched::irq_save();
    let (r, woken) = {
        let mut s = end.shared.state.lock();
        match s.pipe.read(out) {
            ReadOutcome::Data(n) => (Poll::Data(n), s.writers.take_all()),
            ReadOutcome::Empty => (Poll::Empty, Vec::new()),
            ReadOutcome::Eof => (Poll::Eof, Vec::new()),
        }
    };
    for id in woken {
        sched::wake(id);
    }
    sched::irq_restore(d);
    r
}

/// Writes as much of `data` as fits without ever parking the caller; returns how many bytes were
/// taken (0 when the pipe is full or `data` is empty).
pub fn try_write(end: &End, data: &[u8]) -> Result<usize, PipeError> {
    debug_assert!(end.write);
    if data.is_empty() {
        return Ok(0);
    }
    let d = sched::irq_save();
    let r = {
        let mut s = end.shared.state.lock();
        match s.pipe.write(data) {
            WriteOutcome::Wrote(n) => Ok((n, s.readers.take_all())),
            WriteOutcome::Full => Ok((0, Vec::new())),
            WriteOutcome::Broken => Err(PipeError::Broken),
            WriteOutcome::Closed => Err(PipeError::Closed),
        }
    };
    let out = match r {
        Ok((n, woken)) => {
            for id in woken {
                sched::wake(id);
            }
            Ok(n)
        }
        Err(e) => Err(e),
    };
    sched::irq_restore(d);
    out
}

/// Writes at least one byte of `data` (blocking while the pipe is full); returns how many were
/// taken. `data` must not be empty.
pub fn write(end: &End, me: u32, data: &[u8], deadline: Option<u64>) -> Result<usize, PipeError> {
    debug_assert!(end.write && !data.is_empty());
    let d = sched::irq_save();
    let r = write_masked(end, me, data, deadline);
    sched::irq_restore(d);
    r
}

fn write_masked(
    end: &End,
    me: u32,
    data: &[u8],
    deadline: Option<u64>,
) -> Result<usize, PipeError> {
    let mut s = end.shared.state.lock();
    loop {
        // as for a reader: the room that is there now is not for this one
        if sched::taken_back() {
            s.writers.remove(me);
            return Err(PipeError::Killed);
        }
        match s.pipe.write(data) {
            WriteOutcome::Wrote(n) => {
                let r = s.readers.take_all();
                drop(s);
                for id in r {
                    sched::wake(id);
                }
                return Ok(n);
            }
            WriteOutcome::Broken => return Err(PipeError::Broken),
            WriteOutcome::Closed => return Err(PipeError::Closed),
            WriteOutcome::Full => {
                if sched::interrupted() {
                    s.writers.remove(me);
                    return Err(PipeError::Killed);
                }
                if sched::deadline_passed(deadline) {
                    s.writers.remove(me);
                    return Err(PipeError::Timeout);
                }
                s.writers.add(me);
                sched::set_blocked(deadline);
                drop(s);
                sched::block();
                s = end.shared.state.lock();
            }
        }
    }
}
