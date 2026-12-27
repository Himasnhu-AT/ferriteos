//! What was refused, kept until `auditd` fetches it for the audit log (SANDBOXING.md 6.11).
//!
//! Recording never waits for the reader and never allocates: a record goes into a ring of fixed size
//! under a lock that is held for as long as it takes to copy one, with interrupts off. How many records
//! one job can leave is limited by its [Gate]s, one for each kind, so that a flood of one kind hides
//! nothing of another; what is not recorded is counted, and so is what a full ring loses.
//!
//! Lock order: [LOG] is a leaf, and [record] takes the scheduler lock before and after it, never
//! with it. It must not be called with either held.
use crate::sched;
use audit::{Event, Gate, Kind, Ring};
use core::sync::atomic::{AtomicU32, Ordering};
use spin::Mutex;

/// Records that wait for the reader: 32 KiB of memory.
const WAITING: usize = 512;

static LOG: Mutex<Ring<WAITING>> = Mutex::new(Ring::new());
/// The thread that waits for a record, if any.
static READER: AtomicU32 = AtomicU32::new(NOBODY);
const NOBODY: u32 = u32::MAX;

fn locked<R>(f: impl FnOnce(&mut Ring<WAITING>) -> R) -> R {
    let d = sched::irq_save();
    let r = f(&mut LOG.lock());
    sched::irq_restore(d);
    r
}

/// Records that the calling process was refused something. If its job has left enough records of this
/// kind lately, this one is only counted.
pub fn record(kind: Kind, call: u64, detail: u64) {
    let at_ms = crate::desktop::uptime_ms();
    let event = sched::with_process(|t| {
        let gate: &Gate = t.meter.audit(kind);
        gate.admit(at_ms).map(|skipped| Event {
            at_ms,
            kind,
            class: t.ident.class as u8,
            call: u16::try_from(call).unwrap_or(u16::MAX),
            pid: 500 + t.id,
            job: 500 + t.job,
            uid: t.ident.uid,
            skipped,
            detail,
            name: audit::name(&t.name),
        })
    });
    if let Some(event) = event {
        push(event);
    }
}

fn push(event: Event) {
    locked(|r| r.push(event));
    wake_reader();
}

fn wake_reader() {
    match READER.load(Ordering::Acquire) {
        NOBODY => {}
        id => sched::wake(id),
    }
}

/// The first record of every start of the machine: whether this image has the development accounts,
/// whose passwords everybody knows.
pub fn started() {
    let event = Event {
        at_ms: crate::desktop::uptime_ms(),
        kind: Kind::Boot,
        class: sandbox::Class::System as u8,
        call: 0,
        pid: 0,
        job: 0,
        uid: 0,
        skipped: 0,
        detail: cfg!(feature = "dev-accounts") as u64,
        name: audit::name("kernel"),
    };
    // it waits for the reader however much is refused before that one runs
    locked(|r| r.push_first(event));
    wake_reader();
}

/// Takes at most `max` records, and how many were lost since the last call. Waits until there is one,
/// the deadline has passed or the caller is interrupted; then there are none.
pub fn take(max: usize, deadline: Option<u64>) -> (alloc::vec::Vec<Event>, u64) {
    let mut events = alloc::vec::Vec::with_capacity(max);
    loop {
        // named before the look at the ring: a record that comes after the look wakes this thread
        READER.store(sched::with_current(|t| t.id), Ordering::Release);
        let lost = locked(|r| {
            while events.len() < max
                && let Some(e) = r.pop()
            {
                events.push(e);
            }
            if events.is_empty() {
                // under the ring's lock, so that a push cannot fall between the look and this
                sched::set_blocked(deadline);
                return 0;
            }
            r.take_lost()
        });
        if !events.is_empty() {
            READER.store(NOBODY, Ordering::Release);
            return (events, lost);
        }
        sched::block();
        if sched::interrupted() || sched::deadline_passed(deadline) {
            READER.store(NOBODY, Ordering::Release);
            return (events, 0); // one that came just now waits for the next call
        }
    }
}
