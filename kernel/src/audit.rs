//! What was refused, kept until `auditd` fetches it for the audit log (SANDBOXING.md 6.11).
//!
//! Recording never waits for the reader and never allocates: a record goes into a ring of fixed size
//! under a lock that is held for as long as it takes to copy one, with interrupts off. How many records
//! one job can leave is limited by its [Gate]s, one for each kind, so that a flood of one kind hides
//! nothing of another; what is not recorded is counted, and so is what a full ring loses. The first
//! refusal of each call is always recorded, and when the last process of a job ends its counts are.
//!
//! Lock order: [LOG], then the scheduler lock, which [take] needs to block without missing a record.
//! [record] takes the one after the other, never both. None of this may be called with either held, nor
//! with the lock of an address space.
use crate::sched;
use audit::{Event, Gate, Kind, Ring};
use core::sync::atomic::{AtomicU32, Ordering};
use sandbox::quota::Meter;
use spin::Mutex;

/// Records that wait for the reader: 64 KiB of memory.
const WAITING: usize = 1024;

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
    // a spawn is always the same call: there it is the reason that tells one refusal from another
    let what = if kind == Kind::Spawn { detail } else { call };
    let event = sched::with_process(|t| {
        let gate: &Gate = t.meter.audit(kind);
        gate.admit(at_ms, what).map(|skipped| Event {
            at_ms,
            kind,
            call: u16::try_from(call).unwrap_or(u16::MAX),
            skipped,
            detail,
            ..of(t)
        })
    });
    if let Some(event) = event {
        push(event);
    }
}

/// Records that the process `pid` of the unit `name` was started or has ended, as the service manager (the
/// caller) says. What a person asked for is always recorded. What the service manager did on its own is held
/// to its gate, so that a unit that ends again and again does not fill the log.
pub fn unit(started: bool, name: &str, pid: u32, uid: u32, by: u64) {
    let at_ms = crate::desktop::uptime_ms();
    let call = u16::from(started);
    let gate = |t: &sched::Thread| {
        let gate: &Gate = t.meter.audit(Kind::Unit);
        match by {
            audit::NOBODY => gate.admit(at_ms, call.into()),
            _ => Some(gate.take_skipped()),
        }
    };
    if let Some(skipped) = sched::with_process(|t| gate(t)) {
        push(Event {
            at_ms,
            kind: Kind::Unit,
            class: sandbox::Class::Session as u8,
            call,
            pid,
            job: pid,
            uid,
            skipped,
            detail: by,
            name: audit::name(name),
        });
    }
}

/// A record about the process of `t` that says nothing yet.
pub fn of(t: &sched::Thread) -> Event {
    Event {
        at_ms: 0,
        kind: Kind::Rest,
        class: t.ident.class as u8,
        call: 0,
        pid: 500 + t.tgid,
        job: 500 + t.job,
        uid: t.ident.uid,
        skipped: 0,
        detail: 0,
        name: audit::name(&t.name),
    }
}

/// The last process of a job has ended: what of its refusals was only counted gets a record for each
/// kind. `who` is that process (see [of]).
pub fn job_ended(meter: &Meter, who: Event) {
    let at_ms = crate::desktop::uptime_ms();
    for kind in Kind::ALL {
        let skipped = meter.audit(kind).take_skipped();
        if skipped != 0 {
            push(Event {
                at_ms,
                skipped,
                detail: kind as u64,
                ..who
            });
        }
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
