//! Capabilities and synchronous message passing.
//!
//! A process can only touch kernel objects through handles in its own capability table. Handles are
//! small integers handed out by the kernel; rights can only be reduced when a capability is copied
//! (derived, passed in a message or given to a child at spawn).
//!
//! Lock order: an endpoint lock is always taken before the scheduler lock, never the reverse.
//! Waiting follows the usual condition-variable discipline: the waiter changes its state to Blocked
//! while still holding the endpoint lock, and after every wake-up it re-checks its condition under
//! the lock instead of assuming why it was woken.
//!
//! Peer death: an endpoint remembers the processes that have received on it. Once somebody has, and
//! all of them have exited, senders (waiting or new) get [IpcError::PeerDead] instead of blocking
//! forever. An endpoint nobody has received on yet is not dead (its server may still be starting),
//! unless it was offered as a service and its provider has ended (see [offer_ends]), and a new receiver
//! (a restarted server) brings a dead one back. This does not depend on who still
//! holds a receive capability, because the creator of a service endpoint usually keeps one. A process
//! that only looked for a message (its receive timed out) before anybody was served does not count.
//!
//! The other direction is opt-in, because a server may wait for clients that do not exist yet: a
//! client that waits for an answer says so ([recv] with `reply`), and the wait ends with PeerDead as
//! soon as every capability that could send the answer is in the client's own table. Endpoints count
//! the capabilities that carry the send right for this (see [EpRef]).
use crate::mm::uspace::Shm;
use crate::sched;
use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};
use handles::Handles;
use spin::Mutex;

pub const R_SEND: u8 = 1;
pub const R_RECV: u8 = 2;
pub const R_GRANT: u8 = 4;
pub const R_MAP: u8 = 8;
pub const R_WRITE: u8 = 16;
/// Socket capability: connect, bind and listen (a socket handed on without it can only move data).
pub const R_CONNECT: u8 = 32;
/// Terminal capability: change its settings, its size and its foreground group, throw away what waits, and
/// take it for a session. A handle for output alone has it not.
pub const R_CONTROL: u8 = 64;
/// May be handed over in a message, and arrives without this right and without [R_GRANT]: who gets it cannot
/// pass it on. A copy can have it if what it is made from may be given away or handed over.
pub const R_HAND: u8 = 128;

pub const MAX_MSG: usize = 256;
const MAX_CAPS: usize = 64;

static LIVE_ENDPOINTS: AtomicUsize = AtomicUsize::new(0);

#[cfg(feature = "selftest")]
/// Live kernel objects (endpoints, shared memory); both are 0 once every process is gone.
pub fn live_objects() -> (usize, usize) {
    (
        LIVE_ENDPOINTS.load(Ordering::Relaxed),
        crate::mm::uspace::live_shm(),
    )
}

struct Sender {
    id: u32,
    msg: Msg,
}

/// An endpoint and what is known about it without taking its lock.
pub struct Ep {
    state: Mutex<Endpoint>,
    /// Live [EpRef]s that carry the send right.
    send_refs: AtomicUsize,
    /// Threads waiting for an answer on the endpoint, which want to know when `send_refs` drops.
    reply_waiters: AtomicUsize,
    _charge: ObjectCharge,
}

impl Ep {
    fn lock(&self) -> spin::MutexGuard<'_, Endpoint> {
        self.state.lock()
    }
}

/// The reference to an endpoint inside a capability. References with the send right are counted, so
/// every clone and drop of a capability keeps the endpoint's count right.
///
/// Dropping one can take the endpoint lock and then the scheduler lock: like every capability, it
/// must not be dropped while either is held. Cloning takes no lock.
pub struct EpRef {
    ep: Arc<Ep>,
    sends: bool,
}

impl EpRef {
    fn new(ep: Arc<Ep>, sends: bool) -> EpRef {
        if sends {
            ep.send_refs.fetch_add(1, Ordering::SeqCst);
        }
        EpRef { ep, sends }
    }
    fn is_sending_to(&self, ep: &Arc<Ep>) -> bool {
        self.sends && Arc::ptr_eq(&self.ep, ep)
    }
}

impl Clone for EpRef {
    fn clone(&self) -> EpRef {
        EpRef::new(self.ep.clone(), self.sends)
    }
}

impl Drop for EpRef {
    fn drop(&mut self) {
        // SeqCst on both counters: either this sees the waiter and wakes it, or the waiter's check
        // of send_refs (made after it announced itself) sees the decrement
        if !self.sends
            || self.ep.send_refs.fetch_sub(1, Ordering::SeqCst) == 0
            || self.ep.reply_waiters.load(Ordering::SeqCst) == 0
        {
            return;
        }
        let d = sched::irq_save();
        let waiting: Vec<u32> = self.ep.lock().receivers.iter().copied().collect();
        for id in waiting {
            sched::wake(id);
        }
        sched::irq_restore(d);
    }
}

pub struct Endpoint {
    senders: VecDeque<Sender>,
    receivers: VecDeque<u32>,
    /// Live threads that have received on this endpoint.
    servers: Vec<u32>,
    /// Live threads that have come to receive on this endpoint, with or without getting a message.
    lookers: Vec<u32>,
    /// The thread that last came to receive on this endpoint.
    last_looker: Option<u32>,
    /// Some thread has taken a message from this endpoint, or died while serving it.
    served: bool,
    /// Names the endpoint is registered under in the service registry, or may be in a moment.
    offers: usize,
    /// A process that had registered it has ended (see [offer_ends]).
    orphaned: bool,
    /// The thread whose last send without a wait found nobody receiving: it is told when somebody is.
    missed: Option<u32>,
}

/// Gives back the memory of a queue that has emptied to less than a quarter: endpoints are many, and
/// each would otherwise stay as large as its busiest moment.
fn trim<T>(q: &mut VecDeque<T>) {
    if q.capacity() > 4 && q.len() < q.capacity() / 4 {
        q.shrink_to((q.len() * 2).max(4));
    }
}

/// The same for a list.
fn trim_list(v: &mut Vec<u32>) {
    if v.capacity() > 4 && v.len() < v.capacity() / 4 {
        v.shrink_to((v.len() * 2).max(4));
    }
}

impl Endpoint {
    fn peer_dead(&self) -> bool {
        // nobody will come to serve what a provider that is gone offered, unless somebody else offers it
        // too or has come to receive already. A child of the provider that has not come yet cannot be
        // told from one that never will: a send is refused until it does.
        let abandoned = self.orphaned && self.offers == 0 && self.lookers.is_empty();
        self.servers.is_empty() && (self.served || abandoned)
    }
    /// Takes the i-th waiting sender out of the queue.
    fn take_sender(&mut self, i: usize) -> Option<Sender> {
        let s = self.senders.remove(i);
        trim(&mut self.senders);
        s
    }
    /// Takes a waiting receiver out of the queue, if it is there.
    fn forget_receiver(&mut self, id: u32) {
        self.receivers.retain(|&r| r != id);
        trim(&mut self.receivers);
    }
}

/// The endpoint behind `offer` is about to be registered as a service. Every call is taken back by one of
/// [offer_ends].
pub fn offered(offer: &Cap) {
    let Obj::Endpoint(r) = &offer.obj else { return };
    let d = sched::irq_save();
    r.ep.lock().offers += 1;
    sched::irq_restore(d);
}

/// The endpoint behind `offer` is not registered under some name any more, because the process that had
/// registered it has ended (`provider_ended`) or because the registry refused it. If that was the last
/// name, a provider has ended and nobody else serves the endpoint, whoever waits to send is told, and so
/// is everybody who tries later: a provider can end before its first receive, and its clients would wait
/// for ever. That holds for a refusal too: the provider may have ended while the registry decided.
pub fn offer_ends(offer: &Cap, provider_ended: bool) {
    let Obj::Endpoint(r) = &offer.obj else { return };
    let d = sched::irq_save();
    let waiting: Vec<u32> = {
        let mut e = r.ep.lock();
        e.offers -= 1;
        e.orphaned |= provider_ended;
        if e.peer_dead() {
            e.senders.iter().map(|s| s.id).collect()
        } else {
            Vec::new()
        }
    };
    for sender in waiting {
        sched::wake(sender);
    }
    sched::irq_restore(d);
}

/// Called by an exiting thread for every endpoint it received on.
pub fn receiver_gone(ep: &Arc<Ep>, id: u32) {
    let d = sched::irq_save();
    let waiting: Vec<u32> = {
        let mut e = ep.lock();
        e.lookers.retain(|&l| l != id);
        // a receiver that only looked and gave up is not registered any more and changes nothing,
        // unless senders have queued and they would wait for it: it was the last to look, or
        // everybody else who looked is gone too (the last one possibly before they queued). While
        // somebody who looked later is alive, they wait for that one.
        let waited_for = e.last_looker == Some(id) || e.lookers.is_empty();
        if e.servers.contains(&id) || (!e.senders.is_empty() && waited_for) {
            e.served = true;
        }
        e.servers.retain(|&s| s != id);
        trim_list(&mut e.servers);
        trim_list(&mut e.lookers);
        e.forget_receiver(id);
        if e.peer_dead() {
            e.senders.iter().map(|s| s.id).collect()
        } else {
            Vec::new()
        }
    };
    for sender in waiting {
        sched::wake(sender);
    }
    sched::irq_restore(d);
}

impl Endpoint {
    fn new() -> Endpoint {
        LIVE_ENDPOINTS.fetch_add(1, Ordering::Relaxed);
        Endpoint {
            senders: VecDeque::new(),
            receivers: VecDeque::new(),
            servers: Vec::new(),
            lookers: Vec::new(),
            last_looker: None,
            served: false,
            offers: 0,
            orphaned: false,
            missed: None,
        }
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        LIVE_ENDPOINTS.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
pub enum Obj {
    Endpoint(EpRef),
    Shm(Arc<Shm>),
    /// One end of a byte pipe (see [crate::pipe]).
    Pipe(Arc<crate::pipe::End>),
    /// One side of a terminal (see [crate::tty]).
    Tty(Arc<crate::tty::End>),
    /// Standard input or output of the console, as a capability (see [Console]).
    Console(Console),
    /// The service registry, for the names in the scope: R_RECV to register, R_SEND to connect (see
    /// [crate::service]).
    Registry(sandbox::services::Scope),
    /// A TCP socket: dropping the last reference schedules its close (see netdev).
    Socket(Arc<crate::netdev::SockHandle>),
    /// The right to take back what was lent (SYS_LEND).
    Loan(Arc<Loan>),
}

/// An endpoint's, pipe's or loan's place in the limits of the process that made it.
pub type ObjectCharge =
    sandbox::quota::ObjectCharge<Arc<sandbox::quota::Count>, Arc<sandbox::quota::Meter>>;

/// One lending of a capability. It is an object with a charge of its own, because it can outlast both
/// the copy that was lent and the right to take it back.
pub type Loan = loans::Loan<ObjectCharge>;

/// Which side of the console a capability gives access to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Console {
    /// Reading console input (needs R_RECV).
    In,
    /// Writing console output (needs R_SEND).
    Out,
}

#[derive(Clone)]
pub struct Cap {
    pub obj: Obj,
    pub rights: u8,
    /// Identity stamped by whoever minted this capability; a receiver sees the badge of the
    /// capability a message was sent through, so one endpoint can serve many distinguishable clients.
    pub badge: u64,
    /// The loan this copy is out on, if it was lent. Every copy of it is on the same loan.
    pub loan: Option<Arc<Loan>>,
}

impl Cap {
    /// The capability for a new object, for whoever made it.
    pub fn new(obj: Obj, rights: u8) -> Cap {
        Cap {
            obj,
            rights,
            badge: 0,
            loan: None,
        }
    }
    /// Whether it was taken back: then it is good for nothing, wherever it still is.
    pub fn is_dead(&self) -> bool {
        self.loan.as_ref().is_some_and(|l| l.is_over())
    }
    fn is_out_on(&self, loan: &Loan) -> bool {
        self.loan.as_ref().is_some_and(|l| l.ends_with(loan))
    }
    pub fn new_endpoint(charge: ObjectCharge) -> Cap {
        Cap {
            obj: Obj::Endpoint(EpRef::new(
                Arc::new(Ep {
                    state: Mutex::new(Endpoint::new()),
                    send_refs: AtomicUsize::new(0),
                    reply_waiters: AtomicUsize::new(0),
                    _charge: charge,
                }),
                true,
            )),
            rights: R_SEND | R_RECV | R_GRANT,
            badge: 0,
            loan: None,
        }
    }
    /// Console output with every right it can have. Only the kernel makes one from nothing, for the
    /// programs it starts itself.
    pub fn console_output() -> Cap {
        Cap {
            obj: Obj::Console(Console::Out),
            rights: R_SEND | R_GRANT,
            badge: 0,
            loan: None,
        }
    }
    /// Whether a copy with the rights `mask` may be made of it.
    pub fn allows(&self, mask: u64) -> bool {
        let hand = if self.rights & R_GRANT != 0 {
            R_HAND
        } else {
            0
        };
        mask & !u64::from(self.rights | hand) == 0
    }
    /// What arrives when it is sent in a message; None if it may not be sent.
    pub fn handed_over(mut self) -> Option<Cap> {
        if self.rights & R_HAND != 0 {
            self.rights &= !(R_HAND | R_GRANT);
        } else if self.rights & R_GRANT == 0 {
            return None;
        }
        Some(self)
    }
    /// A copy with at most the given rights (never more than this capability has) and, if requested,
    /// a badge. A badge can be set only once: an already badged capability cannot be re-badged.
    pub fn derive(&self, mask: u8, badge: Option<u64>) -> Result<Cap, BadgeError> {
        let badge = match badge {
            None => self.badge,
            Some(_) if self.badge != 0 => return Err(BadgeError::AlreadyBadged),
            Some(0) => return Err(BadgeError::Zero),
            Some(b) => b,
        };
        let rights = if self.allows(R_HAND.into()) {
            (self.rights | R_HAND) & mask
        } else {
            self.rights & mask
        };
        let obj = match &self.obj {
            Obj::Endpoint(r) => Obj::Endpoint(EpRef::new(r.ep.clone(), rights & R_SEND != 0)),
            o => o.clone(),
        };
        Ok(Cap {
            obj,
            rights,
            badge,
            loan: self.loan.clone(),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum BadgeError {
    AlreadyBadged,
    /// Badge 0 means "unbadged" and cannot be assigned.
    Zero,
}

/// A message in flight: payload, an optional transferred capability and the sender's badge.
pub struct Msg {
    pub data: Vec<u8>,
    pub cap: Option<Cap>,
    pub badge: u64,
}

#[derive(Default)]
pub struct CapTable {
    slots: Handles<Cap, MAX_CAPS>,
    /// The console output that SYS_WRITE goes to, if the process holds any. It has a place of its own
    /// and no handle, because it is what a child gets without being handed it
    /// ([sandbox::inherits_console]) and the handles of a child are those its parent named.
    stdout: Option<Cap>,
}

impl CapTable {
    /// A copy with every capability at the same handle and with the same rights: what a forked process
    /// or a new thread holds.
    pub fn duplicate(&self) -> CapTable {
        CapTable {
            slots: self.slots.clone(),
            stdout: self.stdout.clone(),
        }
    }
    /// The process's console output, if it carries all of the rights `need`.
    pub fn console_output(&self, need: u8) -> Option<&Cap> {
        self.stdout
            .as_ref()
            .filter(|c| c.rights & need == need && !c.is_dead())
    }
    /// Sets where SYS_WRITE goes. Anything but console output leaves the process without.
    pub fn set_console_output(&mut self, cap: Option<Cap>) {
        self.stdout = cap.filter(|c| matches!(c.obj, Obj::Console(Console::Out)));
    }
    pub fn has_free(&self) -> bool {
        self.slots.free() > 0
    }
    /// Stores a capability; a full table hands it back (it must not be dropped under the
    /// scheduler lock, see [crate::pipe]), and so does any table one that was taken back.
    pub fn insert(&mut self, cap: Cap) -> Result<u64, Cap> {
        if cap.is_dead() {
            return Err(cap);
        }
        self.slots.insert(cap)
    }
    /// Stores a capability a new process is given, also one that was taken back: the handles of those after
    /// it are what the parent counted on.
    pub fn give(&mut self, cap: Cap) -> Result<u64, Cap> {
        self.slots.insert(cap)
    }
    /// Takes two capabilities out of `pair` and stores them: (their handles). If there is no place for both,
    /// or one was taken back meanwhile, they stay there, to be dropped outside the scheduler lock.
    pub fn insert_both(&mut self, pair: &mut Option<(Cap, Cap)>) -> Option<(u64, u64)> {
        let alive = |(a, b): &(Cap, Cap)| !a.is_dead() && !b.is_dead();
        if self.slots.free() < 2 || !pair.as_ref().is_some_and(alive) {
            return None;
        }
        let (a, b) = pair.take()?;
        match (self.slots.insert(a), self.slots.insert(b)) {
            (Ok(a), Ok(b)) => Some((a, b)),
            _ => unreachable!("a table with two free places took no two capabilities"),
        }
    }
    /// Takes one capability out that is on `loan` or on one under it.
    pub fn take_lent(&mut self, loan: &Loan) -> Option<Cap> {
        self.take_first(|c| c.is_out_on(loan))
    }
    /// Takes one out that was taken back: a table that is new to the scheduler may have some.
    pub fn take_dead(&mut self) -> Option<Cap> {
        self.take_first(Cap::is_dead)
    }
    fn take_first(&mut self, which: impl Fn(&Cap) -> bool) -> Option<Cap> {
        self.stdout
            .take_if(|c| which(c))
            .or_else(|| self.slots.remove_first(which))
    }
    /// How many handles of the table can end `loan`.
    pub fn handles_to_end(&self, loan: &Arc<Loan>) -> usize {
        self.slots
            .iter()
            .filter(|c| matches!(&c.obj, Obj::Loan(l) if Arc::ptr_eq(l, loan)))
            .count()
    }
    /// A capability in the table for console input that carries all of the rights `need`.
    pub fn console_input(&self, need: u8) -> Option<&Cap> {
        self.slots.iter().find(|c| {
            matches!(c.obj, Obj::Console(Console::In)) && c.rights & need == need && !c.is_dead()
        })
    }
    /// Removes `rights` from every socket capability in the table.
    pub fn strip_socket_rights(&mut self, rights: u8) {
        for c in self.slots.iter_mut() {
            if matches!(c.obj, Obj::Socket(_)) {
                c.rights &= !rights;
            }
        }
    }
    /// Capabilities in the table that can send on `ep`.
    fn send_caps_to(&self, ep: &Arc<Ep>) -> usize {
        self.slots
            .iter()
            .filter(|c| matches!(&c.obj, Obj::Endpoint(r) if r.is_sending_to(ep)))
            .count()
    }
    /// Free slots left.
    pub fn free_slots(&self) -> usize {
        self.slots.free()
    }
    pub fn get(&self, h: u64) -> Option<&Cap> {
        self.slots.get(h).filter(|c| !c.is_dead())
    }
    /// Takes a capability out of the table and gives it to the caller, who drops it outside any lock.
    pub fn remove(&mut self, h: u64) -> Option<Cap> {
        self.slots.remove(h)
    }
}

/// Whether every process that served the endpoint has exited, or the provider that offered it as a service
/// has and nobody else came to serve it, which is when a send to it fails with [IpcError::PeerDead].
/// Otherwise false while nobody has served it yet.
pub fn peer_is_dead(ep: &EpRef) -> bool {
    let d = sched::irq_save();
    let dead = ep.ep.lock().peer_dead();
    sched::irq_restore(d);
    dead
}

/// Why a blocking IPC call did not complete.
#[derive(Debug, PartialEq, Eq)]
pub enum IpcError {
    /// The calling thread was killed while waiting; its message (if any) was not delivered.
    Killed,
    /// The deadline passed first; nothing was delivered or received.
    Timeout,
    /// Sending: every process that served the endpoint has exited; nothing was delivered. Waiting
    /// for an answer: nobody else holds a capability to send it; nothing was received.
    PeerDead,
    /// Receiving: the thread is registered as a receiver with too many endpoints already.
    TooMany,
}

/// Blocks until a receiver has taken the message (rendezvous).
/// A deadline that has passed already means not to wait at all: the message goes to a receiver that is
/// waiting for one, or not.
pub fn send(ep: &EpRef, me: u32, msg: Msg, deadline: Option<u64>) -> Result<(), IpcError> {
    let d = sched::irq_save();
    let r = send_masked(&ep.ep, me, msg, deadline);
    sched::irq_restore(d);
    r
}

fn send_masked(ep: &Arc<Ep>, me: u32, mut msg: Msg, deadline: Option<u64>) -> Result<(), IpcError> {
    let mut e = ep.lock();
    // hand over directly if a receiver is already waiting (skipping receivers that are gone)
    while let Some(r) = e.receivers.pop_front() {
        trim(&mut e.receivers);
        match sched::deliver(r, msg) {
            Ok(()) => {
                e.served = true;
                return Ok(());
            }
            Err(back) => msg = back,
        }
    }
    if e.peer_dead() {
        drop(e);
        drop(msg); // the transferred capability is dropped outside the endpoint lock
        return Err(IpcError::PeerDead);
    }
    if sched::deadline_passed(deadline) {
        e.missed = Some(me);
        drop(e);
        drop(msg);
        return Err(IpcError::Timeout);
    }
    e.senders.push_back(Sender { id: me, msg });
    loop {
        sched::set_blocked(deadline); // under the endpoint lock: no wake-up can be lost
        drop(e);
        sched::block();
        e = ep.lock();
        match e.senders.iter().position(|s| s.id == me) {
            None => return Ok(()), // a receiver took the message
            Some(i) if sched::interrupted() => {
                let undelivered = e.take_sender(i);
                drop(e);
                drop(undelivered);
                return Err(IpcError::Killed);
            }
            Some(i) if e.peer_dead() => {
                let undelivered = e.take_sender(i);
                drop(e);
                drop(undelivered);
                return Err(IpcError::PeerDead);
            }
            Some(i) if sched::deadline_passed(deadline) => {
                let undelivered = e.take_sender(i);
                drop(e);
                drop(undelivered);
                return Err(IpcError::Timeout);
            }
            Some(_) => {} // spurious wake-up: wait again
        }
    }
}

/// Registers the thread `me` as a receiver, as a receive does. None if it receives on too many endpoints
/// already: the receive would fail. True if it was not registered before.
pub fn serve(ep: &EpRef, me: u32) -> Option<bool> {
    let d = sched::irq_save();
    let r = serve_locked(&ep.ep, &mut ep.ep.lock(), me);
    sched::irq_restore(d);
    r
}

fn serve_locked(ep: &Arc<Ep>, e: &mut Endpoint, me: u32) -> Option<bool> {
    if e.servers.contains(&me) {
        return Some(false);
    }
    if !sched::note_serving(ep) {
        return None;
    }
    e.servers.push(me);
    Some(true)
}

/// Takes back what [serve] has just done, for a thread that does not come to receive after all. Its end
/// would otherwise count as the end of a server, and an answer to another thread at this endpoint would
/// be refused.
pub fn serves_no_more(ep: &EpRef, me: u32) {
    let d = sched::irq_save();
    let mut e = ep.ep.lock();
    if !e.served {
        e.servers.retain(|&s| s != me);
        sched::forget_serving(&ep.ep);
    }
    drop(e);
    sched::irq_restore(d);
}

/// Blocks until a message arrives. The caller must have checked that a capability slot is free. With
/// `reply` the caller waits for an answer to a request of its own, and the wait also ends (PeerDead)
/// once every capability that can send on the endpoint is in the caller's own table. A `glance` also ends
/// (Timeout) when somebody comes to receive whom a send of the caller without a wait has missed.
pub fn recv(
    ep: &EpRef,
    me: u32,
    deadline: Option<u64>,
    reply: bool,
    glance: bool,
) -> Result<Msg, IpcError> {
    let d = sched::irq_save();
    let r = if reply {
        ep.ep.reply_waiters.fetch_add(1, Ordering::SeqCst);
        let r = recv_masked(&ep.ep, me, deadline, Some(ep.sends), glance);
        ep.ep.reply_waiters.fetch_sub(1, Ordering::SeqCst);
        r
    } else {
        recv_masked(&ep.ep, me, deadline, None, glance)
    };
    sched::irq_restore(d);
    r
}

fn recv_masked(
    ep: &Arc<Ep>,
    me: u32,
    deadline: Option<u64>,
    // waiting for an answer: whether the handle waited on can itself send
    reply_to: Option<bool>,
    glance: bool,
) -> Result<Msg, IpcError> {
    let mut e = ep.lock();
    if serve_locked(ep, &mut e, me).is_none() {
        return Err(IpcError::TooMany);
    }
    e.last_looker = Some(me);
    if !e.lookers.contains(&me) {
        e.lookers.push(me);
    }
    loop {
        if let Some(s) = e.take_sender(0) {
            e.forget_receiver(me);
            e.served = true;
            drop(e);
            sched::wake(s.id);
            return Ok(s.msg);
        }
        // counted each time round: another thread may change the process's table meanwhile. `ep` is
        // behind a copy of one of its capabilities, made for the duration of the call.
        if reply_to.is_some_and(|sends| {
            let own = sched::with_process(|t| t.caps.send_caps_to(ep)) + usize::from(sends);
            ep.send_refs.load(Ordering::SeqCst) <= own
        }) {
            give_up(&mut e, me);
            return Err(IpcError::PeerDead);
        }
        if glance && sched::take_nudge() {
            give_up(&mut e, me);
            return Err(IpcError::Timeout);
        }
        // (Re-)register: a sender that found this thread awake because of an unrelated wake-up
        // (a child exiting, say) skipped it and removed it from the queue, then queued itself.
        if !e.receivers.contains(&me) {
            e.receivers.push_back(me);
        }
        if let Some(id) = e.missed.take().filter(|id| *id != me) {
            sched::nudge(id);
        }
        sched::set_blocked(deadline);
        if glance {
            sched::stay_awake_if_nudged(); // the nudge may have come since the check above
        }
        drop(e);
        sched::block();
        e = ep.lock();
        if let Some(m) = sched::take_mailbox() {
            // a sender may have delivered just before we were killed: keep the message
            e.forget_receiver(me);
            return Ok(m);
        }
        if sched::interrupted() {
            e.forget_receiver(me);
            return Err(IpcError::Killed);
        }
        if sched::deadline_passed(deadline) {
            give_up(&mut e, me);
            return Err(IpcError::Timeout);
        }
        // spurious wake-up: look for senders again and make sure we are queued
    }
}

/// A receiver stops waiting without a message. Before anybody was served that leaves no trace: a
/// process that only looked is not the server, and its exit must not make the endpoint look dead.
fn give_up(e: &mut Endpoint, me: u32) {
    e.forget_receiver(me);
    if !e.served {
        e.servers.retain(|&s| s != me);
    }
}
