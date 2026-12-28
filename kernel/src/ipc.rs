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
//! and a new receiver (a restarted server) brings a dead one back. This does not depend on who still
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
use spin::Mutex;

pub const R_SEND: u8 = 1;
pub const R_RECV: u8 = 2;
pub const R_GRANT: u8 = 4;
pub const R_MAP: u8 = 8;
pub const R_WRITE: u8 = 16;
/// Socket capability: connect, bind and listen (a socket handed on without it can only move data).
pub const R_CONNECT: u8 = 32;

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
    /// For the endpoint of an [Inbox]: a place for one message, which is there while the inbox is.
    inbox: Option<Option<Msg>>,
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
        self.served && self.servers.is_empty()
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
            inbox: None,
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
    /// Standard input or output of the console, as a capability (see [Console]).
    Console(Console),
    /// A TCP socket: dropping the last reference schedules its close (see netdev).
    Socket(Arc<crate::netdev::SockHandle>),
}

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
}

impl Cap {
    pub fn new_endpoint() -> Cap {
        Cap {
            obj: Obj::Endpoint(EpRef::new(
                Arc::new(Ep {
                    state: Mutex::new(Endpoint::new()),
                    send_refs: AtomicUsize::new(0),
                    reply_waiters: AtomicUsize::new(0),
                }),
                true,
            )),
            rights: R_SEND | R_RECV | R_GRANT,
            badge: 0,
        }
    }
    /// A copy with at most the given rights (never more than this capability has).
    /// A copy with at most the given rights (never more than this capability has) and, if requested,
    /// a badge. A badge can be set only once: an already badged capability cannot be re-badged.
    pub fn derive(&self, mask: u8, badge: Option<u64>) -> Result<Cap, BadgeError> {
        let badge = match badge {
            None => self.badge,
            Some(_) if self.badge != 0 => return Err(BadgeError::AlreadyBadged),
            Some(0) => return Err(BadgeError::Zero),
            Some(b) => b,
        };
        let rights = self.rights & mask;
        let obj = match &self.obj {
            Obj::Endpoint(r) => Obj::Endpoint(EpRef::new(r.ep.clone(), rights & R_SEND != 0)),
            o => o.clone(),
        };
        Ok(Cap { obj, rights, badge })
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
    slots: Vec<Option<Cap>>,
}

impl CapTable {
    /// A copy with every capability at the same handle and with the same rights: what a forked process
    /// or a new thread holds.
    pub fn duplicate(&self) -> CapTable {
        CapTable {
            slots: self.slots.clone(),
        }
    }
    pub fn has_free(&self) -> bool {
        self.slots.len() < MAX_CAPS || self.slots.iter().any(|s| s.is_none())
    }
    /// Stores a capability; a full table hands it back (it must not be dropped under the
    /// scheduler lock, see [crate::pipe]).
    pub fn insert(&mut self, cap: Cap) -> Result<usize, Cap> {
        if let Some(i) = self.slots.iter().position(|s| s.is_none()) {
            self.slots[i] = Some(cap);
            return Ok(i);
        }
        if self.slots.len() >= MAX_CAPS {
            return Err(cap);
        }
        self.slots.push(Some(cap));
        Ok(self.slots.len() - 1)
    }
    /// A capability in the table for console input that carries all of the rights `need`.
    pub fn console_input(&self, need: u8) -> Option<&Cap> {
        self.slots
            .iter()
            .flatten()
            .find(|c| matches!(c.obj, Obj::Console(Console::In)) && c.rights & need == need)
    }
    /// Removes `rights` from every socket capability in the table.
    pub fn strip_socket_rights(&mut self, rights: u8) {
        for c in self.slots.iter_mut().flatten() {
            if matches!(c.obj, Obj::Socket(_)) {
                c.rights &= !rights;
            }
        }
    }
    /// Capabilities in the table that can send on `ep`.
    fn send_caps_to(&self, ep: &Arc<Ep>) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|c| matches!(&c.obj, Obj::Endpoint(r) if r.is_sending_to(ep)))
            .count()
    }
    /// Free slots left.
    pub fn free_slots(&self) -> usize {
        MAX_CAPS - self.slots.iter().filter(|s| s.is_some()).count()
    }
    pub fn get(&self, h: u64) -> Option<&Cap> {
        self.slots.get(usize::try_from(h).ok()?)?.as_ref()
    }
    /// Takes a capability out of the table and gives it to the caller, who drops it outside any lock.
    pub fn remove(&mut self, h: u64) -> Option<Cap> {
        usize::try_from(h)
            .ok()
            .and_then(|i| self.slots.get_mut(i))
            .and_then(Option::take)
    }
}

/// Whether every process that served the endpoint has exited, which is when a send to it fails
/// with [IpcError::PeerDead]. False while nobody has served it yet.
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
pub fn send(ep: &EpRef, me: u32, msg: Msg, deadline: Option<u64>) -> Result<(), IpcError> {
    let d = sched::irq_save();
    let r = send_masked(&ep.ep, me, msg, deadline, true);
    sched::irq_restore(d);
    r
}

/// [send] for a call that signals do not interrupt; a kill does.
pub fn send_through_signals(ep: &EpRef, msg: Msg, deadline: Option<u64>) -> Result<(), IpcError> {
    let me = sched::with_current(|t| t.id);
    let d = sched::irq_save();
    let r = send_masked(&ep.ep, me, msg, deadline, false);
    sched::irq_restore(d);
    r
}

fn send_masked(
    ep: &Arc<Ep>,
    me: u32,
    mut msg: Msg,
    deadline: Option<u64>,
    // whether a signal ends the wait
    signals: bool,
) -> Result<(), IpcError> {
    let mut e = ep.lock();
    if let Some(place) = &mut e.inbox {
        // it takes one message without anybody waiting
        let before = place.replace(msg);
        let waiting: Vec<u32> = e.receivers.iter().copied().collect();
        drop(e);
        drop(before);
        waiting.into_iter().for_each(sched::wake);
        return Ok(());
    }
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
    e.senders.push_back(Sender { id: me, msg });
    loop {
        // under the endpoint lock: no wake-up can be lost
        if signals {
            sched::set_blocked(deadline);
        } else {
            sched::set_blocked_through_signals(deadline);
        }
        drop(e);
        sched::block();
        e = ep.lock();
        match e.senders.iter().position(|s| s.id == me) {
            None => return Ok(()), // a receiver took the message
            Some(i) if sched::killed_user() || signals && sched::signal_pending() => {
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

/// Blocks until a message arrives. The caller must have checked that a capability slot is free. With
/// `reply` the caller waits for an answer to a request of its own, and the wait also ends (PeerDead)
/// once every capability that can send on the endpoint is in the caller's own table.
pub fn recv(ep: &EpRef, me: u32, deadline: Option<u64>, reply: bool) -> Result<Msg, IpcError> {
    let d = sched::irq_save();
    let r = if reply {
        ep.ep.reply_waiters.fetch_add(1, Ordering::SeqCst);
        let r = recv_masked(&ep.ep, me, deadline, Some(ep.sends));
        ep.ep.reply_waiters.fetch_sub(1, Ordering::SeqCst);
        r
    } else {
        recv_masked(&ep.ep, me, deadline, None)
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
) -> Result<Msg, IpcError> {
    let mut e = ep.lock();
    if !e.servers.contains(&me) {
        if !sched::note_serving(ep) {
            return Err(IpcError::TooMany);
        }
        e.servers.push(me);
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
        // (Re-)register: a sender that found this thread awake because of an unrelated wake-up
        // (a child exiting, say) skipped it and removed it from the queue, then queued itself.
        if !e.receivers.contains(&me) {
            e.receivers.push_back(me);
        }
        sched::set_blocked(deadline);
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

/// Sends a message without waiting for it to be taken: for a caller that cannot wait, because its
/// process is ending. It waits in the endpoint's queue like that of a blocked sender, and is dropped
/// if the service is dead. Every message costs kernel heap until it is taken, so the caller bounds how
/// many there can be.
pub fn post(ep: &EpRef, mut msg: Msg) {
    let d = sched::irq_save();
    let mut e = ep.ep.lock();
    while let Some(r) = e.receivers.pop_front() {
        trim(&mut e.receivers);
        match sched::deliver(r, msg) {
            Ok(()) => {
                e.served = true;
                drop(e);
                return sched::irq_restore(d);
            }
            Err(back) => msg = back,
        }
    }
    if e.peer_dead() {
        drop(e);
        drop(msg);
    } else {
        e.senders.push_back(Sender { id: NOBODY, msg });
    }
    sched::irq_restore(d);
}

/// The sender of a [post]ed message: no thread has this id, so waking it does nothing.
const NOBODY: u32 = u32::MAX;

/// An endpoint of the kernel's own for the answers of a service. Unlike one that a thread receives on,
/// it does not belong to that thread: it takes an answer while nobody waits for it, and the end of a
/// thread that waited does not make it look dead to the service. The service sees it dead when the
/// inbox is dropped.
pub struct Inbox(Arc<Ep>);

impl Inbox {
    /// The inbox, and the capability to send to it.
    pub fn new() -> (Inbox, Cap) {
        let cap = Cap::new_endpoint();
        let Obj::Endpoint(r) = &cap.obj else {
            unreachable!("a new endpoint is an endpoint");
        };
        let ep = r.ep.clone();
        let d = sched::irq_save();
        ep.lock().inbox = Some(None);
        sched::irq_restore(d);
        let cap = Cap {
            obj: cap.obj,
            rights: R_SEND,
            badge: 0,
        };
        (Inbox(ep), cap)
    }

    /// Waits for a message. Signals do not end the wait, a kill does. PeerDead: no capability is left
    /// that could send one.
    pub fn take(&self, deadline: Option<u64>) -> Result<Msg, IpcError> {
        let me = sched::with_current(|t| t.id);
        let d = sched::irq_save();
        self.0.reply_waiters.fetch_add(1, Ordering::SeqCst);
        let r = loop {
            let mut e = self.0.lock();
            if let Some(m) = e.inbox.as_mut().and_then(Option::take) {
                e.forget_receiver(me);
                break Ok(m);
            }
            let end = if sched::killed_user() {
                Some(IpcError::Killed)
            } else if self.0.send_refs.load(Ordering::SeqCst) == 0 {
                Some(IpcError::PeerDead)
            } else {
                sched::deadline_passed(deadline).then_some(IpcError::Timeout)
            };
            if let Some(end) = end {
                e.forget_receiver(me);
                break Err(end);
            }
            if !e.receivers.contains(&me) {
                e.receivers.push_back(me);
            }
            sched::set_blocked_through_signals(deadline); // under the lock: no wake-up can be lost
            drop(e);
            sched::block();
        };
        self.0.reply_waiters.fetch_sub(1, Ordering::SeqCst);
        sched::irq_restore(d);
        r
    }
}

impl Drop for Inbox {
    fn drop(&mut self) {
        let d = sched::irq_save();
        let left = {
            let mut e = self.0.lock();
            // served by nobody any more
            e.served = true;
            e.inbox.take()
        };
        drop(left);
        sched::irq_restore(d);
    }
}
