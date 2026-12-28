//! The file service's request handler: per-client sessions (identified by the badge of the capability
//! a request arrived through), handle tables, and data transfer through a shared buffer.
//!
//! Everything here is pure logic over [vfs::Vfs]; the user-space `vfsd` program only receives
//! messages, maps shared memory and calls [Server::handle].
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
// Internally an error is just the Reply to send back (a fixed-size inline wire struct); it never
// leaves this crate as an error value, so boxing it would only add an allocation per failure.
#![allow(clippy::result_large_err)]

extern crate alloc;
use alloc::string::String;
use alloc::vec;
use fsproto::wire::*;
use perm::{Access, Cred};
use vfs::{Errno, Ino, Kind, Vfs};

mod outbox;
mod policy;
pub use outbox::{Outbox, Sent};
pub use policy::{APP_ID_MIN, BindPolicy, Confine};

pub const MAX_SESSIONS: usize = 16;
pub const MAX_HANDLES: usize = 16;
/// Badges that can be bound to a user at once.
pub const MAX_BINDINGS: usize = 32;
/// Delegated badges start here, far above any badge a login or service hands out by hand.
pub const DELEGATE_BASE: u64 = 1 << 48;
/// Sessions one application can have besides its own (each is one it delegated, for a child).
pub const MAX_APP_DELEGATES: usize = 3;
/// Bindings the applications' channel can have at once, its delegates included. The others are for the
/// people who sign in and the services, whatever the holder of that channel does.
pub const MAX_APP_BINDINGS: usize = MAX_BINDINGS / 2;
/// Session slots that no confined session takes, however many applications run: the sessions of the
/// system and of the people who use it need them.
pub const SLOTS_KEPT_FROM_APPS: usize = 4;

/// The control channels of the service, told apart by the badge a request arrives with.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Channel {
    /// The unbadged capability, which the creator of the service has and the login authority gets.
    Root,
    /// [CONTROL_APPS], for whoever starts applications.
    Apps,
}

impl Channel {
    pub fn of(badge: u64) -> Option<Channel> {
        match badge {
            0 => Some(Channel::Root),
            CONTROL_APPS => Some(Channel::Apps),
            _ => None,
        }
    }

    fn policy(self) -> &'static BindPolicy {
        match self {
            Channel::Root => &BindPolicy::UNRESTRICTED,
            Channel::Apps => &BindPolicy::APP,
        }
    }
}

const _: () = assert!(MAX_GROUPS == perm::MAX_GROUPS);

/// The shared-memory buffer of a session. Implemented with volatile copies in the server program,
/// because the client can write to it while the server reads (a plain slice would be a data race).
pub trait Buf {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn copy_out(&self, off: usize, dst: &mut [u8]);
    fn copy_in(&mut self, off: usize, src: &[u8]);
}

impl Buf for vec::Vec<u8> {
    fn len(&self) -> usize {
        self.as_slice().len()
    }
    fn copy_out(&self, off: usize, dst: &mut [u8]) {
        dst.copy_from_slice(&self[off..off + dst.len()]);
    }
    fn copy_in(&mut self, off: usize, src: &[u8]) {
        self[off..off + src.len()].copy_from_slice(src);
    }
}

/// Decodes a session's message. Strings too long for a message are at the start of the session's
/// buffer (see [fsproto::wire]): they are copied into `scratch` once and validated there, because
/// the client can change the buffer at any time. An error is the status to answer with: EPROTO
/// for a message that does not decode, also one that refers to a buffer the session does not have.
pub fn decode_request<'a>(
    msg: &'a [u8],
    buf: Option<&dyn Buf>,
    scratch: &'a mut vec::Vec<u8>,
) -> Result<Request<'a>, i32> {
    let n = Request::spilled(msg).map_err(|_| EPROTO)?;
    scratch.clear();
    if n > 0 {
        let buf = buf.filter(|b| n <= b.len()).ok_or(EPROTO)?;
        scratch.resize(n, 0);
        buf.copy_out(0, scratch);
    }
    Request::decode_with(msg, scratch).map_err(|_| EPROTO)
}

/// A handle's advisory lock.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lock {
    Shared,
    Exclusive,
}

impl Lock {
    fn of(exclusive: bool) -> Lock {
        if exclusive {
            Lock::Exclusive
        } else {
            Lock::Shared
        }
    }
    fn conflicts(self, other: Lock) -> bool {
        self == Lock::Exclusive || other == Lock::Exclusive
    }
}

#[derive(Clone, Copy)]
struct Handle {
    /// The advisory lock taken through this handle: it goes when the handle does, however that is.
    lock: Option<Lock>,
    ino: Ino,
    flags: u32,
}

/// What a control channel bound a badge to.
#[derive(Clone, Copy)]
struct Binding {
    badge: u64,
    cred: Cred,
    /// The directory the badge is confined beneath (held with [Vfs::pin] while bound), if any.
    root: Option<Ino>,
    /// The channel it was bound over; a delegate has its parent's.
    by: Channel,
    /// The session may only add to the end of files (see [Request::BindAppend]).
    append: bool,
    /// The number of the session opened last with the badge, or where they start.
    last_number: u64,
}

struct Session {
    badge: u64,
    /// See [Server::session_number].
    number: u64,
    /// Fixed for the life of the session: requests cannot change who the session acts as.
    cred: Cred,
    /// Fixed too: a confined session resolves every path beneath this directory (see
    /// [Vfs::enter_confinement]) and never sees an absolute path.
    root: Option<Ino>,
    handles: [Option<Handle>; MAX_HANDLES],
    /// Where this session's last ReadDir ended.
    listing: Option<Listing>,
}

/// The entry a ReadDir answered with. While no directory entry has changed since, the next index
/// is the name after it, so listing a directory does not walk it from the start for every entry.
struct Listing {
    dir: Ino,
    index: u32,
    name: String,
    name_changes: u64,
}

pub struct Server {
    vfs: Vfs,
    sessions: [Option<Session>; MAX_SESSIONS],
    /// Where the numbers of the sessions of the next badge that is bound start.
    session_base: u64,
    /// Slots that can never hold a session again (see [Server::retire_slot]).
    retired: [bool; MAX_SESSIONS],
    /// Who each badge acts as, set over the control channel by the login authority.
    bindings: [Option<Binding>; MAX_BINDINGS],
    /// (delegated badge, the badge that delegated it)
    delegated: alloc::vec::Vec<(u64, u64)>,
    next_delegate: u64,
    /// ReadDir requests that had to count entries from the start of their directory.
    listing_walks: u64,
}

fn status(e: Errno) -> i32 {
    match e {
        Errno::NoEnt => ENOENT,
        Errno::Exist => EEXIST,
        Errno::NotDir => ENOTDIR,
        Errno::IsDir => EISDIR,
        Errno::NotEmpty => ENOTEMPTY,
        Errno::Inval => EINVAL,
        Errno::Perm => EPERM,
        Errno::Access => EACCES,
        Errno::Loop => ELOOP,
        Errno::NameTooLong => ENAMETOOLONG,
        Errno::NoSpace => ENOSPC,
        Errno::Io => EIO,
        Errno::ReadOnly => EROFS,
    }
}

fn fail(e: Errno) -> Reply {
    Reply::err(status(e))
}

/// A reply that answers with a string: in the reply itself, or in the buffer when it does not fit.
fn string_reply(s: &str, buf: &mut dyn Buf) -> Result<Reply, Reply> {
    if s.len() <= INLINE_MAX {
        return Reply::new(OK, 0, 0)
            .with_name(s)
            .map_err(|_| Reply::err(EINVAL));
    }
    if s.len() > buf.len() {
        return Err(Reply::err(ENAMETOOLONG));
    }
    buf.copy_in(0, s.as_bytes());
    Ok(Reply::in_buffer(s.len()))
}

/// Paths must be absolute: the server has no working directory (clients keep their own).
fn abs(path: &str) -> Result<&str, Reply> {
    if path.starts_with('/') {
        Ok(path)
    } else {
        Err(Reply::err(EINVAL))
    }
}

impl Server {
    /// capacity: byte limit of the in-memory filesystem's contents, and separately of what its
    /// nodes and names are charged.
    pub fn new(capacity: usize) -> Server {
        let mut vfs = Vfs::new();
        vfs.capacity = capacity;
        vfs.metadata_capacity = capacity;
        Server {
            vfs,
            sessions: [const { None }; MAX_SESSIONS],
            session_base: 0,
            retired: [false; MAX_SESSIONS],
            bindings: [const { None }; MAX_BINDINGS],
            delegated: alloc::vec::Vec::new(),
            next_delegate: DELEGATE_BASE,
            listing_walks: 0,
        }
    }

    /// How many ReadDir requests had to walk their directory from its first entry. For tests of
    /// what a listing costs.
    #[doc(hidden)]
    pub fn listing_walks(&self) -> u64 {
        self.listing_walks
    }

    pub fn vfs(&self) -> &Vfs {
        &self.vfs
    }

    /// Direct access to the filesystem for trusted setup (creating /etc, setting owners and modes
    /// before clients attach). Never reachable from a request.
    pub fn vfs_mut(&mut self) -> &mut Vfs {
        &mut self.vfs
    }

    pub fn cred(&self, slot: usize) -> Option<&Cred> {
        self.sessions.get(slot)?.as_ref().map(|s| &s.cred)
    }

    /// Slot of the session for this badge, creating it (acting as cred) if there is room. The
    /// credentials come from whoever authenticated the badge's holder (never from the request).
    /// An existing session keeps the credentials it was created with: a different cred for a known
    /// badge is refused rather than silently ignored or applied. Badge 0 (an unbadged capability)
    /// is refused: it cannot be told apart from other clients.
    pub fn open_session(&mut self, badge: u64, cred: Cred) -> Result<usize, i32> {
        if badge == 0 {
            return Err(EPERM);
        }
        // a badge bound confined can only ever have a confined session
        let root = self.binding(badge).and_then(|b| b.root);
        if let Some(i) = self.slot(badge) {
            return if self.sessions[i]
                .as_ref()
                .is_some_and(|s| s.cred == cred && s.root == root)
            {
                Ok(i)
            } else {
                Err(EPERM)
            };
        }
        if root.is_some() && self.free_slots() <= SLOTS_KEPT_FROM_APPS {
            return Err(EMFILE);
        }
        let i = (0..MAX_SESSIONS)
            .find(|&i| self.sessions[i].is_none() && !self.retired[i])
            .ok_or(EMFILE)?;
        // counted for each badge: from a count of all sessions a confined one could tell when others
        // are opened
        let mut number = 0;
        if let Some(b) = self
            .bindings
            .iter_mut()
            .flatten()
            .find(|b| b.badge == badge)
        {
            b.last_number = b.last_number.wrapping_add(1);
            number = b.last_number;
        }
        self.sessions[i] = Some(Session {
            badge,
            number,
            cred,
            root,
            handles: [None; MAX_HANDLES],
            listing: None,
        });
        Ok(i)
    }

    /// The number of the session in `slot`, if there is one: another one each time a session is
    /// opened with the same badge, also when the badge was unbound and bound again in between, so
    /// that a client can tell when its session was ended and opened again. 0 if the badge is not
    /// bound.
    pub fn session_number(&self, slot: usize) -> Option<u64> {
        self.sessions.get(slot)?.as_ref().map(|s| s.number)
    }

    /// Where the numbers of sessions start: as with [Vfs::set_id_base], something else every time a
    /// service starts that its clients can outlive.
    pub fn set_session_base(&mut self, base: u64) {
        self.session_base = base;
    }

    /// Makes a free slot unusable for new sessions. The server program calls this for a slot whose
    /// shared-memory window cannot be mapped again, so the next client is
    /// never given a slot it cannot attach to. A slot with a live session cannot be retired.
    pub fn retire_slot(&mut self, slot: usize) -> Result<(), i32> {
        match self.sessions.get(slot) {
            Some(None) => {
                self.retired[slot] = true;
                Ok(())
            }
            Some(Some(_)) => Err(EBUSY),
            None => Err(EINVAL),
        }
    }

    /// Sessions that can still be created.
    pub fn free_slots(&self) -> usize {
        (0..MAX_SESSIONS)
            .filter(|&i| self.sessions[i].is_none() && !self.retired[i])
            .count()
    }

    /// Binds a badge to the credentials its holder acts with. Binding the same badge again with the
    /// same credentials is a no-op; different credentials are refused (unbind first), so a bound
    /// identity is never changed silently under a running session.
    pub fn bind(&mut self, badge: u64, cred: Cred) -> Result<(), i32> {
        self.bind_in(badge, cred, None, Channel::Root)
    }

    /// Like [Server::bind], but the badge's session is confined beneath the directory at the
    /// absolute path `root` (resolved now, following links, with no permission checks: the
    /// caller is the trusted control channel). EINVAL for a relative path, for "/" (which would
    /// confine nothing) and for uid 0 (root is not confined by directories); ENOENT / ENOTDIR for
    /// a root that is missing or not a directory. The directory is held (it cannot be removed or
    /// replaced) until the badge is unbound. A confined badge is never turned into an unconfined
    /// one or the other way round: that is EEXIST until it is unbound.
    pub fn bind_confined(&mut self, badge: u64, cred: Cred, root: &str) -> Result<(), i32> {
        self.bind_beneath(badge, cred, root, Channel::Root)
    }

    fn bind_beneath(&mut self, badge: u64, cred: Cred, root: &str, by: Channel) -> Result<(), i32> {
        if !root.starts_with('/') || cred.uid() == 0 {
            return Err(EINVAL);
        }
        let ino = self.vfs.resolve("/", root, true).map_err(status)?;
        if ino == 0 {
            return Err(EINVAL);
        }
        let node = self.vfs.node(ino).map_err(status)?;
        if !matches!(node.kind, Kind::Dir { .. }) {
            return Err(ENOTDIR);
        }
        // the path was followed without permission checks: an application gets its own directory and
        // not one that only the directories above it protect
        if by == Channel::Apps && node.uid != cred.uid() {
            return Err(EPERM);
        }
        self.bind_in(badge, cred, Some(ino), by)
    }

    fn bind_in(
        &mut self,
        badge: u64,
        cred: Cred,
        root: Option<Ino>,
        by: Channel,
    ) -> Result<(), i32> {
        if Channel::of(badge).is_some() {
            return Err(EINVAL);
        }
        if let Some(b) = self.binding(badge) {
            return if b.cred == cred && b.root == root {
                Ok(())
            } else {
                Err(EEXIST)
            };
        }
        if by == Channel::Apps && self.bound_over(by).len() >= MAX_APP_BINDINGS {
            return Err(EMFILE);
        }
        let free = self
            .bindings
            .iter()
            .position(|b| b.is_none())
            .ok_or(EMFILE)?;
        if let Some(r) = root {
            self.vfs.pin(r).map_err(status)?;
        }
        self.bindings[free] = Some(Binding {
            badge,
            cred,
            root,
            by,
            append: false,
            last_number: self.session_base,
        });
        self.session_base = self.session_base.wrapping_add(1 << 32);
        Ok(())
    }

    /// [Request::BindAppend]. A badge that is bound already is EEXIST, whatever to.
    fn bind_append(&mut self, badge: u64, cred: Cred, root: &str) -> Result<(), i32> {
        if self.binding(badge).is_some() {
            return Err(EEXIST);
        }
        self.bind_confined(badge, cred, root)?;
        if let Some(b) = self
            .bindings
            .iter_mut()
            .flatten()
            .find(|b| b.badge == badge)
        {
            b.append = true;
        }
        Ok(())
    }

    /// EPERM for what a session that may only append does not get to do.
    fn check_append(&self, slot: usize, req: &Request<'_>) -> Result<(), Reply> {
        if !self.appends(self.badge_of(slot).unwrap_or(0)) {
            return Ok(());
        }
        match req {
            Request::Open { flags, .. } if *flags == O_WRITE | O_APPEND => Ok(()),
            Request::Write { .. } | Request::Close { .. } | Request::Whoami => Ok(()),
            _ => Err(Reply::err(EPERM)),
        }
    }

    fn appends(&self, badge: u64) -> bool {
        self.binding(badge).is_some_and(|b| b.append)
    }

    fn binding(&self, badge: u64) -> Option<&Binding> {
        self.bindings.iter().flatten().find(|b| b.badge == badge)
    }

    /// The badges that were bound over a channel, with what they delegated.
    pub fn bound_over(&self, channel: Channel) -> alloc::vec::Vec<u64> {
        let all = self.bindings.iter().flatten();
        all.filter(|b| b.by == channel).map(|b| b.badge).collect()
    }

    /// Forgets a binding and ends the badge's session (if it had one). An unbound badge is ENOENT.
    pub fn unbind(&mut self, badge: u64) -> Result<(), i32> {
        let b = self
            .bindings
            .iter_mut()
            .find(|b| b.as_ref().is_some_and(|b| b.badge == badge))
            .ok_or(ENOENT)?;
        let old = b.take();
        self.close_session(badge);
        if let Some(r) = old.and_then(|b| b.root) {
            self.vfs.unpin(r);
        }
        // what this badge delegated ends with it; a delegate that is unbound leaves the table
        for child in self.delegates_of(badge) {
            let _ = self.unbind(child);
        }
        self.delegated.retain(|(c, p)| *c != badge && *p != badge);
        Ok(())
    }

    /// Badges delegated by `parent` that are still bound.
    pub fn delegates_of(&self, parent: u64) -> alloc::vec::Vec<u64> {
        self.delegated
            .iter()
            .filter(|(_, p)| *p == parent)
            .map(|(c, _)| *c)
            .collect()
    }

    /// Mints a badge for a new session that acts as the user of `parent`'s session. Refused (EPERM)
    /// for a delegate (no chains), for an unbound badge (EACCES), and (EMFILE) when no session slot
    /// or binding would be left for it: slots promised to delegates that have not attached yet
    /// count as taken, so the failure is reported to the delegator and not to the child. A confined
    /// session gets at most [MAX_APP_DELEGATES], and none of the slots kept from applications.
    pub fn delegate(&mut self, parent: u64) -> Result<u64, i32> {
        if self.delegated.iter().any(|(c, _)| *c == parent) {
            return Err(EPERM);
        }
        let Binding {
            cred,
            root,
            by,
            append,
            ..
        } = *self.binding(parent).ok_or(EACCES)?;
        if append {
            return Err(EPERM);
        }
        if root.is_some() && self.delegates_of(parent).len() >= MAX_APP_DELEGATES {
            return Err(EMFILE);
        }
        let pending = self
            .delegated
            .iter()
            .filter(|(c, _)| self.slot(*c).is_none())
            .count();
        let kept = if root.is_some() {
            SLOTS_KEPT_FROM_APPS
        } else {
            0
        };
        if self.free_slots() <= pending + kept {
            return Err(EMFILE);
        }
        let badge = self.unused_badge();
        // same identity and the same root: a delegate is never wider than its parent
        self.bind_in(badge, cred, root, by)?;
        self.delegated.push((badge, parent));
        Ok(badge)
    }

    /// A badge that the service chooses: not in use, and none it chose before (the counter wraps
    /// only after 2^63 of them).
    fn unused_badge(&mut self) -> u64 {
        let mut badge = self.next_delegate;
        while self.bound(badge).is_some() || Channel::of(badge).is_some() {
            badge = badge.wrapping_add(1).max(DELEGATE_BASE);
        }
        self.next_delegate = badge.wrapping_add(1).max(DELEGATE_BASE);
        badge
    }

    /// Ends a delegated session. Only the badge that delegated it may (EPERM); a badge that is not
    /// a delegate, or was already revoked, is ENOENT.
    pub fn revoke(&mut self, caller: u64, child: u64) -> Result<(), i32> {
        let (_, parent) = *self
            .delegated
            .iter()
            .find(|(c, _)| *c == child)
            .ok_or(ENOENT)?;
        if parent != caller {
            return Err(EPERM);
        }
        self.unbind(child)
    }

    pub fn bound(&self, badge: u64) -> Option<&Cred> {
        self.binding(badge).map(|b| &b.cred)
    }

    /// The directory a badge is confined beneath: None when it is unbound or not confined.
    pub fn root_of(&self, badge: u64) -> Option<Ino> {
        self.binding(badge).and_then(|b| b.root)
    }

    /// The session for a badge that has been bound to a user (EACCES if it has not).
    pub fn session_for(&mut self, badge: u64) -> Result<usize, i32> {
        let cred = *self.bound(badge).ok_or(EACCES)?;
        self.open_session(badge, cred)
    }

    /// Executes a request that arrived on a control channel. The second value is the badge of a
    /// session that the service named itself (BindConfined on the applications' channel): the
    /// answer goes out with a send capability for it.
    ///
    /// On the applications' channel only BindConfined with badge 0 binds anything, for identities
    /// [BindPolicy::APP] allows, to a directory that the uid owns (EPERM otherwise) and
    /// [MAX_APP_BINDINGS] times at most (EMFILE), and Unbind is EPERM for a badge that was bound over another
    /// channel. The holder can so neither become nor end a session of the system, whatever badge
    /// numbers it guesses.
    pub fn control_on(&mut self, channel: Channel, req: Request<'_>) -> (Reply, Option<u64>) {
        if channel == Channel::Root {
            return (self.control(req), None);
        }
        let r = match req {
            Request::BindConfined {
                badge: 0,
                uid,
                gid,
                groups,
                ngroups,
                root,
            } => self
                .control_cred(channel.policy(), (uid, gid, &groups, ngroups), true)
                .and_then(|cred| {
                    let badge = self.unused_badge();
                    self.bind_beneath(badge, cred, root, channel)?;
                    Ok(Some(badge))
                }),
            Request::BindConfined { .. } => Err(EINVAL),
            Request::Unbind { badge } => match self.binding(badge) {
                None => Err(ENOENT),
                Some(b) if b.by != channel => Err(EPERM),
                Some(_) => self.unbind(badge).map(|()| None),
            },
            _ => Err(EPERM),
        };
        match r {
            Ok(badge) => (Reply::new(OK, badge.unwrap_or(0), 0), badge),
            Err(e) => (Reply::err(e), None),
        }
    }

    /// Executes a request that arrived on the root control channel. Only Bind and Unbind are control
    /// requests; everything else is refused with EPERM, and Bind/Unbind are refused on a session.
    ///
    /// This is [Server::control_with] with [BindPolicy::UNRESTRICTED]: the channel of the login
    /// authority and the installer, which may bind any identity. Channels held by anything less
    /// trusted must go through `control_with` with their own policy.
    pub fn control(&mut self, req: Request<'_>) -> Reply {
        self.control_with(&BindPolicy::UNRESTRICTED, req)
    }

    /// Executes a control request for a channel whose holder is limited by `policy`: a Bind or
    /// BindConfined whose identity or confinement the policy does not allow is EPERM (nothing is
    /// bound), and an Unbind is EPERM for a binding the policy would not have allowed to be
    /// created (a binding that does not exist is ENOENT, as without a policy).
    pub fn control_with(&mut self, policy: &BindPolicy, req: Request<'_>) -> Reply {
        let r = match req {
            Request::Bind {
                badge,
                uid,
                gid,
                groups,
                ngroups,
            } => self.control_bind(policy, badge, (uid, gid, &groups, ngroups), None),
            Request::BindConfined {
                badge,
                uid,
                gid,
                groups,
                ngroups,
                root,
            } => self.control_bind(policy, badge, (uid, gid, &groups, ngroups), Some(root)),
            Request::BindAppend {
                badge,
                uid,
                gid,
                root,
            } => self
                .control_cred(policy, (uid, gid, &[0; MAX_GROUPS], 0), true)
                .and_then(|cred| self.bind_append(badge, cred, root)),
            Request::Unbind { badge } => match self.binding(badge) {
                None => Err(ENOENT),
                Some(b) => policy
                    .check_unbind(
                        b.cred.uid(),
                        b.cred.gid(),
                        b.cred.supplementary(),
                        b.root.is_some(),
                    )
                    .and_then(|()| self.unbind(badge)),
            },
            _ => Err(EPERM),
        };
        match r {
            Ok(()) => Reply::new(OK, 0, 0),
            Err(e) => Reply::err(e),
        }
    }

    fn control_bind(
        &mut self,
        policy: &BindPolicy,
        badge: u64,
        ids: (u32, u32, &[u32; MAX_GROUPS], u8),
        root: Option<&str>,
    ) -> Result<(), i32> {
        let cred = self.control_cred(policy, ids, root.is_some())?;
        match root {
            None => self.bind(badge, cred),
            Some(root) => self.bind_confined(badge, cred, root),
        }
    }

    /// The identity a control request names, if the channel may bind it.
    fn control_cred(
        &self,
        policy: &BindPolicy,
        (uid, gid, groups, ngroups): (u32, u32, &[u32; MAX_GROUPS], u8),
        confined: bool,
    ) -> Result<Cred, i32> {
        let groups = groups.get(..ngroups as usize).ok_or(EINVAL)?;
        // u32::MAX is not an id (it means "unchanged" in Chown)
        if uid == NO_ID || gid == NO_ID || groups.contains(&NO_ID) {
            return Err(EINVAL);
        }
        policy.check_bind(uid, gid, groups, confined)?;
        Cred::new(uid, gid, groups).map_err(|_| EINVAL)
    }

    /// The badge of the session in `slot`, if there is one.
    pub fn badge_of(&self, slot: usize) -> Option<u64> {
        self.sessions.get(slot)?.as_ref().map(|s| s.badge)
    }

    pub fn slot(&self, badge: u64) -> Option<usize> {
        self.sessions
            .iter()
            .position(|s| s.as_ref().is_some_and(|s| s.badge == badge))
    }

    /// Ends a session: all its handles are closed (unlinked files they kept alive are freed).
    pub fn close_session(&mut self, badge: u64) {
        if let Some(i) = self.slot(badge)
            && let Some(s) = self.sessions[i].take()
        {
            for h in s.handles.into_iter().flatten() {
                self.vfs.unpin(h.ino);
            }
        }
    }

    /// Closes one of a session's files. False if there is no such session or it has no such file.
    pub fn close_handle(&mut self, slot: usize, handle: u32) -> bool {
        let Some(h) = self
            .sessions
            .get_mut(slot)
            .and_then(|s| s.as_mut())
            .and_then(|s| s.handles.get_mut(handle as usize))
            .and_then(|h| h.take())
        else {
            return false;
        };
        self.vfs.unpin(h.ino);
        true
    }

    fn cred_of(&self, slot: usize) -> Result<Cred, Reply> {
        self.cred(slot).copied().ok_or(Reply::err(EPROTO))
    }

    /// The parent directory of path and the final name, requiring write and search permission on
    /// that parent (what adding or removing a directory entry needs).
    fn parent_for_change(
        &self,
        cred: &Cred,
        path: &str,
    ) -> Result<(Ino, alloc::string::String), Reply> {
        let (parent, name) = self.vfs.split_parent_as(cred, "/", path).map_err(fail)?;
        self.vfs
            .check_access(cred, parent, Access::WX)
            .map_err(fail)?;
        Ok((parent, name))
    }

    /// parent_for_change for a path about to be removed or replaced. "/", "." and ".." forms have
    /// no parent entry to check permissions on (EEXIST / EINVAL); when they name a protected
    /// system path the answer is the protection's EPERM, not those. Everything else keeps its
    /// permission error, and the Vfs itself refuses protected entries afterwards.
    fn parent_for_removal(
        &self,
        cred: &Cred,
        path: &str,
    ) -> Result<(Ino, alloc::string::String), Reply> {
        match self.parent_for_change(cred, path) {
            Err(r) if r.status == EEXIST || r.status == EINVAL => {
                self.vfs.check_removable("/", path).map_err(fail)?;
                Err(r)
            }
            other => other,
        }
    }

    fn handle_of(&self, slot: usize, h: u32, need: u32) -> Result<Handle, Reply> {
        let s = self.sessions[slot].as_ref().ok_or(Reply::err(EPROTO))?;
        let h = s
            .handles
            .get(h as usize)
            .copied()
            .flatten()
            .ok_or(Reply::err(EBADF))?;
        if h.flags & need != need {
            return Err(Reply::err(EBADF)); // opened without the access this call needs
        }
        Ok(h)
    }

    /// Executes one request for the session at slot. Attach requests are not handled here (they
    /// carry capabilities, which only the server program can accept).
    ///
    /// A confined session's request runs with the filesystem confined beneath the session's root
    /// (see [Vfs::enter_confinement]), whatever the request: there is no code path that resolves a
    /// session's path without it.
    pub fn handle(&mut self, slot: usize, req: Request<'_>, buf: &mut dyn Buf) -> Reply {
        let confined = self
            .sessions
            .get(slot)
            .and_then(|s| s.as_ref())
            .and_then(|s| s.root.map(|r| (r, s.cred)));
        let saved = match confined {
            Some((root, cred)) => match self.vfs.enter_confinement(root, cred) {
                Ok(t) => Some(t),
                Err(e) => return fail(e), // the root is gone: nothing can be named
            },
            None => None,
        };
        let out = self.exec(slot, req, buf);
        if let Some(t) = saved {
            self.vfs.leave_confinement(t);
        }
        match out {
            Ok(r) | Err(r) => r,
        }
    }

    /// The path of a request as the Vfs is asked for it: absolute for an ordinary session (the
    /// server has no working directory), as it came for a confined one, where the Vfs itself
    /// refuses an absolute path (EINVAL) and anything that would leave the root (EACCES).
    fn path_arg<'p>(&self, slot: usize, path: &'p str) -> Result<&'p str, Reply> {
        let confined = self
            .sessions
            .get(slot)
            .and_then(|s| s.as_ref())
            .is_some_and(|s| s.root.is_some());
        if confined { Ok(path) } else { abs(path) }
    }

    /// Inode numbers are handed out from one counter for the whole tree, so a confined session
    /// that could see one (or test a guess at one) could watch what other confined sessions
    /// create. Requests that show or compare them are not for confined sessions.
    fn unconfined(&self, slot: usize) -> Result<(), Reply> {
        match self.sessions.get(slot).and_then(|s| s.as_ref()) {
            Some(s) if s.root.is_some() => Err(Reply::err(EPERM)),
            _ => Ok(()),
        }
    }

    /// ReplaceFrom, and with `expect` (file id, owner) ReplaceFromIf.
    fn replace_from(
        &mut self,
        slot: usize,
        from: &str,
        to: &str,
        expect: Option<(u64, u32)>,
    ) -> Result<Reply, Reply> {
        let cred = self.cred_of(slot)?;
        // the source loses its name and gives up its contents, the target is written
        self.parent_for_removal(&cred, self.path_arg(slot, from)?)?;
        let src = self
            .vfs
            .resolve_as(&cred, "/", self.path_arg(slot, from)?, false)
            .map_err(fail)?;
        self.vfs.check_access(&cred, src, Access::R).map_err(fail)?;
        // only a file of the caller's own: contents that somebody else can still change are not
        // what the caller finished writing
        if !cred.is_root() && self.vfs.node(src).map_err(fail)?.uid != cred.uid() {
            return Err(Reply::err(EACCES));
        }
        let target = self
            .vfs
            .resolve_as(&cred, "/", self.path_arg(slot, to)?, true)
            .map_err(fail)?;
        let node = self.vfs.node(target).map_err(fail)?;
        if matches!(node.kind, Kind::Dir { .. }) {
            return Err(Reply::err(EISDIR));
        }
        let found = (self.vfs.file_id(target).map_err(fail)?, node.uid);
        // before the comparison: who may not write the file learns nothing about which it is
        self.vfs
            .check_access(&cred, target, Access::W)
            .map_err(fail)?;
        if expect.is_some_and(|want| want != found) {
            return Err(Reply::err(ESTALE));
        }
        self.vfs
            .replace_from("/", self.path_arg(slot, from)?, target)
            .map_err(fail)?;
        Ok(Reply::new(OK, 0, 0))
    }

    fn exec(&mut self, slot: usize, req: Request<'_>, buf: &mut dyn Buf) -> Result<Reply, Reply> {
        if self.sessions.get(slot).is_none_or(|s| s.is_none()) {
            return Err(Reply::err(EPROTO));
        }
        self.check_append(slot, &req)?;
        match req {
            Request::AttachReply | Request::AttachShm { .. } => Err(Reply::err(EPROTO)),
            Request::Bind { .. }
            | Request::BindConfined { .. }
            | Request::BindAppend { .. }
            | Request::Unbind { .. } => Err(Reply::err(EPERM)),
            // these carry a capability or end a session's link; only the server program does them
            Request::Delegate | Request::Revoke { .. } => Err(Reply::err(EPROTO)),
            Request::Whoami => {
                let cred = self.cred_of(slot)?;
                Ok(Reply::new(OK, cred.uid() as u64, cred.gid() as u64))
            }
            Request::StatFs => {
                self.unconfined(slot)?;
                let Some(s) = self.vfs.fs_stats() else {
                    return Ok(Reply::new(OK, 0, 0));
                };
                let stat = FsStat {
                    block_size: s.block_size,
                    total_blocks: s.total_blocks,
                    free_blocks: s.free_blocks,
                    cache_hits: s.cache_hits,
                    device_reads: s.device_reads,
                    device_writes: s.device_writes,
                    generation: s.generation,
                };
                buf.copy_in(0, &stat.to_bytes());
                Ok(Reply::new(
                    OK,
                    FsStat::BYTES as u64,
                    u64::from(self.vfs.read_only()),
                ))
            }
            Request::Owner { path } => {
                let cred = self.cred_of(slot)?;
                let ino = self
                    .vfs
                    .resolve_as(&cred, "/", self.path_arg(slot, path)?, true)
                    .map_err(fail)?;
                let st = self.vfs.stat_ino(ino).map_err(fail)?;
                Ok(Reply::new(OK, st.uid as u64, st.gid as u64))
            }
            Request::Chmod { path, mode } => {
                let cred = self.cred_of(slot)?;
                let ino = self
                    .vfs
                    .resolve_as(&cred, "/", self.path_arg(slot, path)?, true)
                    .map_err(fail)?;
                self.vfs.chmod_as(&cred, ino, mode).map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            Request::Chown { path, uid, gid } => {
                let cred = self.cred_of(slot)?;
                let ino = self
                    .vfs
                    .resolve_as(&cred, "/", self.path_arg(slot, path)?, true)
                    .map_err(fail)?;
                let keep = |v: u32| (v != NO_ID).then_some(v);
                self.vfs
                    .chown_as(&cred, ino, keep(uid), keep(gid))
                    .map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            Request::Open { flags, path } => self.open(slot, flags, self.path_arg(slot, path)?),
            Request::Close { handle } => {
                if self.close_handle(slot, handle) {
                    Ok(Reply::new(OK, 0, 0))
                } else {
                    Err(Reply::err(EBADF))
                }
            }
            Request::Read {
                handle,
                offset,
                len,
            } => {
                let h = self.handle_of(slot, handle, O_READ)?;
                let len = len as usize;
                if len > buf.len() {
                    return Err(Reply::err(EINVAL));
                }
                let off = usize::try_from(offset).map_err(|_| Reply::err(EINVAL))?;
                let mut tmp = vec![0u8; len];
                let n = self.vfs.read_at(h.ino, off, &mut tmp).map_err(fail)?;
                buf.copy_in(0, &tmp[..n]);
                Ok(Reply::new(OK, n as u64, 0))
            }
            Request::Write {
                handle,
                offset,
                len,
            } => {
                let h = self.handle_of(slot, handle, O_WRITE)?;
                let len = len as usize;
                if len > buf.len() {
                    return Err(Reply::err(EINVAL));
                }
                let mut tmp = vec![0u8; len];
                buf.copy_out(0, &mut tmp);
                let off = if h.flags & O_APPEND != 0 {
                    self.vfs.stat_ino(h.ino).map_err(fail)?.size
                } else {
                    usize::try_from(offset).map_err(|_| Reply::err(EINVAL))?
                };
                if self.badge_of(slot).is_some_and(|b| self.appends(b))
                    && (off as u64).saturating_add(len as u64) > append_limit(self.volume())
                {
                    return Err(Reply::err(ENOSPC));
                }
                let n = self.vfs.write_at(h.ino, off, &tmp).map_err(fail)?;
                Ok(Reply::new(OK, n as u64, 0))
            }
            Request::Replace { handle, len } => {
                let h = self.handle_of(slot, handle, O_WRITE)?;
                let len = len as usize;
                if len > buf.len() {
                    return Err(Reply::err(EINVAL));
                }
                let mut tmp = vec![0u8; len];
                buf.copy_out(0, &mut tmp);
                self.vfs.replace_contents(h.ino, &tmp).map_err(fail)?;
                Ok(Reply::new(OK, len as u64, 0))
            }
            Request::ReplaceFrom { from, to } => self.replace_from(slot, from, to, None),
            Request::ReplaceFromIf { from, to, ino, uid } => {
                self.unconfined(slot)?;
                self.replace_from(slot, from, to, Some((ino, uid)))
            }
            Request::Fident { handle } => {
                self.unconfined(slot)?;
                let h = self.handle_of(slot, handle, 0)?;
                let st = self.vfs.stat_ino(h.ino).map_err(fail)?;
                let id = self.vfs.file_id(h.ino).map_err(fail)?;
                Ok(Reply::new(OK, id, st.uid as u64))
            }
            Request::Ident { path } => {
                self.unconfined(slot)?;
                let cred = self.cred_of(slot)?;
                let ino = self
                    .vfs
                    .resolve_as(&cred, "/", self.path_arg(slot, path)?, true)
                    .map_err(fail)?;
                let st = self.vfs.stat_ino(ino).map_err(fail)?;
                let id = self.vfs.file_id(ino).map_err(fail)?;
                Ok(Reply::new(OK, id, st.uid as u64))
            }
            Request::Truncate { handle, len } => {
                let h = self.handle_of(slot, handle, O_WRITE)?;
                let len = usize::try_from(len).map_err(|_| Reply::err(EINVAL))?;
                self.vfs.set_len(h.ino, len).map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            Request::Fstat { handle } => {
                let h = self.handle_of(slot, handle, 0)?;
                Ok(self.stat_reply(h.ino)?)
            }
            Request::Stat { path } => {
                let cred = self.cred_of(slot)?;
                let ino = self
                    .vfs
                    .resolve_as(&cred, "/", self.path_arg(slot, path)?, true)
                    .map_err(fail)?;
                Ok(self.stat_reply(ino)?)
            }
            Request::Lstat { path } => {
                let cred = self.cred_of(slot)?;
                let ino = self
                    .vfs
                    .resolve_as(&cred, "/", self.path_arg(slot, path)?, false)
                    .map_err(fail)?;
                Ok(self.stat_reply(ino)?)
            }
            Request::Readlink { path } => {
                let cred = self.cred_of(slot)?;
                let ino = self
                    .vfs
                    .resolve_as(&cred, "/", self.path_arg(slot, path)?, false)
                    .map_err(fail)?;
                let Kind::Symlink(target) = &self.vfs.node(ino).map_err(fail)?.kind else {
                    return Err(Reply::err(EINVAL));
                };
                string_reply(target, buf)
            }
            Request::Symlink { target, path } => {
                if target.is_empty() {
                    return Err(Reply::err(ENOENT));
                }
                // A link outlives the session that made it and is followed with the rights of
                // whoever opens it, so a confined session may only make links that stay beneath
                // the directory they are in: relative, and without "..".
                if self.vfs.confinement_root().is_some()
                    && (target.starts_with('/') || target.split('/').any(|c| c == ".."))
                {
                    return Err(Reply::err(EPERM));
                }
                let cred = self.cred_of(slot)?;
                self.parent_for_change(&cred, self.path_arg(slot, path)?)?;
                let path = self.path_arg(slot, path)?;
                self.vfs
                    .symlink_owned(target, "/", path, cred.uid(), cred.gid())
                    .map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            Request::Link { from, to } => self.link(slot, from, to),
            Request::Lock { handle, exclusive } => {
                self.set_lock(slot, handle, Some(Lock::of(exclusive)))
            }
            Request::Unlock { handle } => self.set_lock(slot, handle, None),
            Request::Touch { path } => {
                let cred = self.cred_of(slot)?;
                let path = self.path_arg(slot, path)?;
                let ino = self.vfs.resolve_as(&cred, "/", path, true).map_err(fail)?;
                if cred.uid() != self.vfs.node(ino).map_err(fail)?.uid {
                    self.vfs.check_access(&cred, ino, Access::W).map_err(fail)?;
                }
                self.vfs.touch_ino(ino).map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            Request::Mkdir { path } => {
                let cred = self.cred_of(slot)?;
                self.parent_for_change(&cred, self.path_arg(slot, path)?)?;
                let path = self.path_arg(slot, path)?;
                self.vfs
                    .mkdir_owned("/", path, 0o755, cred.uid(), cred.gid())
                    .map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            Request::Unlink { path } => {
                let cred = self.cred_of(slot)?;
                self.parent_for_removal(&cred, self.path_arg(slot, path)?)?;
                self.vfs
                    .unlink("/", self.path_arg(slot, path)?)
                    .map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            Request::Rmdir { path } => {
                let cred = self.cred_of(slot)?;
                self.parent_for_removal(&cred, self.path_arg(slot, path)?)?;
                self.vfs
                    .rmdir("/", self.path_arg(slot, path)?)
                    .map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            Request::Rename { from, to } | Request::RenameNew { from, to } => {
                let cred = self.cred_of(slot)?;
                let (from_parent, from_name) =
                    self.parent_for_removal(&cred, self.path_arg(slot, from)?)?;
                let (to_parent, to_name) =
                    self.parent_for_removal(&cred, self.path_arg(slot, to)?)?;
                if from_parent != to_parent {
                    // moving a directory to another parent rewrites its ".." entry: needs write on it
                    let src = self
                        .vfs
                        .resolve_as(&cred, "/", self.path_arg(slot, from)?, false)
                        .map_err(fail)?;
                    if matches!(self.vfs.node(src).map_err(fail)?.kind, Kind::Dir { .. }) {
                        self.vfs.check_access(&cred, src, Access::W).map_err(fail)?;
                    }
                }
                // nothing else runs between this and the rename, so the name is still free then
                if matches!(req, Request::RenameNew { .. })
                    && self
                        .vfs
                        .entry_ino(to_parent, &to_name)
                        .map_err(fail)?
                        .is_some()
                {
                    return Err(Reply::err(EEXIST));
                }
                self.check_rename_depth((from_parent, &from_name), (to_parent, &to_name))?;
                self.vfs
                    .rename("/", self.path_arg(slot, from)?, self.path_arg(slot, to)?)
                    .map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            Request::ReadDir { path, index } => {
                let cred = self.cred_of(slot)?;
                let ino = self
                    .vfs
                    .resolve_as(&cred, "/", self.path_arg(slot, path)?, true)
                    .map_err(fail)?;
                self.vfs.check_access(&cred, ino, Access::R).map_err(fail)?;
                self.read_dir(slot, ino, index, buf)
            }
        }
    }

    /// The sessions (by slot, each once) holding a lock that stands in the way of `handle` of
    /// session `slot` taking a lock of this kind. The server program asks after EAGAIN, to find
    /// out whether a holder has died: ending that session releases its locks.
    pub fn lock_holders(&self, slot: usize, handle: u32, exclusive: bool) -> vec::Vec<usize> {
        let mut found = vec::Vec::new();
        let Ok(mine) = self.handle_of(slot, handle, 0) else {
            return found;
        };
        for (s, session) in self.sessions.iter().enumerate() {
            let Some(session) = session else { continue };
            let blocks = session.handles.iter().enumerate().any(|(h, other)| {
                (s, h) != (slot, handle as usize)
                    && other.is_some_and(|o| {
                        o.ino == mine.ino
                            && o.lock.is_some_and(|l| l.conflicts(Lock::of(exclusive)))
                    })
            });
            if blocks {
                found.push(s);
            }
        }
        found
    }

    fn set_lock(&mut self, slot: usize, handle: u32, lock: Option<Lock>) -> Result<Reply, Reply> {
        self.handle_of(slot, handle, 0)?;
        if let Some(want) = lock
            && !self
                .lock_holders(slot, handle, want == Lock::Exclusive)
                .is_empty()
        {
            return Err(Reply::err(EAGAIN));
        }
        if let Some(h) = self.sessions[slot]
            .as_mut()
            .and_then(|s| s.handles[handle as usize].as_mut())
        {
            h.lock = lock;
        }
        Ok(Reply::new(OK, 0, 0))
    }

    /// A second name for a file. Who is not root may only link a file that is their own, or a
    /// regular file they can already read and write: otherwise a name made now would keep a
    /// program or a secret reachable after its owner thinks it is gone or closed.
    fn link(&mut self, slot: usize, from: &str, to: &str) -> Result<Reply, Reply> {
        let cred = self.cred_of(slot)?;
        let confined = self.vfs.confinement_root().is_some();
        let found = self
            .path_arg(slot, from)
            .and_then(|p| self.vfs.resolve_as(&cred, "/", p, false).map_err(fail));
        let src = match found {
            // confined: a source that cannot be named beneath the root is a file outside it
            Err(r) if confined && (r.status == EACCES || r.status == EINVAL) => {
                return Err(Reply::err(EPERM));
            }
            other => other?,
        };
        let node = self.vfs.node(src).map_err(fail)?;
        if matches!(node.kind, Kind::Dir { .. }) {
            return Err(Reply::err(EPERM));
        }
        if !cred.is_root() && node.uid != cred.uid() {
            let open_to_caller = matches!(node.kind, Kind::File(_))
                && self.vfs.check_access(&cred, src, Access::R).is_ok()
                && self.vfs.check_access(&cred, src, Access::W).is_ok();
            if confined || !open_to_caller {
                return Err(Reply::err(EPERM));
            }
        }
        self.parent_for_change(&cred, self.path_arg(slot, to)?)?;
        self.vfs
            .link("/", self.path_arg(slot, from)?, self.path_arg(slot, to)?)
            .map_err(fail)?;
        Ok(Reply::new(OK, 0, 0))
    }

    /// The index-th name in directory `dir`: found from the session's previous answer when this
    /// is the next index and no entry has changed since, by counting otherwise.
    fn read_dir(
        &mut self,
        slot: usize,
        dir: Ino,
        index: u32,
        buf: &mut dyn Buf,
    ) -> Result<Reply, Reply> {
        let name_changes = self.vfs.name_changes();
        let Some(s) = self.sessions[slot].as_mut() else {
            return Err(Reply::err(EPROTO));
        };
        let last = s.listing.take();
        let found = match &last {
            Some(l)
                if l.dir == dir
                    && l.name_changes == name_changes
                    && l.index.checked_add(1) == Some(index) =>
            {
                self.vfs.entry_after(dir, &l.name)
            }
            _ => {
                self.listing_walks += 1;
                self.vfs.entry_at(dir, index as usize)
            }
        };
        let Some(name) = found.map_err(fail)? else {
            return Ok(Reply::err(END));
        };
        s.listing = Some(Listing {
            dir,
            index,
            name: String::from(name),
            name_changes,
        });
        string_reply(name, buf)
    }

    /// Refuses (ENAMETOOLONG) moving a directory to where something below it would have a path
    /// longer than a request can carry, and so could no longer be named. Paths are measured as
    /// the tree has them (no symlinks), from the confinement root for a confined session. A move
    /// that does not make the longest path longer is always allowed.
    fn check_rename_depth(
        &self,
        (from_parent, from_name): (Ino, &str),
        (to_parent, to_name): (Ino, &str),
    ) -> Result<(), Reply> {
        let Ok(Some(src)) = self.vfs.entry_ino(from_parent, from_name) else {
            return Ok(()); // the rename itself reports it
        };
        if !matches!(self.vfs.node(src).map_err(fail)?.kind, Kind::Dir { .. }) {
            return Ok(());
        }
        let below = self.vfs.longest_path_below(src).map_err(fail)?;
        if below == 0 {
            return Ok(());
        }
        let (top, lead) = match self.vfs.confinement_root() {
            Some(root) => (root, 1), // relative paths have no leading '/'
            None => (0, 0),
        };
        let at = |parent: Ino, name: &str| -> Result<usize, Reply> {
            let dir = self.vfs.dir_path_len(parent, top).map_err(fail)?;
            Ok(dir + 1 + name.len() + below - lead)
        };
        let after = at(to_parent, to_name)?;
        if after > MAX_PATH && after > at(from_parent, from_name)? {
            return Err(Reply::err(ENAMETOOLONG));
        }
        Ok(())
    }

    fn open(&mut self, slot: usize, flags: u32, path: &str) -> Result<Reply, Reply> {
        if flags & (O_READ | O_WRITE) == 0 || (flags & O_EXCL != 0 && flags & O_CREATE == 0) {
            return Err(Reply::err(EINVAL));
        }
        if flags & O_TRUNC != 0 && flags & O_WRITE == 0 {
            return Err(Reply::err(EINVAL));
        }
        let free = self.sessions[slot]
            .as_ref()
            .and_then(|s| s.handles.iter().position(|h| h.is_none()))
            .ok_or(Reply::err(EMFILE))?;
        let cred = self.cred_of(slot)?;
        // O_EXCL asks about the name itself: a symbolic link is something that exists, wherever it
        // leads and whether or not it leads anywhere
        let follow = flags & O_EXCL == 0;
        let ino = match self.vfs.resolve_as(&cred, "/", path, follow) {
            Ok(_) if !follow => return Err(Reply::err(EEXIST)),
            Ok(i) => i,
            Err(Errno::NoEnt) if flags & O_CREATE != 0 => {
                let mode = if flags & O_PRIVATE != 0 { 0o600 } else { 0o644 };
                // the name can be there all the same, as a symbolic link to nothing: then the file
                // it leads to is made, by the rules of the directory that one goes into
                let (parent, name) = if self.vfs.resolve_as(&cred, "/", path, false).is_ok() {
                    let at = self
                        .vfs
                        .resolve_missing_as(&cred, "/", path)
                        .map_err(fail)?;
                    self.vfs
                        .check_access(&cred, at.0, Access::WX)
                        .map_err(fail)?;
                    at
                } else {
                    self.parent_for_change(&cred, path)?
                };
                self.vfs
                    .create_file_at(parent, &name, mode, cred.uid(), cred.gid())
                    .map_err(fail)?
            }
            Err(e) => return Err(fail(e)),
        };
        if matches!(self.vfs.node(ino).map_err(fail)?.kind, Kind::Dir { .. }) {
            return Err(Reply::err(EISDIR));
        }
        // permissions are checked once, here; the handle then carries the granted access
        let mut want = Access::NONE;
        if flags & O_READ != 0 {
            want = want.union(Access::R);
        }
        if flags & O_WRITE != 0 {
            want = want.union(Access::W);
        }
        self.vfs.check_access(&cred, ino, want).map_err(fail)?;
        // a handle for writing is refused here rather than at its first write
        if flags & O_WRITE != 0 && self.vfs.read_only() {
            return Err(Reply::err(EROFS));
        }
        if flags & O_TRUNC != 0 {
            self.vfs.set_len(ino, 0).map_err(fail)?;
        }
        let ino = self.turn_over(slot, ino, path)?;
        self.vfs.pin(ino).map_err(fail)?;
        if let Some(s) = self.sessions[slot].as_mut() {
            s.handles[free] = Some(Handle {
                lock: None,
                ino,
                flags,
            });
        }
        Ok(Reply::new(OK, free as u64, 0))
    }

    /// A log that an append session opens at `path` and that has used up half of what it may become (see
    /// [append_limit]) is renamed to `path` and `.1`, in place of an earlier one, and an empty file with
    /// its owner and mode takes its place. Returns the file to write to. The session itself could do
    /// neither. A power cut leaves the one state or the other: nothing is stored between the two steps.
    fn turn_over(&mut self, slot: usize, log: Ino, path: &str) -> Result<Ino, Reply> {
        let badge = self.badge_of(slot).unwrap_or(0);
        let Some(Binding {
            append: true,
            root: Some(root),
            ..
        }) = self.binding(badge).copied()
        else {
            return Ok(log);
        };
        let st = self.vfs.stat_ino(log).map_err(fail)?;
        // only the name itself, not what a link leads to; and a log has one predecessor, not many
        let named = self.vfs.entry_ino(root, path) == Ok(Some(log)) && !path.ends_with(".1");
        if !named || st.size as u64 <= append_limit(self.volume()) / 2 {
            return Ok(log);
        }
        let old = alloc::format!("{path}.1");
        let turned = self.vfs.confined(root, Cred::ROOT, |v| {
            // Room for the new name is asked for first: the space of the `.1` that goes is not free before
            // the commit, so on a full volume neither the new log nor the way back would have any.
            if v.room_for_entry().is_err() || v.rename("/", path, &old).is_err() {
                return Ok(log); // it can still grow to its limit
            }
            v.create_file_owned("/", path, st.mode, st.uid, st.gid)
                .or_else(|_| v.rename("/", &old, path).map(|()| log))
        });
        turned.and_then(|r| r).map_err(fail)
    }

    /// The size of the volume in bytes, or None for one that is kept in memory.
    fn volume(&self) -> Option<u64> {
        let stats = self.vfs.fs_stats()?;
        Some(stats.block_size.saturating_mul(stats.total_blocks))
    }

    fn stat_reply(&self, ino: Ino) -> Result<Reply, Reply> {
        let st = self.vfs.stat_ino(ino).map_err(fail)?;
        Ok(StatInfo {
            size: st.size as u64,
            kind: st.kind as u8,
            mode: st.mode,
            nlink: st.nlink,
            mtime: st.mtime,
        }
        .to_reply())
    }
}
