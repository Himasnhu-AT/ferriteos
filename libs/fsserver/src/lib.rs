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
use alloc::borrow::Cow;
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
    /// What it was opened for: the access bits of [Request::Open], or none for a node that is only
    /// named; O_READ on a directory is for listing it.
    flags: u32,
    /// The file id of a directory. An open directory is not held with [Vfs::pin], which would keep
    /// others from removing it: whether it is still the one that was opened is checked at each use.
    dir: Option<u64>,
}

/// Where relative paths start: a handle, and the path of its directory when names last changed.
struct Start {
    handle: u32,
    path: Result<String, Reply>,
    name_changes: u64,
}

/// What a control channel bound a badge to.
#[derive(Clone, Copy)]
struct Binding {
    badge: u64,
    cred: Cred,
    /// The directory the badge is confined beneath (held with [Vfs::pin] while bound), if any.
    root: Option<Ino>,
}

struct Session {
    badge: u64,
    /// Fixed for the life of the session: requests cannot change who the session acts as.
    cred: Cred,
    /// Fixed too: a confined session resolves every path beneath this directory (see
    /// [Vfs::enter_confinement]) and never sees an absolute path.
    root: Option<Ino>,
    handles: [Option<Handle>; MAX_HANDLES],
    /// Where this session's last ReadDir ended.
    listing: Option<Listing>,
    /// Set by [Request::From].
    from: [Option<Start>; 2],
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
        let i = (0..MAX_SESSIONS)
            .find(|&i| self.sessions[i].is_none() && !self.retired[i])
            .ok_or(EMFILE)?;
        self.sessions[i] = Some(Session {
            badge,
            cred,
            root,
            handles: [None; MAX_HANDLES],
            listing: None,
            from: [None, None],
        });
        Ok(i)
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
        self.bind_in(badge, cred, None)
    }

    /// Like [Server::bind], but the badge's session is confined beneath the directory at the
    /// absolute path `root` (resolved now, following links, with no permission checks: the
    /// caller is the trusted control channel). EINVAL for a relative path, for "/" (which would
    /// confine nothing) and for uid 0 (root is not confined by directories); ENOENT / ENOTDIR for
    /// a root that is missing or not a directory. The directory is held (it cannot be removed or
    /// replaced) until the badge is unbound. A confined badge is never turned into an unconfined
    /// one or the other way round: that is EEXIST until it is unbound.
    pub fn bind_confined(&mut self, badge: u64, cred: Cred, root: &str) -> Result<(), i32> {
        if !root.starts_with('/') || cred.uid() == 0 {
            return Err(EINVAL);
        }
        let ino = self.vfs.resolve("/", root, true).map_err(status)?;
        if ino == 0 {
            return Err(EINVAL);
        }
        if !matches!(self.vfs.node(ino).map_err(status)?.kind, Kind::Dir { .. }) {
            return Err(ENOTDIR);
        }
        self.bind_in(badge, cred, Some(ino))
    }

    fn bind_in(&mut self, badge: u64, cred: Cred, root: Option<Ino>) -> Result<(), i32> {
        if badge == 0 {
            return Err(EINVAL);
        }
        if let Some(b) = self.binding(badge) {
            return if b.cred == cred && b.root == root {
                Ok(())
            } else {
                Err(EEXIST)
            };
        }
        let free = self
            .bindings
            .iter()
            .position(|b| b.is_none())
            .ok_or(EMFILE)?;
        if let Some(r) = root {
            self.vfs.pin(r).map_err(status)?;
        }
        self.bindings[free] = Some(Binding { badge, cred, root });
        Ok(())
    }

    fn binding(&self, badge: u64) -> Option<&Binding> {
        self.bindings.iter().flatten().find(|b| b.badge == badge)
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
    /// count as taken, so the failure is reported to the delegator and not to the child.
    pub fn delegate(&mut self, parent: u64) -> Result<u64, i32> {
        if self.delegated.iter().any(|(c, _)| *c == parent) {
            return Err(EPERM);
        }
        let Binding { cred, root, .. } = *self.binding(parent).ok_or(EACCES)?;
        let pending = self
            .delegated
            .iter()
            .filter(|(c, _)| self.slot(*c).is_none())
            .count();
        if self.free_slots() <= pending {
            return Err(EMFILE);
        }
        // a badge that is not in use (the counter wraps only after 2^48 delegations)
        let mut badge = self.next_delegate;
        while self.bound(badge).is_some() {
            badge = badge.wrapping_add(1).max(DELEGATE_BASE);
        }
        // same identity and the same root: a delegate is never wider than its parent
        self.bind_in(badge, cred, root)?;
        self.next_delegate = badge.wrapping_add(1).max(DELEGATE_BASE);
        self.delegated.push((badge, parent));
        Ok(badge)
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

    /// [Server::revoke] for a delegate that has no session: EBUSY if it has one.
    pub fn revoke_idle(&mut self, caller: u64, child: u64) -> Result<(), i32> {
        let used = self.slot(child).is_some();
        match self.delegated.iter().find(|(c, _)| *c == child) {
            Some((_, parent)) if *parent == caller && used => Err(EBUSY),
            _ => self.revoke(caller, child),
        }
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

    /// Executes a request that arrived on the control channel. Only Bind and Unbind are control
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
        (uid, gid, groups, ngroups): (u32, u32, &[u32; MAX_GROUPS], u8),
        root: Option<&str>,
    ) -> Result<(), i32> {
        let groups = groups.get(..ngroups as usize).ok_or(EINVAL)?;
        // u32::MAX is not an id (it means "unchanged" in Chown)
        if uid == NO_ID || gid == NO_ID || groups.contains(&NO_ID) {
            return Err(EINVAL);
        }
        policy.check_bind(uid, gid, groups, root.is_some())?;
        let cred = Cred::new(uid, gid, groups).map_err(|_| EINVAL)?;
        match root {
            None => self.bind(badge, cred),
            Some(root) => self.bind_confined(badge, cred, root),
        }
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
                self.let_go(h);
            }
        }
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

    /// Gives up what a handle held.
    fn let_go(&mut self, h: Handle) {
        if h.dir.is_none() {
            self.vfs.unpin(h.ino);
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
        if h.dir.is_some() && self.vfs.file_id(h.ino).ok() != h.dir {
            return Err(Reply::err(ENOENT)); // the directory has been removed
        }
        Ok(h)
    }

    /// The directory behind a handle, and its path as a request of the session would have it.
    fn dir_path(&self, slot: usize, handle: u32) -> Result<String, Reply> {
        let h = self.handle_of(slot, handle, 0)?;
        if h.dir.is_none() {
            return Err(Reply::err(ENOTDIR));
        }
        let root = self.vfs.confinement_root();
        let mut path = self.vfs.dir_path(h.ino, root.unwrap_or(0)).map_err(fail)?;
        match root {
            // relative to the root, so without the '/' at the start
            Some(_) if !path.is_empty() => drop(path.remove(0)),
            Some(_) => {}
            None if path.is_empty() => path.push('/'),
            None => {}
        }
        Ok(path)
    }

    /// Looks the directories of [Request::From] up again if any name in the tree has changed.
    fn refresh_starts(&mut self, slot: usize) {
        let now = self.vfs.name_changes();
        for i in 0..2 {
            let stale = self
                .sessions
                .get(slot)
                .and_then(|s| s.as_ref())
                .and_then(|s| s.from[i].as_ref())
                .filter(|f| f.name_changes != now)
                .map(|f| f.handle);
            if let Some(handle) = stale {
                let start = self.start(slot, handle);
                if let Some(s) = self.sessions[slot].as_mut() {
                    s.from[i] = Some(start);
                }
            }
        }
    }

    fn start(&self, slot: usize, handle: u32) -> Start {
        Start {
            handle,
            path: self.dir_path(slot, handle),
            name_changes: self.vfs.name_changes(),
        }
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
        self.refresh_starts(slot);
        let out = self.exec(slot, req, buf);
        if let Some(t) = saved {
            self.vfs.leave_confinement(t);
        }
        match out {
            Ok(r) | Err(r) => r,
        }
    }

    /// Executes a request that gets no answer ([Request::answered]). True if it ended the session.
    pub fn notice(&mut self, slot: usize, req: Request<'_>) -> bool {
        match req {
            Request::Forget { handle } => {
                self.handle(slot, Request::Close { handle }, &mut vec::Vec::new());
                false
            }
            Request::Detach => match self.badge_of(slot) {
                Some(badge) => {
                    if self.delegated.iter().any(|(c, _)| *c == badge) {
                        // it is bound, or it would have no session
                        let _ = self.unbind(badge);
                    } else {
                        self.close_session(badge);
                    }
                    true
                }
                None => false,
            },
            _ => false,
        }
    }

    /// The path of a request as the Vfs is asked for it. An absolute one is taken as it came: the
    /// Vfs itself refuses it for a confined session (EINVAL), and anything that would leave the root
    /// (EACCES). A relative one starts in the directory the session chose ([Request::From]);
    /// without one it is EINVAL, or for a confined session starts at its root.
    fn path_arg<'p>(&self, slot: usize, path: &'p str) -> Result<Cow<'p, str>, Reply> {
        self.path_from(slot, 0, path)
    }

    /// [Server::path_arg] for the second path of a request that has two.
    fn second_arg<'p>(&self, slot: usize, path: &'p str) -> Result<Cow<'p, str>, Reply> {
        self.path_from(slot, 1, path)
    }

    fn path_from<'p>(&self, slot: usize, i: usize, path: &'p str) -> Result<Cow<'p, str>, Reply> {
        let s = self.sessions.get(slot).and_then(|s| s.as_ref());
        let start = s.and_then(|s| s.from[i].as_ref());
        match start {
            _ if path.starts_with('/') => Ok(path.into()),
            None if s.is_some_and(|s| s.root.is_some()) => Ok(path.into()),
            None => Err(Reply::err(EINVAL)),
            // no name at all is not the directory itself
            Some(_) if path.is_empty() => Err(Reply::err(ENOENT)),
            Some(start) => match start.path.as_ref().map_err(|r| *r)?.as_str() {
                "" => Ok(path.into()),
                dir => Ok(alloc::format!("{dir}/{path}").into()),
            },
        }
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
        self.parent_for_removal(&cred, &self.path_arg(slot, from)?)?;
        let src = self
            .vfs
            .resolve_as(&cred, "/", &self.path_arg(slot, from)?, false)
            .map_err(fail)?;
        self.vfs.check_access(&cred, src, Access::R).map_err(fail)?;
        // only a file of the caller's own: contents that somebody else can still change are not
        // what the caller finished writing
        if !cred.is_root() && self.vfs.node(src).map_err(fail)?.uid != cred.uid() {
            return Err(Reply::err(EACCES));
        }
        let target = self
            .vfs
            .resolve_as(&cred, "/", &self.second_arg(slot, to)?, true)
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
            .replace_from("/", &self.path_arg(slot, from)?, target)
            .map_err(fail)?;
        Ok(Reply::new(OK, 0, 0))
    }

    fn exec(&mut self, slot: usize, req: Request<'_>, buf: &mut dyn Buf) -> Result<Reply, Reply> {
        if self.sessions.get(slot).is_none_or(|s| s.is_none()) {
            return Err(Reply::err(EPROTO));
        }
        match req {
            Request::AttachReply | Request::AttachShm { .. } => Err(Reply::err(EPROTO)),
            Request::Bind { .. } | Request::BindConfined { .. } | Request::Unbind { .. } => {
                Err(Reply::err(EPERM))
            }
            // these carry a capability or end a session's link; only the server program does them
            Request::Delegate | Request::Revoke { .. } | Request::RevokeIdle { .. } => {
                Err(Reply::err(EPROTO))
            }
            Request::OpenNode { path, follow, list } => {
                let path = self.path_arg(slot, path)?;
                self.open_node(slot, &path, follow, list)
            }
            Request::From { first, second } => {
                let mut from = [None, None];
                for (slot_of, handle) in from.iter_mut().zip([first, second]) {
                    if handle != NO_HANDLE {
                        let start = self.start(slot, handle);
                        // one that is gone is still a place to start from, where nothing is found
                        if let Err(r) = &start.path
                            && r.status != ENOENT
                        {
                            return Err(*r);
                        }
                        *slot_of = Some(start);
                    }
                }
                if let Some(s) = self.sessions[slot].as_mut() {
                    s.from = from;
                }
                Ok(Reply::new(OK, 0, 0))
            }
            Request::Path { handle } => string_reply(&self.dir_path(slot, handle)?, buf),
            Request::Attr { path, follow } => {
                let cred = self.cred_of(slot)?;
                let path = self.path_arg(slot, path)?;
                let ino = self
                    .vfs
                    .resolve_as(&cred, "/", &path, follow)
                    .map_err(fail)?;
                self.attr_reply(ino, buf)
            }
            Request::Fattr { handle } => {
                let ino = self.handle_of(slot, handle, 0)?.ino;
                self.attr_reply(ino, buf)
            }
            Request::List { handle, after } => self.list(slot, handle, after, buf),
            Request::SetAttr {
                handle,
                mode,
                uid,
                gid,
                mtime,
            } => {
                let ino = self.handle_of(slot, handle, 0)?.ino;
                let owner = |uid| (uid != NO_ID).then_some(uid);
                self.set_attr(
                    slot,
                    ino,
                    (mode != NO_MODE).then_some(mode),
                    (owner(uid), owner(gid)),
                    (mtime != NO_TIME).then_some(mtime),
                )
            }
            Request::Access { handle, want } => {
                let cred = self.cred_of(slot)?;
                let ino = self.handle_of(slot, handle, 0)?.ino;
                let bits = [(4, Access::R), (2, Access::W), (1, Access::X)];
                let bits = bits.into_iter().filter(|(bit, _)| want & bit != 0);
                let want = bits.fold(Access::NONE, |all, (_, a)| all.union(a));
                self.vfs.check_access(&cred, ino, want).map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            // these are not answered ([Server::notice])
            Request::Forget { .. } | Request::Detach => Err(Reply::err(EPROTO)),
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
                    .resolve_as(&cred, "/", &self.path_arg(slot, path)?, true)
                    .map_err(fail)?;
                let st = self.vfs.stat_ino(ino).map_err(fail)?;
                Ok(Reply::new(OK, st.uid as u64, st.gid as u64))
            }
            Request::Chmod { path, mode } => {
                let cred = self.cred_of(slot)?;
                let ino = self
                    .vfs
                    .resolve_as(&cred, "/", &self.path_arg(slot, path)?, true)
                    .map_err(fail)?;
                self.vfs.chmod_as(&cred, ino, mode).map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            Request::Chown { path, uid, gid } => {
                let cred = self.cred_of(slot)?;
                let ino = self
                    .vfs
                    .resolve_as(&cred, "/", &self.path_arg(slot, path)?, true)
                    .map_err(fail)?;
                let keep = |v: u32| (v != NO_ID).then_some(v);
                self.vfs
                    .chown_as(&cred, ino, keep(uid), keep(gid))
                    .map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            Request::Open { flags, path } => {
                let path = self.path_arg(slot, path)?;
                self.open(slot, flags, &path)
            }
            Request::Close { handle } => {
                // also of a directory that has been removed: only the number has to be right
                let h = self.sessions[slot].as_mut().and_then(|s| {
                    let h = s.handles.get_mut(handle as usize)?.take()?;
                    for from in &mut s.from {
                        from.take_if(|f| f.handle == handle);
                    }
                    Some(h)
                });
                self.let_go(h.ok_or(Reply::err(EBADF))?);
                Ok(Reply::new(OK, 0, 0))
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
                let n = self.vfs.write_at(h.ino, off, &tmp).map_err(fail)?;
                // where it ended: a client that appends does not know where it began
                Ok(Reply::new(OK, n as u64, (off + n) as u64))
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
                    .resolve_as(&cred, "/", &self.path_arg(slot, path)?, true)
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
                    .resolve_as(&cred, "/", &self.path_arg(slot, path)?, true)
                    .map_err(fail)?;
                Ok(self.stat_reply(ino)?)
            }
            Request::Lstat { path } => {
                let cred = self.cred_of(slot)?;
                let ino = self
                    .vfs
                    .resolve_as(&cred, "/", &self.path_arg(slot, path)?, false)
                    .map_err(fail)?;
                Ok(self.stat_reply(ino)?)
            }
            Request::Readlink { path } => {
                let cred = self.cred_of(slot)?;
                let ino = self
                    .vfs
                    .resolve_as(&cred, "/", &self.path_arg(slot, path)?, false)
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
                self.parent_for_change(&cred, &self.path_arg(slot, path)?)?;
                let path = &*self.path_arg(slot, path)?;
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
                let path = &*self.path_arg(slot, path)?;
                let ino = self.vfs.resolve_as(&cred, "/", path, true).map_err(fail)?;
                if cred.uid() != self.vfs.node(ino).map_err(fail)?.uid {
                    self.vfs.check_access(&cred, ino, Access::W).map_err(fail)?;
                }
                self.vfs.touch_ino(ino).map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            Request::Mkdir { path } => self.mkdir(slot, path, 0o755),
            Request::MkdirMode { path, mode } => self.mkdir(slot, path, mode),
            Request::Unlink { path } => {
                let cred = self.cred_of(slot)?;
                self.parent_for_removal(&cred, &self.path_arg(slot, path)?)?;
                self.vfs
                    .unlink("/", &self.path_arg(slot, path)?)
                    .map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            Request::Rmdir { path } => {
                let cred = self.cred_of(slot)?;
                self.parent_for_removal(&cred, &self.path_arg(slot, path)?)?;
                self.vfs
                    .rmdir("/", &self.path_arg(slot, path)?)
                    .map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            Request::Rename { from, to } | Request::RenameNew { from, to } => {
                let cred = self.cred_of(slot)?;
                let (from_parent, from_name) =
                    self.parent_for_removal(&cred, &self.path_arg(slot, from)?)?;
                let (to_parent, to_name) =
                    self.parent_for_removal(&cred, &self.second_arg(slot, to)?)?;
                if from_parent != to_parent {
                    // moving a directory to another parent rewrites its ".." entry: needs write on it
                    let src = self
                        .vfs
                        .resolve_as(&cred, "/", &self.path_arg(slot, from)?, false)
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
                    .rename(
                        "/",
                        &self.path_arg(slot, from)?,
                        &self.second_arg(slot, to)?,
                    )
                    .map_err(fail)?;
                Ok(Reply::new(OK, 0, 0))
            }
            Request::ReadDir { path, index } => {
                let cred = self.cred_of(slot)?;
                let ino = self
                    .vfs
                    .resolve_as(&cred, "/", &self.path_arg(slot, path)?, true)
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
        let h = self.handle_of(slot, handle, 0)?;
        if h.dir.is_some() || h.flags & (O_READ | O_WRITE) == 0 {
            return Err(Reply::err(EBADF)); // only named: a lock takes the right to use the file
        }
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
            .and_then(|p| self.vfs.resolve_as(&cred, "/", &p, false).map_err(fail));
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
        self.parent_for_change(&cred, &self.second_arg(slot, to)?)?;
        self.vfs
            .link(
                "/",
                &self.path_arg(slot, from)?,
                &self.second_arg(slot, to)?,
            )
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
        let free = self.free_handle(slot)?;
        let cred = self.cred_of(slot)?;
        // O_EXCL asks about the name itself: a symbolic link is something that exists, wherever it
        // leads and whether or not it leads anywhere
        let new = flags & O_EXCL != 0;
        let follow = !new && flags & O_NOFOLLOW == 0;
        let mut created = false;
        let ino = match self.vfs.resolve_as(&cred, "/", path, follow) {
            Ok(_) if new => return Err(Reply::err(EEXIST)),
            Ok(i) => i,
            Err(Errno::NoEnt) if flags & O_CREATE != 0 => {
                created = true;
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
                    .create_file_at(parent, &name, mode_of(flags), cred.uid(), cred.gid())
                    .map_err(fail)?
            }
            Err(e) => return Err(fail(e)),
        };
        match self.vfs.node(ino).map_err(fail)?.kind {
            Kind::Dir { .. } => return Err(Reply::err(EISDIR)),
            Kind::Symlink(_) => return Err(Reply::err(ELOOP)), // only with O_NOFOLLOW
            Kind::File(_) | Kind::Stored(_) => {}
        }
        // permissions are checked once, here; the handle then carries the granted access
        let mut want = Access::NONE;
        if flags & O_READ != 0 {
            want = want.union(Access::R);
        }
        if flags & O_WRITE != 0 {
            want = want.union(Access::W);
        }
        // whoever makes a file has it open as they asked, whatever its mode says to later opens
        if !created {
            self.vfs.check_access(&cred, ino, want).map_err(fail)?;
        }
        // a handle for writing is refused here rather than at its first write
        if flags & O_WRITE != 0 && self.vfs.read_only() {
            return Err(Reply::err(EROFS));
        }
        if flags & O_TRUNC != 0 {
            self.vfs.set_len(ino, 0).map_err(fail)?;
        }
        self.vfs.pin(ino).map_err(fail)?;
        if let Some(s) = self.sessions[slot].as_mut() {
            s.handles[free] = Some(Handle {
                lock: None,
                ino,
                flags,
                dir: None,
            });
        }
        Ok(Reply::new(OK, free as u64, 0))
    }

    fn free_handle(&self, slot: usize) -> Result<usize, Reply> {
        self.sessions[slot]
            .as_ref()
            .and_then(|s| s.handles.iter().position(|h| h.is_none()))
            .ok_or(Reply::err(EMFILE))
    }

    fn open_node(
        &mut self,
        slot: usize,
        path: &str,
        follow: bool,
        list: bool,
    ) -> Result<Reply, Reply> {
        let free = self.free_handle(slot)?;
        let cred = self.cred_of(slot)?;
        let ino = self
            .vfs
            .resolve_as(&cred, "/", path, follow)
            .map_err(fail)?;
        let dir = match self.vfs.node(ino).map_err(fail)?.kind {
            Kind::Dir { .. } => Some(self.vfs.file_id(ino).map_err(fail)?),
            _ if list => return Err(Reply::err(ENOTDIR)),
            _ => None,
        };
        if list {
            self.vfs.check_access(&cred, ino, Access::R).map_err(fail)?;
        }
        if dir.is_none() {
            self.vfs.pin(ino).map_err(fail)?;
        }
        if let Some(s) = self.sessions[slot].as_mut() {
            s.handles[free] = Some(Handle {
                lock: None,
                ino,
                flags: if list { O_READ } else { 0 },
                dir,
            });
        }
        Ok(Reply::new(OK, free as u64, 0))
    }

    fn mkdir(&mut self, slot: usize, path: &str, mode: u16) -> Result<Reply, Reply> {
        if mode & !perm::MODE_MASK != 0 {
            return Err(Reply::err(EINVAL));
        }
        let cred = self.cred_of(slot)?;
        let path = &*self.path_arg(slot, path)?;
        self.parent_for_change(&cred, path)?;
        self.vfs
            .mkdir_owned("/", path, mode, cred.uid(), cred.gid())
            .map_err(fail)?;
        Ok(Reply::new(OK, 0, 0))
    }

    /// [Request::SetAttr]: everything is checked before anything changes.
    fn set_attr(
        &mut self,
        slot: usize,
        ino: Ino,
        mode: Option<u16>,
        (uid, gid): (Option<u32>, Option<u32>),
        mtime: Option<u64>,
    ) -> Result<Reply, Reply> {
        let cred = self.cred_of(slot)?;
        let node = self.vfs.node(ino).map_err(fail)?;
        let old = (node.mode, node.uid, node.gid);
        if mtime.is_some() && !cred.is_root() && cred.uid() != old.1 {
            if mtime != Some(NOW) {
                return Err(Reply::err(EPERM));
            }
            self.vfs.check_access(&cred, ino, Access::W).map_err(fail)?;
        }
        if let Some(mode) = mode {
            self.vfs.chmod_as(&cred, ino, mode).map_err(fail)?;
        }
        if uid.is_some() || gid.is_some() {
            // the mode is changed first, while the caller is still the owner
            if let Err(e) = self.vfs.chown_as(&cred, ino, uid, gid) {
                if mode.is_some() {
                    self.vfs.chmod_as(&cred, ino, old.0).map_err(fail)?;
                }
                return Err(fail(e));
            }
        }
        match mtime {
            None => {}
            Some(NOW) => self.vfs.touch_ino(ino).map_err(fail)?,
            Some(at) => self.vfs.set_mtime(ino, at).map_err(fail)?,
        }
        Ok(Reply::new(OK, 0, 0))
    }

    /// The file id as this session may see it (see [Server::unconfined]).
    fn shown_id(&self, ino: Ino) -> Result<u64, Reply> {
        if self.vfs.confinement_root().is_some() {
            return Ok(0);
        }
        self.vfs.file_id(ino).map_err(fail)
    }

    fn attr_reply(&self, ino: Ino, buf: &mut dyn Buf) -> Result<Reply, Reply> {
        let st = self.vfs.stat_ino(ino).map_err(fail)?;
        let attr = Attr {
            id: self.shown_id(ino)?,
            size: st.size as u64,
            mtime: st.mtime,
            ctime: st.ctime,
            uid: st.uid,
            gid: st.gid,
            nlink: st.nlink,
            mode: st.mode,
            kind: st.kind as u8,
        };
        if buf.len() < Attr::BYTES {
            return Err(Reply::err(EINVAL));
        }
        buf.copy_in(0, &attr.to_bytes());
        Ok(Reply::new(OK, Attr::BYTES as u64, 0))
    }

    fn list(
        &mut self,
        slot: usize,
        handle: u32,
        after: &str,
        buf: &mut dyn Buf,
    ) -> Result<Reply, Reply> {
        let h = self.handle_of(slot, handle, O_READ)?;
        if h.dir.is_none() {
            return Err(Reply::err(ENOTDIR));
        }
        let mut next = match after {
            "" => self.vfs.entry_at(h.ino, 0),
            after => self.vfs.entry_after(h.ino, after),
        }
        .map_err(fail)?;
        if next.is_none() {
            return Ok(Reply::err(END));
        }
        let mut out = vec![0; buf.len()];
        let mut n = 0;
        while let Some(name) = next {
            let ino = self.vfs.entry_ino(h.ino, name).map_err(fail)?;
            let ino = ino.ok_or(Reply::err(EIO))?;
            let entry = Entry {
                id: self.shown_id(ino)?,
                kind: self.vfs.stat_ino(ino).map_err(fail)?.kind as u8,
                name,
            };
            match entry.encode(&mut out[n..]) {
                Ok(len) => n += len,
                Err(WireError::NoSpace) if n > 0 => break,
                Err(_) => return Err(Reply::err(EINVAL)), // a buffer too small for one name
            }
            next = self.vfs.entry_after(h.ino, name).map_err(fail)?;
        }
        buf.copy_in(0, &out[..n]);
        Ok(Reply::new(OK, n as u64, 0))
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
