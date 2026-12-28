//! POSIX-like filesystem tree of the Ferrite file service. Pure safe Rust, no_std. Supports files,
//! directories, symlinks, hard links, modes and owners. The tree is in memory; the contents of its
//! files are either in memory too or in a [Backend] (the on-disk filesystem).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use perm::{Access, Cred, Meta};

mod backend;
pub use backend::{Backend, Changes, FsStats};

use core::cell::RefCell;

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet, VecDeque},
    string::{String, ToString},
    vec,
    vec::Vec,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Errno {
    NoEnt,
    Exist,
    NotDir,
    IsDir,
    NotEmpty,
    Inval,
    /// Operation not permitted (EPERM): the operation is refused whatever the credentials.
    Perm,
    /// Permission denied (EACCES): the credentials lack the needed mode bits.
    Access,
    Loop,
    NameTooLong,
    NoSpace,
    /// The storage behind the tree failed or returned damaged data.
    Io,
    /// The filesystem is mounted read-only.
    ReadOnly,
}

impl Errno {
    pub fn msg(self) -> &'static str {
        match self {
            Errno::NoEnt => "No such file or directory",
            Errno::Exist => "File exists",
            Errno::NotDir => "Not a directory",
            Errno::IsDir => "Is a directory",
            Errno::NotEmpty => "Directory not empty",
            Errno::Inval => "Invalid argument",
            Errno::Perm => "Operation not permitted",
            Errno::Access => "Permission denied",
            Errno::Loop => "Too many levels of symbolic links",
            Errno::NameTooLong => "File name too long",
            Errno::NoSpace => "No space left on device",
            Errno::Io => "Input/output error",
            Errno::ReadOnly => "Read-only file system",
        }
    }
}

pub type Res<T> = Result<T, Errno>;

/// Why a saved node table cannot become a [Vfs] (see [Vfs::restore]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoreError {
    /// The slot the problem was found at.
    pub ino: usize,
    pub why: &'static str,
}
pub type Ino = usize;

/// Where a path leads (see [Vfs::resolve_missing_as]).
enum Walk {
    Found(Ino),
    /// Everything but the last name exists: its directory, and the name.
    Missing(Ino, String),
}

const MAX_NAME: usize = 255;
const MAX_LINKS: u32 = 8;
const DEFAULT_CAPACITY: usize = 32 * 1024 * 1024;

/// What a file or symbolic link costs on top of its contents: the node itself.
const INODE_COST: usize = 192;
/// What a directory costs: the node and the table its first entry allocates.
const DIR_COST: usize = 512;
/// What a name in a directory costs on top of the bytes of the name.
const ENTRY_COST: usize = 64;

fn inode_cost(kind: &Kind) -> usize {
    match kind {
        Kind::Dir { .. } => DIR_COST,
        _ => INODE_COST,
    }
}
fn entry_cost(name: &str) -> usize {
    ENTRY_COST + name.len()
}

/// The first uid of people (and, further up, of sandboxed applications). What these own is limited
/// per owner and, all of them together, short of the whole filesystem; owners below this are the
/// system and are limited only by the totals.
pub const FIRST_USER_UID: u32 = 1000;

/// Of a limit on the whole filesystem, how much one user may take.
fn owner_share(limit: usize) -> usize {
    limit / 8 * 3
}
/// Of a limit on the whole filesystem, how much all users may take together: the rest is headroom
/// for system files.
fn users_share(limit: usize) -> usize {
    limit - limit / 8
}

/// What an owner is charged for: contents, and nodes and names.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct Usage {
    bytes: usize,
    metadata: usize,
}

#[derive(Clone, Debug)]
pub enum Kind {
    /// A file whose contents are in memory.
    File(Vec<u8>),
    /// A file of this many bytes whose contents are in the tree's [Backend].
    Stored(u64),
    Dir {
        entries: BTreeMap<String, Ino>,
        parent: Ino,
    },
    Symlink(String),
}

#[derive(Clone, Debug)]
pub struct Node {
    pub kind: Kind,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u64,
    pub ctime: u64,
    pub nlink: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stat {
    pub ino: Ino,
    /// '-' file, 'd' directory, 'l' symlink
    pub kind: char,
    pub size: usize,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u64,
    pub ctime: u64,
    pub nlink: u32,
}

pub struct Vfs {
    /// The identity operations are performed as. `None` (the default) is trusted code: nothing is
    /// checked, and new nodes belong to root, which is what services that check permissions
    /// themselves (the file service uses `resolve_as` and `check_access` per session) rely on. With
    /// `Some(cred)` every operation of this type checks permissions: search (execute) on each
    /// directory of a path, read for reading files and listing directories, write for changing
    /// files, write and search on the parent directory for creating, removing and renaming, the
    /// sticky bit on directories (only the owner of the entry or of the directory, or root, may
    /// remove it), and owner/root rules for chmod and chown. New nodes belong to the credential's
    /// user and primary group.
    pub cred: Option<Cred>,
    nodes: Vec<Option<Node>>,
    /// Beside each slot of `nodes`, which of the files that have had the slot is in it (see
    /// [Vfs::file_id]). Not part of a saved tree.
    ids: Vec<u64>,
    next_id: u64,
    id_base: u64,
    free: Vec<Ino>,
    /// Current time (seconds), set by the caller; stamped on changes.
    pub now: u64,
    /// Limit on the bytes of file contents and symlink targets together.
    pub capacity: usize,
    used: usize,
    /// Limit on what nodes and names cost (see [Vfs::metadata_bytes]): empty files, directories
    /// and hard links hold memory without holding contents.
    pub metadata_capacity: usize,
    metadata: usize,
    /// What each user (uid from [FIRST_USER_UID]) is charged of `used` and `metadata`, and all of
    /// them together. A node, its contents and the names it has are charged to its owner.
    owners: BTreeMap<u32, Usage>,
    users: Usage,
    /// Count of modifications to the tree, and of those the ones to directory entries.
    changes: u64,
    name_changes: u64,
    /// Open-handle counts: a pinned node survives losing its last name (POSIX unlink-while-open).
    pins: BTreeMap<Ino, u32>,
    /// Extra protected paths added with [Vfs::protect] (normalized, absolute), beside [SYSTEM_PATHS].
    extra_protected: Vec<String>,
    /// While set, every path this Vfs resolves is resolved *beneath* this directory (see
    /// [Vfs::enter_confinement]). Private: only the confinement calls change it.
    scope: Option<Ino>,
    /// Where file contents live and changes are committed to; None for a tree in memory only.
    store: Option<RefCell<Box<dyn Backend>>>,
    /// With a store: what the next commit has to write down.
    dirty: BTreeSet<Ino>,
    dirty_names: BTreeMap<Ino, BTreeSet<String>>,
    protected_dirty: bool,
}

/// What [Vfs::enter_confinement] changed, to be given back to [Vfs::leave_confinement].
#[must_use = "a confinement that is not left stays in force"]
pub struct Confinement {
    prev_scope: Option<Ino>,
    prev_cred: Option<Cred>,
}

/// Paths that can never be removed or moved (nor replaced by a rename or link), whoever asks and
/// however the path is spelled. The check is made by directory entry and by directory identity,
/// not by string, so relative paths, "..", trailing slashes and symlinks to these paths are all
/// covered. The contents of a protected directory are not protected (except the protected files
/// and directories below it): children may be removed and created as usual.
pub const SYSTEM_PATHS: [&str; 15] = [
    "/",
    "/bin",
    "/etc",
    "/dev",
    "/home",
    "/mnt",
    "/opt",
    "/root",
    "/tmp",
    "/usr",
    "/var",
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
    "/home/root",
];

/// Whether an absolute path is, lexically, one of [SYSTEM_PATHS]. Clients that cannot ask a
/// [Vfs] (they only reach it over IPC) use this to refuse early with a clear message; the Vfs
/// itself decides by directory entry and stays authoritative.
pub fn is_system_path(abs: &str) -> bool {
    let n = normalize(abs);
    SYSTEM_PATHS.contains(&n.as_str())
}

impl Default for Vfs {
    fn default() -> Self {
        Self::new()
    }
}

/// Lexically normalizes an absolute path ("/a/./b/../c" -> "/a/c").
pub fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    if parts.is_empty() {
        return "/".to_string();
    }
    let mut s = String::new();
    for p in parts {
        s.push('/');
        s.push_str(p);
    }
    s
}

/// Joins cwd and path, then normalizes.
pub fn absolute(cwd: &str, path: &str) -> String {
    if path.starts_with('/') {
        normalize(path)
    } else {
        normalize(&alloc::format!("{cwd}/{path}"))
    }
}

impl Vfs {
    pub fn new() -> Self {
        let root = Node {
            kind: Kind::Dir {
                entries: BTreeMap::new(),
                parent: 0,
            },
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            ctime: 0,
            nlink: 2,
        };
        Vfs {
            cred: None,
            nodes: vec![Some(root)],
            ids: vec![0],
            next_id: 1,
            id_base: 0,
            free: Vec::new(),
            now: 0,
            capacity: DEFAULT_CAPACITY,
            used: 0,
            metadata_capacity: DEFAULT_CAPACITY,
            metadata: 0,
            owners: BTreeMap::new(),
            users: Usage::default(),
            changes: 0,
            name_changes: 0,
            pins: BTreeMap::new(),
            extra_protected: Vec::new(),
            scope: None,
            store: None,
            dirty: BTreeSet::new(),
            dirty_names: BTreeMap::new(),
            protected_dirty: false,
        }
    }

    /// Puts the contents of the files of this tree into `store` from now on, and makes the tree
    /// durable there with [Vfs::commit]. Only for a tree that is still empty (Inval otherwise):
    /// a tree that was saved comes back with [Vfs::restore_stored].
    pub fn attach(&mut self, store: Box<dyn Backend>) -> Res<()> {
        if self.store.is_some() || self.nodes.len() != 1 || !self.entries(0)?.is_empty() {
            return Err(Errno::Inval);
        }
        self.store = Some(RefCell::new(store));
        self.dirty.insert(0);
        Ok(())
    }

    /// Makes everything changed since the last commit durable. Nothing to do (and nothing is
    /// touched) for a tree in memory or a tree that has not changed. After an error the tree
    /// must not be used any more: what is on the disk is the last commit that succeeded.
    pub fn commit(&mut self) -> Result<(), String> {
        let Some(store) = &mut self.store else {
            return Ok(());
        };
        if self.dirty.is_empty() && self.dirty_names.is_empty() && !self.protected_dirty {
            return Ok(());
        }
        store.get_mut().commit(&Changes {
            nodes: &self.nodes,
            dirty: &self.dirty,
            names: &self.dirty_names,
            now: self.now,
            protected: self
                .protected_dirty
                .then_some(self.extra_protected.as_slice()),
        })?;
        self.dirty.clear();
        self.dirty_names.clear();
        self.protected_dirty = false;
        Ok(())
    }

    /// Whether the tree refuses every change (Errno::ReadOnly).
    pub fn read_only(&self) -> bool {
        self.store.as_ref().is_some_and(|s| s.borrow().read_only())
    }

    /// Does a bounded amount of the work the storage has put off; true if more is waiting.
    pub fn idle(&mut self) -> bool {
        self.store.as_mut().is_some_and(|s| s.get_mut().idle())
    }

    /// Size and activity of the storage behind the tree; None for a tree in memory.
    pub fn fs_stats(&self) -> Option<FsStats> {
        self.store.as_ref().map(|s| s.borrow().stats())
    }

    fn writable(&self) -> Res<()> {
        if self.read_only() {
            Err(Errno::ReadOnly)
        } else {
            Ok(())
        }
    }

    /// What `len` bytes of contents are charged.
    fn cost(&self, len: usize) -> usize {
        self.store
            .as_ref()
            .map_or(len, |s| s.borrow().charge_for(len))
    }

    fn with_store<R>(&self, f: impl FnOnce(&mut dyn Backend) -> Res<R>) -> Res<R> {
        // a Stored node only exists in a tree with a store
        let store = self.store.as_ref().ok_or(Errno::Io)?;
        f(store.borrow_mut().as_mut())
    }

    fn note_name(&mut self, dir: Ino, name: &str) {
        if self.store.is_some() {
            self.dirty_names
                .entry(dir)
                .or_default()
                .insert(name.to_string());
        }
    }

    fn entry_insert(&mut self, dir: Ino, name: &str, ino: Ino) -> Res<()> {
        self.entries_mut(dir)?.insert(name.to_string(), ino);
        self.note_name(dir, name);
        Ok(())
    }

    fn entry_remove(&mut self, dir: Ino, name: &str) -> Res<()> {
        self.entries_mut(dir)?.remove(name);
        self.note_name(dir, name);
        Ok(())
    }

    /// Confines every path operation of this Vfs to the subtree of directory `root` and makes
    /// `cred` the identity operations are performed as, until [Vfs::leave_confinement]. While
    /// confined (the "beneath" rules; nothing else can name a node outside `root`):
    /// - a path starting with "/" is Errno::Inval; the working directory ("cwd" arguments) is
    ///   itself relative to `root`, "/" meaning `root`;
    /// - a ".." that would step above `root` is Errno::Access (never clamped);
    /// - a symbolic link with an absolute target, or whose relative target steps above `root`, is
    ///   Errno::Access when it is followed (the link itself can still be examined and removed);
    /// - more than 8 links in one resolution is Errno::Loop;
    /// - a hard link whose source is outside `root` or not owned by `cred` is Errno::Perm;
    /// - chmod beyond the nine permission bits is Errno::Inval, and chown to an id other than the
    ///   credential's own is Errno::Perm;
    /// - a directory some confinement holds as root can be neither removed nor replaced
    ///   ([Vfs::pin] it: its inode number could otherwise be reused for an unrelated directory).
    ///
    /// Fails with NotDir (or NoEnt) when `root` is not a directory.
    pub fn enter_confinement(&mut self, root: Ino, cred: Cred) -> Res<Confinement> {
        if !matches!(self.node(root)?.kind, Kind::Dir { .. }) {
            return Err(Errno::NotDir);
        }
        let saved = Confinement {
            prev_scope: self.scope,
            prev_cred: self.cred,
        };
        self.scope = Some(root);
        self.cred = Some(cred);
        Ok(saved)
    }

    /// Ends the confinement entered by [Vfs::enter_confinement], restoring what it replaced.
    pub fn leave_confinement(&mut self, saved: Confinement) {
        self.scope = saved.prev_scope;
        self.cred = saved.prev_cred;
    }

    /// Runs `f` confined (see [Vfs::enter_confinement]) and leaves the confinement afterwards.
    pub fn confined<R>(&mut self, root: Ino, cred: Cred, f: impl FnOnce(&mut Vfs) -> R) -> Res<R> {
        let saved = self.enter_confinement(root, cred)?;
        let r = f(self);
        self.leave_confinement(saved);
        Ok(r)
    }

    /// The directory the current confinement is beneath, if any.
    pub fn confinement_root(&self) -> Option<Ino> {
        self.scope
    }

    /// Protects one more path (and every directory above it, so it cannot be moved away inside
    /// its parent). Returns Inval for a relative path. Idempotent.
    pub fn protect(&mut self, path: &str) -> Res<()> {
        if !path.starts_with('/') {
            return Err(Errno::Inval);
        }
        self.writable()?;
        let mut cur = String::new();
        for comp in normalize(path).split('/').filter(|c| !c.is_empty()) {
            cur.push('/');
            cur.push_str(comp);
            if !SYSTEM_PATHS.contains(&cur.as_str()) && !self.extra_protected.contains(&cur) {
                self.extra_protected.push(cur.clone());
                self.changes += 1;
                self.protected_dirty = true;
            }
        }
        Ok(())
    }

    fn protected_list(&self) -> impl Iterator<Item = &str> {
        SYSTEM_PATHS
            .iter()
            .copied()
            .chain(self.extra_protected.iter().map(String::as_str))
    }

    /// True when the directory entry (parent, name) is where a protected path lives.
    fn slot_protected(&self, parent: Ino, name: &str) -> bool {
        self.protected_list().any(|q| {
            q != "/"
                && matches!(self.split_parent_with(None, None, "/", q), Ok((p, n)) if p == parent && n == name)
        })
    }

    /// True when the inode is a directory that a protected path names (the root included).
    fn dir_protected(&self, ino: Ino) -> bool {
        if ino == 0 {
            return true;
        }
        matches!(
            self.node(ino),
            Ok(Node {
                kind: Kind::Dir { .. },
                ..
            })
        ) && self
            .protected_list()
            .any(|q| matches!(self.resolve_with(None, None, "/", q, true), Ok(i) if i == ino))
    }

    /// Whether path names a protected entry itself (last symlink not followed): by its directory
    /// entry (so a symlink in the middle of the path or a hard link to the name changes nothing)
    /// or, for directories, by identity ("/", ".", "..", "dir/..", "link/" to a protected dir).
    pub fn is_protected(&self, cwd: &str, path: &str) -> bool {
        if path.is_empty() {
            return false;
        }
        if let Ok((p, name)) = self.split_parent(cwd, path)
            && self.slot_protected(p, &name)
        {
            return true;
        }
        matches!(self.resolve(cwd, path, false), Ok(i) if self.dir_protected(i))
    }

    /// Refuses (Perm) removing or moving a protected entry. unlink, rmdir and rename call this
    /// themselves; services that run their own checks first call it so a refusal is Perm, not
    /// whatever an earlier check says about a path such as "/".
    pub fn check_removable(&self, cwd: &str, path: &str) -> Res<()> {
        if self.is_protected(cwd, path) {
            Err(Errno::Perm)
        } else {
            Ok(())
        }
    }

    /// Refuses (Perm) replacing an existing protected entry (rename target, link name).
    pub fn check_replaceable(&self, cwd: &str, path: &str) -> Res<()> {
        if self.is_protected(cwd, path) && self.resolve(cwd, path, false).is_ok() {
            Err(Errno::Perm)
        } else {
            Ok(())
        }
    }

    pub fn used_bytes(&self) -> usize {
        self.used
    }

    /// What user `uid` is charged: (bytes of contents, bytes for nodes and names). Always zero
    /// for owners below [FIRST_USER_UID], which have no limits of their own.
    pub fn owner_usage(&self, uid: u32) -> (usize, usize) {
        let u = self.owners.get(&uid).copied().unwrap_or_default();
        (u.bytes, u.metadata)
    }

    /// What the nodes and names of the tree are charged: a fixed cost per node (the root is free)
    /// and per directory entry, plus the length of each name. Limited by
    /// [Vfs::metadata_capacity]; contents are counted separately by [Vfs::used_bytes].
    pub fn metadata_bytes(&self) -> usize {
        self.metadata
    }

    /// A number that moves whenever anything a saved tree contains may have changed: equal values
    /// before and after a call mean there is nothing new to save.
    pub fn changes(&self) -> u64 {
        self.changes
    }

    /// Like [Vfs::changes], but moves only when directory entries may have changed (not for file
    /// contents, owners or modes).
    pub fn name_changes(&self) -> u64 {
        self.name_changes
    }

    /// The node table, slot by slot (inode number = index), for persisting the tree. A node that
    /// lost its last name but is still open (pinned) is reported as free: it is gone for good once
    /// the machine restarts, exactly as an unlinked-but-open file is after a crash.
    pub fn slots(&self) -> impl Iterator<Item = Option<&Node>> {
        self.nodes
            .iter()
            .map(|n| n.as_ref().filter(|n| n.nlink > 0))
    }

    /// Number of slots in the node table (see [Vfs::slots]).
    pub fn slot_count(&self) -> usize {
        self.nodes.len()
    }

    /// Paths protected with [Vfs::protect] beside [SYSTEM_PATHS].
    pub fn extra_protected(&self) -> &[String] {
        &self.extra_protected
    }

    /// Current time (seconds) stamped on changes.
    pub fn clock(&self) -> u64 {
        self.now
    }

    /// Rebuilds a tree from a node table saved with [Vfs::slots]. Nothing is taken on trust: the
    /// result must be a tree rooted at slot 0 in which every directory has exactly one name and
    /// the parent it says, every entry names a live node, link counts equal the number of names
    /// (directories: 2 plus their subdirectories), every live node is reachable, names are valid,
    /// modes fit in 12 bits and the contents fit in `capacity`. Anything else is an error that
    /// names the offending slot; there is no repair. `capacity` is also the limit for nodes and
    /// names from now on, but a table that is already over that one is accepted (trees saved
    /// before they were charged for may be): it cannot grow until enough is removed.
    pub fn restore(
        nodes: Vec<Option<Node>>,
        extra_protected: Vec<String>,
        capacity: usize,
        now: u64,
    ) -> Result<Vfs, RestoreError> {
        Self::restore_inner(nodes, extra_protected, capacity, now, None)
    }

    /// [Vfs::restore] of a tree whose files are [Kind::Stored] in `store`. The capacity is not a
    /// reason to refuse the tree: what is stored is stored, and a tree that is over it cannot grow.
    pub fn restore_stored(
        nodes: Vec<Option<Node>>,
        extra_protected: Vec<String>,
        capacity: usize,
        now: u64,
        store: Box<dyn Backend>,
    ) -> Result<Vfs, RestoreError> {
        Self::restore_inner(nodes, extra_protected, capacity, now, Some(store))
    }

    fn restore_inner(
        nodes: Vec<Option<Node>>,
        extra_protected: Vec<String>,
        capacity: usize,
        now: u64,
        store: Option<Box<dyn Backend>>,
    ) -> Result<Vfs, RestoreError> {
        let bad = |ino: usize, why: &'static str| Err(RestoreError { ino, why });
        let cost = |len: usize| store.as_ref().map_or(len, |s| s.charge_for(len));
        match nodes.first() {
            Some(Some(Node {
                kind: Kind::Dir { parent: 0, .. },
                ..
            })) => {}
            _ => return bad(0, "slot 0 is not a root directory"),
        }
        let n = nodes.len();
        // the length of the table comes from a disk: running out of memory for it is an error
        let oom = RestoreError {
            ino: 0,
            why: "not enough memory for a table of this size",
        };
        let (mut names, mut subdirs) = (Vec::new(), Vec::new());
        let (mut seen, mut stack, mut free) = (Vec::new(), Vec::new(), Vec::new());
        let mut ids = Vec::new();
        ids.try_reserve_exact(n).map_err(|_| oom)?;
        ids.extend(0..n as u64);
        names.try_reserve_exact(n).map_err(|_| oom)?;
        subdirs.try_reserve_exact(n).map_err(|_| oom)?;
        seen.try_reserve_exact(n).map_err(|_| oom)?;
        stack.try_reserve_exact(n).map_err(|_| oom)?;
        free.try_reserve_exact(nodes.iter().filter(|s| s.is_none()).count())
            .map_err(|_| oom)?;
        names.resize(n, 0u32);
        subdirs.resize(n, 0u32);
        let mut used = 0usize;
        let mut metadata = 0usize;
        let mut owners: BTreeMap<u32, Usage> = BTreeMap::new();
        let mut users = Usage::default();
        let mut owed = |uid: u32, bytes: usize, cost: usize| {
            if uid >= FIRST_USER_UID {
                for u in [owners.entry(uid).or_default(), &mut users] {
                    u.bytes = u.bytes.saturating_add(bytes);
                    u.metadata = u.metadata.saturating_add(cost);
                }
            }
        };
        for (i, slot) in nodes.iter().enumerate() {
            let Some(node) = slot else { continue };
            if i != 0 {
                metadata = metadata.saturating_add(inode_cost(&node.kind));
                owed(node.uid, 0, inode_cost(&node.kind));
            }
            let held = match &node.kind {
                Kind::File(d) if store.is_none() => d.len(),
                Kind::Stored(len) if store.is_some() => match usize::try_from(*len) {
                    Ok(len) => cost(len),
                    Err(_) => return bad(i, "file is larger than memory can address"),
                },
                Kind::File(_) | Kind::Stored(_) => {
                    return bad(i, "file contents are not where the tree keeps them");
                }
                Kind::Symlink(t) => cost(t.len()),
                Kind::Dir { .. } => 0,
            };
            owed(node.uid, held, 0);
            used = used.saturating_add(held);
            if node.mode > 0o7777 {
                return bad(i, "mode has bits above 0o7777");
            }
            match &node.kind {
                Kind::File(_) | Kind::Stored(_) | Kind::Symlink(_) => {}
                Kind::Dir { entries, parent } => {
                    if !matches!(
                        nodes.get(*parent),
                        Some(Some(Node {
                            kind: Kind::Dir { .. },
                            ..
                        }))
                    ) {
                        return bad(i, "parent is not a directory");
                    }
                    for (name, &child) in entries {
                        metadata = metadata.saturating_add(entry_cost(name));
                        if name.is_empty()
                            || name.len() > MAX_NAME
                            || name == "."
                            || name == ".."
                            || name.contains('/')
                            || name.contains('\0')
                        {
                            return bad(i, "invalid entry name");
                        }
                        let Some(Some(c)) = nodes.get(child) else {
                            return bad(i, "entry names a free or missing slot");
                        };
                        names[child] += 1;
                        owed(c.uid, 0, entry_cost(name));
                        if let Kind::Dir { parent: cp, .. } = &c.kind {
                            if *cp != i {
                                return bad(child, "directory parent does not match its name");
                            }
                            subdirs[i] += 1;
                        }
                    }
                }
            }
        }
        if used > capacity && store.is_none() {
            return bad(0, "contents exceed the capacity");
        }
        for (i, slot) in nodes.iter().enumerate() {
            let Some(node) = slot else { continue };
            if matches!(node.kind, Kind::Dir { .. }) {
                let want = if i == 0 { 0 } else { 1 };
                if names[i] != want {
                    return bad(i, "directory must have exactly one name");
                }
                if node.nlink != 2 + subdirs[i] {
                    return bad(i, "directory link count is wrong");
                }
            } else {
                if names[i] == 0 {
                    return bad(i, "node has no name");
                }
                if node.nlink != names[i] {
                    return bad(i, "link count is wrong");
                }
            }
        }
        // every live node must hang off the root (this rules out detached directory cycles)
        seen.resize(n, false);
        stack.push(0usize);
        seen[0] = true;
        while let Some(d) = stack.pop() {
            if let Some(Some(Node {
                kind: Kind::Dir { entries, .. },
                ..
            })) = nodes.get(d)
            {
                for &c in entries.values() {
                    if !seen[c] {
                        seen[c] = true;
                        stack.push(c);
                    }
                }
            }
        }
        if let Some(i) = (0..n).find(|&i| nodes[i].is_some() && !seen[i]) {
            return bad(i, "node is not reachable from the root");
        }
        free.extend((0..n).rev().filter(|&i| nodes[i].is_none()));
        let mut v = Vfs {
            cred: None,
            scope: None,
            store: None,
            dirty: BTreeSet::new(),
            dirty_names: BTreeMap::new(),
            protected_dirty: false,
            nodes,
            ids,
            next_id: n as u64,
            id_base: 0,
            free,
            now,
            capacity,
            used,
            metadata_capacity: capacity,
            metadata,
            owners,
            users,
            changes: 0,
            name_changes: 0,
            pins: BTreeMap::new(),
            extra_protected: Vec::new(),
        };
        for p in &extra_protected {
            if p != &normalize(p) || !p.starts_with('/') {
                return bad(0, "protected path is not absolute and normalized");
            }
            v.protect(p).map_err(|_| RestoreError {
                ino: 0,
                why: "protected path rejected",
            })?;
        }
        v.changes = 0; // nothing differs from what was saved
        v.protected_dirty = false;
        v.store = store.map(RefCell::new);
        Ok(v)
    }

    /// A number for the node in slot `ino` that no other node of this Vfs has or will have, unlike
    /// the inode number, which the next node created can get. It stands for the node only as long
    /// as this Vfs lives: a saved tree does not contain it (see [Vfs::set_id_base]).
    pub fn file_id(&self, ino: Ino) -> Res<u64> {
        self.node(ino)?;
        Ok(self.id_base.wrapping_add(self.ids[ino]))
    }

    /// Where the numbers [Vfs::file_id] gives start. A service whose clients can outlive it sets
    /// this to something else every time it starts, so a number from before a restart is not the
    /// number of a file after it.
    pub fn set_id_base(&mut self, base: u64) {
        self.id_base = base;
    }

    pub fn node(&self, ino: Ino) -> Res<&Node> {
        self.nodes
            .get(ino)
            .and_then(|n| n.as_ref())
            .ok_or(Errno::NoEnt)
    }
    fn node_mut(&mut self, ino: Ino) -> Res<&mut Node> {
        let now = self.now;
        let n = self
            .nodes
            .get_mut(ino)
            .and_then(|n| n.as_mut())
            .ok_or(Errno::NoEnt)?;
        // every change to a node goes through here
        self.changes += 1;
        n.ctime = now;
        if self.store.is_some() {
            self.dirty.insert(ino);
        }
        Ok(n)
    }

    fn alloc(&mut self, kind: Kind, mode: u16) -> Ino {
        let nlink = if matches!(kind, Kind::Dir { .. }) {
            2
        } else {
            1
        };
        self.changes += 1;
        let node = Node {
            kind,
            mode,
            uid: 0,
            gid: 0,
            mtime: self.now,
            ctime: self.now,
            nlink,
        };
        let id = self.next_id;
        self.next_id += 1;
        let ino = if let Some(i) = self.free.pop() {
            self.nodes[i] = Some(node);
            self.ids[i] = id;
            i
        } else {
            self.nodes.push(Some(node));
            self.ids.push(id);
            self.nodes.len() - 1
        };
        if self.store.is_some() {
            self.dirty.insert(ino);
        }
        ino
    }

    fn entries(&self, ino: Ino) -> Res<&BTreeMap<String, Ino>> {
        match &self.node(ino)?.kind {
            Kind::Dir { entries, .. } => Ok(entries),
            _ => Err(Errno::NotDir),
        }
    }
    fn entries_mut(&mut self, ino: Ino) -> Res<&mut BTreeMap<String, Ino>> {
        self.name_changes += 1;
        match &mut self.node_mut(ino)?.kind {
            Kind::Dir { entries, .. } => Ok(entries),
            _ => Err(Errno::NotDir),
        }
    }

    /// Resolves a path to an inode. follow_last=false is lstat semantics. Permission checks (search
    /// on every directory) are made as [`Vfs::cred`]; none when it is `None`. Services acting for
    /// a user can also use resolve_as.
    pub fn resolve(&self, cwd: &str, path: &str, follow_last: bool) -> Res<Ino> {
        self.resolve_with(self.cred.as_ref(), self.scope, cwd, path, follow_last)
    }

    /// Like resolve, but cred needs search (execute) permission on every directory a component is
    /// looked up in, symlink targets and ".." included; denial is Errno::Access. The final node
    /// itself needs no permission to be found.
    pub fn resolve_as(&self, cred: &Cred, cwd: &str, path: &str, follow_last: bool) -> Res<Ino> {
        self.resolve_with(Some(cred), self.scope, cwd, path, follow_last)
    }

    /// Where a file made through `path` goes: like [Vfs::resolve_as] with the last link followed,
    /// but a last name that does not exist is answered with the directory it is missing from and
    /// the name. That is the way through a symbolic link to nothing: the file it names is made.
    pub fn resolve_missing_as(&self, cred: &Cred, cwd: &str, path: &str) -> Res<(Ino, String)> {
        match self.walk(Some(cred), self.scope, cwd, path, true)? {
            Walk::Found(_) => Err(Errno::Exist),
            Walk::Missing(parent, name) => Ok((parent, name)),
        }
    }

    /// The one resolver. `beneath` = Some(root) is the confined mode of [Vfs::enter_confinement]:
    /// resolution starts at root, an absolute path is Inval, and nothing that would leave root is
    /// followed (Access). None starts at inode 0 and clamps ".." at it.
    fn resolve_with(
        &self,
        cred: Option<&Cred>,
        beneath: Option<Ino>,
        cwd: &str,
        path: &str,
        follow_last: bool,
    ) -> Res<Ino> {
        match self.walk(cred, beneath, cwd, path, follow_last)? {
            Walk::Found(ino) => Ok(ino),
            Walk::Missing(..) => Err(Errno::NoEnt),
        }
    }

    fn walk(
        &self,
        cred: Option<&Cred>,
        beneath: Option<Ino>,
        cwd: &str,
        path: &str,
        follow_last: bool,
    ) -> Res<Walk> {
        let base = match beneath {
            Some(root) => {
                if path.starts_with('/') {
                    return Err(Errno::Inval);
                }
                root
            }
            None => 0,
        };
        if path.is_empty() {
            return Err(Errno::NoEnt);
        }
        let mut stack: Vec<Ino> = vec![base];
        let mut queue: VecDeque<String> = VecDeque::new();
        if !path.starts_with('/') {
            for c in cwd.split('/') {
                queue.push_back(c.to_string());
            }
        }
        for c in path.split('/') {
            queue.push_back(c.to_string());
        }
        let mut links = 0;
        while let Some(c) = queue.pop_front() {
            if let Some(cred) = cred
                && !c.is_empty()
            {
                // looking up "." or ".." or a name inside the current directory needs search on it
                // a non-directory is left for the lookup below to report as NotDir (not Access)
                let cur = *stack.last().ok_or(Errno::Inval)?;
                if matches!(self.node(cur)?.kind, Kind::Dir { .. }) {
                    self.check_access(cred, cur, Access::X)?;
                }
            }
            match c.as_str() {
                "" | "." => continue,
                ".." => {
                    if stack.len() > 1 {
                        stack.pop();
                    } else if beneath.is_some() {
                        return Err(Errno::Access);
                    }
                    continue;
                }
                _ => {}
            }
            if c.len() > MAX_NAME {
                return Err(Errno::NameTooLong);
            }
            let cur = *stack.last().ok_or(Errno::Inval)?;
            let Some(&ino) = self.entries(cur)?.get(&c) else {
                // a missing directory on the way is an error; a missing last name is an answer
                return if queue.iter().all(|x| x.is_empty()) {
                    Ok(Walk::Missing(cur, c))
                } else {
                    Err(Errno::NoEnt)
                };
            };
            let is_last = queue.iter().all(|x| x.is_empty() || x == ".");
            if let Kind::Symlink(t) = &self.node(ino)?.kind
                && (!is_last || follow_last)
            {
                links += 1;
                if links > MAX_LINKS {
                    return Err(Errno::Loop);
                }
                if t.starts_with('/') {
                    if beneath.is_some() {
                        return Err(Errno::Access);
                    }
                    stack = vec![0];
                }
                for comp in t.rsplit('/') {
                    queue.push_front(comp.to_string());
                }
                continue;
            }
            stack.push(ino);
        }
        stack.last().copied().map(Walk::Found).ok_or(Errno::Inval)
    }

    /// Splits a path into (parent directory inode, final name) for creation/removal.
    pub fn split_parent(&self, cwd: &str, path: &str) -> Res<(Ino, String)> {
        self.split_parent_with(self.cred.as_ref(), self.scope, cwd, path)
    }

    /// split_parent with search permission checked on the way to the parent (see resolve_as).
    pub fn split_parent_as(&self, cred: &Cred, cwd: &str, path: &str) -> Res<(Ino, String)> {
        self.split_parent_with(Some(cred), self.scope, cwd, path)
    }

    fn split_parent_with(
        &self,
        cred: Option<&Cred>,
        beneath: Option<Ino>,
        cwd: &str,
        path: &str,
    ) -> Res<(Ino, String)> {
        if beneath.is_some() && path.starts_with('/') {
            return Err(Errno::Inval);
        }
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(if path.is_empty() {
                Errno::NoEnt
            } else {
                Errno::Exist
            });
        }
        let (dir, name) = match trimmed.rfind('/') {
            Some(0) => ("/", &trimmed[1..]),
            Some(i) => (&trimmed[..i], &trimmed[i + 1..]),
            None => (".", trimmed),
        };
        if name == "." || name == ".." {
            return Err(Errno::Inval);
        }
        if name.len() > MAX_NAME {
            return Err(Errno::NameTooLong);
        }
        let parent = self.resolve_with(cred, beneath, cwd, dir, true)?;
        self.entries(parent)?;
        Ok((parent, name.to_string()))
    }

    pub fn stat_ino(&self, ino: Ino) -> Res<Stat> {
        let n = self.node(ino)?;
        let (kind, size) = match &n.kind {
            Kind::File(d) => ('-', d.len()),
            Kind::Stored(len) => ('-', *len as usize),
            Kind::Dir { .. } => ('d', 4096),
            Kind::Symlink(t) => ('l', t.len()),
        };
        Ok(Stat {
            ino,
            kind,
            size,
            mode: n.mode,
            uid: n.uid,
            gid: n.gid,
            mtime: n.mtime,
            ctime: n.ctime,
            nlink: n.nlink,
        })
    }

    pub fn stat(&self, cwd: &str, path: &str, follow: bool) -> Res<Stat> {
        self.stat_ino(self.resolve(cwd, path, follow)?)
    }

    pub fn exists(&self, cwd: &str, path: &str) -> bool {
        self.resolve(cwd, path, true).is_ok()
    }
    pub fn is_dir(&self, cwd: &str, path: &str) -> bool {
        self.stat(cwd, path, true)
            .map(|s| s.kind == 'd')
            .unwrap_or(false)
    }

    pub fn readdir(&self, ino: Ino) -> Res<Vec<(String, Ino)>> {
        self.entries(ino)?;
        self.need(ino, Access::R)?;
        Ok(self
            .entries(ino)?
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect())
    }

    /// The inode `name` names in directory `dir`, if there is such an entry (not followed).
    pub fn entry_ino(&self, dir: Ino, name: &str) -> Res<Option<Ino>> {
        Ok(self.entries(dir)?.get(name).copied())
    }

    /// The index-th name in a directory, in the order [Vfs::readdir] lists them, without copying
    /// the directory. None past the end.
    pub fn entry_at(&self, ino: Ino, index: usize) -> Res<Option<&str>> {
        self.entries(ino)?;
        self.need(ino, Access::R)?;
        Ok(self.entries(ino)?.keys().nth(index).map(String::as_str))
    }

    /// The first name in a directory that sorts after `name` (which need not exist): the next
    /// step of a listing, in logarithmic time. None at the end.
    pub fn entry_after(&self, ino: Ino, name: &str) -> Res<Option<&str>> {
        use core::ops::Bound::{Excluded, Unbounded};
        self.entries(ino)?;
        self.need(ino, Access::R)?;
        Ok(self
            .entries(ino)?
            .range::<str, _>((Excluded(name), Unbounded))
            .next()
            .map(|(k, _)| k.as_str()))
    }

    /// Length of the path of directory `dir` counted from directory `top`, a '/' before every
    /// component: 0 for `top` itself, 4 for "/a/b". A directory that is not below `top` is
    /// counted from the root.
    pub fn dir_path_len(&self, dir: Ino, top: Ino) -> Res<usize> {
        let mut len = 0;
        let mut cur = dir;
        while cur != top && cur != 0 {
            let Kind::Dir { parent, .. } = &self.node(cur)?.kind else {
                return Err(Errno::NotDir);
            };
            let (name, _) = self
                .entries(*parent)?
                .iter()
                .find(|(_, i)| **i == cur)
                .ok_or(Errno::NoEnt)?;
            len += 1 + name.len();
            cur = *parent;
        }
        Ok(len)
    }

    /// The path of directory `dir` from directory `top` as the tree has it, a '/' before every
    /// component: "" for `top` itself. A directory that is not below `top` is Access.
    pub fn dir_path(&self, dir: Ino, top: Ino) -> Res<String> {
        let mut names: Vec<&str> = Vec::new();
        let mut cur = dir;
        while cur != top {
            let Kind::Dir { parent, .. } = &self.node(cur)?.kind else {
                return Err(Errno::NotDir);
            };
            if *parent == cur {
                return Err(Errno::Access);
            }
            let mut entries = self.entries(*parent)?.iter();
            let (name, _) = entries.find(|(_, i)| **i == cur).ok_or(Errno::NoEnt)?;
            names.push(name);
            cur = *parent;
        }
        let mut path = String::new();
        for name in names.iter().rev() {
            path.push('/');
            path.push_str(name);
        }
        Ok(path)
    }

    /// Length of the longest path to anything below directory `dir`, counted from it with a '/'
    /// before every component: 0 for an empty directory.
    pub fn longest_path_below(&self, dir: Ino) -> Res<usize> {
        let mut longest = 0;
        let mut stack = vec![(dir, 0usize)];
        while let Some((d, len)) = stack.pop() {
            for (name, &child) in self.entries(d)? {
                let l = len + 1 + name.len();
                longest = longest.max(l);
                if matches!(self.node(child)?.kind, Kind::Dir { .. }) {
                    stack.push((child, l));
                }
            }
        }
        Ok(longest)
    }

    /// Checks `want` on an inode as [`Vfs::cred`] (always allowed without one).
    fn need(&self, ino: Ino, want: Access) -> Res<()> {
        match &self.cred {
            Some(c) => self.check_access(c, ino, want),
            None => Ok(()),
        }
    }

    /// Creating, removing or renaming an entry needs write and search on the directory.
    fn need_dir_write(&self, dir: Ino) -> Res<()> {
        self.need(dir, Access::WX)
    }

    /// The sticky-bit rule for removing `child` from `dir`: in a directory with the bit set only
    /// the owner of the entry, the owner of the directory or root may remove it.
    fn need_may_remove(&self, dir: Ino, child: Ino) -> Res<()> {
        let Some(c) = &self.cred else {
            return Ok(());
        };
        self.need_dir_write(dir)?;
        let d = self.node(dir)?;
        if d.mode & 0o1000 != 0
            && !c.is_root()
            && c.uid() != d.uid
            && c.uid() != self.node(child)?.uid
        {
            return Err(Errno::Access);
        }
        Ok(())
    }

    /// Adds a node named `name` to `parent`, owned by `owner` (uid, gid), by default the
    /// credential's user and group and without one root.
    fn insert(
        &mut self,
        parent: Ino,
        name: &str,
        kind: Kind,
        mode: u16,
        owner: Option<(u32, u32)>,
    ) -> Res<Ino> {
        if self.entries(parent)?.contains_key(name) {
            return Err(Errno::Exist);
        }
        self.need_dir_write(parent)?;
        self.writable()?;
        if let Some(store) = &mut self.store {
            store.get_mut().reserve()?;
        }
        let is_dir = matches!(kind, Kind::Dir { .. });
        let kind = match kind {
            // new files are born where the tree keeps its contents, and empty
            Kind::File(d) if d.is_empty() && self.store.is_some() => Kind::Stored(0),
            other => other,
        };
        let size = match &kind {
            Kind::File(d) => d.len(),
            Kind::Symlink(t) => self.cost(t.len()),
            _ => 0,
        };
        let owner = owner.or(self.cred.map(|c| (c.uid(), c.gid())));
        let (uid, gid) = owner.unwrap_or((0, 0));
        self.charge(uid, size, inode_cost(&kind) + entry_cost(name))?;
        let kind = if is_dir {
            Kind::Dir {
                entries: BTreeMap::new(),
                parent,
            }
        } else {
            kind
        };
        let ino = self.alloc(kind, mode);
        if owner.is_some() {
            let n = self.node_mut(ino)?;
            n.uid = uid;
            n.gid = gid;
        }
        self.entry_insert(parent, name, ino)?;
        let now = self.now;
        let p = self.node_mut(parent)?;
        p.mtime = now;
        if is_dir {
            p.nlink += 1;
        }
        Ok(ino)
    }

    /// Whether `uid` can be charged `bytes` more of contents and `cost` more for nodes and names.
    /// A restored tree may already be over a limit: that refuses growth only.
    fn check_room(&self, uid: u32, bytes: usize, cost: usize) -> Res<()> {
        // checked: a huge length request must be NoSpace, not an overflow
        let fits = |now: usize, extra: usize, limit: usize| {
            extra == 0 || now.checked_add(extra).is_some_and(|total| total <= limit)
        };
        let mut ok = fits(self.used, bytes, self.capacity)
            && fits(self.metadata, cost, self.metadata_capacity);
        if uid >= FIRST_USER_UID {
            let own = self.owners.get(&uid).copied().unwrap_or_default();
            ok = ok
                && fits(own.bytes, bytes, owner_share(self.capacity))
                && fits(own.metadata, cost, owner_share(self.metadata_capacity))
                && fits(self.users.bytes, bytes, users_share(self.capacity))
                && fits(
                    self.users.metadata,
                    cost,
                    users_share(self.metadata_capacity),
                );
        }
        if ok { Ok(()) } else { Err(Errno::NoSpace) }
    }

    /// Charges `uid` without asking whether it fits.
    fn book(&mut self, uid: u32, bytes: usize, cost: usize) {
        self.used += bytes;
        self.metadata += cost;
        if uid >= FIRST_USER_UID {
            let own = self.owners.entry(uid).or_default();
            own.bytes += bytes;
            own.metadata += cost;
            self.users.bytes += bytes;
            self.users.metadata += cost;
        }
    }

    fn charge(&mut self, uid: u32, bytes: usize, cost: usize) -> Res<()> {
        self.check_room(uid, bytes, cost)?;
        self.book(uid, bytes, cost);
        Ok(())
    }

    /// Gives back what `uid` was charged.
    fn release(&mut self, uid: u32, bytes: usize, cost: usize) {
        self.used = self.used.saturating_sub(bytes);
        self.metadata = self.metadata.saturating_sub(cost);
        if let Some(own) = self.owners.get_mut(&uid) {
            own.bytes = own.bytes.saturating_sub(bytes);
            own.metadata = own.metadata.saturating_sub(cost);
            if *own == Usage::default() {
                self.owners.remove(&uid);
            }
            self.users.bytes = self.users.bytes.saturating_sub(bytes);
            self.users.metadata = self.users.metadata.saturating_sub(cost);
        }
    }

    /// Makes room for a file of `new_len` bytes that is `old` bytes now: charges its owner for
    /// the growth and reserves the memory, so the change that follows cannot fail.
    fn prepare_len(&mut self, ino: Ino, old: usize, new_len: usize) -> Res<()> {
        if new_len <= old {
            return Ok(());
        }
        let uid = self.node(ino)?.uid;
        self.charge(uid, self.cost(new_len) - self.cost(old), 0)?;
        if let Kind::File(d) = &mut self.node_mut(ino)?.kind
            && d.try_reserve(new_len - d.len()).is_err()
        {
            self.release(uid, new_len - old, 0);
            return Err(Errno::NoSpace);
        }
        Ok(())
    }

    pub fn mkdir(&mut self, cwd: &str, path: &str, mode: u16) -> Res<Ino> {
        let (p, name) = self.split_parent(cwd, path)?;
        self.insert(
            p,
            &name,
            Kind::Dir {
                entries: BTreeMap::new(),
                parent: p,
            },
            mode,
            None,
        )
    }

    /// mkdir with the new directory owned by `uid` and `gid` from the start, and charged to
    /// them: for services that check permissions themselves and create on a user's behalf.
    pub fn mkdir_owned(
        &mut self,
        cwd: &str,
        path: &str,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Res<Ino> {
        let (p, name) = self.split_parent(cwd, path)?;
        let kind = Kind::Dir {
            entries: BTreeMap::new(),
            parent: p,
        };
        self.insert(p, &name, kind, mode, Some((uid, gid)))
    }

    /// mkdir -p: creates missing parents, succeeds if the directory exists.
    pub fn mkdir_p(&mut self, cwd: &str, path: &str, mode: u16) -> Res<Ino> {
        let abs = absolute(cwd, path);
        let mut cur = String::new();
        let mut last = 0;
        for c in abs.split('/').filter(|c| !c.is_empty()) {
            cur.push('/');
            cur.push_str(c);
            last = match self.resolve("/", &cur, true) {
                Ok(i) => {
                    self.entries(i)?;
                    i
                }
                Err(Errno::NoEnt) => self.mkdir("/", &cur, mode)?,
                Err(e) => return Err(e),
            };
        }
        Ok(last)
    }

    pub fn create_file(&mut self, cwd: &str, path: &str, mode: u16) -> Res<Ino> {
        let (p, name) = self.split_parent(cwd, path)?;
        self.insert(p, &name, Kind::File(Vec::new()), mode, None)
    }

    /// create_file with the new file owned by `uid` and `gid` from the start, and charged to
    /// them (see [Vfs::mkdir_owned]).
    pub fn create_file_owned(
        &mut self,
        cwd: &str,
        path: &str,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Res<Ino> {
        let (p, name) = self.split_parent(cwd, path)?;
        self.insert(p, &name, Kind::File(Vec::new()), mode, Some((uid, gid)))
    }

    /// [Vfs::create_file_owned] in a directory that has been looked up already.
    pub fn create_file_at(
        &mut self,
        parent: Ino,
        name: &str,
        mode: u16,
        uid: u32,
        gid: u32,
    ) -> Res<Ino> {
        self.insert(parent, name, Kind::File(Vec::new()), mode, Some((uid, gid)))
    }

    /// Writes (or appends) a file, creating it when missing. A write that fails leaves nothing
    /// behind: not the new contents, and not a file it would have created.
    pub fn write_file(&mut self, cwd: &str, path: &str, data: &[u8], append: bool) -> Res<()> {
        match self.resolve(cwd, path, true) {
            Ok(i) => self.write_ino(i, data, append),
            Err(Errno::NoEnt) => {
                let (p, name) = self.split_parent(cwd, path)?;
                let ino = self.insert(p, &name, Kind::File(Vec::new()), 0o644, None)?;
                self.write_ino(ino, data, append).inspect_err(|_| {
                    // taking back our own entry: no permission is asked for that
                    let _ = self.entry_remove(p, &name);
                    let uid = self.node(ino).map_or(0, |n| n.uid);
                    self.release(uid, 0, entry_cost(&name));
                    self.drop_node(ino);
                })
            }
            Err(e) => Err(e),
        }
    }

    fn write_ino(&mut self, ino: Ino, data: &[u8], append: bool) -> Res<()> {
        let now = self.now;
        self.need(ino, Access::W)?;
        let old = self.file_len(ino)?.1;
        let new_len = if append {
            old.checked_add(data.len()).ok_or(Errno::NoSpace)?
        } else {
            data.len()
        };
        self.writable()?;
        if let Kind::Stored(_) = self.node(ino)?.kind {
            if append {
                return self.stored_write(ino, old, old, data);
            }
            return self.stored_replace(ino, old, data);
        }
        if new_len > old {
            self.prepare_len(ino, old, new_len)?;
        } else {
            self.release(self.node(ino)?.uid, old - new_len, 0);
        }
        let n = self.node_mut(ino)?;
        if let Kind::File(d) = &mut n.kind {
            if !append {
                d.clear();
            }
            d.extend_from_slice(data);
            if new_len < old {
                d.shrink_to_fit();
            }
        }
        n.mtime = now;
        Ok(())
    }

    pub fn read_file(&self, cwd: &str, path: &str) -> Res<Vec<u8>> {
        let ino = self.resolve(cwd, path, true)?;
        self.need(ino, Access::R)?;
        match &self.node(ino)?.kind {
            Kind::File(d) => Ok(d.clone()),
            Kind::Stored(len) => {
                let len = usize::try_from(*len).map_err(|_| Errno::NoSpace)?;
                let mut data = Vec::new();
                data.try_reserve_exact(len).map_err(|_| Errno::NoSpace)?;
                data.resize(len, 0);
                self.with_store(|s| s.read(ino, 0, &mut data))?;
                Ok(data)
            }
            Kind::Dir { .. } => Err(Errno::IsDir),
            Kind::Symlink(_) => Err(Errno::Inval),
        }
    }

    /// Writes `data` at `off` into a stored file that is `old` bytes long.
    fn stored_write(&mut self, ino: Ino, old: usize, off: usize, data: &[u8]) -> Res<()> {
        let end = off.checked_add(data.len()).ok_or(Errno::NoSpace)?;
        let new_len = end.max(old);
        let uid = self.node(ino)?.uid;
        self.prepare_len(ino, old, new_len)?;
        let done = self.with_store(|s| {
            if data.is_empty() {
                s.set_len(ino, new_len as u64)
            } else {
                s.write(ino, off as u64, data)
            }
        });
        if let Err(e) = done {
            self.release(uid, self.cost(new_len) - self.cost(old), 0);
            return Err(e);
        }
        self.set_stored_len(ino, new_len)
    }

    fn stored_replace(&mut self, ino: Ino, old: usize, data: &[u8]) -> Res<()> {
        let uid = self.node(ino)?.uid;
        self.prepare_len(ino, old, data.len())?;
        if let Err(e) = self.with_store(|s| s.replace(ino, data)) {
            if data.len() > old {
                self.release(uid, self.cost(data.len()) - self.cost(old), 0);
            }
            return Err(e);
        }
        if data.len() < old {
            self.release(uid, self.cost(old) - self.cost(data.len()), 0);
        }
        self.set_stored_len(ino, data.len())
    }

    fn set_stored_len(&mut self, ino: Ino, len: usize) -> Res<()> {
        let now = self.now;
        let n = self.node_mut(ino)?;
        n.kind = Kind::Stored(len as u64);
        n.mtime = now;
        Ok(())
    }

    /// Sets the length of a file whose node is known to be writable by the caller.
    fn resize(&mut self, ino: Ino, len: usize) -> Res<()> {
        let old = self.file_len(ino)?.1;
        self.writable()?;
        let uid = self.node(ino)?.uid;
        if len > old {
            self.prepare_len(ino, old, len)?;
        }
        if let Kind::Stored(_) = self.node(ino)?.kind {
            if let Err(e) = self.with_store(|s| s.set_len(ino, len as u64)) {
                if len > old {
                    self.release(uid, self.cost(len) - self.cost(old), 0);
                }
                return Err(e);
            }
            if len < old {
                self.release(uid, self.cost(old) - self.cost(len), 0);
            }
            return self.set_stored_len(ino, len);
        }
        if len < old {
            self.release(uid, old - len, 0);
        }
        let now = self.now;
        let n = self.node_mut(ino)?;
        if let Kind::File(d) = &mut n.kind {
            d.resize(len, 0);
            // a shorter Vec keeps its allocation, but the quota for it was just given back
            if len < old {
                d.shrink_to_fit();
            }
        }
        n.mtime = now;
        Ok(())
    }

    pub fn truncate(&mut self, cwd: &str, path: &str, len: usize) -> Res<()> {
        let ino = self.resolve(cwd, path, true)?;
        self.need(ino, Access::W)?;
        self.resize(ino, len)
    }

    /// Creates the file or updates its modification time.
    pub fn touch(&mut self, cwd: &str, path: &str) -> Res<()> {
        let now = self.now;
        match self.resolve(cwd, path, true) {
            Ok(i) => {
                self.need(i, Access::W)?;
                self.writable()?;
                self.node_mut(i)?.mtime = now;
                Ok(())
            }
            Err(Errno::NoEnt) => self.create_file(cwd, path, 0o644).map(|_| ()),
            Err(e) => Err(e),
        }
    }

    /// Sets the modification time of `ino` to now. The caller has decided that this is allowed.
    pub fn touch_ino(&mut self, ino: Ino) -> Res<()> {
        let now = self.now;
        self.writable()?;
        self.node_mut(ino)?.mtime = now;
        Ok(())
    }

    /// Sets the modification time of `ino`. The caller has decided that this is allowed.
    pub fn set_mtime(&mut self, ino: Ino, mtime: u64) -> Res<()> {
        let now = self.now;
        self.writable()?;
        let n = self.node_mut(ino)?;
        n.mtime = mtime;
        n.ctime = now;
        Ok(())
    }

    pub fn symlink(&mut self, target: &str, cwd: &str, path: &str) -> Res<()> {
        let (p, name) = self.split_parent(cwd, path)?;
        self.insert(p, &name, Kind::Symlink(target.to_string()), 0o777, None)
            .map(|_| ())
    }

    /// symlink with the new link owned by `uid` and `gid` from the start, and charged to them
    /// (see [Vfs::mkdir_owned]).
    pub fn symlink_owned(
        &mut self,
        target: &str,
        cwd: &str,
        path: &str,
        uid: u32,
        gid: u32,
    ) -> Res<()> {
        let (p, name) = self.split_parent(cwd, path)?;
        let kind = Kind::Symlink(target.to_string());
        self.insert(p, &name, kind, 0o777, Some((uid, gid)))
            .map(|_| ())
    }

    pub fn readlink(&self, cwd: &str, path: &str) -> Res<String> {
        match &self.node(self.resolve(cwd, path, false)?)?.kind {
            Kind::Symlink(t) => Ok(t.clone()),
            _ => Err(Errno::Inval),
        }
    }

    /// Hard link (files only).
    pub fn link(&mut self, cwd: &str, existing: &str, newpath: &str) -> Res<()> {
        self.check_replaceable(cwd, newpath)?;
        let src = match self.resolve(cwd, existing, false) {
            // confined: a source that cannot be named beneath the root is a file outside it
            Err(Errno::Access | Errno::Inval) if self.scope.is_some() => {
                return Err(Errno::Perm);
            }
            other => other?,
        };
        if matches!(self.node(src)?.kind, Kind::Dir { .. }) {
            return Err(Errno::Perm);
        }
        let src_uid = self.node(src)?.uid;
        if self.scope.is_some() && self.cred.is_none_or(|c| c.uid() != src_uid) {
            // a file inside the root that belongs to someone else (it may be a name for a file
            // outside the root made by privileged code) is not ours to link
            return Err(Errno::Perm);
        }
        let (p, name) = self.split_parent(cwd, newpath)?;
        if self.entries(p)?.contains_key(&name) {
            return Err(Errno::Exist);
        }
        self.need_dir_write(p)?;
        self.writable()?;
        if let Some(store) = &mut self.store {
            store.get_mut().reserve()?;
        }
        self.charge(src_uid, 0, entry_cost(&name))?;
        self.entry_insert(p, &name, src)?;
        let now = self.now;
        self.node_mut(p)?.mtime = now;
        self.node_mut(src)?.nlink += 1;
        Ok(())
    }

    fn drop_node(&mut self, ino: Ino) {
        let pinned = self.pins.contains_key(&ino);
        if let Ok(n) = self.node_mut(ino) {
            n.nlink = n.nlink.saturating_sub(1);
            let is_dir = matches!(n.kind, Kind::Dir { .. });
            if is_dir || (n.nlink == 0 && !pinned) {
                self.free_node(ino);
            }
        }
    }

    fn free_node(&mut self, ino: Ino) {
        let Some(n) = self.nodes.get_mut(ino).and_then(|n| n.take()) else {
            return;
        };
        let size = match &n.kind {
            Kind::File(d) => d.len(),
            Kind::Stored(len) => self.cost(*len as usize),
            Kind::Symlink(t) => self.cost(t.len()),
            _ => 0,
        };
        if let Some(store) = &mut self.store {
            store.get_mut().remove(ino);
            self.dirty.insert(ino);
            // a directory is only freed when it is empty: none of its names is left to note
            self.dirty_names.remove(&ino);
        }
        self.changes += 1;
        self.free.push(ino);
        self.release(n.uid, size, inode_cost(&n.kind));
    }

    /// Marks an inode as open: it is not freed while pinned, even after its last name is removed.
    pub fn pin(&mut self, ino: Ino) -> Res<()> {
        self.node(ino)?;
        *self.pins.entry(ino).or_insert(0) += 1;
        Ok(())
    }

    /// Drops one open reference; an unlinked file is freed with the last one.
    pub fn unpin(&mut self, ino: Ino) {
        let Some(c) = self.pins.get_mut(&ino) else {
            return;
        };
        *c -= 1;
        if *c == 0 {
            self.pins.remove(&ino);
            if self
                .nodes
                .get(ino)
                .and_then(|n| n.as_ref())
                .is_some_and(|n| n.nlink == 0)
            {
                self.free_node(ino);
            }
        }
    }

    /// Sets the length of an open file (zero-filling when it grows); capacity is checked first.
    pub fn set_len(&mut self, ino: Ino, len: usize) -> Res<()> {
        self.need(ino, Access::W)?;
        self.resize(ino, len)
    }

    /// Reads up to buf.len() bytes of a file starting at off; returns the count (0 at or past EOF).
    pub fn read_at(&self, ino: Ino, off: usize, buf: &mut [u8]) -> Res<usize> {
        self.need(ino, Access::R)?;
        match &self.node(ino)?.kind {
            Kind::File(d) => {
                let Some(rest) = d.get(off..) else {
                    return Ok(0);
                };
                let n = rest.len().min(buf.len());
                buf[..n].copy_from_slice(&rest[..n]);
                Ok(n)
            }
            Kind::Stored(len) => {
                let left = len.saturating_sub(off as u64);
                let n = usize::try_from(left).map_or(buf.len(), |l| l.min(buf.len()));
                if n > 0 {
                    self.with_store(|s| s.read(ino, off as u64, &mut buf[..n]))?;
                }
                Ok(n)
            }
            Kind::Dir { .. } => Err(Errno::IsDir),
            Kind::Symlink(_) => Err(Errno::Inval),
        }
    }

    /// Writes data at off, zero-filling any gap and growing the file; fails without changing the file
    /// if the capacity would be exceeded or the end offset overflows.
    pub fn write_at(&mut self, ino: Ino, off: usize, data: &[u8]) -> Res<usize> {
        let end = off.checked_add(data.len()).ok_or(Errno::NoSpace)?;
        self.need(ino, Access::W)?;
        let old = self.file_len(ino)?.1;
        self.writable()?;
        if let Kind::Stored(_) = self.node(ino)?.kind {
            self.stored_write(ino, old, off, data)?;
            return Ok(data.len());
        }
        if end > old {
            self.prepare_len(ino, old, end)?;
        }
        let now = self.now;
        let n = self.node_mut(ino)?;
        if let Kind::File(d) = &mut n.kind {
            if end > d.len() {
                d.resize(end, 0);
            }
            d[off..end].copy_from_slice(data);
        }
        n.mtime = now;
        Ok(data.len())
    }

    /// Replaces the whole contents of an open file in one step: afterwards the file holds exactly
    /// `data`, or the call failed and the file is as it was. Owner, group, mode and links stay.
    pub fn replace_contents(&mut self, ino: Ino, data: &[u8]) -> Res<()> {
        self.need(ino, Access::W)?;
        let (uid, old) = self.file_len(ino)?;
        self.writable()?;
        if let Kind::Stored(_) = self.node(ino)?.kind {
            return self.stored_replace(ino, old, data);
        }
        let mut new = Vec::new();
        new.try_reserve_exact(data.len())
            .map_err(|_| Errno::NoSpace)?;
        new.extend_from_slice(data);
        if data.len() > old {
            self.charge(uid, data.len() - old, 0)?;
        } else {
            self.release(uid, old - data.len(), 0);
        }
        self.put_contents(ino, new)
    }

    /// Gives the file `to` the contents of the file named `from` and removes that name, in one
    /// step: afterwards `to` is the same file as before (owner, group, mode, links) with the new
    /// contents, or the call failed and both are as they were. `from` must be the only name of its
    /// file, and nobody may have it open.
    pub fn replace_from(&mut self, cwd: &str, from: &str, to: Ino) -> Res<()> {
        self.check_removable(cwd, from)?;
        let (p, name) = self.split_parent(cwd, from)?;
        let src = *self.entries(p)?.get(&name).ok_or(Errno::NoEnt)?;
        let (src_uid, len) = self.file_len(src)?;
        let (uid, old) = self.file_len(to)?;
        if src == to || self.node(src)?.nlink != 1 || self.pins.contains_key(&src) {
            return Err(Errno::Inval);
        }
        self.need_may_remove(p, src)?;
        self.need(src, Access::R)?;
        self.need(to, Access::W)?;
        self.writable()?;
        // the source's bytes stop counting with its name, which may be what makes room
        let (held, had) = (self.cost(len), self.cost(old));
        self.release(src_uid, held, 0);
        if held > had {
            if let Err(e) = self.charge(uid, held - had, 0) {
                self.book(src_uid, held, 0);
                return Err(e);
            }
        } else {
            self.release(uid, had - held, 0);
        }
        if let Kind::Stored(_) = self.node(src)?.kind {
            if let Err(e) = self.with_store(|s| s.transfer(src, to)) {
                if held > had {
                    self.release(uid, held - had, 0);
                } else {
                    self.book(uid, had - held, 0);
                }
                self.book(src_uid, held, 0);
                return Err(e);
            }
            self.node_mut(src)?.kind = Kind::Stored(0);
            self.set_stored_len(to, len)?;
        } else {
            let data = match &mut self.node_mut(src)?.kind {
                Kind::File(d) => core::mem::take(d),
                _ => return Err(Errno::Inval), // file_len has said it is a file
            };
            self.put_contents(to, data)?;
        }
        self.entry_remove(p, &name)?;
        self.release(src_uid, 0, entry_cost(&name));
        let now = self.now;
        self.node_mut(p)?.mtime = now;
        self.drop_node(src);
        Ok(())
    }

    /// The owner and length of a regular file.
    fn file_len(&self, ino: Ino) -> Res<(u32, usize)> {
        let n = self.node(ino)?;
        match &n.kind {
            Kind::File(d) => Ok((n.uid, d.len())),
            Kind::Stored(len) => Ok((n.uid, *len as usize)),
            Kind::Dir { .. } => Err(Errno::IsDir),
            Kind::Symlink(_) => Err(Errno::Inval),
        }
    }

    /// Puts `data` in place as the contents of a file. The caller has settled the accounting.
    fn put_contents(&mut self, ino: Ino, data: Vec<u8>) -> Res<()> {
        let now = self.now;
        let n = self.node_mut(ino)?;
        if let Kind::File(d) = &mut n.kind {
            *d = data;
        }
        n.mtime = now;
        Ok(())
    }

    pub fn unlink(&mut self, cwd: &str, path: &str) -> Res<()> {
        self.check_removable(cwd, path)?;
        let (p, name) = self.split_parent(cwd, path)?;
        let ino = *self.entries(p)?.get(&name).ok_or(Errno::NoEnt)?;
        if matches!(self.node(ino)?.kind, Kind::Dir { .. }) {
            return Err(Errno::IsDir);
        }
        self.need_may_remove(p, ino)?;
        self.writable()?;
        self.entry_remove(p, &name)?;
        self.release(self.node(ino)?.uid, 0, entry_cost(&name));
        let now = self.now;
        self.node_mut(p)?.mtime = now;
        self.drop_node(ino);
        Ok(())
    }

    pub fn rmdir(&mut self, cwd: &str, path: &str) -> Res<()> {
        self.check_removable(cwd, path)?;
        let (p, name) = self.split_parent(cwd, path)?;
        let ino = *self.entries(p)?.get(&name).ok_or(Errno::NoEnt)?;
        if !self.entries(ino)?.is_empty() {
            return Err(Errno::NotEmpty);
        }
        if self.pins.contains_key(&ino) {
            return Err(Errno::Perm); // the root of a confinement
        }
        self.need_may_remove(p, ino)?;
        self.writable()?;
        self.entry_remove(p, &name)?;
        self.release(self.node(ino)?.uid, 0, entry_cost(&name));
        let now = self.now;
        let pn = self.node_mut(p)?;
        pn.nlink = pn.nlink.saturating_sub(1);
        pn.mtime = now;
        self.drop_node(ino);
        Ok(())
    }

    pub fn rename(&mut self, cwd: &str, from: &str, to: &str) -> Res<()> {
        self.check_removable(cwd, from)?;
        self.check_replaceable(cwd, to)?;
        let (fp, fname) = self.split_parent(cwd, from)?;
        let ino = *self.entries(fp)?.get(&fname).ok_or(Errno::NoEnt)?;
        let (tp, tname) = self.split_parent(cwd, to)?;
        if self.pins.contains_key(&ino) && matches!(self.node(ino)?.kind, Kind::Dir { .. }) {
            return Err(Errno::Perm); // the root of a confinement is not moved
        }
        self.need_may_remove(fp, ino)?;
        self.need_dir_write(tp)?;
        if let Some(&existing) = self.entries(tp)?.get(&tname) {
            self.need_may_remove(tp, existing)?;
        }
        let is_dir = matches!(self.node(ino)?.kind, Kind::Dir { .. });
        if is_dir {
            // refuse to move a directory into itself
            let mut cur = tp;
            loop {
                if cur == ino {
                    return Err(Errno::Inval);
                }
                match &self.node(cur)?.kind {
                    Kind::Dir { parent, .. } if *parent != cur => cur = *parent,
                    _ => break,
                }
            }
        }
        self.writable()?;
        let owner = self.node(ino)?.uid;
        // what a longer name costs the owner on top
        let growth = entry_cost(&tname).saturating_sub(entry_cost(&fname));
        if let Some(&existing) = self.entries(tp)?.get(&tname) {
            if existing == ino {
                return Ok(());
            }
            let ex_owner = self.node(existing)?.uid;
            let ex_dir = matches!(self.node(existing)?.kind, Kind::Dir { .. });
            if ex_dir && self.pins.contains_key(&existing) {
                return Err(Errno::Perm); // the root of a confinement is not replaced
            }
            match (is_dir, ex_dir) {
                (true, false) => return Err(Errno::NotDir),
                (false, true) => return Err(Errno::IsDir),
                (true, true) if !self.entries(existing)?.is_empty() => return Err(Errno::NotEmpty),
                _ => {}
            }
            // replacing an entry frees at least as much as it adds, unless the space it frees is
            // somebody else's
            if ex_owner != owner {
                self.check_room(owner, 0, growth)?;
            }
            self.entry_remove(tp, &tname)?;
            self.release(ex_owner, 0, entry_cost(&tname));
            if ex_dir {
                let t = self.node_mut(tp)?;
                t.nlink = t.nlink.saturating_sub(1);
            }
            self.drop_node(existing);
        } else {
            // a longer name is growth; checked before anything has changed
            self.check_room(owner, 0, growth)?;
            if let Some(store) = &mut self.store {
                store.get_mut().reserve()?;
            }
        }
        self.release(owner, 0, entry_cost(&fname));
        self.book(owner, 0, entry_cost(&tname));
        self.entry_remove(fp, &fname)?;
        self.entry_insert(tp, &tname, ino)?;
        if is_dir {
            if let Kind::Dir { parent, .. } = &mut self.node_mut(ino)?.kind {
                *parent = tp;
            }
            let f = self.node_mut(fp)?;
            f.nlink = f.nlink.saturating_sub(1);
            self.node_mut(tp)?.nlink += 1;
        }
        let now = self.now;
        self.node_mut(fp)?.mtime = now;
        self.node_mut(tp)?.mtime = now;
        Ok(())
    }

    pub fn chmod(&mut self, cwd: &str, path: &str, mode: u16) -> Res<()> {
        let ino = self.resolve(cwd, path, true)?;
        if let Some(c) = self.cred {
            return self.chmod_as(&c, ino, mode);
        }
        if self.scope.is_some() && mode & !perm::MODE_MASK != 0 {
            return Err(Errno::Inval);
        }
        self.writable()?;
        let now = self.now;
        let n = self.node_mut(ino)?;
        n.mode = mode & 0o7777;
        n.ctime = now;
        Ok(())
    }

    pub fn chown(&mut self, cwd: &str, path: &str, uid: Option<u32>, gid: Option<u32>) -> Res<()> {
        let ino = self.resolve(cwd, path, true)?;
        if let Some(c) = self.cred {
            return self.chown_as(&c, ino, uid, gid);
        }
        if self.scope.is_some() {
            return Err(Errno::Perm);
        }
        let n = self.node(ino)?;
        let (u, g) = (uid.unwrap_or(n.uid), gid.unwrap_or(n.gid));
        self.set_owner(ino, u, g)
    }

    fn meta(&self, ino: Ino) -> Res<Meta> {
        let n = self.node(ino)?;
        Ok(Meta {
            uid: n.uid,
            gid: n.gid,
            mode: n.mode,
            is_dir: matches!(n.kind, Kind::Dir { .. }),
        })
    }

    /// Whether cred may do want to the inode (owner/group/other bits, root rules: see the perm crate).
    pub fn check_access(&self, cred: &Cred, ino: Ino, want: Access) -> Res<()> {
        perm::check(cred, &self.meta(ino)?, want).map_err(|_| Errno::Access)
    }

    /// Sets owner and group without any check (the creator of a new node, trusted setup code).
    pub fn set_owner(&mut self, ino: Ino, uid: u32, gid: u32) -> Res<()> {
        let old = self.node(ino)?.uid;
        self.writable()?;
        if old != uid {
            self.move_charges(ino, old, uid)?;
        }
        let now = self.now;
        let n = self.node_mut(ino)?;
        n.uid = uid;
        n.gid = gid;
        n.ctime = now;
        Ok(())
    }

    /// Moves what a node, its contents and its names are charged from one owner to another. Only
    /// root and trusted code change owners, so this is not refused for lack of room.
    fn move_charges(&mut self, ino: Ino, from: u32, to: u32) -> Res<()> {
        let n = self.node(ino)?;
        let bytes = match &n.kind {
            Kind::File(d) => d.len(),
            Kind::Stored(len) => self.cost(*len as usize),
            Kind::Symlink(t) => self.cost(t.len()),
            Kind::Dir { .. } => 0,
        };
        let mut cost = if ino == 0 { 0 } else { inode_cost(&n.kind) };
        for node in self.nodes.iter().flatten() {
            if let Kind::Dir { entries, .. } = &node.kind {
                for (name, _) in entries.iter().filter(|(_, i)| **i == ino) {
                    cost += entry_cost(name);
                }
            }
        }
        self.release(from, bytes, cost);
        self.book(to, bytes, cost);
        Ok(())
    }

    /// chmod as a user: owner or root only, permission bits 0o777 only (anything else is Errno::Inval).
    pub fn chmod_as(&mut self, cred: &Cred, ino: Ino, mode: u16) -> Res<()> {
        if mode & !perm::MODE_MASK != 0 {
            return Err(Errno::Inval);
        }
        perm::may_chmod(cred, &self.meta(ino)?, mode).map_err(|_| Errno::Perm)?;
        self.writable()?;
        let now = self.now;
        let n = self.node_mut(ino)?;
        n.mode = mode;
        n.ctime = now;
        Ok(())
    }

    /// chown as a user: see perm::may_chown. None leaves that id unchanged.
    pub fn chown_as(
        &mut self,
        cred: &Cred,
        ino: Ino,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Res<()> {
        if self.scope.is_some()
            && (uid.is_some_and(|u| u != cred.uid()) || gid.is_some_and(|g| g != cred.gid()))
        {
            // confined: ids other than the session's own never appear on a file
            return Err(Errno::Perm);
        }
        let m = self.meta(ino)?;
        let (u, g) = (uid.unwrap_or(m.uid), gid.unwrap_or(m.gid));
        perm::may_chown(cred, &m, u, g).map_err(|_| Errno::Perm)?;
        self.set_owner(ino, u, g)
    }

    /// Total bytes used by a subtree (file contents only).
    pub fn du(&self, ino: Ino) -> Res<usize> {
        match &self.node(ino)?.kind {
            Kind::File(d) => Ok(d.len()),
            Kind::Stored(len) => Ok(*len as usize),
            Kind::Symlink(t) => Ok(t.len()),
            Kind::Dir { entries, .. } => {
                let mut sum = 0;
                for &c in entries.values() {
                    sum += self.du(c)?;
                }
                Ok(sum)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_read_write() {
        let mut v = Vfs::new();
        v.mkdir("/", "/home", 0o755).unwrap();
        v.write_file("/home", "a.txt", b"hello", false).unwrap();
        v.write_file("/home", "a.txt", b" world", true).unwrap();
        assert_eq!(v.read_file("/", "/home/a.txt").unwrap(), b"hello world");
        assert_eq!(v.read_file("/", "/home").unwrap_err(), Errno::IsDir);
        assert_eq!(v.read_file("/", "/nope").unwrap_err(), Errno::NoEnt);
    }

    #[test]
    fn dotdot_and_normalize() {
        let mut v = Vfs::new();
        v.mkdir_p("/", "/a/b/c", 0o755).unwrap();
        assert!(v.resolve("/a/b", "../b/./c", true).is_ok());
        assert_eq!(v.resolve("/", "/..", true).unwrap(), 0);
        assert_eq!(normalize("/a/./b/../c//d/"), "/a/c/d");
    }

    #[test]
    fn symlinks_and_loops() {
        let mut v = Vfs::new();
        v.mkdir("/", "/d", 0o755).unwrap();
        v.write_file("/", "/d/f", b"x", false).unwrap();
        v.symlink("/d", "/", "/ln").unwrap();
        assert_eq!(v.read_file("/", "/ln/f").unwrap(), b"x");
        assert_eq!(v.stat("/", "/ln", false).unwrap().kind, 'l');
        assert_eq!(v.stat("/", "/ln", true).unwrap().kind, 'd');
        v.symlink("/b", "/", "/a").unwrap();
        v.symlink("/a", "/", "/b").unwrap();
        assert_eq!(v.resolve("/", "/a", true).unwrap_err(), Errno::Loop);
    }

    #[test]
    fn rename_and_rmdir() {
        let mut v = Vfs::new();
        v.mkdir_p("/", "/a/b", 0o755).unwrap();
        v.write_file("/", "/a/b/f", b"1", false).unwrap();
        assert_eq!(v.rmdir("/", "/a").unwrap_err(), Errno::NotEmpty);
        assert_eq!(v.rename("/", "/a", "/a/b/x").unwrap_err(), Errno::Inval);
        v.rename("/", "/a/b", "/c").unwrap();
        assert_eq!(v.read_file("/", "/c/f").unwrap(), b"1");
        v.unlink("/", "/c/f").unwrap();
        v.rmdir("/", "/c").unwrap();
        assert!(!v.exists("/", "/c"));
    }

    #[test]
    fn hard_links_and_space() {
        let mut v = Vfs::new();
        v.write_file("/", "/a", b"data", false).unwrap();
        v.link("/", "/a", "/b").unwrap();
        v.unlink("/", "/a").unwrap();
        assert_eq!(v.read_file("/", "/b").unwrap(), b"data");
        v.capacity = 10;
        assert_eq!(
            v.write_file("/", "/big", &[0; 100], false).unwrap_err(),
            Errno::NoSpace
        );
    }

    #[test]
    fn permissions() {
        let mut v = Vfs::new();
        let f = v.create_file("/", "/f", 0o640).unwrap();
        v.chown("/", "/f", Some(1000), Some(100)).unwrap();
        let c = |u, g| Cred::new(u, g, &[]).unwrap();
        assert!(v.check_access(&c(1000, 0), f, Access::RW).is_ok());
        assert!(v.check_access(&c(5, 100), f, Access::R).is_ok());
        assert_eq!(v.check_access(&c(5, 100), f, Access::W), Err(Errno::Access));
        assert_eq!(v.check_access(&c(7, 7), f, Access::R), Err(Errno::Access));
        assert!(v.check_access(&Cred::ROOT, f, Access::RW).is_ok());
    }

    fn as_user(v: &mut Vfs, uid: u32, gid: u32) {
        v.cred = Some(Cred::new(uid, gid, &[]).unwrap());
    }

    fn session_fs() -> Vfs {
        let mut v = Vfs::new();
        v.mkdir_p("/", "/home/alice", 0o755).unwrap();
        v.mkdir_p("/", "/home/bob", 0o700).unwrap();
        v.mkdir_p("/", "/tmp", 0o777).unwrap();
        v.chmod("/", "/tmp", 0o1777).unwrap();
        v.mkdir_p("/", "/root", 0o700).unwrap();
        v.mkdir_p("/", "/etc", 0o755).unwrap();
        v.write_file("/", "/etc/shadow", b"secret", false).unwrap();
        v.chmod("/", "/etc/shadow", 0o600).unwrap();
        v.write_file("/", "/etc/passwd", b"x", false).unwrap();
        v.chmod("/", "/etc/passwd", 0o644).unwrap();
        v.mkdir("/", "/etc/sub", 0o755).unwrap();
        v.write_file("/", "/etc/data", b"d", false).unwrap();
        v.chown("/", "/home/alice", Some(1000), Some(100)).unwrap();
        v.chown("/", "/home/bob", Some(1001), Some(100)).unwrap();
        v
    }

    #[test]
    fn without_a_credential_nothing_is_checked() {
        let mut v = session_fs();
        assert!(v.cred.is_none());
        assert_eq!(v.read_file("/", "/etc/shadow").unwrap(), b"secret");
        v.write_file("/", "/root/x", b"1", false).unwrap();
        assert_eq!(v.stat("/", "/root/x", true).unwrap().uid, 0);
    }

    #[test]
    fn a_user_reads_and_writes_only_what_the_mode_bits_allow() {
        let mut v = session_fs();
        as_user(&mut v, 1000, 100);
        assert_eq!(v.read_file("/", "/etc/shadow"), Err(Errno::Access));
        assert_eq!(v.read_file("/", "/etc/passwd").unwrap(), b"x");
        assert_eq!(
            v.write_file("/", "/etc/passwd", b"y", false),
            Err(Errno::Access)
        );
        assert_eq!(v.truncate("/", "/etc/passwd", 0), Err(Errno::Access));
        assert_eq!(v.touch("/", "/etc/passwd"), Err(Errno::Access));
        // search is denied on a 0700 directory of another user, also for stat and nested paths
        assert_eq!(v.resolve("/", "/root/x", true), Err(Errno::Access));
        assert_eq!(v.resolve("/", "/home/bob/file", true), Err(Errno::Access));
        assert_eq!(
            v.write_file("/", "/home/bob/f", b"1", false),
            Err(Errno::Access)
        );
        let root_dir = v.resolve("/", "/root", true).unwrap();
        assert_eq!(v.readdir(root_dir), Err(Errno::Access));
    }

    #[test]
    fn creating_needs_write_on_the_parent_and_the_new_node_belongs_to_the_user() {
        let mut v = session_fs();
        as_user(&mut v, 1000, 100);
        assert_eq!(
            v.write_file("/", "/etc/new", b"1", false),
            Err(Errno::Access)
        );
        assert_eq!(v.mkdir("/", "/new", 0o755), Err(Errno::Access));
        assert_eq!(v.symlink("/x", "/", "/etc/ln"), Err(Errno::Access));
        v.write_file("/", "/home/alice/a.txt", b"hi", false)
            .unwrap();
        v.mkdir("/", "/home/alice/d", 0o755).unwrap();
        for p in ["/home/alice/a.txt", "/home/alice/d"] {
            let s = v.stat("/", p, true).unwrap();
            assert_eq!((s.uid, s.gid), (1000, 100), "{p}");
        }
        // the owner can read back what they wrote (mode 0644 and owner rw)
        assert_eq!(v.read_file("/", "/home/alice/a.txt").unwrap(), b"hi");
        v.write_file("/", "/home/alice/a.txt", b" there", true)
            .unwrap();
    }

    #[test]
    fn removing_and_renaming_need_write_on_the_directory() {
        let mut v = session_fs();
        as_user(&mut v, 1000, 100);
        assert_eq!(v.unlink("/", "/etc/data"), Err(Errno::Access));
        assert_eq!(
            v.rename("/", "/etc/data", "/home/alice/p"),
            Err(Errno::Access)
        );
        v.write_file("/", "/home/alice/a", b"1", false).unwrap();
        assert_eq!(v.rename("/", "/home/alice/a", "/etc/a"), Err(Errno::Access));
        v.rename("/", "/home/alice/a", "/home/alice/b").unwrap();
        v.unlink("/", "/home/alice/b").unwrap();
        v.mkdir("/", "/home/alice/d", 0o755).unwrap();
        v.rmdir("/", "/home/alice/d").unwrap();
        assert_eq!(v.rmdir("/", "/etc/sub"), Err(Errno::Access));
    }

    #[test]
    fn the_sticky_bit_protects_other_users_files_in_tmp() {
        let mut v = session_fs();
        as_user(&mut v, 1000, 100);
        v.write_file("/", "/tmp/alice", b"a", false).unwrap();
        as_user(&mut v, 1001, 100);
        v.write_file("/", "/tmp/bob", b"b", false).unwrap();
        assert_eq!(v.unlink("/", "/tmp/alice"), Err(Errno::Access));
        assert_eq!(
            v.rename("/", "/tmp/alice", "/tmp/stolen"),
            Err(Errno::Access)
        );
        assert_eq!(v.rename("/", "/tmp/bob", "/tmp/alice"), Err(Errno::Access));
        v.unlink("/", "/tmp/bob").unwrap();
        // root may remove anything
        v.cred = Some(Cred::ROOT);
        v.unlink("/", "/tmp/alice").unwrap();
    }

    #[test]
    fn chmod_and_chown_follow_the_owner_and_root_rules() {
        let mut v = session_fs();
        as_user(&mut v, 1000, 100);
        v.write_file("/", "/home/alice/a", b"1", false).unwrap();
        v.chmod("/", "/home/alice/a", 0o600).unwrap();
        assert_eq!(v.chmod("/", "/etc/passwd", 0o666), Err(Errno::Perm));
        assert_eq!(
            v.chown("/", "/home/alice/a", Some(1001), None),
            Err(Errno::Perm)
        );
        assert_eq!(
            v.chown("/", "/etc/passwd", None, Some(100)),
            Err(Errno::Perm)
        );
        v.cred = Some(Cred::ROOT);
        v.chown("/", "/home/alice/a", Some(1001), None).unwrap();
        v.chmod("/", "/etc/passwd", 0o640).unwrap();
        assert_eq!(v.read_file("/", "/etc/shadow").unwrap(), b"secret");
        assert_eq!(v.read_file("/", "/home/bob/x"), Err(Errno::NoEnt));
    }

    #[test]
    fn group_membership_grants_group_bits() {
        let mut v = session_fs();
        v.write_file("/", "/etc/wheel", b"w", false).unwrap();
        v.chown("/", "/etc/wheel", Some(0), Some(10)).unwrap();
        v.chmod("/", "/etc/wheel", 0o640).unwrap();
        v.cred = Some(Cred::new(1000, 100, &[10]).unwrap());
        assert_eq!(v.read_file("/", "/etc/wheel").unwrap(), b"w");
        v.cred = Some(Cred::new(1001, 100, &[]).unwrap());
        assert_eq!(v.read_file("/", "/etc/wheel"), Err(Errno::Access));
    }
}
