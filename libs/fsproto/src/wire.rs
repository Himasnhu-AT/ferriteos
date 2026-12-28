//! Message encoding. Every decoder is strict: unknown opcodes, truncated or trailing bytes, over-long
//! or non-UTF-8 strings and strings containing NUL are errors, never panics or silent repairs.
//!
//! A message is at most [MAX_MSG] bytes, so a string of more than [INLINE_MAX] bytes does not
//! travel in it: the message says how long it is and the bytes are at the start of the session's
//! shared transfer buffer. In a request the long strings follow each other there in the order of
//! their fields ([Request::encode_with], [Request::spilled], [Request::decode_with]); a reply that
//! answers with a long string says so with [Reply::buffered].

pub const MAX_MSG: usize = 256;
/// How long a client waits for the service to take its request, and then for the answer. The
/// service must not take a client for dead before this has passed.
pub const CALL_TIMEOUT_MS: u64 = 2000;
/// Longest path, and longest target of a symbolic link, in bytes.
pub const MAX_PATH: usize = 4096;
/// Longest name of one directory entry, in bytes.
pub const MAX_NAME: usize = 255;
/// Longest string that travels inside a message. Two of them (rename) plus framing must fit.
pub const INLINE_MAX: usize = 120;
const _: () = assert!(2 * (1 + INLINE_MAX) < MAX_MSG);
/// In place of a string's length byte: the length follows as a u16, the bytes are in the buffer.
const LONG: u8 = 0xff;
const _: () = assert!(INLINE_MAX < LONG as usize);
/// Pages of the per-client shared-memory transfer buffer.
pub const BUF_PAGES: usize = 16;
pub const BUF_SIZE: usize = BUF_PAGES * 4096;
// the two longest strings of one request fit the buffer
const _: () = assert!(2 * MAX_PATH <= BUF_SIZE);

pub const O_READ: u32 = 1;
pub const O_WRITE: u32 = 2;
pub const O_CREATE: u32 = 4;
pub const O_TRUNC: u32 = 8;
pub const O_APPEND: u32 = 16;
pub const O_EXCL: u32 = 32;
/// A file this open creates gets mode 0600 instead of 0644: nobody else can open it before its
/// creator has decided who may read it. No effect on a file that exists.
pub const O_PRIVATE: u32 = 64;
/// A symbolic link in the last place is not followed: ELOOP.
pub const O_NOFOLLOW: u32 = 128;
/// A file this open creates gets the permission bits that [create_mode] put into the flags.
const O_MODE: u32 = 256;
const MODE_SHIFT: u32 = 16;
const O_ALL: u32 = 511 | 0o777 << MODE_SHIFT;

/// The flags of an open that creates a file with these permission bits.
pub const fn create_mode(mode: u16) -> u32 {
    O_CREATE | O_MODE | (mode as u32 & 0o777) << MODE_SHIFT
}

/// The permission bits a file created by an open with these flags gets.
pub const fn mode_of(flags: u32) -> u16 {
    if flags & O_MODE != 0 {
        (flags >> MODE_SHIFT) as u16 & 0o777
    } else if flags & O_PRIVATE != 0 {
        0o600
    } else {
        0o644
    }
}

/// Bits that do not exist, or permission bits without the flag that says they are there.
const fn bad_open_flags(flags: u32) -> bool {
    flags & !O_ALL != 0 || flags & O_MODE == 0 && flags >> MODE_SHIFT != 0
}

/// In place of a handle in [Request::From]: none.
pub const NO_HANDLE: u32 = u32::MAX;

pub const OK: i32 = 0;
/// ReadDir: no entry at that index.
pub const END: i32 = 1;
pub const EPERM: i32 = -1;
pub const ENOENT: i32 = -2;
/// The disk behind the file service failed or returned damaged data.
pub const EIO: i32 = -5;
/// The filesystem is mounted read-only.
pub const EROFS: i32 = -30;
/// Permission denied: the session's credentials lack the needed read/write/search bits.
pub const EACCES: i32 = -13;
pub const EBADF: i32 = -9;
pub const EEXIST: i32 = -17;
pub const ENOTDIR: i32 = -20;
pub const EISDIR: i32 = -21;
pub const EINVAL: i32 = -22;
pub const EMFILE: i32 = -24;
pub const ENOSPC: i32 = -28;
pub const ENAMETOOLONG: i32 = -36;
pub const ENOSYS: i32 = -38;
pub const ENOTEMPTY: i32 = -39;
pub const ELOOP: i32 = -40;
/// Malformed request or a request sent before the session was fully attached.
pub const EPROTO: i32 = -71;
pub const EBUSY: i32 = -16;
pub const EAGAIN: i32 = -11;
/// ReplaceFromIf: the target is not the file the client named by its [Request::Ident].
pub const ESTALE: i32 = -116;

/// What [Request::StatFs] answers with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsStat {
    pub block_size: u64,
    pub total_blocks: u64,
    pub free_blocks: u64,
    /// Block reads answered from the page cache.
    pub cache_hits: u64,
    /// Blocks read from the disk since the file service started.
    pub device_reads: u64,
    /// Blocks written to the disk since the file service started.
    pub device_writes: u64,
    /// Number of the last committed transaction.
    pub generation: u64,
}

impl FsStat {
    pub const BYTES: usize = 7 * 8;

    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let words = [
            self.block_size,
            self.total_blocks,
            self.free_blocks,
            self.cache_hits,
            self.device_reads,
            self.device_writes,
            self.generation,
        ];
        let mut out = [0; Self::BYTES];
        for (o, w) in out.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            *o = w.to_le_bytes();
        }
        out
    }

    pub fn from_bytes(b: &[u8; Self::BYTES]) -> FsStat {
        let w = |i: usize| {
            let mut v = [0; 8];
            v.copy_from_slice(&b[i * 8..i * 8 + 8]);
            u64::from_le_bytes(v)
        };
        FsStat {
            block_size: w(0),
            total_blocks: w(1),
            free_blocks: w(2),
            cache_hits: w(3),
            device_reads: w(4),
            device_writes: w(5),
            generation: w(6),
        }
    }
}

/// Most supplementary groups a Bind carries (the same limit as perm::MAX_GROUPS).
pub const MAX_GROUPS: usize = 16;
/// In Chown, "leave this id as it is" (not a valid id).
pub const NO_ID: u32 = u32::MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// Opcode not known.
    BadOp,
    /// Fewer bytes than the opcode needs.
    Truncated,
    /// More bytes than the opcode needs.
    Trailing,
    /// String longer than MAX_PATH.
    TooLong,
    /// String is not valid UTF-8 or contains NUL.
    BadString,
    /// Flag bits that do not exist.
    BadFlags,
    /// Output buffer too small.
    NoSpace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request<'a> {
    /// The capability sent with this message is the client's reply endpoint (send-only).
    AttachReply,
    /// The capability sent with this message is a shared-memory object of `pages` pages.
    AttachShm {
        pages: u32,
    },
    Open {
        flags: u32,
        path: &'a str,
    },
    Close {
        handle: u32,
    },
    Read {
        handle: u32,
        offset: u64,
        len: u32,
    },
    Write {
        handle: u32,
        offset: u64,
        len: u32,
    },
    Truncate {
        handle: u32,
        len: u64,
    },
    Fstat {
        handle: u32,
    },
    Stat {
        path: &'a str,
    },
    Mkdir {
        path: &'a str,
    },
    Unlink {
        path: &'a str,
    },
    Rmdir {
        path: &'a str,
    },
    Rename {
        from: &'a str,
        to: &'a str,
    },
    /// Rename that refuses (EEXIST) to replace anything: `to` must not exist.
    RenameNew {
        from: &'a str,
        to: &'a str,
    },
    /// The whole contents of the file behind `handle` (opened for writing) become the first `len`
    /// bytes of the transfer buffer, in one step: a failure or a power cut leaves the old contents.
    Replace {
        handle: u32,
        len: u32,
    },
    /// The file `to`, which must exist and be writable, gets the contents of the file `from`, and
    /// the name `from` is removed, in one step. Unlike a rename, `to` stays the same file, with
    /// its owner, group and mode; the two need not be in one directory.
    ReplaceFrom {
        from: &'a str,
        to: &'a str,
    },
    /// [Request::ReplaceFrom] that only happens while `to` is still the file an earlier
    /// [Request::Ident] described, with the same owner; otherwise ESTALE and nothing changes.
    ReplaceFromIf {
        from: &'a str,
        to: &'a str,
        ino: u64,
        uid: u32,
    },
    /// Which file a path names. Reply: a = its file id (not the inode number: an id is not given
    /// to another file, also after this one is gone, nor known again after the service has
    /// restarted), b = the uid owning it.
    Ident {
        path: &'a str,
    },
    /// [Request::Ident] of the file behind `handle`: the file that reads through the handle see,
    /// whatever its name stands for by now.
    Fident {
        handle: u32,
    },
    /// Creates a symbolic link at `path` that names `target`. The target is stored as given; it
    /// is resolved (under the rules of whoever uses the link) only when the link is followed.
    Symlink {
        target: &'a str,
        path: &'a str,
    },
    /// Gives the file named `from` the second name `to` (a hard link). A symbolic link as
    /// `from` is not followed.
    Link {
        from: &'a str,
        to: &'a str,
    },
    /// The target of the symbolic link `path`: the reply's name, or in the buffer when it is long
    /// ([Reply::buffered]).
    Readlink {
        path: &'a str,
    },
    /// Stat of the name itself: a symbolic link in the last place is not followed.
    Lstat {
        path: &'a str,
    },
    /// Sets the modification time of what `path` names to now. Needs write access or ownership.
    Touch {
        path: &'a str,
    },
    /// Takes an advisory lock on the file behind the handle: shared with other shared locks, or
    /// exclusive of every other lock. Never waits: EAGAIN while another open file has a lock that
    /// conflicts. A handle that already has a lock changes it to this kind, or keeps what it had
    /// on EAGAIN. The lock belongs to the handle and ends with it.
    Lock {
        handle: u32,
        exclusive: bool,
    },
    /// Gives up the handle's lock, if it has one.
    Unlock {
        handle: u32,
    },
    /// The index-th entry name of a directory (names only, sorted).
    ReadDir {
        path: &'a str,
        index: u32,
    },
    /// Permission bits (0..=0o777) of a file the caller owns (or root).
    Chmod {
        path: &'a str,
        mode: u16,
    },
    /// Owner and group of a file; [NO_ID] leaves one unchanged. Only root changes the owner; the
    /// owner may give the file to a group they are in.
    Chown {
        path: &'a str,
        uid: u32,
        gid: u32,
    },
    /// Reply: a = the session's uid, b = its gid. What the file service itself believes, not what
    /// the client claims.
    Whoami,
    /// How full the disk behind the tree is and what its page cache has done. Reply: a = the
    /// number of bytes written to the transfer buffer (0 for a tree in memory), b = 1 if the
    /// filesystem is read-only. The bytes are [FsStat], little-endian. EPERM for a confined session.
    StatFs,
    /// Reply: a = uid, b = gid of the file.
    Owner {
        path: &'a str,
    },
    /// Control channel only (the unbadged capability): sessions arriving with this badge act as
    /// this user from now on. Until a badge is bound its holder gets EACCES.
    Bind {
        badge: u64,
        uid: u32,
        gid: u32,
        groups: [u32; MAX_GROUPS],
        ngroups: u8,
    },
    /// Control channel only: like [Request::Bind], but the session is confined to the directory
    /// `root` (an absolute path, resolved once by the service when this request arrives). Every
    /// path the session sends is then relative to that directory: an absolute path is EINVAL, a
    /// ".." or a symbolic link that would leave it is EACCES, a hard link to a file outside it is
    /// EPERM. A confined session cannot chmod beyond 0o777 or chown to another id. Delegates of
    /// the badge are confined to the same root.
    BindConfined {
        badge: u64,
        uid: u32,
        gid: u32,
        groups: [u32; MAX_GROUPS],
        ngroups: u8,
        root: &'a str,
    },
    /// Control channel only: forget the binding of a badge and end its session.
    Unbind {
        badge: u64,
    },
    /// Session request that carries a capability back: the service mints a new badge that acts as
    /// this session's user and answers with a send capability for it (transferred with the reply;
    /// the reply's a = the new badge). The holder hands it to a child process, which attaches its
    /// own reply endpoint and buffer: a session of its own, with the same identity and no shared
    /// handles. Delegates cannot delegate.
    Delegate,
    /// Ends a delegated session: only the session that delegated the badge may do this. The
    /// service forgets the badge, closes the session's handles and releases its buffer.
    Revoke {
        badge: u64,
    },
    /// [Request::Close] without an answer ([Request::answered]): for a client that cannot wait for
    /// one, because it is about to be gone. A handle that is not open is ignored.
    Forget {
        handle: u32,
    },
    /// Ends the session of whoever sends it, without an answer: its handles are closed and its reply
    /// endpoint and buffer let go. A delegated badge is forgotten with it; one that was bound stays
    /// bound until whoever did that is done with it.
    Detach,
    /// [Request::Revoke] for a delegate that nobody uses (EBUSY if it has a session). For a program
    /// whose processes share a session that ends with the last of them: whoever delegated it cannot
    /// know when that is, but can clean up when the program ended without ever asking for a file.
    RevokeIdle {
        badge: u64,
    },
    /// Opens a name without reading or writing what it names, which can be anything: a directory
    /// too, or with `follow` false a symbolic link. The handle works for [Request::Fattr],
    /// [Request::Path] and [Request::From], and with `list`, which needs a directory that the caller
    /// may read, for [Request::List]. A directory can be removed while it is open: ENOENT from then
    /// on.
    OpenNode {
        path: &'a str,
        follow: bool,
        list: bool,
    },
    /// Sets the directories that relative paths of the session's later requests start in, by their
    /// handles: `first` for the path of a request or the first of two, `second` for the second of
    /// two. [NO_HANDLE] is none, as at the start: then a relative path is EINVAL. (For a confined
    /// session it starts in the directory the session is confined to.) Closing the handle ends it.
    From {
        first: u32,
        second: u32,
    },
    /// The path of an open directory as it is now, in a reply like [Request::Readlink]'s; for a
    /// confined session as it would write it, and "" for the directory it is confined to.
    Path {
        handle: u32,
    },
    /// Everything about a file. The reply's a = [Attr::BYTES], which are in the transfer buffer.
    Attr {
        path: &'a str,
        follow: bool,
    },
    /// [Request::Attr] of the file behind a handle.
    Fattr {
        handle: u32,
    },
    /// The entries of an open directory whose names come after `after` ("" for all), as many as
    /// fit the transfer buffer. Reply: a = bytes there, for [Entries], or status END if there are
    /// none. Entries that come and go between two requests do not disturb the others.
    List {
        handle: u32,
        after: &'a str,
    },
    /// Changes attributes of the file behind a handle, whatever the handle was opened for, under the
    /// rules of [Request::Chmod], [Request::Chown] and [Request::Touch]. [NO_MODE], [NO_ID] and
    /// [NO_TIME] leave one as it is. The modification time is in seconds since the epoch; only the
    /// owner and root set one, and [NOW] needs write access or ownership. Nothing changes if any part
    /// is refused.
    SetAttr {
        handle: u32,
        mode: u16,
        uid: u32,
        gid: u32,
        mtime: u64,
    },
    /// May the session's user read (4), write (2) and execute or search (1) what the handle names?
    /// `want` is the sum, 0 to 7. EACCES if not.
    Access {
        handle: u32,
        want: u8,
    },
    /// [Request::Mkdir] with the permission bits of the new directory.
    MkdirMode {
        path: &'a str,
        mode: u16,
    },
}

/// In [Request::SetAttr]: leave the mode.
pub const NO_MODE: u16 = u16::MAX;
/// In [Request::SetAttr]: leave the modification time.
pub const NO_TIME: u64 = u64::MAX;
/// In [Request::SetAttr]: the time it is now.
pub const NOW: u64 = u64::MAX - 1;

/// What [Request::Attr] answers with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attr {
    /// See [Request::Ident]. 0 for a confined session, which must not see it.
    pub id: u64,
    pub size: u64,
    /// When the contents last changed, in seconds since the Unix epoch (UTC).
    pub mtime: u64,
    /// When anything about it last changed.
    pub ctime: u64,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub mode: u16,
    /// b'-' file, b'd' directory, b'l' symlink
    pub kind: u8,
}

impl Attr {
    pub const BYTES: usize = 4 * 8 + 3 * 4 + 2 + 1;

    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let mut out = [0; Self::BYTES];
        let words = [self.id, self.size, self.mtime, self.ctime];
        let (head, rest) = out.split_at_mut(32);
        for (o, w) in head.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            *o = w.to_le_bytes();
        }
        let halves = [self.uid, self.gid, self.nlink];
        for (o, w) in rest.as_chunks_mut::<4>().0.iter_mut().zip(halves) {
            *o = w.to_le_bytes();
        }
        rest[12..14].copy_from_slice(&self.mode.to_le_bytes());
        rest[14] = self.kind;
        out
    }

    pub fn from_bytes(b: &[u8; Self::BYTES]) -> Attr {
        let (head, rest) = b.split_at(32);
        let w = |i: usize| u64::from_le_bytes(head.as_chunks::<8>().0[i]);
        let h = |i: usize| u32::from_le_bytes(rest.as_chunks::<4>().0[i]);
        Attr {
            id: w(0),
            size: w(1),
            mtime: w(2),
            ctime: w(3),
            uid: h(0),
            gid: h(1),
            nlink: h(2),
            mode: u16::from_le_bytes([rest[12], rest[13]]),
            kind: rest[14],
        }
    }
}

/// One entry of a [Request::List].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    /// As in [Attr::id].
    pub id: u64,
    /// As in [Attr::kind].
    pub kind: u8,
    pub name: &'a str,
}

impl Entry<'_> {
    /// The bytes of an entry with a name this long: id, kind, length of the name, name.
    pub const fn bytes(name: usize) -> usize {
        10 + name
    }

    /// Writes the entry to the start of `out` and says how long it is; NoSpace if it does not fit.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let len = u8::try_from(self.name.len()).map_err(|_| WireError::TooLong)?;
        let n = Self::bytes(self.name.len());
        let out = out.get_mut(..n).ok_or(WireError::NoSpace)?;
        out[..8].copy_from_slice(&self.id.to_le_bytes());
        out[8] = self.kind;
        out[9] = len;
        out[10..].copy_from_slice(self.name.as_bytes());
        Ok(n)
    }
}

/// The entries in the answer to a [Request::List]. An error ends them: the bytes are not what a file
/// service writes.
pub struct Entries<'a>(pub &'a [u8]);

impl<'a> Iterator for Entries<'a> {
    type Item = Result<Entry<'a>, WireError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let r = entry(self.0);
        self.0 = match r {
            Ok((_, rest)) => rest,
            Err(_) => &[],
        };
        Some(r.map(|(e, _)| e))
    }
}

fn entry(b: &[u8]) -> Result<(Entry<'_>, &[u8]), WireError> {
    let (id, rest) = b.split_first_chunk::<8>().ok_or(WireError::Truncated)?;
    let (&[kind, len], rest) = rest.split_first_chunk().ok_or(WireError::Truncated)?;
    let (name, rest) = rest
        .split_at_checked(usize::from(len))
        .ok_or(WireError::Truncated)?;
    let name = core::str::from_utf8(name).map_err(|_| WireError::BadString)?;
    // what no entry of a directory is called: such a name would lead somewhere else
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Err(WireError::BadString);
    }
    let id = u64::from_le_bytes(*id);
    Ok((Entry { id, kind, name }, rest))
}

impl Request<'_> {
    /// Whether the service answers this request. One it does not answer can be sent at any time, also
    /// while the answer to another is awaited.
    pub fn answered(&self) -> bool {
        !matches!(self, Request::Forget { .. } | Request::Detach)
    }

    /// Whether serving this request can change the tree, so that a file service that saves its
    /// state must save it before answering. The match has no catch-all arm: a new request kind
    /// does not compile until someone decides which side it is on.
    pub fn mutates(&self) -> bool {
        match self {
            Request::Open { flags, .. } => flags & (O_CREATE | O_TRUNC) != 0,
            Request::Write { .. }
            | Request::Truncate { .. }
            | Request::Mkdir { .. }
            | Request::Unlink { .. }
            | Request::Rmdir { .. }
            | Request::Rename { .. }
            | Request::RenameNew { .. }
            | Request::Replace { .. }
            | Request::ReplaceFrom { .. }
            | Request::ReplaceFromIf { .. }
            | Request::Chmod { .. }
            | Request::Symlink { .. }
            | Request::Link { .. }
            | Request::Touch { .. }
            | Request::SetAttr { .. }
            | Request::MkdirMode { .. }
            | Request::Chown { .. } => true,
            Request::AttachReply
            | Request::AttachShm { .. }
            | Request::Close { .. }
            | Request::Forget { .. }
            | Request::Detach
            | Request::OpenNode { .. }
            | Request::From { .. }
            | Request::Path { .. }
            | Request::Attr { .. }
            | Request::Fattr { .. }
            | Request::List { .. }
            | Request::Access { .. }
            | Request::Read { .. }
            | Request::Fstat { .. }
            | Request::Stat { .. }
            | Request::Ident { .. }
            | Request::Fident { .. }
            | Request::Readlink { .. }
            | Request::Lstat { .. }
            | Request::Lock { .. }
            | Request::Unlock { .. }
            | Request::ReadDir { .. }
            | Request::Whoami
            | Request::StatFs
            | Request::Owner { .. }
            | Request::Bind { .. }
            | Request::BindConfined { .. }
            | Request::Unbind { .. }
            | Request::Delegate
            | Request::RevokeIdle { .. }
            | Request::Revoke { .. } => false,
        }
    }
}

const OP_STATFS: u8 = 60;
const OP_ATTACH_REPLY: u8 = 1;
const OP_ATTACH_SHM: u8 = 2;
const OP_OPEN: u8 = 3;
const OP_CLOSE: u8 = 4;
const OP_READ: u8 = 5;
const OP_WRITE: u8 = 6;
const OP_TRUNCATE: u8 = 7;
const OP_FSTAT: u8 = 8;
const OP_STAT: u8 = 9;
const OP_MKDIR: u8 = 10;
const OP_UNLINK: u8 = 11;
const OP_RMDIR: u8 = 12;
const OP_RENAME: u8 = 13;
const OP_READDIR: u8 = 14;
const OP_CHMOD: u8 = 15;
const OP_CHOWN: u8 = 16;
const OP_WHOAMI: u8 = 17;
const OP_OWNER: u8 = 18;
const OP_BIND: u8 = 19;
const OP_UNBIND: u8 = 20;
const OP_DELEGATE: u8 = 21;
const OP_REVOKE: u8 = 22;
const OP_BIND_CONFINED: u8 = 23;
const OP_RENAME_NEW: u8 = 24;
const OP_REPLACE: u8 = 25;
const OP_REPLACE_FROM: u8 = 26;
const OP_REPLACE_FROM_IF: u8 = 27;
const OP_IDENT: u8 = 28;
const OP_FIDENT: u8 = 29;
const OP_SYMLINK: u8 = 30;
const OP_LINK: u8 = 31;
const OP_READLINK: u8 = 32;
const OP_LSTAT: u8 = 33;
const OP_TOUCH: u8 = 34;
const OP_LOCK: u8 = 35;
const OP_UNLOCK: u8 = 36;
const OP_FORGET: u8 = 37;
const OP_DETACH: u8 = 38;
const OP_OPEN_NODE: u8 = 39;
const OP_FROM: u8 = 40;
const OP_PATH: u8 = 41;
const OP_ATTR: u8 = 42;
const OP_FATTR: u8 = 43;
const OP_LIST: u8 = 44;
const OP_SET_ATTR: u8 = 45;
const OP_ACCESS: u8 = 46;
const OP_MKDIR_MODE: u8 = 47;
const OP_REVOKE_IDLE: u8 = 48;
// the largest request: two inline paths and the identity
const _: () = assert!(1 + 8 + 4 + 2 * (1 + INLINE_MAX) <= MAX_MSG);

struct Out<'b> {
    buf: &'b mut [u8],
    n: usize,
    /// Where strings too long for the message go, and how much of it is used.
    spill: Option<&'b mut [u8]>,
    spilled: usize,
}

impl Out<'_> {
    fn put(&mut self, b: &[u8]) -> Result<(), WireError> {
        let end = self.n.checked_add(b.len()).ok_or(WireError::NoSpace)?;
        self.buf
            .get_mut(self.n..end)
            .ok_or(WireError::NoSpace)?
            .copy_from_slice(b);
        self.n = end;
        Ok(())
    }
    fn str(&mut self, s: &str) -> Result<(), WireError> {
        check_str(s)?;
        if s.len() <= INLINE_MAX {
            self.put(&[s.len() as u8])?;
            return self.put(s.as_bytes());
        }
        let Some(spill) = self.spill.as_deref_mut() else {
            return Err(WireError::TooLong);
        };
        let end = self.spilled + s.len();
        spill
            .get_mut(self.spilled..end)
            .ok_or(WireError::NoSpace)?
            .copy_from_slice(s.as_bytes());
        self.spilled = end;
        self.put(&[LONG])?;
        self.put(&(s.len() as u16).to_le_bytes())
    }
}

fn check_str(s: &str) -> Result<(), WireError> {
    if s.len() > MAX_PATH {
        return Err(WireError::TooLong);
    }
    if s.bytes().any(|b| b == 0) {
        return Err(WireError::BadString);
    }
    Ok(())
}

/// What a decoder has for the strings that are not in the message.
enum Spill<'a> {
    /// Nothing: such a string is an error.
    None,
    /// Nothing yet: their lengths are added up, and each reads as empty.
    Count(usize),
    /// Their bytes, and how many have been used.
    Data(&'a [u8], usize),
}

struct In<'a> {
    buf: &'a [u8],
    n: usize,
    spill: Spill<'a>,
}

impl<'a> In<'a> {
    fn take(&mut self, k: usize) -> Result<&'a [u8], WireError> {
        let end = self.n.checked_add(k).ok_or(WireError::Truncated)?;
        let s = self.buf.get(self.n..end).ok_or(WireError::Truncated)?;
        self.n = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, WireError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64, WireError> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
    fn str(&mut self) -> Result<&'a str, WireError> {
        let first = self.u8()?;
        let bytes = if first == LONG {
            let b = self.take(2)?;
            let len = u16::from_le_bytes([b[0], b[1]]) as usize;
            // one spelling per string: a short one is never sent the long way
            if len <= INLINE_MAX || len > MAX_PATH {
                return Err(WireError::TooLong);
            }
            match &mut self.spill {
                Spill::None => return Err(WireError::TooLong),
                Spill::Count(total) => {
                    *total += len;
                    return Ok("");
                }
                Spill::Data(data, used) => {
                    let end = *used + len;
                    let s = data.get(*used..end).ok_or(WireError::Truncated)?;
                    *used = end;
                    s
                }
            }
        } else {
            let len = first as usize;
            if len > INLINE_MAX {
                return Err(WireError::TooLong);
            }
            self.take(len)?
        };
        let s = core::str::from_utf8(bytes).map_err(|_| WireError::BadString)?;
        check_str(s)?;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_le_bytes([self.u8()?, self.u8()?]))
    }
    fn flag(&mut self) -> Result<bool, WireError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WireError::BadFlags),
        }
    }
    fn done(&self) -> Result<(), WireError> {
        if self.n == self.buf.len() {
            Ok(())
        } else {
            Err(WireError::Trailing)
        }
    }
}

/// The identity fields shared by Bind and BindConfined.
fn put_identity(
    o: &mut Out<'_>,
    badge: u64,
    uid: u32,
    gid: u32,
    groups: &[u32; MAX_GROUPS],
    ngroups: u8,
) -> Result<(), WireError> {
    if ngroups as usize > MAX_GROUPS {
        return Err(WireError::TooLong);
    }
    o.put(&badge.to_le_bytes())?;
    o.put(&uid.to_le_bytes())?;
    o.put(&gid.to_le_bytes())?;
    o.put(&[ngroups])?;
    for g in &groups[..ngroups as usize] {
        o.put(&g.to_le_bytes())?;
    }
    Ok(())
}

type Identity = (u64, u32, u32, [u32; MAX_GROUPS], u8);

fn take_identity(i: &mut In<'_>) -> Result<Identity, WireError> {
    let (badge, uid, gid) = (i.u64()?, i.u32()?, i.u32()?);
    let ngroups = i.u8()?;
    if ngroups as usize > MAX_GROUPS {
        return Err(WireError::TooLong);
    }
    let mut groups = [0u32; MAX_GROUPS];
    for g in groups.iter_mut().take(ngroups as usize) {
        *g = i.u32()?;
    }
    Ok((badge, uid, gid, groups, ngroups))
}

impl<'a> Request<'a> {
    /// Encodes into out; returns the message length. A string of more than [INLINE_MAX] bytes is
    /// TooLong here: it needs [Request::encode_with].
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let mut o = Out {
            buf: out,
            n: 0,
            spill: None,
            spilled: 0,
        };
        self.put(&mut o)?;
        Ok(o.n)
    }

    /// Encodes into out, with the strings that do not fit a message written to `spill`, which is
    /// what the sender puts at the start of the shared buffer. Returns the message length and how
    /// many bytes of `spill` were written.
    pub fn encode_with(
        &self,
        out: &mut [u8],
        spill: &mut [u8],
    ) -> Result<(usize, usize), WireError> {
        let mut o = Out {
            buf: out,
            n: 0,
            spill: Some(spill),
            spilled: 0,
        };
        self.put(&mut o)?;
        Ok((o.n, o.spilled))
    }

    fn put(&self, o: &mut Out<'_>) -> Result<(), WireError> {
        match *self {
            Request::AttachReply => o.put(&[OP_ATTACH_REPLY])?,
            Request::AttachShm { pages } => {
                o.put(&[OP_ATTACH_SHM])?;
                o.put(&pages.to_le_bytes())?;
            }
            Request::Open { flags, path } => {
                if bad_open_flags(flags) {
                    return Err(WireError::BadFlags);
                }
                o.put(&[OP_OPEN])?;
                o.put(&flags.to_le_bytes())?;
                o.str(path)?;
            }
            Request::Close { handle } => {
                o.put(&[OP_CLOSE])?;
                o.put(&handle.to_le_bytes())?;
            }
            Request::Read {
                handle,
                offset,
                len,
            } => {
                o.put(&[OP_READ])?;
                o.put(&handle.to_le_bytes())?;
                o.put(&offset.to_le_bytes())?;
                o.put(&len.to_le_bytes())?;
            }
            Request::Write {
                handle,
                offset,
                len,
            } => {
                o.put(&[OP_WRITE])?;
                o.put(&handle.to_le_bytes())?;
                o.put(&offset.to_le_bytes())?;
                o.put(&len.to_le_bytes())?;
            }
            Request::Truncate { handle, len } => {
                o.put(&[OP_TRUNCATE])?;
                o.put(&handle.to_le_bytes())?;
                o.put(&len.to_le_bytes())?;
            }
            Request::Fstat { handle } => {
                o.put(&[OP_FSTAT])?;
                o.put(&handle.to_le_bytes())?;
            }
            Request::Stat { path } => {
                o.put(&[OP_STAT])?;
                o.str(path)?;
            }
            Request::Mkdir { path } => {
                o.put(&[OP_MKDIR])?;
                o.str(path)?;
            }
            Request::Unlink { path } => {
                o.put(&[OP_UNLINK])?;
                o.str(path)?;
            }
            Request::Rmdir { path } => {
                o.put(&[OP_RMDIR])?;
                o.str(path)?;
            }
            Request::Rename { from, to } => {
                o.put(&[OP_RENAME])?;
                o.str(from)?;
                o.str(to)?;
            }
            Request::RenameNew { from, to } => {
                o.put(&[OP_RENAME_NEW])?;
                o.str(from)?;
                o.str(to)?;
            }
            Request::Replace { handle, len } => {
                o.put(&[OP_REPLACE])?;
                o.put(&handle.to_le_bytes())?;
                o.put(&len.to_le_bytes())?;
            }
            Request::ReplaceFrom { from, to } => {
                o.put(&[OP_REPLACE_FROM])?;
                o.str(from)?;
                o.str(to)?;
            }
            Request::ReplaceFromIf { from, to, ino, uid } => {
                o.put(&[OP_REPLACE_FROM_IF])?;
                o.put(&ino.to_le_bytes())?;
                o.put(&uid.to_le_bytes())?;
                o.str(from)?;
                o.str(to)?;
            }
            Request::Symlink { target, path } => {
                o.put(&[OP_SYMLINK])?;
                o.str(target)?;
                o.str(path)?;
            }
            Request::Link { from, to } => {
                o.put(&[OP_LINK])?;
                o.str(from)?;
                o.str(to)?;
            }
            Request::Readlink { path } => {
                o.put(&[OP_READLINK])?;
                o.str(path)?;
            }
            Request::Lstat { path } => {
                o.put(&[OP_LSTAT])?;
                o.str(path)?;
            }
            Request::Touch { path } => {
                o.put(&[OP_TOUCH])?;
                o.str(path)?;
            }
            Request::Lock { handle, exclusive } => {
                o.put(&[OP_LOCK])?;
                o.put(&handle.to_le_bytes())?;
                o.put(&[u8::from(exclusive)])?;
            }
            Request::Unlock { handle } => {
                o.put(&[OP_UNLOCK])?;
                o.put(&handle.to_le_bytes())?;
            }
            Request::Ident { path } => {
                o.put(&[OP_IDENT])?;
                o.str(path)?;
            }
            Request::Fident { handle } => {
                o.put(&[OP_FIDENT])?;
                o.put(&handle.to_le_bytes())?;
            }
            Request::ReadDir { path, index } => {
                o.put(&[OP_READDIR])?;
                o.put(&index.to_le_bytes())?;
                o.str(path)?;
            }
            Request::Chmod { path, mode } => {
                o.put(&[OP_CHMOD])?;
                o.put(&mode.to_le_bytes())?;
                o.str(path)?;
            }
            Request::Chown { path, uid, gid } => {
                o.put(&[OP_CHOWN])?;
                o.put(&uid.to_le_bytes())?;
                o.put(&gid.to_le_bytes())?;
                o.str(path)?;
            }
            Request::Whoami => o.put(&[OP_WHOAMI])?,
            Request::StatFs => o.put(&[OP_STATFS])?,
            Request::Owner { path } => {
                o.put(&[OP_OWNER])?;
                o.str(path)?;
            }
            Request::Bind {
                badge,
                uid,
                gid,
                groups,
                ngroups,
            } => {
                o.put(&[OP_BIND])?;
                put_identity(o, badge, uid, gid, &groups, ngroups)?;
            }
            Request::BindConfined {
                badge,
                uid,
                gid,
                groups,
                ngroups,
                root,
            } => {
                o.put(&[OP_BIND_CONFINED])?;
                put_identity(o, badge, uid, gid, &groups, ngroups)?;
                o.str(root)?;
            }
            Request::Unbind { badge } => {
                o.put(&[OP_UNBIND])?;
                o.put(&badge.to_le_bytes())?;
            }
            Request::Delegate => o.put(&[OP_DELEGATE])?,
            Request::Revoke { badge } => {
                o.put(&[OP_REVOKE])?;
                o.put(&badge.to_le_bytes())?;
            }
            Request::RevokeIdle { badge } => {
                o.put(&[OP_REVOKE_IDLE])?;
                o.put(&badge.to_le_bytes())?;
            }
            Request::Forget { handle } => {
                o.put(&[OP_FORGET])?;
                o.put(&handle.to_le_bytes())?;
            }
            Request::Detach => o.put(&[OP_DETACH])?,
            Request::OpenNode { path, follow, list } => {
                o.put(&[OP_OPEN_NODE, u8::from(follow), u8::from(list)])?;
                o.str(path)?;
            }
            Request::From { first, second } => {
                o.put(&[OP_FROM])?;
                o.put(&first.to_le_bytes())?;
                o.put(&second.to_le_bytes())?;
            }
            Request::Path { handle } => {
                o.put(&[OP_PATH])?;
                o.put(&handle.to_le_bytes())?;
            }
            Request::Attr { path, follow } => {
                o.put(&[OP_ATTR, u8::from(follow)])?;
                o.str(path)?;
            }
            Request::Fattr { handle } => {
                o.put(&[OP_FATTR])?;
                o.put(&handle.to_le_bytes())?;
            }
            Request::List { handle, after } => {
                o.put(&[OP_LIST])?;
                o.put(&handle.to_le_bytes())?;
                o.str(after)?;
            }
            Request::SetAttr {
                handle,
                mode,
                uid,
                gid,
                mtime,
            } => {
                o.put(&[OP_SET_ATTR])?;
                o.put(&handle.to_le_bytes())?;
                o.put(&mode.to_le_bytes())?;
                o.put(&uid.to_le_bytes())?;
                o.put(&gid.to_le_bytes())?;
                o.put(&mtime.to_le_bytes())?;
            }
            Request::Access { handle, want } => {
                if want > 7 {
                    return Err(WireError::BadFlags);
                }
                o.put(&[OP_ACCESS, want])?;
                o.put(&handle.to_le_bytes())?;
            }
            Request::MkdirMode { path, mode } => {
                o.put(&[OP_MKDIR_MODE])?;
                o.put(&mode.to_le_bytes())?;
                o.str(path)?;
            }
        }
        Ok(())
    }

    pub fn decode(buf: &'a [u8]) -> Result<Request<'a>, WireError> {
        Self::decode_from(&mut In {
            buf,
            n: 0,
            spill: Spill::None,
        })
    }

    /// How many bytes of the shared buffer belong to the request in `buf`: the lengths of its
    /// strings that are not in the message. Everything else about the message is checked too.
    pub fn spilled(buf: &[u8]) -> Result<usize, WireError> {
        let mut i = In {
            buf,
            n: 0,
            spill: Spill::Count(0),
        };
        Request::decode_from(&mut i)?;
        match i.spill {
            Spill::Count(n) => Ok(n),
            _ => Ok(0),
        }
    }

    /// Decodes a message together with the bytes [Request::spilled] asked for, which must be the
    /// receiver's own copy: they are validated here and must not change afterwards.
    pub fn decode_with(buf: &'a [u8], spill: &'a [u8]) -> Result<Request<'a>, WireError> {
        let mut i = In {
            buf,
            n: 0,
            spill: Spill::Data(spill, 0),
        };
        let req = Request::decode_from(&mut i)?;
        match i.spill {
            Spill::Data(data, used) if used != data.len() => Err(WireError::Trailing),
            _ => Ok(req),
        }
    }

    fn decode_from(i: &mut In<'a>) -> Result<Request<'a>, WireError> {
        let r = match i.u8()? {
            OP_ATTACH_REPLY => Request::AttachReply,
            OP_ATTACH_SHM => Request::AttachShm { pages: i.u32()? },
            OP_OPEN => {
                let flags = i.u32()?;
                if bad_open_flags(flags) {
                    return Err(WireError::BadFlags);
                }
                Request::Open {
                    flags,
                    path: i.str()?,
                }
            }
            OP_CLOSE => Request::Close { handle: i.u32()? },
            OP_READ => Request::Read {
                handle: i.u32()?,
                offset: i.u64()?,
                len: i.u32()?,
            },
            OP_WRITE => Request::Write {
                handle: i.u32()?,
                offset: i.u64()?,
                len: i.u32()?,
            },
            OP_TRUNCATE => Request::Truncate {
                handle: i.u32()?,
                len: i.u64()?,
            },
            OP_FSTAT => Request::Fstat { handle: i.u32()? },
            OP_STAT => Request::Stat { path: i.str()? },
            OP_MKDIR => Request::Mkdir { path: i.str()? },
            OP_UNLINK => Request::Unlink { path: i.str()? },
            OP_RMDIR => Request::Rmdir { path: i.str()? },
            OP_RENAME => Request::Rename {
                from: i.str()?,
                to: i.str()?,
            },
            OP_RENAME_NEW => Request::RenameNew {
                from: i.str()?,
                to: i.str()?,
            },
            OP_REPLACE => Request::Replace {
                handle: i.u32()?,
                len: i.u32()?,
            },
            OP_REPLACE_FROM => Request::ReplaceFrom {
                from: i.str()?,
                to: i.str()?,
            },
            OP_REPLACE_FROM_IF => {
                let (ino, uid) = (i.u64()?, i.u32()?);
                Request::ReplaceFromIf {
                    ino,
                    uid,
                    from: i.str()?,
                    to: i.str()?,
                }
            }
            OP_IDENT => Request::Ident { path: i.str()? },
            OP_FIDENT => Request::Fident { handle: i.u32()? },
            OP_SYMLINK => Request::Symlink {
                target: i.str()?,
                path: i.str()?,
            },
            OP_LINK => Request::Link {
                from: i.str()?,
                to: i.str()?,
            },
            OP_READLINK => Request::Readlink { path: i.str()? },
            OP_LSTAT => Request::Lstat { path: i.str()? },
            OP_TOUCH => Request::Touch { path: i.str()? },
            OP_LOCK => Request::Lock {
                handle: i.u32()?,
                exclusive: i.flag()?,
            },
            OP_UNLOCK => Request::Unlock { handle: i.u32()? },
            OP_READDIR => {
                let index = i.u32()?;
                Request::ReadDir {
                    index,
                    path: i.str()?,
                }
            }
            OP_CHMOD => {
                let mode = i.u16()?;
                Request::Chmod {
                    mode,
                    path: i.str()?,
                }
            }
            OP_CHOWN => {
                let (uid, gid) = (i.u32()?, i.u32()?);
                Request::Chown {
                    uid,
                    gid,
                    path: i.str()?,
                }
            }
            OP_WHOAMI => Request::Whoami,
            OP_STATFS => Request::StatFs,
            OP_OWNER => Request::Owner { path: i.str()? },
            OP_BIND => {
                let (badge, uid, gid, groups, ngroups) = take_identity(i)?;
                Request::Bind {
                    badge,
                    uid,
                    gid,
                    groups,
                    ngroups,
                }
            }
            OP_BIND_CONFINED => {
                let (badge, uid, gid, groups, ngroups) = take_identity(i)?;
                Request::BindConfined {
                    badge,
                    uid,
                    gid,
                    groups,
                    ngroups,
                    root: i.str()?,
                }
            }
            OP_UNBIND => Request::Unbind { badge: i.u64()? },
            OP_DELEGATE => Request::Delegate,
            OP_REVOKE => Request::Revoke { badge: i.u64()? },
            OP_REVOKE_IDLE => Request::RevokeIdle { badge: i.u64()? },
            OP_FORGET => Request::Forget { handle: i.u32()? },
            OP_DETACH => Request::Detach,
            OP_OPEN_NODE => Request::OpenNode {
                follow: i.flag()?,
                list: i.flag()?,
                path: i.str()?,
            },
            OP_FROM => Request::From {
                first: i.u32()?,
                second: i.u32()?,
            },
            OP_PATH => Request::Path { handle: i.u32()? },
            OP_ATTR => Request::Attr {
                follow: i.flag()?,
                path: i.str()?,
            },
            OP_FATTR => Request::Fattr { handle: i.u32()? },
            OP_LIST => Request::List {
                handle: i.u32()?,
                after: i.str()?,
            },
            OP_SET_ATTR => Request::SetAttr {
                handle: i.u32()?,
                mode: i.u16()?,
                uid: i.u32()?,
                gid: i.u32()?,
                mtime: i.u64()?,
            },
            OP_ACCESS => {
                let want = i.u8()?;
                if want > 7 {
                    return Err(WireError::BadFlags);
                }
                Request::Access {
                    want,
                    handle: i.u32()?,
                }
            }
            OP_MKDIR_MODE => Request::MkdirMode {
                mode: i.u16()?,
                path: i.str()?,
            },
            _ => return Err(WireError::BadOp),
        };
        i.done()?;
        Ok(r)
    }
}

/// A reply: status (0 ok, positive = informational such as END, negative = error), two result words
/// and an optional name (ReadDir).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    pub status: i32,
    pub a: u64,
    pub b: u64,
    pub c: u64,
    tail: [u8; INLINE_MAX],
    tail_len: u8,
}

pub const REPLY_HEADER: usize = 4 + 8 + 8 + 8 + 1;
/// In `b` of a reply that answers with a string (ReadDir, Readlink): the string is at the start of
/// the shared buffer, `a` bytes of it.
const IN_BUFFER: u64 = 1;

impl Reply {
    pub const fn new(status: i32, a: u64, b: u64) -> Reply {
        Reply {
            status,
            a,
            b,
            c: 0,
            tail: [0; INLINE_MAX],
            tail_len: 0,
        }
    }
    pub const fn err(status: i32) -> Reply {
        Reply::new(status, 0, 0)
    }
    /// The answer to a request for a string of more than [INLINE_MAX] bytes, which the service has
    /// put at the start of the shared buffer.
    pub const fn in_buffer(len: usize) -> Reply {
        Reply::new(OK, len as u64, IN_BUFFER)
    }
    /// For a reply to a request for a string: how many bytes of it are in the shared buffer, or
    /// None when the string is [Reply::name].
    pub fn buffered(&self) -> Option<usize> {
        (self.status == OK && self.b == IN_BUFFER).then_some(self.a as usize)
    }
    pub fn with_name(mut self, name: &str) -> Result<Reply, WireError> {
        check_str(name)?;
        if name.len() > INLINE_MAX {
            return Err(WireError::TooLong);
        }
        self.tail[..name.len()].copy_from_slice(name.as_bytes());
        self.tail_len = name.len() as u8;
        Ok(self)
    }
    pub fn name(&self) -> &str {
        // validated on construction (with_name) and on decode
        core::str::from_utf8(&self.tail[..self.tail_len as usize]).unwrap_or("")
    }
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let mut o = Out {
            buf: out,
            n: 0,
            spill: None,
            spilled: 0,
        };
        o.put(&self.status.to_le_bytes())?;
        o.put(&self.a.to_le_bytes())?;
        o.put(&self.b.to_le_bytes())?;
        o.put(&self.c.to_le_bytes())?;
        o.put(&[self.tail_len])?;
        o.put(&self.tail[..self.tail_len as usize])?;
        Ok(o.n)
    }
    pub fn decode(buf: &[u8]) -> Result<Reply, WireError> {
        let mut i = In {
            buf,
            n: 0,
            spill: Spill::None,
        };
        let status = i.u32()? as i32;
        let (a, b) = (i.u64()?, i.u64()?);
        let mut r = Reply::new(status, a, b);
        r.c = i.u64()?;
        let len = i.u8()? as usize;
        if len > INLINE_MAX {
            return Err(WireError::TooLong);
        }
        let name = core::str::from_utf8(i.take(len)?).map_err(|_| WireError::BadString)?;
        i.done()?;
        r.with_name(name)
    }
}

/// Result of Stat/Fstat packed into a Reply: a = size, b = kind | mode << 8 | nlink << 32.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatInfo {
    pub size: u64,
    /// b'-' file, b'd' directory, b'l' symlink
    pub kind: u8,
    pub mode: u16,
    pub nlink: u32,
    /// When the contents last changed, in seconds since the Unix epoch (UTC).
    pub mtime: u64,
}

impl StatInfo {
    pub fn to_reply(self) -> Reply {
        let mut r = Reply::new(
            OK,
            self.size,
            self.kind as u64 | (self.mode as u64) << 8 | (self.nlink as u64) << 32,
        );
        r.c = self.mtime;
        r
    }
    pub fn from_reply(r: &Reply) -> StatInfo {
        StatInfo {
            size: r.a,
            kind: (r.b & 0xff) as u8,
            mode: ((r.b >> 8) & 0xffff) as u16,
            nlink: (r.b >> 32) as u32,
            mtime: r.c,
        }
    }
}

/// Human-readable text for a status code.
pub fn status_msg(s: i32) -> &'static str {
    match s {
        OK => "ok",
        END => "end of directory",
        EPERM => "operation not permitted",
        ENOENT => "no such file or directory",
        EIO => "input/output error",
        EROFS => "read-only file system",
        EBADF => "bad file handle",
        EBUSY => "resource busy",
        EAGAIN => "resource temporarily unavailable",
        ESTALE => "the file was replaced",
        EEXIST => "file exists",
        ENOTDIR => "not a directory",
        EISDIR => "is a directory",
        EINVAL => "invalid argument",
        EMFILE => "too many open files",
        ENOSPC => "no space left on device",
        ENAMETOOLONG => "file name too long",
        ENOSYS => "operation not supported",
        ENOTEMPTY => "directory not empty",
        ELOOP => "too many levels of symbolic links",
        EACCES => "permission denied",
        EPROTO => "protocol error",
        _ => "unknown error",
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    fn all() -> [Request<'static>; 56] {
        [
            Request::ReplaceFromIf {
                from: "/tmp/new",
                to: "/a",
                ino: u64::MAX,
                uid: 1000,
            },
            Request::Ident { path: "/a" },
            Request::Fident { handle: 3 },
            Request::Symlink {
                target: "../t",
                path: "/l",
            },
            Request::Link {
                from: "/a",
                to: "/b",
            },
            Request::Readlink { path: "/l" },
            Request::Lstat { path: "/l" },
            Request::Touch { path: "/a" },
            Request::Lock {
                handle: 4,
                exclusive: true,
            },
            Request::Unlock { handle: 4 },
            Request::RenameNew {
                from: "/a",
                to: "/b",
            },
            Request::Replace { handle: 3, len: 17 },
            Request::ReplaceFrom {
                from: "/tmp/new",
                to: "/a",
            },
            Request::AttachReply,
            Request::AttachShm { pages: 4 },
            Request::Open {
                flags: O_READ | O_CREATE,
                path: "/a/b",
            },
            Request::Close { handle: 3 },
            Request::Read {
                handle: 1,
                offset: u64::MAX,
                len: 4096,
            },
            Request::Write {
                handle: 2,
                offset: 7,
                len: 1,
            },
            Request::Truncate { handle: 2, len: 0 },
            Request::Fstat { handle: 0 },
            Request::Stat { path: "/" },
            Request::Mkdir { path: "/d" },
            Request::Unlink { path: "/d/x" },
            Request::Rmdir { path: "/d" },
            Request::Rename {
                from: "/a",
                to: "/b",
            },
            Request::ReadDir {
                path: "/d",
                index: 9,
            },
            Request::Open { flags: 0, path: "" },
            Request::Chmod {
                path: "/etc/shadow",
                mode: 0o600,
            },
            Request::Chown {
                path: "/etc/shadow",
                uid: 50,
                gid: NO_ID,
            },
            Request::Whoami,
            Request::StatFs,
            Request::Owner { path: "/home" },
            Request::Bind {
                badge: u64::MAX,
                uid: 1000,
                gid: 100,
                groups: [0; MAX_GROUPS],
                ngroups: 0,
            },
            Request::Bind {
                badge: 7,
                uid: 0,
                gid: 0,
                groups: [
                    10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
                ],
                ngroups: 16,
            },
            Request::Bind {
                badge: 8,
                uid: 1,
                gid: 2,
                groups: [3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                ngroups: 2,
            },
            Request::Unbind { badge: 9 },
            Request::Delegate,
            Request::Forget { handle: 7 },
            Request::OpenNode {
                path: "d",
                follow: true,
                list: false,
            },
            Request::From {
                first: 1,
                second: NO_HANDLE,
            },
            Request::Path { handle: 2 },
            Request::Attr {
                path: "/l",
                follow: false,
            },
            Request::Fattr { handle: 0 },
            Request::SetAttr {
                handle: 5,
                mode: NO_MODE,
                uid: 1000,
                gid: NO_ID,
                mtime: NOW,
            },
            Request::Access { handle: 6, want: 7 },
            Request::MkdirMode {
                path: "/d",
                mode: 0o700,
            },
            Request::List {
                handle: 4,
                after: "",
            },
            Request::Detach,
            Request::Revoke { badge: 1 << 40 },
            Request::Revoke { badge: u64::MAX },
            Request::RevokeIdle { badge: 1 << 40 },
            Request::Chmod { path: "/", mode: 0 },
            Request::BindConfined {
                badge: 1 << 50,
                uid: 10_001,
                gid: 10_001,
                groups: [0; MAX_GROUPS],
                ngroups: 0,
                root: "/apps/org.example.notes",
            },
            Request::BindConfined {
                badge: 3,
                uid: 10_002,
                gid: 10_002,
                groups: [10_002, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
                ngroups: 16,
                root: "/apps/x",
            },
            Request::BindConfined {
                badge: u64::MAX,
                uid: 10_003,
                gid: 10_003,
                groups: [0; MAX_GROUPS],
                ngroups: 0,
                root: "",
            },
        ]
    }

    #[test]
    fn every_request_round_trips() {
        for r in all() {
            let mut b = [0u8; MAX_MSG];
            let n = r.encode(&mut b).unwrap();
            assert_eq!(Request::decode(&b[..n]).unwrap(), r);
        }
    }

    #[test]
    fn truncated_and_trailing_bytes_are_rejected() {
        for r in all() {
            let mut b = [0u8; MAX_MSG];
            let n = r.encode(&mut b).unwrap();
            for cut in 0..n {
                assert!(Request::decode(&b[..cut]).is_err(), "{r:?} cut at {cut}");
            }
            b[n] = 0;
            assert_eq!(
                Request::decode(&b[..n + 1]).err(),
                Some(WireError::Trailing)
            );
        }
    }

    #[test]
    fn strings_are_validated() {
        let long = "x".repeat(MAX_PATH + 1);
        let mut b = [0u8; MAX_MSG];
        assert_eq!(
            Request::Stat { path: &long }.encode(&mut b).err(),
            Some(WireError::TooLong)
        );
        assert_eq!(
            Request::Stat { path: "a\0b" }.encode(&mut b).err(),
            Some(WireError::BadString)
        );
        let max = "y".repeat(INLINE_MAX);
        let n = Request::Rename {
            from: &max,
            to: &max,
        }
        .encode(&mut b)
        .unwrap();
        assert!(n <= MAX_MSG);
        // hand-built: NUL in a path, invalid UTF-8, declared length over the limit
        assert_eq!(
            Request::decode(&[OP_STAT, 1, 0]).err(),
            Some(WireError::BadString)
        );
        assert_eq!(
            Request::decode(&[OP_STAT, 1, 0xff]).err(),
            Some(WireError::BadString)
        );
        assert_eq!(
            Request::decode(&[OP_STAT, 121]).err(),
            Some(WireError::TooLong)
        );
    }

    #[test]
    fn long_strings_travel_beside_the_message() {
        let from = "/".to_owned() + &"a".repeat(MAX_PATH - 1);
        let to = "/".to_owned() + &"b".repeat(INLINE_MAX);
        for req in [
            Request::Rename {
                from: &from,
                to: &to,
            },
            Request::Rename {
                from: "/short",
                to: &to,
            },
            Request::Stat { path: &from },
            Request::ReadDir {
                path: &to,
                index: 7,
            },
        ] {
            let mut m = [0u8; MAX_MSG];
            let mut spill = [0u8; 2 * MAX_PATH];
            assert_eq!(req.encode(&mut m).err(), Some(WireError::TooLong));
            let (n, s) = req.encode_with(&mut m, &mut spill).unwrap();
            assert!(n < 32 && s > INLINE_MAX);
            assert_eq!(Request::spilled(&m[..n]), Ok(s));
            assert_eq!(Request::decode_with(&m[..n], &spill[..s]).unwrap(), req);
            // without the buffer, with too little of it and with too much
            assert!(Request::decode(&m[..n]).is_err());
            assert!(Request::decode_with(&m[..n], &spill[..s - 1]).is_err());
            assert_eq!(
                Request::decode_with(&m[..n], &spill[..s + 1]).err(),
                Some(WireError::Trailing)
            );
        }
    }

    #[test]
    fn long_strings_are_validated() {
        let ok = "/".to_owned() + &"a".repeat(INLINE_MAX);
        let mut m = [0u8; MAX_MSG];
        let mut spill = [0u8; 2 * MAX_PATH];
        let (n, s) = Request::Stat { path: &ok }
            .encode_with(&mut m, &mut spill)
            .unwrap();
        let mut bad = spill;
        bad[5] = 0;
        assert_eq!(
            Request::decode_with(&m[..n], &bad[..s]).err(),
            Some(WireError::BadString)
        );
        bad[5] = 0xff;
        assert_eq!(
            Request::decode_with(&m[..n], &bad[..s]).err(),
            Some(WireError::BadString)
        );
        // a length that belongs inline, and one over the limit
        for len in [0u16, INLINE_MAX as u16, MAX_PATH as u16 + 1, u16::MAX] {
            let l = len.to_le_bytes();
            assert_eq!(
                Request::spilled(&[OP_STAT, LONG, l[0], l[1]]).err(),
                Some(WireError::TooLong)
            );
        }
        let l = (MAX_PATH as u16).to_le_bytes();
        assert_eq!(Request::spilled(&[OP_STAT, LONG, l[0], l[1]]), Ok(MAX_PATH));
        // room for the string is the caller's business, and not having it is an error
        assert_eq!(
            Request::Stat { path: &ok }
                .encode_with(&mut m, &mut spill[..10])
                .err(),
            Some(WireError::NoSpace)
        );
        // nothing spilled when everything fits
        let n = Request::Stat { path: "/a" }.encode(&mut m).unwrap();
        assert_eq!(Request::spilled(&m[..n]), Ok(0));
    }

    #[test]
    fn replies_say_when_their_string_is_in_the_buffer() {
        let mut b = [0u8; MAX_MSG];
        let n = Reply::in_buffer(MAX_NAME).encode(&mut b).unwrap();
        assert_eq!(Reply::decode(&b[..n]).unwrap().buffered(), Some(MAX_NAME));
        assert_eq!(
            Reply::new(OK, 0, 0).with_name("a").unwrap().buffered(),
            None
        );
        assert_eq!(Reply::err(ENOENT).buffered(), None);
        let long = "n".repeat(INLINE_MAX + 1);
        assert_eq!(
            Reply::new(OK, 0, 0).with_name(&long).err(),
            Some(WireError::TooLong)
        );
    }

    #[test]
    fn bad_opcodes_and_flags() {
        assert_eq!(Request::decode(&[]).err(), Some(WireError::Truncated));
        assert_eq!(Request::decode(&[0]).err(), Some(WireError::BadOp));
        assert_eq!(Request::decode(&[200]).err(), Some(WireError::BadOp));
        let mut b = [0u8; MAX_MSG];
        assert_eq!(
            Request::Open {
                flags: 512,
                path: "/"
            }
            .encode(&mut b)
            .err(),
            Some(WireError::BadFlags)
        );
        assert_eq!(
            Request::decode(&[OP_OPEN, 0, 2, 0, 0, 1, b'/']).err(),
            Some(WireError::BadFlags)
        );
        // permission bits without the flag that says so, and bits that are not permissions
        assert_eq!(
            Request::decode(&[OP_OPEN, 4, 0, 1, 0, 1, b'/']).err(),
            Some(WireError::BadFlags)
        );
        assert_eq!(
            Request::decode(&[OP_OPEN, 4, 1, 0, 2, 1, b'/']).err(),
            Some(WireError::BadFlags)
        );
        assert_eq!(
            Request::decode(&[OP_ACCESS, 8, 0, 0, 0, 0]).err(),
            Some(WireError::BadFlags)
        );
        assert_eq!(
            Request::decode(&[OP_OPEN_NODE, 2, 0, 1, b'/']).err(),
            Some(WireError::BadFlags)
        );
    }

    #[test]
    fn bind_is_strict_about_the_group_list() {
        let mut b = [0u8; MAX_MSG];
        let mut bind = Request::Bind {
            badge: 1,
            uid: 1,
            gid: 1,
            groups: [0; MAX_GROUPS],
            ngroups: 17,
        };
        assert_eq!(bind.encode(&mut b).err(), Some(WireError::TooLong));
        // hand-built: 17 groups declared
        let mut raw = std::vec![OP_BIND];
        raw.extend_from_slice(&1u64.to_le_bytes());
        raw.extend_from_slice(&[0; 8]);
        raw.push(17);
        raw.extend_from_slice(&[0; 68]);
        assert_eq!(Request::decode(&raw).err(), Some(WireError::TooLong));
        // declared 2 groups but only one present
        bind = Request::Bind {
            badge: 1,
            uid: 1,
            gid: 1,
            groups: [5; MAX_GROUPS],
            ngroups: 2,
        };
        let n = bind.encode(&mut b).unwrap();
        assert_eq!(n, 1 + 8 + 4 + 4 + 1 + 8);
        assert_eq!(
            Request::decode(&b[..n - 4]).err(),
            Some(WireError::Truncated)
        );
        // unused group slots are not on the wire: decoding gives zeros there
        let Request::Bind { groups, .. } = Request::decode(&b[..n]).unwrap() else {
            panic!()
        };
        assert_eq!(&groups[..3], &[5, 5, 0]);
    }

    #[test]
    fn bind_confined_is_strict() {
        let mut b = [0u8; MAX_MSG];
        let req = Request::BindConfined {
            badge: 5,
            uid: 10_001,
            gid: 10_001,
            groups: [7; MAX_GROUPS],
            ngroups: 2,
            root: "/apps/a",
        };
        let n = req.encode(&mut b).unwrap();
        assert_eq!(n, 1 + 8 + 4 + 4 + 1 + 8 + 1 + 7);
        assert_eq!(Request::decode(&b[..n]).unwrap().clone(), {
            let mut g = [0; MAX_GROUPS];
            g[0] = 7;
            g[1] = 7;
            Request::BindConfined {
                badge: 5,
                uid: 10_001,
                gid: 10_001,
                groups: g,
                ngroups: 2,
                root: "/apps/a",
            }
        });
        // the root is a string like any path: too long, NUL and non-UTF-8 are errors
        let long = "r".repeat(MAX_PATH + 1);
        let too_long = Request::BindConfined {
            badge: 5,
            uid: 1,
            gid: 1,
            groups: [0; MAX_GROUPS],
            ngroups: 0,
            root: &long,
        };
        assert_eq!(too_long.encode(&mut b).err(), Some(WireError::TooLong));
        let nul = Request::BindConfined {
            badge: 5,
            uid: 1,
            gid: 1,
            groups: [0; MAX_GROUPS],
            ngroups: 0,
            root: "/a\0b",
        };
        assert_eq!(nul.encode(&mut b).err(), Some(WireError::BadString));
        // 17 groups declared
        let mut raw = std::vec![OP_BIND_CONFINED];
        raw.extend_from_slice(&1u64.to_le_bytes());
        raw.extend_from_slice(&[0; 8]);
        raw.push(17);
        raw.extend_from_slice(&[0; 68]);
        raw.push(0);
        assert_eq!(Request::decode(&raw).err(), Some(WireError::TooLong));
        // the root string is mandatory (a plain Bind is not a confined one)
        let plain = Request::Bind {
            badge: 5,
            uid: 1,
            gid: 1,
            groups: [0; MAX_GROUPS],
            ngroups: 0,
        };
        let n = plain.encode(&mut b).unwrap();
        b[0] = OP_BIND_CONFINED;
        assert_eq!(Request::decode(&b[..n]).err(), Some(WireError::Truncated));
        // and a confined bind is not a plain one: the opcode decides, trailing bytes are refused
        let n = req.encode(&mut b).unwrap();
        b[0] = OP_BIND;
        assert_eq!(Request::decode(&b[..n]).err(), Some(WireError::Trailing));
    }

    #[test]
    fn chmod_and_chown_fields() {
        let mut b = [0u8; MAX_MSG];
        let n = Request::Chmod {
            path: "/a",
            mode: 0o7777,
        }
        .encode(&mut b)
        .unwrap();
        // the mode is carried as is; the server decides what is allowed
        assert_eq!(
            Request::decode(&b[..n]).unwrap(),
            Request::Chmod {
                path: "/a",
                mode: 0o7777
            }
        );
        assert_eq!(
            Request::decode(&[OP_CHMOD, 0, 0]).err(),
            Some(WireError::Truncated)
        );
    }

    #[test]
    fn encode_into_small_buffer_fails() {
        let mut b = [0u8; 3];
        assert_eq!(
            Request::Stat { path: "/abc" }.encode(&mut b).err(),
            Some(WireError::NoSpace)
        );
    }

    #[test]
    fn replies_round_trip_and_reject_garbage() {
        let r = Reply::new(OK, 5, 6).with_name("file.txt").unwrap();
        let mut b = [0u8; MAX_MSG];
        let n = r.encode(&mut b).unwrap();
        let d = Reply::decode(&b[..n]).unwrap();
        assert_eq!(d, r);
        assert_eq!(d.name(), "file.txt");
        assert!(Reply::decode(&b[..n - 1]).is_err());
        assert_eq!(Reply::decode(&b[..n + 1]).err(), Some(WireError::Trailing));
        let st = StatInfo {
            size: 1 << 40,
            kind: b'd',
            mode: 0o755,
            nlink: 3,
            mtime: 1_800_000_000,
        };
        assert_eq!(StatInfo::from_reply(&st.to_reply()), st);
    }

    #[test]
    fn mutated_messages_never_panic() {
        for r in all() {
            let mut b = [0u8; MAX_MSG];
            let n = r.encode(&mut b).unwrap();
            for i in 0..n {
                for v in [0u8, 1, 0x7f, 0x80, 0xff] {
                    let mut m = b;
                    m[i] = v;
                    let _ = Request::decode(&m[..n]);
                    let _ = Reply::decode(&m[..n]);
                }
            }
        }
    }

    #[test]
    fn which_requests_change_the_tree() {
        assert!(Request::Mkdir { path: "/a" }.mutates());
        assert!(
            Request::Write {
                handle: 1,
                offset: 0,
                len: 1
            }
            .mutates()
        );
        assert!(
            Request::Open {
                flags: O_WRITE | O_CREATE,
                path: "/a"
            }
            .mutates()
        );
        assert!(
            Request::Open {
                flags: O_READ | O_TRUNC,
                path: "/a"
            }
            .mutates()
        );
        assert!(
            !Request::Open {
                flags: O_READ,
                path: "/a"
            }
            .mutates()
        );
        assert!(
            !Request::Open {
                flags: O_WRITE | O_APPEND,
                path: "/a"
            }
            .mutates()
        );
        assert!(
            !Request::Read {
                handle: 1,
                offset: 0,
                len: 1
            }
            .mutates()
        );
        assert!(!Request::Stat { path: "/a" }.mutates());
        assert!(!Request::Close { handle: 1 }.mutates());
    }

    #[test]
    fn the_mode_of_a_new_file_is_in_the_flags() {
        assert_eq!(mode_of(O_CREATE), 0o644);
        assert_eq!(mode_of(O_CREATE | O_PRIVATE), 0o600);
        for mode in [0, 0o400, 0o777] {
            assert_eq!(mode_of(create_mode(mode)), mode);
            assert!(!bad_open_flags(create_mode(mode)));
        }
        // the bits above the permissions are not carried: setuid and the like do not exist here
        assert_eq!(mode_of(create_mode(0o4755)), 0o755);
    }

    #[test]
    fn attributes_round_trip() {
        let a = Attr {
            id: u64::MAX,
            size: 1,
            mtime: 2,
            ctime: 3 << 40,
            uid: 4,
            gid: u32::MAX - 1,
            nlink: 6,
            mode: 0o777,
            kind: b'l',
        };
        assert_eq!(Attr::from_bytes(&a.to_bytes()), a);
    }

    #[test]
    fn entries_round_trip_and_garbage_ends_them() {
        let longest = "n".repeat(MAX_NAME);
        let entries = [
            Entry {
                id: 1,
                kind: b'-',
                name: "a",
            },
            Entry {
                id: u64::MAX,
                kind: b'd',
                name: &longest,
            },
        ];
        let mut b = [0u8; 300];
        let mut n = 0;
        for e in &entries {
            n += e.encode(&mut b[n..]).unwrap();
        }
        assert_eq!(n, Entry::bytes(1) + Entry::bytes(MAX_NAME));
        let read: Result<std::vec::Vec<_>, _> = Entries(&b[..n]).collect();
        assert_eq!(read.unwrap(), entries);
        assert_eq!(entries[1].encode(&mut b[..264]), Err(WireError::NoSpace));
        // cut anywhere, the last one is an error and nothing follows it
        for cut in (1..n).filter(|c| *c != Entry::bytes(1)) {
            let read: std::vec::Vec<_> = Entries(&b[..cut]).collect();
            assert_eq!(
                read.last().copied(),
                Some(Err(WireError::Truncated)),
                "{cut}"
            );
        }
        for bad in ["", ".", "..", "a/b", "/", "a\0"] {
            let e = Entry {
                id: 1,
                kind: b'-',
                name: bad,
            };
            let n = e.encode(&mut b).unwrap();
            assert_eq!(
                Entries(&b[..n]).next(),
                Some(Err(WireError::BadString)),
                "{bad:?}"
            );
        }
    }
}
