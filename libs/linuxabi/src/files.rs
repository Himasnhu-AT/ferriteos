//! Descriptors and what calls on them mean: the flags of open, the table of a process, seeking and the
//! records of a directory. Which files there are is not decided here.
use crate::errno::*;
use alloc::vec::Vec;

const O_ACCMODE: u64 = 3;
const O_CREAT: u64 = 0x40;
const O_EXCL: u64 = 0x80;
const O_TRUNC: u64 = 0x200;
const O_APPEND: u64 = 0x400;
const O_NONBLOCK: u64 = 0x800;
// these four have other values on x86
const O_DIRECTORY: u64 = 0x4000;
const O_NOFOLLOW: u64 = 0x8000;
const O_DIRECT: u64 = 0x1_0000;
const O_LARGEFILE: u64 = 0x2_0000;
const O_CLOEXEC: u64 = 0x8_0000;
const O_PATH: u64 = 0x20_0000;
const O_TMPFILE: u64 = 0x40_0000;

/// What a program asks for when it opens a file.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Open {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    /// With `create`: the file must not exist.
    pub new: bool,
    pub truncate: bool,
    pub append: bool,
    pub nonblock: bool,
    /// It must be a directory.
    pub directory: bool,
    /// The last name must not be a symbolic link.
    pub nofollow: bool,
    pub cloexec: bool,
    /// The descriptor only names the file: neither its contents nor its permissions are asked for.
    pub path: bool,
}

/// Reads the flags of openat. As on Linux, bits that mean nothing are ignored: programs written for a
/// later system count on that. O_SYNC and O_DSYNC ask for what every write here does already.
pub fn open(flags: u64) -> Result<Open, Errno> {
    let has = |f: u64| flags & f != 0;
    let common = Open {
        directory: has(O_DIRECTORY),
        nofollow: has(O_NOFOLLOW),
        cloexec: has(O_CLOEXEC),
        ..Default::default()
    };
    if has(O_PATH) {
        // every other flag is ignored with this one
        return Ok(Open {
            path: true,
            ..common
        });
    }
    if has(O_TMPFILE) {
        return Err(EOPNOTSUPP);
    }
    // files are read through the cache of the file service, never around it
    if has(O_DIRECT) || has(O_CREAT) && has(O_DIRECTORY) {
        return Err(EINVAL);
    }
    let (read, write) = match flags & O_ACCMODE {
        0 => (true, false),
        1 => (false, true),
        2 => (true, true),
        _ => return Err(EINVAL),
    };
    Ok(Open {
        read,
        write,
        create: has(O_CREAT),
        new: has(O_CREAT) && has(O_EXCL),
        truncate: has(O_TRUNC),
        append: has(O_APPEND),
        nonblock: has(O_NONBLOCK),
        ..common
    })
}

impl Open {
    /// The flags as F_GETFL reports them: how the file was opened, not what was done on the way.
    pub fn status(&self) -> u64 {
        let access = match (self.read, self.write) {
            (true, true) => 2,
            (false, true) => 1,
            _ => 0,
        };
        let bit = |on: bool, f: u64| if on { f } else { 0 };
        access
            | O_LARGEFILE
            | bit(self.append, O_APPEND)
            | bit(self.nonblock, O_NONBLOCK)
            | bit(self.directory, O_DIRECTORY)
            | bit(self.nofollow, O_NOFOLLOW)
            | bit(self.path, O_PATH)
    }
}

struct Slot<T> {
    file: T,
    cloexec: bool,
}

/// The descriptors of a process. `T` is a reference to an open file, which descriptors can share.
/// What leaves the table is handed to the caller, who may hold a lock under which it must not be
/// dropped.
pub struct Table<T> {
    slots: Vec<Option<Slot<T>>>,
    limit: usize,
}

impl<T: Clone> Table<T> {
    /// A table for the descriptors 0 to `limit` - 1.
    pub const fn new(limit: usize) -> Table<T> {
        Table {
            slots: Vec::new(),
            limit,
        }
    }

    /// A copy for a forked process, which shares the open files. None: no memory.
    pub fn fork(&self) -> Option<Table<T>> {
        let mut slots = Vec::new();
        slots.try_reserve_exact(self.slots.len()).ok()?;
        slots.extend(self.slots.iter().map(|s| {
            s.as_ref().map(|s| Slot {
                file: s.file.clone(),
                cloexec: s.cloexec,
            })
        }));
        Some(Table {
            slots,
            limit: self.limit,
        })
    }

    /// Makes room for descriptor `fd`, which is below the limit.
    fn reach(&mut self, fd: usize) -> Result<(), Errno> {
        if let Some(more) = (fd + 1).checked_sub(self.slots.len()) {
            self.slots.try_reserve(more).map_err(|_| ENOMEM)?;
            self.slots.resize_with(self.slots.len() + more, || None);
        }
        Ok(())
    }

    /// Descriptors are ints: the upper half of the register means nothing.
    fn slot(&self, fd: u64) -> Result<&Slot<T>, Errno> {
        let slot = self.slots.get(fd as u32 as usize);
        slot.and_then(Option::as_ref).ok_or(EBADF)
    }

    /// Gives `file` the lowest free descriptor that is at least `from`. The file comes back with the
    /// error: EINVAL if there can be no such descriptor, EMFILE if all are taken.
    pub fn insert(&mut self, file: T, from: u64, cloexec: bool) -> Result<u64, (Errno, T)> {
        let from = from as u32 as usize;
        if from >= self.limit {
            return Err((EINVAL, file));
        }
        let free = |fd: &usize| !matches!(self.slots.get(*fd), Some(Some(_)));
        let Some(fd) = (from..self.limit).find(free) else {
            return Err((EMFILE, file));
        };
        if let Err(e) = self.reach(fd) {
            return Err((e, file));
        }
        self.slots[fd] = Some(Slot { file, cloexec });
        Ok(fd as u64)
    }

    pub fn get(&self, fd: u64) -> Result<&T, Errno> {
        self.slot(fd).map(|s| &s.file)
    }

    pub fn close(&mut self, fd: u64) -> Result<T, Errno> {
        let slot = self.slots.get_mut(fd as u32 as usize);
        slot.and_then(Option::take).map(|s| s.file).ok_or(EBADF)
    }

    /// dup3: makes `to` another descriptor of the file behind `from`. Returns the file that `to` was
    /// before, if it was open.
    pub fn dup(&mut self, from: u64, to: u64, cloexec: bool) -> Result<Option<T>, Errno> {
        let file = self.get(from)?.clone();
        let to = to as u32 as usize;
        if to == from as u32 as usize {
            return Err(EINVAL);
        }
        if to >= self.limit {
            return Err(EBADF);
        }
        self.reach(to)?;
        let old = self.slots[to].replace(Slot { file, cloexec });
        Ok(old.map(|s| s.file))
    }

    pub fn cloexec(&self, fd: u64) -> Result<bool, Errno> {
        self.slot(fd).map(|s| s.cloexec)
    }

    pub fn set_cloexec(&mut self, fd: u64, on: bool) -> Result<(), Errno> {
        let slot = self.slots.get_mut(fd as u32 as usize);
        slot.and_then(Option::as_mut).ok_or(EBADF)?.cloexec = on;
        Ok(())
    }

    /// Takes one descriptor out that does not outlive an exec. Called until there is none.
    pub fn take_cloexec(&mut self) -> Option<T> {
        let mut slots = self.slots.iter_mut();
        let slot = slots.find(|s| s.as_ref().is_some_and(|s| s.cloexec))?;
        slot.take().map(|s| s.file)
    }

    /// The open descriptors in order, for /proc/self/fd.
    pub fn open(&self) -> impl Iterator<Item = u64> + '_ {
        let slots = self.slots.iter().enumerate();
        slots.filter(|(_, s)| s.is_some()).map(|(fd, _)| fd as u64)
    }
}

/// Where lseek puts the position of a file of `size` bytes that is at `at`. A file has no holes that a
/// program could find: all of it is data, and the hole is at its end.
pub fn seek(at: u64, size: u64, offset: u64, whence: u64) -> Result<u64, Errno> {
    let offset = offset as i64;
    let inside = || {
        let o = u64::try_from(offset).map_err(|_| ENXIO)?;
        if o < size { Ok(o) } else { Err(ENXIO) }
    };
    let base = match whence as u32 {
        0 => 0,
        1 => at,
        2 => size,
        3 => return inside(),
        4 => return inside().map(|_| size),
        _ => return Err(EINVAL),
    };
    let base = i64::try_from(base).map_err(|_| EOVERFLOW)?;
    let to = base.checked_add(offset).ok_or(EOVERFLOW)?;
    u64::try_from(to).map_err(|_| EINVAL)
}

/// What a directory record says a name is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Unknown = 0,
    Char = 2,
    Directory = 4,
    File = 8,
    Link = 10,
}

/// The records getdents64 fills in: inode, position after this one, length, kind and name.
pub struct Dirents {
    bytes: Vec<u8>,
    room: usize,
}

impl Dirents {
    pub const fn new(room: usize) -> Dirents {
        Dirents {
            bytes: Vec::new(),
            room,
        }
    }

    /// Adds a record. False: it does not fit, and the next call begins with it. EINVAL: there is no
    /// room for even one, so the program would never get further.
    pub fn push(&mut self, ino: u64, next: u64, kind: Kind, name: &[u8]) -> Result<bool, Errno> {
        const HEAD: usize = 19;
        let len = (HEAD + name.len() + 1).next_multiple_of(8);
        if len > self.room - self.bytes.len() {
            return if self.bytes.is_empty() {
                Err(EINVAL)
            } else {
                Ok(false)
            };
        }
        let reclen = u16::try_from(len).map_err(|_| EINVAL)?;
        self.bytes.try_reserve(len).map_err(|_| ENOMEM)?;
        let end = self.bytes.len() + len;
        self.bytes.extend_from_slice(&ino.to_le_bytes());
        self.bytes.extend_from_slice(&next.to_le_bytes());
        self.bytes.extend_from_slice(&reclen.to_le_bytes());
        self.bytes.push(kind as u8);
        self.bytes.extend_from_slice(name);
        self.bytes.resize(end, 0);
        Ok(true)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_access_mode_decides_reading_and_writing() {
        let rw = |f| open(f).map(|o| (o.read, o.write));
        assert_eq!(rw(0), Ok((true, false)));
        assert_eq!(rw(1), Ok((false, true)));
        assert_eq!(rw(2), Ok((true, true)));
        assert_eq!(rw(3), Err(EINVAL));
    }

    #[test]
    fn open_flags_that_cannot_be_kept_are_refused() {
        assert_eq!(open(O_TMPFILE | O_DIRECTORY | 2), Err(EOPNOTSUPP));
        assert_eq!(open(O_DIRECT), Err(EINVAL));
        assert_eq!(open(O_CREAT | O_DIRECTORY), Err(EINVAL));
        // O_EXCL means nothing without O_CREAT, and unknown bits mean nothing at all
        assert_eq!(open(O_EXCL), open(0));
        assert_eq!(open(1 << 40), open(0));
        assert!(open(O_CREAT | O_EXCL | 1).unwrap().new);
    }

    #[test]
    fn a_path_descriptor_asks_for_nothing_else() {
        let o = open(O_PATH | O_CREAT | O_TRUNC | O_NOFOLLOW | 3).unwrap();
        let want = Open {
            path: true,
            nofollow: true,
            ..Default::default()
        };
        assert_eq!(o, want);
    }

    #[test]
    fn the_status_leaves_out_what_only_opening_needed() {
        let o = open(O_CREAT | O_EXCL | O_TRUNC | O_CLOEXEC | O_APPEND | 2).unwrap();
        assert_eq!(o.status(), O_APPEND | O_LARGEFILE | 2);
    }

    #[test]
    fn a_new_descriptor_is_the_lowest_free_one() {
        let mut t = Table::new(4);
        for want in 0..4 {
            assert_eq!(t.insert(want, 0, false), Ok(want));
        }
        assert_eq!(t.insert(9, 0, false), Err((EMFILE, 9)));
        assert_eq!(t.close(1), Ok(1));
        assert_eq!(t.close(1), Err(EBADF));
        assert_eq!(t.insert(9, 2, false), Err((EMFILE, 9)));
        assert_eq!(t.insert(9, 0, false), Ok(1));
        assert_eq!(t.insert(9, 4, false), Err((EINVAL, 9)));
        assert_eq!(t.get(4), Err(EBADF));
        // an int: what is above it does not count, and -1 is no descriptor
        assert_eq!(t.get(1 << 32 | 1), Ok(&9));
        assert_eq!(t.get(u64::MAX), Err(EBADF));
    }

    #[test]
    fn dup_replaces_and_gives_back_what_was_there() {
        let mut t = Table::new(8);
        t.insert('a', 0, true).unwrap();
        t.insert('b', 0, false).unwrap();
        assert_eq!(t.dup(0, 1, false), Ok(Some('b')));
        assert_eq!(t.dup(0, 6, true), Ok(None));
        assert_eq!(t.open().collect::<Vec<_>>(), [0, 1, 6]);
        // the mark belongs to the descriptor, not to the file
        assert_eq!((t.cloexec(0), t.cloexec(1)), (Ok(true), Ok(false)));
        assert_eq!(t.dup(0, 0, false), Err(EINVAL));
        assert_eq!(t.dup(5, 5, false), Err(EBADF));
        assert_eq!(t.dup(0, 8, false), Err(EBADF));
        assert_eq!(t.dup(0, u64::MAX, false), Err(EBADF));
    }

    #[test]
    fn exec_closes_the_marked_and_fork_copies_all() {
        let mut t = Table::new(8);
        for i in 0..5 {
            t.insert(i, 0, i % 2 == 0).unwrap();
        }
        t.set_cloexec(4, false).unwrap();
        assert_eq!(t.set_cloexec(5, true), Err(EBADF));
        let copy = t.fork().unwrap();
        assert_eq!(
            core::iter::from_fn(|| t.take_cloexec()).collect::<Vec<_>>(),
            [0, 2]
        );
        assert_eq!(t.open().collect::<Vec<_>>(), [1, 3, 4]);
        assert_eq!(copy.open().count(), 5);
        assert_eq!(copy.cloexec(2), Ok(true));
    }

    #[test]
    fn seeking_goes_past_the_end_but_not_before_the_start() {
        let back = |n: i64| -n as u64;
        assert_eq!(seek(5, 100, 7, 0), Ok(7));
        assert_eq!(seek(5, 100, back(5), 1), Ok(0));
        assert_eq!(seek(5, 100, back(6), 1), Err(EINVAL));
        assert_eq!(seek(5, 100, 50, 2), Ok(150));
        assert_eq!(seek(5, 100, i64::MAX as u64, 1), Err(EOVERFLOW));
        assert_eq!(seek(5, 100, 0, 5), Err(EINVAL));
        // data and holes
        assert_eq!(seek(5, 100, 99, 3), Ok(99));
        assert_eq!(seek(5, 100, 99, 4), Ok(100));
        assert_eq!(seek(5, 100, 100, 3), Err(ENXIO));
        assert_eq!(seek(5, 100, back(1), 4), Err(ENXIO));
        assert_eq!(seek(0, 0, 0, 3), Err(ENXIO));
    }

    #[test]
    fn directory_records_are_aligned_and_stop_when_full() {
        let mut d = Dirents::new(56);
        assert_eq!(d.push(7, 1, Kind::File, b"abcd"), Ok(true)); // 19 + 4 + 1 = 24
        assert_eq!(d.push(8, 2, Kind::Directory, b"abcde"), Ok(true)); // 25, so 32
        assert_eq!(d.push(9, 3, Kind::Link, b""), Ok(false));
        let b = d.bytes();
        assert_eq!(b.len(), 56);
        assert_eq!((b[0], b[8], b[16], b[18]), (7, 1, 24, 8));
        assert_eq!((&b[19..23], b[23]), (&b"abcd"[..], 0));
        assert_eq!((b[24], b[32], b[40], b[42]), (8, 2, 32, 4));
        assert_eq!((&b[43..48], &b[48..]), (&b"abcde"[..], &[0u8; 8][..]));
        assert_eq!(
            Dirents::new(23).push(1, 1, Kind::File, b"abcd"),
            Err(EINVAL)
        );
    }
}
