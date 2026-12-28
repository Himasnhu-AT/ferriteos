//! Files, the system's own ones, and processes that share them.
use super::*;

const GETCWD: u64 = 17;
const DUP: u64 = 23;
const DUP3: u64 = 24;
const FCNTL: u64 = 25;
const MKDIRAT: u64 = 34;
const UNLINKAT: u64 = 35;
const SYMLINKAT: u64 = 36;
const LINKAT: u64 = 37;
const RENAMEAT: u64 = 38;
const FTRUNCATE: u64 = 46;
const FACCESSAT: u64 = 48;
const CHDIR: u64 = 49;
const FCHDIR: u64 = 50;
const FCHMOD: u64 = 52;
const FCHMODAT: u64 = 53;
const FCHOWNAT: u64 = 54;
const FCHOWN: u64 = 55;
const OPENAT: u64 = 56;
const GETDENTS64: u64 = 61;
const LSEEK: u64 = 62;
const READV: u64 = 65;
const PREAD64: u64 = 67;
const PWRITE64: u64 = 68;
const READLINKAT: u64 = 78;
const SYNC: u64 = 81;
const FSYNC: u64 = 82;
const FDATASYNC: u64 = 83;
const UTIMENSAT: u64 = 88;
const KILL: u64 = 129;
const UMASK: u64 = 166;
const GETGID: u64 = 176;
const GETEGID: u64 = 177;
const CLONE: u64 = 220;
const WAIT4: u64 = 260;
const RENAMEAT2: u64 = 276;

const E2BIG_NAME: i64 = -36;
const EXDEV: i64 = -18;
const ECHILD: i64 = -10;
const ENOTDIR: i64 = -20;
const EISDIR: i64 = -21;
const EMFILE: i64 = -24;
const ENOSPC: i64 = -28;
const ESPIPE: i64 = -29;
const ERANGE: i64 = -34;
const ENOTEMPTY: i64 = -39;
const ELOOP: i64 = -40;
const EILSEQ: i64 = -84;

const RDONLY: u64 = 0;
const WRONLY: u64 = 1;
const RDWR: u64 = 2;
const CREAT: u64 = 0x40;
const EXCL: u64 = 0x80;
const TRUNC: u64 = 0x200;
const APPEND: u64 = 0x400;
const DIRECTORY: u64 = 0x4000;
const NOFOLLOW: u64 = 0x8000;
const CLOEXEC: u64 = 0x8_0000;
const PATH: u64 = 0x20_0000;

const CWD: u64 = -100i64 as u64;
const SIGCHLD: u64 = 17;

/// Paths are C strings: written with their NUL.
fn p(path: &[u8]) -> u64 {
    if path.last() != Some(&0) {
        fail("a path of the test has no end");
    }
    at(path)
}
fn openat(dir: u64, path: &[u8], flags: u64, mode: u64) -> i64 {
    sys4(OPENAT, dir, p(path), flags, mode)
}
fn open(path: &[u8], flags: u64) -> i64 {
    openat(CWD, path, flags, 0o666)
}
/// Opens what must open.
fn must(path: &[u8], flags: u64) -> u64 {
    let fd = open(path, flags);
    if fd < 0 {
        let line = Line::new()
            .put(b"linuxprog: FAILED: open ")
            .put(string(at(path)));
        line.put(b": error ").number(-fd as u64).put(b"\n").print();
        exit(1)
    }
    fd as u64
}
fn close(fd: u64) {
    check(sys1(CLOSE, fd) == 0, "close");
}
fn write(fd: u64, data: &[u8]) -> i64 {
    sys3(WRITE, fd, at(data), data.len() as u64)
}
fn read(fd: u64, data: &mut [u8]) -> i64 {
    sys3(READ, fd, at_mut(data), data.len() as u64)
}
fn seek(fd: u64, offset: i64, whence: u64) -> i64 {
    sys3(LSEEK, fd, offset as u64, whence)
}
fn unlink(path: &[u8]) -> i64 {
    sys3(UNLINKAT, CWD, p(path), 0)
}
fn rmdir(path: &[u8]) -> i64 {
    sys3(UNLINKAT, CWD, p(path), 0x200)
}
fn mkdir(path: &[u8]) -> i64 {
    sys3(MKDIRAT, CWD, p(path), 0o777)
}
fn access(path: &[u8], mode: u64) -> i64 {
    sys3(FACCESSAT, CWD, p(path), mode)
}

#[derive(Default)]
struct Stat {
    ino: u64,
    mode: u64,
    nlink: u64,
    uid: u64,
    gid: u64,
    rdev: u64,
    size: u64,
    mtime: u64,
}

fn parse(b: &[u8; 128]) -> Stat {
    let word = |i: usize, n: usize| {
        b[i..i + n]
            .iter()
            .rev()
            .fold(0, |w, b| w << 8 | u64::from(*b))
    };
    Stat {
        ino: word(8, 8),
        mode: word(16, 4),
        nlink: word(20, 4),
        uid: word(24, 4),
        gid: word(28, 4),
        rdev: word(32, 8),
        size: word(48, 8),
        mtime: word(88, 8),
    }
}
fn stat_with(path: &[u8], flags: u64) -> Result<Stat, i64> {
    let mut b = [0u8; 128];
    match sys4(NEWFSTATAT, CWD, p(path), at_mut(&mut b), flags) {
        0 => Ok(parse(&b)),
        e => Err(e),
    }
}
fn stat(path: &[u8]) -> Stat {
    stat_with(path, 0).unwrap_or_else(|_| fail("stat"))
}
fn fstat(fd: u64) -> Stat {
    let mut b = [0u8; 128];
    check(sys2(FSTAT, fd, at_mut(&mut b)) == 0, "fstat");
    parse(&b)
}

fn cwd_is(path: &[u8]) -> bool {
    let mut b = [0u8; 256];
    let n = sys2(GETCWD, at_mut(&mut b), 256);
    n == path.len() as i64 && b.starts_with(path)
}

/// The names in a directory, each once, read with a buffer that holds a few at a time.
struct Names {
    text: [u8; 4096],
    len: usize,
    count: usize,
}

impl Names {
    fn of(fd: u64) -> Names {
        let mut names = Names {
            text: [0; 4096],
            len: 0,
            count: 0,
        };
        let mut last = 0;
        let mut b = [0u64; 20];
        loop {
            let n = sys3(GETDENTS64, fd, at_mut(&mut b), 160);
            check(n >= 0, "getdents64");
            if n == 0 {
                return names;
            }
            let mut r = at(&b);
            let end = r + n as u64;
            while r < end {
                let head = load(r + 16);
                check(load(r) != 0, "an entry without a number");
                check(load(r + 8) > last, "the positions do not go up");
                last = load(r + 8);
                let name = string(r + 19);
                check(!names.has(name), "a name comes twice");
                for b in name.iter().chain(b"\n") {
                    names.text[names.len] = *b;
                    names.len += 1;
                }
                names.count += 1;
                r += head & 0xffff;
            }
            check(r == end, "the records do not add up");
        }
    }
    fn list(&self) -> impl Iterator<Item = &[u8]> {
        self.text[..self.len]
            .split(|b| *b == b'\n')
            .filter(|n| !n.is_empty())
    }
    fn has(&self, name: &[u8]) -> bool {
        self.list().any(|n| n == name)
    }
}

fn names(path: &[u8]) -> Names {
    let fd = must(path, RDONLY | DIRECTORY);
    let names = Names::of(fd);
    close(fd);
    names
}

/// Reads a whole short file.
fn slurp(path: &[u8], into: &mut [u8]) -> usize {
    let fd = must(path, RDONLY);
    let mut n = 0;
    loop {
        let r = read(fd, &mut into[n..]);
        check(r >= 0, "reading a file");
        if r == 0 {
            close(fd);
            return n;
        }
        n += r as usize;
        check(n < into.len(), "a file is too long for the test");
    }
}

fn contains(text: &[u8], what: &[u8]) -> bool {
    text.windows(what.len()).any(|w| w == what)
}

/// The files of the user, in the directory the program was started in: /lt, which is empty. /lt-root
/// is another user's: a file "secret" nobody else may read is in it. Argument: "confined" if the
/// session sees /lt as its whole tree.
pub fn files(s: &Start) {
    let confined = s.arg(2) == b"confined";
    check(
        cwd_is(if confined { b"/\0" } else { b"/lt\0" }),
        "the first working directory",
    );
    check(
        sys2(GETCWD, at(&[0u8; 8]), 1) == ERANGE,
        "getcwd without room",
    );
    contents();
    offsets();
    descriptors();
    attributes(confined);
    tree();
    listing();
    errors(confined);
    if !confined {
        links_and_places();
    }
    let left = names(b".\0");
    let own = if confined { 5 } else { 2 };
    check(left.count == own, "the test left files behind");
}

fn contents() {
    let fd = must(b"a\0", RDWR | CREAT | EXCL);
    check(open(b"a\0", RDWR | CREAT | EXCL) == EEXIST, "O_EXCL");
    check(write(fd, b"0123456789") == 10, "write to a file");
    let mut b = [0u8; 32];
    check(read(fd, &mut b) == 0, "read at the end");
    check(seek(fd, 0, 0) == 0 && read(fd, &mut b[..4]) == 4, "read");
    check(
        read(fd, &mut b[4..]) == 6 && &b[..10] == b"0123456789",
        "read on",
    );
    // positional calls leave the position alone
    let r = sys4(PREAD64, fd, at_mut(&mut b), 3, 5);
    check(r == 3 && &b[..3] == b"567", "pread64");
    check(sys4(PWRITE64, fd, at(b"xy"), 2, 1) == 2, "pwrite64");
    check(seek(fd, 0, 1) == 10, "the position");
    check(
        sys4(PREAD64, fd, at_mut(&mut b), 3, u64::MAX) == EINVAL,
        "pread64 before the start",
    );
    let iov = [at_mut(&mut b[..2]), 2, 0, 0, at_mut(&mut b[8..]), 20];
    check(
        seek(fd, 0, 0) == 0 && sys3(READV, fd, at(&iov), 3) == 10,
        "readv",
    );
    check(
        &b[..2] == b"0x" && &b[8..16] == b"y3456789",
        "what readv read",
    );
    // what could not be handed over was not read
    check(
        seek(fd, 2, 0) == 2 && sys3(READ, fd, 16, 4) == EFAULT,
        "read to a bad pointer",
    );
    check(seek(fd, 0, 1) == 2, "a failed read moved the position");
    check(sys3(READ, fd, 16, 0) == 0, "an empty read");

    // appending goes to the end, wherever the position was
    let app = must(b"a\0", WRONLY | APPEND);
    check(write(app, b"++") == 2 && seek(app, 0, 1) == 12, "O_APPEND");
    check(
        read(app, &mut b) == EBADF,
        "reading a file open for writing",
    );
    check(
        sys2(FTRUNCATE, app, 4) == 0 && fstat(fd).size == 4,
        "ftruncate",
    );
    check(
        write(app, b"!") == 1 && seek(app, 0, 1) == 5,
        "appending after ftruncate",
    );
    // a write beyond the end leaves zeros
    check(seek(fd, 8, 0) == 8 && write(fd, b"z") == 1, "a gap");
    check(
        seek(fd, 4, 0) == 4 && read(fd, &mut b) == 5 && &b[..5] == b"!\0\0\0z",
        "zeros",
    );
    close(app);
    let r = must(b"a\0", RDONLY);
    check(write(r, b"x") == EBADF, "writing a file open for reading");
    check(
        sys2(FTRUNCATE, r, 0) == EINVAL,
        "ftruncate of a file open for reading",
    );
    close(r);
    close(must(b"a\0", WRONLY | TRUNC));
    check(fstat(fd).size == 0, "O_TRUNC");

    // more than one request to the file service takes, from memory of which a part is missing
    let size = 200 * 1024;
    let from = anon(0, size + PAGE, RW, PRIVATE) as u64;
    let to = anon(0, size, RW, PRIVATE) as u64;
    for i in 0..size / 8 {
        store(from + 8 * i, i ^ 0x5555);
    }
    check(sys2(MUNMAP, from + size, PAGE) == 0, "munmap");
    check(seek(fd, 0, 0) == 0, "lseek");
    check(sys3(WRITE, fd, from, size) == size as i64, "a long write");
    check(sys4(PREAD64, fd, to, size, 0) == size as i64, "a long read");
    for i in 0..size / 8 {
        check(
            load(to + 8 * i) == i ^ 0x5555,
            "the contents of a long file",
        );
    }
    let near = from + size - PAGE;
    check(
        sys3(WRITE, fd, near, 2 * PAGE) == PAGE as i64,
        "a write up to a hole",
    );
    check(
        sys3(WRITE, fd, from + size, 8) == EFAULT,
        "a write from a hole",
    );
    check(fstat(fd).size == size + PAGE, "the size after that");

    // a file without a name is there as long as it is open
    check(
        unlink(b"a\0") == 0 && open(b"a\0", RDONLY) == ENOENT,
        "unlinkat",
    );
    check(
        sys4(PREAD64, fd, to, 8, 8) == 8 && load(to) == 1 ^ 0x5555,
        "a removed file",
    );
    for call in [FSYNC, FDATASYNC] {
        check(sys1(call, fd) == 0 && sys1(call, 99) == EBADF, "fsync");
    }
    check(sys1(SYNC, 0) == 0, "sync");
    close(fd);
    sys2(MUNMAP, from, size);
    sys2(MUNMAP, to, size);
}

fn offsets() {
    let fd = must(b"o\0", RDWR | CREAT);
    write(fd, b"0123456789");
    check(
        seek(fd, -3, 2) == 7 && seek(fd, 2, 1) == 9,
        "lseek from the end and on",
    );
    check(
        seek(fd, -1, 0) == EINVAL && seek(fd, -10, 1) == EINVAL,
        "lseek before the start",
    );
    check(seek(fd, 0, 9) == EINVAL, "lseek from nowhere");
    check(seek(fd, 0, 1) == 9, "a failed lseek moved the position");
    check(seek(1, 0, 0) == ESPIPE, "lseek of the console");
    close(fd);
    check(unlink(b"o\0") == 0, "unlinkat");
}

fn descriptors() {
    let fcntl = |fd, command, arg| sys3(FCNTL, fd, command, arg);
    let fd = must(b"d\0", RDWR | CREAT | CLOEXEC);
    check(fd == 0, "not the lowest free descriptor");
    let two = sys1(DUP, fd) as u64;
    check(two == 3, "dup");
    // one open file: one position. A second one has its own.
    let other = must(b"d\0", RDONLY);
    write(fd, b"abc");
    check(seek(two, 0, 1) == 3 && seek(other, 0, 1) == 0, "positions");
    check(fcntl(fd, 1, 0) == 1 && fcntl(two, 1, 0) == 0, "F_GETFD");
    check(fcntl(two, 2, 1) == 0 && fcntl(two, 1, 0) == 1, "F_SETFD");
    check(fcntl(two, 3, 0) & 0x403 == RDWR as i64, "F_GETFL");
    check(
        fcntl(two, 0, 10) == 10 && fcntl(two, 1030, 10) == 11,
        "F_DUPFD",
    );
    check(
        fcntl(10, 1, 0) == 0 && fcntl(11, 1, 0) == 1,
        "F_DUPFD_CLOEXEC",
    );
    check(fcntl(two, 0, 256) == EINVAL, "F_DUPFD beyond the limit");
    check(
        fcntl(two, 99, 0) == EINVAL && fcntl(99, 99, 0) == EBADF,
        "an unknown fcntl",
    );
    check(
        sys3(DUP3, other, 11, 0) == 11 && fcntl(11, 1, 0) == 0,
        "dup3",
    );
    check(seek(11, 0, 1) == 0, "dup3 did not replace the file");
    check(sys3(DUP3, fd, fd, 0) == EINVAL, "dup3 onto itself");
    check(sys3(DUP3, fd, 256, 0) == EBADF, "dup3 beyond the limit");
    check(sys3(DUP3, 99, 5, 0) == EBADF, "dup3 of nothing");
    // as many as the limit says, then no more
    let mut limit = [0u64; 2];
    check(
        sys4(PRLIMIT64, 0, 7, 0, at_mut(&mut limit)) == 0,
        "RLIMIT_NOFILE",
    );
    let mut last = 0;
    loop {
        match sys1(DUP, fd) {
            EMFILE => break,
            n if n > last => last = n,
            _ => fail("dup until there are no more"),
        }
    }
    check(last as u64 + 1 == limit[0], "the limit on descriptors");
    for n in 3..limit[0] {
        sys1(CLOSE, n);
    }
    close(fd);
    check(sys1(CLOSE, fd) == EBADF, "closing twice");
    // every open file is one of the file service's too: they come back when the last is closed
    for _ in 0..3 {
        let mut n = 0;
        while open(b"d\0", RDONLY) >= 0 {
            n += 1;
        }
        check(n >= 10, "too few files can be open");
        for fd in 0..limit[0] {
            if fd != 1 && fd != 2 {
                sys1(CLOSE, fd);
            }
        }
    }
    check(unlink(b"d\0") == 0, "unlinkat");
}

fn attributes(confined: bool) {
    let uid = sys1(GETUID, 0) as u64;
    let gid = sys1(GETGID, 0) as u64;
    check(sys1(GETEGID, 0) as u64 == gid, "getegid");
    let fd = must(b"m\0", RDWR | CREAT);
    let st = fstat(fd);
    check(st.mode == 0o100644, "the mode of a new file");
    check(st.nlink == 1 && st.size == 0 && st.ino != 0, "a new file");
    if !confined {
        check(st.uid == uid && st.gid == gid, "the owner of a new file");
    }
    check(
        sys1(UMASK, 0o7027) == 0o22 && sys1(UMASK, 0o27) == 0o27,
        "umask",
    );
    close(must(b"n\0", RDWR | CREAT));
    check(stat(b"n\0").mode == 0o100640, "a mode with another umask");
    check(
        mkdir(b"dir\0") == 0 && stat(b"dir\0").mode == 0o40750,
        "the mode of a directory",
    );
    sys1(UMASK, 0o22);
    check(
        sys2(FCHMOD, fd, 0o600) == 0 && stat(b"m\0").mode == 0o100600,
        "fchmod",
    );
    check(sys3(FCHMODAT, CWD, p(b"m\0"), 0o444) == 0, "fchmodat");
    check(fstat(fd).mode == 0o100444, "the mode after fchmodat");
    // it is open for writing already; opening it again is another matter
    check(
        write(fd, b"x") == 1 && open(b"m\0", WRONLY) == EACCES,
        "a file without w",
    );
    check(
        access(b"m\0", 4) == 0 && access(b"m\0", 2) == EACCES,
        "faccessat",
    );
    check(
        access(b"m\0", 0) == 0 && access(b"none\0", 0) == ENOENT,
        "faccessat of F_OK",
    );
    check(access(b"m\0", 8) == EINVAL, "faccessat of a bad mode");
    if !confined {
        let own = |uid, gid| sys(FCHOWNAT, [CWD, p(b"m\0"), uid, gid, 0, 0]);
        check(
            own(uid, u64::MAX) == 0 && own(u64::MAX, gid) == 0,
            "chown to oneself",
        );
        check(own(0, u64::MAX) == EPERM, "giving a file away");
        check(sys3(FCHOWN, fd, 0, 0) == EPERM, "fchown");
    }
    let times = [1u64, 0, 77, 5];
    let set = |path, times, flags| sys4(UTIMENSAT, CWD, path, times, flags);
    check(
        set(p(b"m\0"), at(&times), 0) == 0 && stat(b"m\0").mtime == 77,
        "utimensat",
    );
    let omit = [0u64, 0, 0, 0x3fff_fffe];
    check(
        set(p(b"m\0"), at(&omit), 0) == 0 && stat(b"m\0").mtime == 77,
        "UTIME_OMIT",
    );
    check(
        sys4(UTIMENSAT, fd, 0, 0, 0) == 0 && fstat(fd).mtime > 1_577_836_800,
        "futimens",
    );
    check(
        set(p(b"m\0"), at(&[0u64, 0, 0, 1 << 31]), 0) == EINVAL,
        "a bad time",
    );
    close(fd);
    check(
        unlink(b"m\0") == 0 && unlink(b"n\0") == 0 && rmdir(b"dir\0") == 0,
        "unlinkat",
    );
}

/// Names and directories.
fn tree() {
    let home = must(b".\0", PATH | DIRECTORY);
    check(mkdir(b"t\0") == 0 && mkdir(b"t\0") == EEXIST, "mkdirat");
    let dir = must(b"t\0", RDONLY | DIRECTORY);
    let fd = openat(dir, b"x\0", RDWR | CREAT, 0o666);
    check(
        fd >= 0 && write(fd as u64, b"x") == 1,
        "openat in a directory",
    );
    close(fd as u64);
    check(stat(b"t/x\0").size == 1, "where openat put the file");
    check(
        rmdir(b"t\0") == ENOTEMPTY && rmdir(b"t/x\0") == ENOTDIR,
        "AT_REMOVEDIR",
    );
    check(unlink(b"t\0") == EISDIR, "unlinkat of a directory");

    let two = |call, a: &[u8], b: &[u8], flags| sys(call, [dir, p(a), dir, p(b), flags, 0]);
    check(
        two(LINKAT, b"x\0", b"y\0", 0) == 0 && stat(b"t/x\0").nlink == 2,
        "linkat",
    );
    check(
        stat(b"t/x\0").ino == stat(b"t/y\0").ino,
        "two names of a file",
    );
    check(
        two(RENAMEAT2, b"x\0", b"y\0", 1) == EEXIST,
        "RENAME_NOREPLACE",
    );
    check(two(RENAMEAT2, b"x\0", b"z\0", 1) == 0, "renameat2");
    check(
        two(RENAMEAT2, b"x\0", b"z\0", 2) == EINVAL,
        "RENAME_EXCHANGE",
    );
    // two names of one file: nothing to do
    check(
        sys4(RENAMEAT, dir, p(b"z\0"), CWD, p(b"w\0")) == 0,
        "renameat to another directory",
    );
    check(
        stat(b"w\0").nlink == 2 && stat_with(b"t/z\0", 0).is_err(),
        "after renameat",
    );
    check(
        unlink(b"w\0") == 0 && stat(b"t/y\0").nlink == 1,
        "one name less",
    );

    // the directory by its descriptor, also after it was renamed
    check(
        sys4(RENAMEAT, CWD, p(b"t\0"), CWD, p(b"u\0")) == 0,
        "renaming a directory",
    );
    check(sys1(FCHDIR, dir) == 0 && stat(b"y\0").size == 1, "fchdir");
    check(
        stat(b"../u/y\0").size == 1 && stat(b"..//./u/../u/y\0").size == 1,
        "..",
    );
    check(
        sys1(CHDIR, p(b"y\0")) == ENOTDIR && sys1(CHDIR, p(b"no\0")) == ENOENT,
        "chdir",
    );
    check(unlink(b"y\0") == 0, "unlinkat");
    // a working directory that is gone
    check(
        sys3(UNLINKAT, CWD, p(b"../u\0"), 0x200) == 0,
        "removing the working directory",
    );
    check(
        open(b"new\0", RDWR | CREAT) == ENOENT,
        "a file in a removed directory",
    );
    check(
        sys2(GETCWD, at(&[0u8; 64]), 64) == ENOENT,
        "getcwd in a removed directory",
    );
    close(dir);
    check(sys1(FCHDIR, home) == 0, "going back");
    close(home);
}

fn listing() {
    check(mkdir(b"l\0") == 0, "mkdirat");
    let mut name = *b"l/00\0";
    for i in 0..40 {
        (name[2], name[3]) = (b'0' + i / 10, b'0' + i % 10);
        close(must(&name, WRONLY | CREAT));
    }
    let fd = must(b"l\0", RDONLY);
    let all = Names::of(fd);
    check(
        all.count == 42 && all.has(b".") && all.has(b".."),
        "a directory of 40 files",
    );
    check(all.has(b"00") && all.has(b"39"), "its first and last name");
    let mut b = [0u64; 20];
    check(
        sys3(GETDENTS64, fd, at_mut(&mut b), 160) == 0,
        "after the end",
    );
    check(
        seek(fd, 0, 0) == 0 && Names::of(fd).count == 42,
        "from the start again",
    );
    // to where an entry said it is
    seek(fd, 0, 0);
    sys3(GETDENTS64, fd, at_mut(&mut b), 160);
    let after_first = load(at(&b) + 8) as i64;
    check(
        seek(fd, after_first, 0) == after_first && Names::of(fd).count == 41,
        "to an entry",
    );
    check(sys3(GETDENTS64, fd, at_mut(&mut b), 160) == 0, "at the end");
    seek(fd, 0, 0);
    check(
        sys3(GETDENTS64, fd, at_mut(&mut b), 8) == EINVAL,
        "no room for an entry",
    );
    check(
        sys3(GETDENTS64, fd, 16, 160) == EFAULT,
        "getdents64 to a bad pointer",
    );
    check(
        Names::of(fd).count == 42,
        "a failed getdents64 lost entries",
    );
    // removing what was read must not hide the rest
    seek(fd, 0, 0);
    let mut gone = 0;
    loop {
        let n = sys3(GETDENTS64, fd, at_mut(&mut b), 160);
        if n <= 0 {
            break;
        }
        let mut r = at(&b);
        let end = r + n as u64;
        while r < end {
            let name = string(r + 19);
            if name[0] != b'.' {
                check(sys3(UNLINKAT, fd, at(name), 0) == 0, "removing an entry");
                gone += 1;
            }
            r += load(r + 16) & 0xffff;
        }
    }
    check(gone == 40, "entries were passed over");
    close(fd);
    check(rmdir(b"l\0") == 0, "the directory is not empty");
    let file = must(b"f\0", WRONLY | CREAT);
    check(
        sys3(GETDENTS64, file, at_mut(&mut b), 160) == ENOTDIR,
        "getdents64 of a file",
    );
    close(file);
    check(unlink(b"f\0") == 0, "unlinkat");
}

fn errors(confined: bool) {
    check(open(b"\0", RDONLY) == ENOENT, "an empty path");
    check(
        sys4(OPENAT, CWD, 16, 0, 0) == EFAULT,
        "a path at a bad pointer",
    );
    check(
        open(b"\xff\0", RDWR | CREAT) == EILSEQ,
        "a name that is not text",
    );
    let mut long = [b'a'; 5000];
    long[4999] = 0;
    check(open(&long, RDONLY) == E2BIG_NAME, "a path that is too long");
    check(
        sys4(OPENAT, 99, p(b"x\0"), 0, 0) == EBADF,
        "a path from no descriptor",
    );
    check(
        sys4(OPENAT, 1, p(b"x\0"), 0, 0) == ENOTDIR,
        "a path from the console",
    );
    check(
        open(b"none/x\0", RDWR | CREAT) == ENOENT,
        "a directory that is not there",
    );
    check(open(b".\0", WRONLY) == EISDIR, "writing a directory");
    let mut b = [0u8; 8];
    let dir = must(b".\0", RDONLY);
    check(read(dir, &mut b) == EISDIR, "reading a directory");
    close(dir);
    // the end of a page without a NUL, and nothing after it
    let page = anon(0, 2 * PAGE, RW, PRIVATE) as u64;
    sys2(MUNMAP, page + PAGE, PAGE);
    store(page + PAGE - 8, u64::from_le_bytes(*b"aaaaaaaa"));
    check(
        sys4(OPENAT, CWD, page + PAGE - 8, 0, 0) == EFAULT,
        "a path without an end",
    );
    store(page + PAGE - 8, u64::from_le_bytes(*b"aaaaaa.\0"));
    check(
        sys4(OPENAT, CWD, page + PAGE - 8, 0, 0) == ENOENT,
        "a path at the end of memory",
    );
    if !confined {
        check(
            open(b"/lt-root/secret\0", RDONLY) == EACCES,
            "another user's file",
        );
        check(
            access(b"/lt-root/secret\0", 4) == EACCES,
            "faccessat of another user's file",
        );
        check(stat(b"/lt-root/secret\0").uid == 0, "it is there");
        check(
            open(b"/lt-root/x\0", RDWR | CREAT) == EACCES,
            "another user's directory",
        );
        check(
            unlink(b"/lt-root/secret\0") == EACCES,
            "removing another user's file",
        );
    }
}

/// Symbolic links, and the kernel's own directories next to the user's.
fn links_and_places() {
    let link = |to: &[u8], path: &[u8]| sys3(SYMLINKAT, p(to), CWD, p(path));
    let mut b = [0u8; 16];
    close(must(b"f\0", WRONLY | CREAT));
    check(
        link(b"f\0", b"s\0") == 0 && link(b"f\0", b"s\0") == EEXIST,
        "symlinkat",
    );
    let r = sys4(READLINKAT, CWD, p(b"s\0"), at_mut(&mut b), 16);
    check(r == 1 && b[0] == b'f', "readlinkat");
    check(
        sys4(READLINKAT, CWD, p(b"f\0"), at_mut(&mut b), 16) == EINVAL,
        "readlinkat of a file",
    );
    check(
        stat(b"s\0").mode & 0o170000 == 0o100000,
        "stat follows a link",
    );
    let itself = stat_with(b"s\0", 0x100).unwrap_or_default();
    check(itself.mode & 0o170000 == 0o120000, "AT_SYMLINK_NOFOLLOW");
    check(open(b"s\0", RDONLY | NOFOLLOW) == ELOOP, "O_NOFOLLOW");
    let named = must(b"s\0", PATH | NOFOLLOW);
    check(fstat(named).mode & 0o170000 == 0o120000, "a link by O_PATH");
    check(read(named, &mut b) == EBADF, "reading by O_PATH");
    close(named);
    check(
        link(b"loop\0", b"loop\0") == 0 && open(b"loop\0", RDONLY) == ELOOP,
        "a loop",
    );
    for name in [b"f\0".as_slice(), b"s\0", b"loop\0"] {
        check(unlink(name) == 0, "unlinkat");
    }

    let top = names(b"/\0");
    for name in [b"dev".as_slice(), b"proc", b"sys", b"lt", b"lt-root", b"."] {
        check(top.has(name), "/ is not complete");
    }
    // from the user's files into the kernel's, and back
    check(
        stat(b"../dev/null\0").rdev == 0x103,
        "out of a directory into /dev",
    );
    check(
        sys1(CHDIR, p(b"/dev\0")) == 0 && cwd_is(b"/dev\0"),
        "chdir to /dev",
    );
    check(stat(b"null\0").rdev == 0x103, "a file in /dev");
    check(
        sys1(CHDIR, p(b"../lt\0")) == 0 && cwd_is(b"/lt\0"),
        "back from /dev",
    );
    check(
        stat(b"/proc/self/cwd/.\0").ino == stat(b".\0").ino,
        "/proc/self/cwd",
    );
    let cross = sys4(RENAMEAT, CWD, p(b"/dev/null\0"), CWD, p(b"null\0"));
    check(cross == EXDEV, "renaming out of /dev");
    check(sys1(CHDIR, p(b"/\0")) == 0 && cwd_is(b"/\0"), "chdir to /");
    check(sys1(CHDIR, p(b"..\0")) == 0 && cwd_is(b"/\0"), ".. of /");
    check(stat(b"lt\0").uid == stat(b"/lt\0").uid, "a path from /");
    check(sys1(CHDIR, p(b"lt\0")) == 0, "chdir to a relative path");
}

/// Started in a directory that is not there: relative paths lead nowhere, and not somewhere else.
pub fn nowhere() {
    check(
        sys2(GETCWD, at(&[0u8; 64]), 64) == ENOENT,
        "getcwd of nowhere",
    );
    check(
        open(b"x\0", RDWR | CREAT) == ENOENT,
        "a file in no directory",
    );
    check(open(b"../lt\0", RDONLY) == ENOENT, "a way out of nowhere");
    check(
        stat(b"/lt\0").mode & 0o170000 == 0o40000,
        "an absolute path",
    );
    check(
        sys1(CHDIR, p(b"/lt\0")) == 0 && cwd_is(b"/lt\0"),
        "chdir from nowhere",
    );
}

/// Started by a shell: leaves a file in the shell's directory.
pub fn here() {
    let mut b = [0u8; 256];
    let n = sys2(GETCWD, at_mut(&mut b), 256);
    check(n > 1, "getcwd");
    let line = Line::new()
        .put(b"linuxprog: started in ")
        .put(&b[..n as usize - 1]);
    line.put(b"\n").print();
    let fd = must(b"from-linux\0", WRONLY | CREAT | EXCL);
    let text = b"written by a Linux program\n";
    check(write(fd, text) == text.len() as i64, "write");
}

/// What a program can do without a capability for files. Its working directory is /.
pub fn no_files() {
    check(cwd_is(b"/\0"), "the working directory");
    check(open(b"/etc/passwd\0", RDONLY) == ENOENT, "a file");
    check(open(b"/x\0", RDWR | CREAT) == ENOENT, "creating a file");
    check(open(b"x\0", RDWR | CREAT) == ENOENT, "creating a file in /");
    check(mkdir(b"/x\0") == ENOENT, "making a directory");
    check(
        sys1(CHDIR, p(b"/etc\0")) == ENOENT,
        "changing the directory",
    );
    let null = must(b"/dev/null\0", RDWR);
    check(write(null, b"abc") == 3, "/dev/null");
    close(null);
    check(sys1(CHDIR, p(b"/proc/self\0")) == 0, "/proc/self");
    check(access(b"stat\0", 4) == 0, "a file of the process");
}

/// The files the kernel makes up. Arguments: "special", then "random" if there is an entropy
/// source, then the pid of a process of another user.
pub fn special(s: &Start) {
    let mut b = [0xaau8; 64];
    let null = must(b"/dev/null\0", RDWR | CREAT | TRUNC);
    check(
        read(null, &mut b) == 0 && write(null, &b) == 64,
        "/dev/null",
    );
    let st = fstat(null);
    check(st.mode == 0o20666 && st.rdev == 0x103, "stat of /dev/null");
    let zero = must(b"/dev/zero\0", RDWR);
    check(read(zero, &mut b) == 64 && b == [0; 64], "/dev/zero");
    let full = must(b"/dev/full\0", RDWR);
    check(
        write(full, &b) == ENOSPC && read(full, &mut b) == 64,
        "/dev/full",
    );
    for name in [b"/dev/random\0".as_slice(), b"/dev/urandom\0"] {
        let fd = must(name, RDONLY);
        if s.arg(2) == b"random" {
            check(read(fd, &mut b) == 64 && b != [0; 64], "/dev/urandom");
            let long = anon(0, 3 * PAGE, RW, PRIVATE) as u64;
            check(
                sys3(READ, fd, long, 3 * PAGE) == 3 * PAGE as i64,
                "many random bytes",
            );
            check(load(long + 3 * PAGE - 8) != 0, "the last random bytes");
        } else {
            check(read(fd, &mut b) == EIO, "/dev/urandom without a source");
        }
        close(fd);
    }
    let dev = names(b"/dev\0");
    for name in [b"null".as_slice(), b"zero", b"full", b"random", b"urandom"] {
        check(dev.has(name), "a device is missing");
    }
    check(dev.count == 7, "/dev has something else");
    for path in [
        b"/dev/mem\0".as_slice(),
        b"/dev/kmem\0",
        b"/proc/kcore\0",
        b"/proc/kallsyms\0",
    ] {
        check(open(path, RDONLY) == ENOENT, "a file that must not exist");
    }
    check(open(b"/dev/new\0", RDWR | CREAT) == ENOENT, "a new device");
    check(unlink(b"/dev/null\0") == EPERM, "removing /dev/null");
    check(open(b"/proc/uptime\0", WRONLY) == EACCES, "writing /proc");

    let mut text = [0u8; 8192];
    let mut check_file = |path: &[u8], has: &[u8], what: &str| {
        let n = slurp(path, &mut text);
        check(contains(&text[..n], has), what);
        // where the kernel is would be of use to nobody but an attacker
        check(!contains(&text[..n], b"ffffff80"), "a kernel address");
    };
    check_file(b"/proc/meminfo\0", b"MemTotal: ", "/proc/meminfo");
    check_file(b"/proc/cpuinfo\0", b"processor\t: 0\n", "/proc/cpuinfo");
    check_file(b"/proc/stat\0", b"cpu0 ", "/proc/stat");
    check_file(b"/proc/uptime\0", b".", "/proc/uptime");
    check_file(b"/proc/version\0", b"Linux version ", "/proc/version");
    check_file(b"/proc/mounts\0", b" /proc proc ", "/proc/mounts");
    check_file(
        b"/proc/filesystems\0",
        b"nodev\tproc\n",
        "/proc/filesystems",
    );
    check_file(
        b"/sys/devices/system/cpu/online\0",
        b"0",
        "the CPUs that are online",
    );
    check_file(b"/proc/self/status\0", b"\nUid:\t", "/proc/self/status");
    check_file(b"/proc/self/statm\0", b" ", "/proc/self/statm");
    check_file(b"/proc/self/comm\0", b"linux\n", "/proc/self/comm");
    let me = Line::new().number(sys1(GETPID, 0) as u64);
    let me = &me.buf[..me.len];
    let n = slurp(b"/proc/self/stat\0", &mut text);
    check(
        text[..n].starts_with(me) && contains(&text[..n], b" (linux) R "),
        "/proc/self/stat",
    );
    let n = slurp(b"/proc/self/cmdline\0", &mut text);
    check(
        text[..n].starts_with(b"/t/linux\0special\0"),
        "/proc/self/cmdline",
    );
    // a text can be read in pieces, and again
    let fd = must(b"/proc/version\0", RDONLY);
    check(
        read(fd, &mut b[..5]) == 5 && &b[..5] == b"Linux",
        "a piece of a text",
    );
    check(
        read(fd, &mut b[..5]) == 5 && &b[..5] == b" vers",
        "the next piece",
    );
    check(
        seek(fd, 0, 0) == 0 && read(fd, &mut b[..5]) == 5 && &b[..5] == b"Linux",
        "again",
    );
    close(fd);

    let link =
        |path: &[u8], to: &mut [u8]| sys4(READLINKAT, CWD, p(path), at_mut(to), to.len() as u64);
    let mut to = [0u8; 64];
    let n = link(b"/proc/self\0", &mut to);
    check(n > 0 && &to[..n as usize] == me, "/proc/self");
    check(
        link(b"/proc/self/exe\0", &mut to) == 8 && to.starts_with(b"/t/linux"),
        "/proc/self/exe",
    );
    check(link(b"/proc/self/fd/1\0", &mut to) > 0, "/proc/self/fd/1");
    check(
        link(b"/proc/self/fd/99\0", &mut to) == ENOENT,
        "a descriptor that is not open",
    );
    let again = must(b"/proc/self/fd/1\0", WRONLY);
    check(
        fstat(again).rdev == 0x501,
        "opening a descriptor by its name",
    );
    close(again);
    let fds = names(b"/proc/self/fd\0");
    check(
        fds.has(b"1") && fds.has(b"2") && fds.count >= 5,
        "/proc/self/fd",
    );

    // other users' processes are not there
    let of = names(b"/proc\0");
    check(of.has(me) && of.has(b"self") && of.has(b"meminfo"), "/proc");
    let other = s.arg(3);
    check(
        !other.is_empty() && !of.has(other),
        "another user's process is listed",
    );
    let path = Line::new().put(b"/proc/").put(other);
    for end in [
        b"\0".as_slice(),
        b"/stat\0",
        b"/cmdline\0",
        b"/cwd\0",
        b"/fd\0",
    ] {
        let path = Line::new().put(&path.buf[..path.len]).put(end);
        check(
            open(&path.buf[..path.len], PATH) == ENOENT,
            "another user's process can be opened",
        );
    }
    let uid = Line::new()
        .put(b"\nUid:\t")
        .number(sys1(GETUID, 0) as u64)
        .put(b"\t");
    let mut seen = 0;
    for name in of.list().filter(|n| n[0].is_ascii_digit()) {
        let path = Line::new().put(b"/proc/").put(name).put(b"/status\0");
        // it can have ended meanwhile
        if access(&path.buf[..path.len], 4) == 0 {
            let n = slurp(&path.buf[..path.len], &mut text);
            check(
                contains(&text[..n], &uid.buf[..uid.len]),
                "a process of another user",
            );
            seen += 1;
        }
    }
    check(seen > 0, "no process in /proc");
}

fn fork() -> i64 {
    sys(CLONE, [SIGCHLD, 0, 0, 0, 0, 0])
}
/// Waits for a child: its pid and status word.
fn wait(pid: i64, options: u64) -> (i64, u32) {
    let mut status = 0u32;
    let r = sys4(WAIT4, pid as u64, at_mut(&mut status), options, 0);
    (r, status)
}
fn nap(ms: u64) {
    sys2(NANOSLEEP, at(&[ms / 1000, ms % 1000 * 1_000_000]), 0);
}

/// Forked processes: what they share and what not.
pub fn forks() {
    check(wait(-1, 0).0 == ECHILD, "waiting without children");
    check(
        sys(CLONE, [0x100 | SIGCHLD, 0, 0, 0, 0, 0]) == EINVAL,
        "CLONE_VM",
    );
    let fd = must(b"k\0", RDWR | CREAT);
    let own = must(b"k\0", RDONLY);
    let mut word = 0u32;
    let mut parent = 0u32;
    // CHILD_SETTID, CHILD_CLEARTID and PARENT_SETTID
    let flags = 0x130_0000 | SIGCHLD;
    let pid = sys(
        CLONE,
        [flags, 0, at_mut(&mut parent), 0, at_mut(&mut word), 0],
    );
    if pid == 0 {
        let me = sys1(GETPID, 0);
        let told = u64::from(core::hint::black_box(&word).to_owned());
        check(told == me as u64, "the child does not know its id");
        check(sys1(CHDIR, p(b"/\0")) == 0, "chdir in the child");
        check(write(fd, b"child ") == 6, "a write by the child");
        close(own);
        nap(50);
        exit(7)
    }
    check(pid > 0, "clone");
    check(parent as i64 == pid && word == 0, "the ids the parent sees");
    check(wait(-1, 1) == (0, 0), "WNOHANG while the child runs");
    check(
        wait(1 << 20, 0).0 == ECHILD,
        "waiting for a process that is no child",
    );
    check(wait(pid, 0) == (pid, 7 << 8), "wait4");
    check(wait(pid, 0).0 == ECHILD, "waiting twice");
    // one position for both; the directory and the descriptors are each one's own
    check(write(fd, b"parent") == 6, "a write by the parent");
    let mut b = [0u8; 16];
    check(
        read(own, &mut b) == 12 && b.starts_with(b"child parent"),
        "a shared position",
    );
    check(!cwd_is(b"/\0"), "the child moved its parent");
    close(own);

    let kill = |pid: i64, sig| sys2(KILL, pid as u64, sig);
    let pid = fork();
    if pid == 0 {
        loop {
            nap(1000);
        }
    }
    check(
        kill(pid, 0) == 0 && kill(pid, 99) == EINVAL,
        "kill that only asks",
    );
    check(kill(sys1(GETPPID, 0), 9) == EPERM, "killing the parent");
    check(kill(1 << 20, 9) == ESRCH && kill(pid, 9) == 0, "kill");
    check(wait(pid, 0) == (pid, 9), "the status of a killed process");
    let pid = fork();
    if pid == 0 {
        kill(sys1(GETPID, 0), 15);
        exit(1)
    }
    check(wait(pid, 0) == (pid, 15), "the status after SIGTERM");
    let pid = fork();
    if pid == 0 {
        store(0, 1);
        exit(1)
    }
    check(wait(pid, 0) == (pid, 11), "the status after a fault");
    let pid = fork();
    if pid == 0 {
        exit(137)
    }
    check(
        wait(-1, 0) == (pid, 137 << 8),
        "an exit status that looks like a kill",
    );
    close(fd);
    check(unlink(b"k\0") == 0, "unlinkat");
}

/// Ends and leaves a child behind, which uses the files a little later.
pub fn leave() {
    must(b".\0", RDONLY);
    if fork() == 0 {
        nap(400);
        let fd = must(b"late\0", WRONLY | CREAT);
        check(write(fd, b"x") == 1, "a write after the parent has ended");
        exit(0)
    }
}

/// Uses the files in several processes until it is ended from outside.
pub fn endless() {
    fork();
    fork();
    let fd = must(b"endless\0", RDWR | CREAT);
    let mut b = [0u8; 64];
    loop {
        sys4(PWRITE64, fd, at(&b), 64, 0);
        sys4(PREAD64, fd, at_mut(&mut b), 64, 0);
    }
}

const SHARED_FILES: u64 = 4;
const WORKERS: usize = 6;
/// Bytes of each shared file.
const SIZE: u64 = 160 * 1024;

/// What the shared file n holds at the word at this offset.
fn pattern(n: u64, offset: u64) -> u64 {
    (n + 1) << 56 | offset.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 8
}

struct Random(u64);
impl Random {
    fn next(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % below
    }
}

fn is_pattern(n: u64, offset: u64, at: u64, len: u64) -> bool {
    (0..len / 8).all(|i| load(at + 8 * i) == pattern(n, offset + 8 * i))
}

/// Reads and writes the shared files at random places and looks at every byte, until the word at
/// `stop` says so.
fn worker(files: &[u64; SHARED_FILES as usize], stop: u64) -> ! {
    let mut random = Random(sys1(GETPID, 0) as u64 * 0x1_0001 + 77);
    let buf = anon(0, SIZE, RW, PRIVATE) as u64;
    let mut name = *b"p0\0";
    while load(stop) == 0 {
        let n = random.next(SHARED_FILES);
        let offset = random.next(SIZE / 8) * 8;
        let len = (random.next(12_000) + 1) * 8;
        let len = len.min(SIZE - offset);
        match random.next(8) {
            0 | 1 => {
                for i in 0..len / 8 {
                    store(buf + 8 * i, pattern(n, offset + 8 * i));
                }
                let r = sys4(PWRITE64, files[n as usize], buf, len, offset);
                check(r == len as i64, "a write of a sharer");
            }
            2 => {
                name[1] = b'0' + n as u8;
                check(stat(&name).size == SIZE, "the size a sharer is told");
            }
            3 => {
                name[1] = b'0' + n as u8;
                let fd = must(&name, RDONLY);
                check(
                    seek(fd, offset as i64, 0) == offset as i64,
                    "lseek of a sharer",
                );
                check(sys3(READ, fd, buf, 512) >= 8, "read of a sharer");
                check(
                    is_pattern(n, offset, buf, 8),
                    "the answer to another process's request",
                );
                close(fd);
            }
            _ => {
                let r = sys4(PREAD64, files[n as usize], buf, len, offset);
                check(r == len as i64, "a read of a sharer");
                check(
                    is_pattern(n, offset, buf, len),
                    "the answer to another process's request",
                );
            }
        }
    }
    exit(42)
}

/// Processes that share a session are killed at random moments, also in the middle of a request. The
/// others must never take the answer to such a request for their own.
pub fn share() {
    let stop = anon(0, PAGE, RW, SHARED) as u64;
    let buf = anon(0, SIZE, RW, PRIVATE) as u64;
    let mut files = [0u64; SHARED_FILES as usize];
    let mut name = *b"p0\0";
    for n in 0..SHARED_FILES {
        name[1] = b'0' + n as u8;
        let fd = must(&name, RDWR | CREAT);
        for i in 0..SIZE / 8 {
            store(buf + 8 * i, pattern(n, 8 * i));
        }
        check(sys3(WRITE, fd, buf, SIZE) == SIZE as i64, "filling a file");
        files[n as usize] = fd;
    }
    let start = || match fork() {
        0 => worker(&files, stop),
        pid if pid > 0 => pid,
        _ => fail("fork of a sharer"),
    };
    let mut workers = [0i64; WORKERS];
    workers.iter_mut().for_each(|w| *w = start());
    let mut random = Random(0x1234_5678_9abc);
    for _ in 0..60 {
        nap(1 + random.next(12));
        let victim = &mut workers[random.next(WORKERS as u64) as usize];
        check(
            sys2(KILL, *victim as u64, 9) == 0,
            "a sharer ended by itself",
        );
        check(
            wait(*victim, 0) == (*victim, 9),
            "a sharer found something wrong",
        );
        *victim = start();
    }
    store(stop, 1);
    for w in workers {
        check(wait(w, 0) == (w, 42 << 8), "a sharer found something wrong");
    }
    for n in 0..SHARED_FILES {
        let r = sys4(PREAD64, files[n as usize], buf, SIZE, 0);
        check(
            r == SIZE as i64 && is_pattern(n, 0, buf, SIZE),
            "the files afterwards",
        );
        name[1] = b'0' + n as u8;
        check(unlink(&name) == 0, "unlinkat");
    }
}

/// Every call on files, in a process that may not send to the file service; and on processes, in one
/// that may not make or see any. The argument says which.
pub fn refused_files(s: &Start) {
    let x = p(b"/lt/x\0");
    let out = anon(0, PAGE, RW, PRIVATE) as u64;
    let list: &[(u64, [u64; 4])] = match s.arg(2) {
        b"files" => &[
            (OPENAT, [CWD, x, 0, 0]),
            (OPENAT, [CWD, x, RDWR | CREAT, 0o666]),
            (OPENAT, [CWD, x, PATH, 0]),
            (NEWFSTATAT, [CWD, x, out, 0]),
            (FACCESSAT, [CWD, x, 0, 0]),
            (READLINKAT, [CWD, x, out, 64]),
            (MKDIRAT, [CWD, x, 0o777, 0]),
            (UNLINKAT, [CWD, x, 0, 0]),
            (SYMLINKAT, [x, CWD, x, 0]),
            (LINKAT, [CWD, x, CWD, x]),
            (RENAMEAT, [CWD, x, CWD, x]),
            (RENAMEAT2, [CWD, x, CWD, x]),
            (CHDIR, [x, 0, 0, 0]),
            (FCHMODAT, [CWD, x, 0o600, 0]),
            (FCHOWNAT, [CWD, x, 1000, 1000]),
            (UTIMENSAT, [CWD, x, 0, 0]),
        ],
        b"processes" => &[(CLONE, [SIGCHLD, 0, 0, 0]), (KILL, [1 << 20, 9, 0, 0])],
        b"wait" => &[(WAIT4, [u64::MAX, 0, 0, 0])],
        _ => fail("an unknown list"),
    };
    for (n, a) in list {
        let r = sys(*n, [a[0], a[1], a[2], a[3], 0, 0]);
        if r != EPERM {
            Line::new()
                .put(b"linuxprog: FAILED: not refused: call ")
                .number(*n)
                .put(b"\n")
                .print();
            exit(1)
        }
    }
    // what is no business of the file service goes on
    check(open(b"/dev/null\0", RDWR) >= 0, "/dev/null");
    if s.arg(2) == b"processes" {
        // the caller itself is still there, and nobody else
        let of = names(b"/proc\0");
        let pids = of.list().filter(|n| n[0].is_ascii_digit()).count();
        check(pids == 1, "/proc without the authority to list processes");
    }
}
