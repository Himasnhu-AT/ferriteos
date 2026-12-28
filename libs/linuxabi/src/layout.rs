//! Structures that calls fill in, and the numbers in them.
use crate::errno::{EINVAL, Errno};

/// Writes little-endian fields one after the other; [Fields::pad] skips to an offset.
struct Fields<const N: usize> {
    out: [u8; N],
    at: usize,
}

impl<const N: usize> Fields<N> {
    fn new() -> Fields<N> {
        Fields { out: [0; N], at: 0 }
    }
    fn put(mut self, bytes: &[u8]) -> Fields<N> {
        self.out[self.at..self.at + bytes.len()].copy_from_slice(bytes);
        self.at += bytes.len();
        self
    }
    fn u32(self, v: u32) -> Fields<N> {
        self.put(&v.to_le_bytes())
    }
    fn u64(self, v: u64) -> Fields<N> {
        self.put(&v.to_le_bytes())
    }
    fn pad(mut self, to: usize) -> Fields<N> {
        assert!(to >= self.at && to <= N);
        self.at = to;
        self
    }
}

/// Bytes of a `struct stat`.
pub const STAT: usize = 128;
/// Bytes of a `struct utsname`: six fields of 65 bytes.
pub const UTSNAME: usize = 6 * 65;
/// Bytes of a `struct iovec`.
pub const IOVEC: usize = 16;
/// Most entries one readv or writev call takes.
pub const IOV_MAX: u64 = 1024;
/// Bytes of a `struct robust_list_head`.
pub const ROBUST_LIST_HEAD: u64 = 24;

/// Bytes of a `struct rusage`.
pub const RUSAGE: usize = 144;

/// File type bits of a mode.
pub const S_IFCHR: u32 = 0o020000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;

/// Flags of newfstatat.
pub const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
pub const AT_NO_AUTOMOUNT: u64 = 0x800;
pub const AT_EMPTY_PATH: u64 = 0x1000;

/// What `struct stat` says about a file.
#[derive(Clone, Copy, Default, Debug)]
pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: u64,
    pub blksize: u32,
    /// In units of 512 bytes.
    pub blocks: u64,
    /// Seconds since 1970.
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
}

impl Stat {
    pub fn encode(&self) -> [u8; STAT] {
        Fields::new()
            .u64(self.dev)
            .u64(self.ino)
            .u32(self.mode)
            .u32(self.nlink)
            .u32(self.uid)
            .u32(self.gid)
            .u64(self.rdev)
            .pad(48)
            .u64(self.size)
            .u32(self.blksize)
            .pad(64)
            .u64(self.blocks)
            .u64(self.atime)
            .pad(88)
            .u64(self.mtime)
            .pad(104)
            .u64(self.ctime)
            .out
    }
}

/// A device number.
pub const fn makedev(major: u32, minor: u32) -> u64 {
    (minor & 0xff) as u64 | (major as u64) << 8 | ((minor & !0xff) as u64) << 12
}

/// What uname says. The release is that of the Linux whose calls are followed here: C libraries
/// refuse to run on one older than they were built for, and look for features by it.
pub fn utsname() -> [u8; UTSNAME] {
    let mut f = Fields::new();
    let fields = [
        "Linux",
        "ferrite",
        "6.1.0-ferrite",
        "#1 Ferrite",
        "aarch64",
        "(none)",
    ];
    for (i, field) in fields.into_iter().enumerate() {
        f = f.pad(i * 65).put(field.as_bytes());
    }
    f.out
}

/// "No limit" in a `struct rlimit64`.
pub const RLIM_INFINITY: u64 = u64::MAX;
/// How many resources there are.
const RLIM_NLIMITS: u32 = 16;

/// The limits this system really has.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Bytes of stack.
    pub stack: u64,
    /// Processes of a job.
    pub processes: u64,
    /// Open files of a process.
    pub files: u64,
}

/// The limit on a resource, which is the soft and the hard one: they are fixed.
pub fn rlimit(resource: u32, l: &Limits) -> Result<u64, Errno> {
    match resource {
        3 => Ok(l.stack),
        4 => Ok(0), // CORE: none are written
        6 => Ok(l.processes),
        7 => Ok(l.files),
        13 | 14 => Ok(0), // NICE, RTPRIO: priorities cannot be raised
        0..RLIM_NLIMITS => Ok(RLIM_INFINITY),
        _ => Err(EINVAL),
    }
}

/// A `struct rlimit64` with this as both limits.
pub fn rlimit_encode(limit: u64) -> [u8; 16] {
    Fields::new().u64(limit).u64(limit).out
}

/// Flags of getrandom.
pub const GRND_NONBLOCK: u64 = 1;
const GRND_RANDOM: u64 = 2;
const GRND_INSECURE: u64 = 4;

/// Are these flags getrandom takes?
pub fn getrandom_flags(flags: u64) -> Result<(), Errno> {
    let both = GRND_RANDOM | GRND_INSECURE;
    if flags & !(GRND_NONBLOCK | both) != 0 || flags & both == both {
        return Err(EINVAL);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stat_has_every_field_in_its_place() {
        let b = Stat {
            dev: 1,
            ino: 2,
            mode: 3,
            nlink: 4,
            uid: 5,
            gid: 6,
            rdev: 7,
            size: 8,
            blksize: 9,
            blocks: 10,
            atime: 11,
            mtime: 12,
            ctime: 13,
        }
        .encode();
        let mut want = [0u8; 128];
        for (at, v) in [
            (0, 1),
            (8, 2),
            (16, 3),
            (20, 4),
            (24, 5),
            (28, 6),
            (32, 7),
            (48, 8),
            (56, 9),
            (64, 10),
            (72, 11),
            (88, 12),
            (104, 13),
        ] {
            want[at] = v;
        }
        assert_eq!(b, want);
    }

    #[test]
    fn device_numbers() {
        assert_eq!(makedev(5, 1), 0x501);
        assert_eq!(makedev(1, 3), 0x103);
        assert_eq!(makedev(136, 300), 0x10_882c);
    }

    #[test]
    fn uname_fields_are_terminated() {
        let u = utsname();
        let field = |i: usize| {
            let f = &u[i * 65..(i + 1) * 65];
            let end = f.iter().position(|b| *b == 0).expect("terminated");
            core::str::from_utf8(&f[..end]).unwrap()
        };
        assert_eq!((field(0), field(4)), ("Linux", "aarch64"));
        assert!(field(2).starts_with("6.1.0"));
    }

    #[test]
    fn limits_by_number() {
        let l = Limits {
            stack: 8 << 20,
            processes: 32,
            files: 3,
        };
        assert_eq!(rlimit(3, &l), Ok(8 << 20));
        assert_eq!((rlimit(6, &l), rlimit(7, &l)), (Ok(32), Ok(3)));
        assert_eq!(rlimit(4, &l), Ok(0));
        assert_eq!(rlimit(9, &l), Ok(RLIM_INFINITY));
        assert_eq!(rlimit(15, &l), Ok(RLIM_INFINITY));
        assert_eq!(rlimit(16, &l), Err(EINVAL));
        assert_eq!(rlimit_encode(1)[8], 1);
    }

    #[test]
    fn getrandom_takes_the_flags_linux_takes() {
        for f in [0, 1, 2, 3, 4, 5] {
            assert_eq!(getrandom_flags(f), Ok(()), "{f}");
        }
        for f in [6, 7, 8, 1 << 40] {
            assert_eq!(getrandom_flags(f), Err(EINVAL), "{f}");
        }
    }
}
