//! The system calls a Linux program can make, and what each one needs.
//!
//! A Linux process is a Ferrite process: it has a class, a uid, a job with quotas and a syscall
//! filter. The filter and the authority table speak of Ferrite's calls, so each Linux call names the
//! Ferrite call that does the same thing, and is let through only if that one would be. A number
//! that is not in the table is no call here: ENOSYS, which programs are written to expect.
use core::sync::atomic::{AtomicU64, Ordering};

/// The Ferrite calls whose authority Linux calls need (numbers as in the kernel's `syscall` module;
/// the tests compare them with the sandbox's table).
pub mod ferrite {
    macro_rules! ferrite {
        ($($name:ident = $number:literal),* $(,)?) => {
            $(pub const $name: u64 = $number;)*
            pub const ALL: &[(u64, &str)] = &[$(($number, stringify!($name))),*];
        };
    }
    ferrite! {
        WRITE = 1,
        EXIT = 2,
        YIELD = 3,
        GETPID = 4,
        UPTIME = 5,
        SEND = 7,
        RECV = 8,
        SHM_CREATE = 9,
        WAIT = 14,
        SLEEP = 15,
        PS = 17,
        KILL = 16,
        SANDBOX_INFO = 21,
        MMAP = 34,
        MUNMAP = 36,
        MPROTECT = 37,
        GETRANDOM = 50,
        CLOCK = 51,
        FORK = 53,
    }

    /// What it takes to ask the file service something.
    pub const FILES: &[u64] = &[SEND, RECV];
    /// What is open can be a file, or one of the kernel's own that tells what another call does.
    pub const READS: &[u64] = &[SEND, RECV, PS, GETRANDOM, UPTIME];
    pub const WRITES: &[u64] = &[SEND, RECV, WRITE];
    /// A path can also lead to the processes, or be about a file that is not in the service.
    pub const PATHS: &[u64] = &[SEND, RECV, PS];
}

/// What a call needs of its caller before it is looked at.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Needs {
    /// Nothing: it only concerns state of the Linux layer that belongs to the process itself, or
    /// facts that are the same for everyone.
    Nothing,
    /// The authority of this Ferrite call.
    Call(u64),
    /// The authority of one or more of these; which ones depends on the arguments, or the refusal has
    /// to be reported in the call's own way, so its handler asks.
    Handler(&'static [u64]),
}

macro_rules! calls {
    ($($number:literal $id:ident $name:literal $needs:expr;)*) => {
        /// A Linux system call this system has.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum Call { $($id),* }

        /// Every call, by number.
        pub const TABLE: &[(u32, Call)] = &[$(($number, Call::$id)),*];

        impl Call {
            /// The call with this number, if there is one.
            pub fn from_number(number: u32) -> Option<Call> {
                match number { $($number => Some(Call::$id),)* _ => None }
            }
            /// Its name in Linux.
            pub fn name(self) -> &'static str {
                match self { $(Self::$id => $name),* }
            }
            pub fn needs(self) -> Needs {
                use Needs::*;
                match self { $(Self::$id => $needs),* }
            }
        }
    };
}

calls! {
    17 Getcwd "getcwd" Handler(ferrite::FILES);
    23 Dup "dup" Nothing;
    24 Dup3 "dup3" Nothing;
    25 Fcntl "fcntl" Nothing;
    29 Ioctl "ioctl" Nothing;
    34 Mkdirat "mkdirat" Handler(ferrite::FILES);
    35 Unlinkat "unlinkat" Handler(ferrite::FILES);
    36 Symlinkat "symlinkat" Handler(ferrite::FILES);
    37 Linkat "linkat" Handler(ferrite::FILES);
    38 Renameat "renameat" Handler(ferrite::FILES);
    46 Ftruncate "ftruncate" Handler(ferrite::FILES);
    48 Faccessat "faccessat" Handler(ferrite::PATHS);
    49 Chdir "chdir" Handler(ferrite::PATHS);
    50 Fchdir "fchdir" Handler(ferrite::FILES);
    52 Fchmod "fchmod" Handler(ferrite::FILES);
    53 Fchmodat "fchmodat" Handler(ferrite::FILES);
    54 Fchownat "fchownat" Handler(ferrite::FILES);
    55 Fchown "fchown" Handler(ferrite::FILES);
    56 Openat "openat" Handler(ferrite::PATHS);
    // closing is always possible
    57 Close "close" Nothing;
    61 Getdents64 "getdents64" Handler(ferrite::PATHS);
    62 Lseek "lseek" Handler(ferrite::FILES);
    // which one it takes depends on what is open: a file, the console or a file of the kernel's own
    63 Read "read" Handler(ferrite::READS);
    64 Write "write" Handler(ferrite::WRITES);
    65 Readv "readv" Handler(ferrite::READS);
    66 Writev "writev" Handler(ferrite::WRITES);
    67 Pread64 "pread64" Handler(ferrite::READS);
    68 Pwrite64 "pwrite64" Handler(ferrite::WRITES);
    78 Readlinkat "readlinkat" Handler(ferrite::PATHS);
    79 Newfstatat "newfstatat" Handler(ferrite::PATHS);
    80 Fstat "fstat" Handler(ferrite::PATHS);
    // every write has reached the disk when it returns: these three have nothing to do
    81 Sync "sync" Nothing;
    82 Fsync "fsync" Nothing;
    83 Fdatasync "fdatasync" Nothing;
    88 Utimensat "utimensat" Handler(ferrite::FILES);
    93 Exit "exit" Call(ferrite::EXIT);
    94 ExitGroup "exit_group" Call(ferrite::EXIT);
    96 SetTidAddress "set_tid_address" Call(ferrite::GETPID);
    99 SetRobustList "set_robust_list" Nothing;
    101 Nanosleep "nanosleep" Call(ferrite::SLEEP);
    113 ClockGettime "clock_gettime" Handler(&[ferrite::CLOCK, ferrite::UPTIME]);
    114 ClockGetres "clock_getres" Nothing;
    115 ClockNanosleep "clock_nanosleep" Call(ferrite::SLEEP);
    124 SchedYield "sched_yield" Call(ferrite::YIELD);
    129 Kill "kill" Call(ferrite::KILL);
    160 Uname "uname" Nothing;
    166 Umask "umask" Nothing;
    169 Gettimeofday "gettimeofday" Call(ferrite::CLOCK);
    172 Getpid "getpid" Call(ferrite::GETPID);
    173 Getppid "getppid" Call(ferrite::GETPID);
    174 Getuid "getuid" Call(ferrite::SANDBOX_INFO);
    175 Geteuid "geteuid" Call(ferrite::SANDBOX_INFO);
    176 Getgid "getgid" Handler(ferrite::FILES);
    177 Getegid "getegid" Handler(ferrite::FILES);
    178 Gettid "gettid" Call(ferrite::GETPID);
    // a refusal must read as "the break did not move": an error number is a high address to a C library
    214 Brk "brk" Handler(&[ferrite::MMAP, ferrite::MUNMAP]);
    215 Munmap "munmap" Call(ferrite::MUNMAP);
    220 Clone "clone" Call(ferrite::FORK);
    // shared memory is created for a shared mapping
    222 Mmap "mmap" Handler(&[ferrite::MMAP, ferrite::SHM_CREATE]);
    226 Mprotect "mprotect" Call(ferrite::MPROTECT);
    260 Wait4 "wait4" Call(ferrite::WAIT);
    261 Prlimit64 "prlimit64" Nothing;
    276 Renameat2 "renameat2" Handler(ferrite::FILES);
    278 Getrandom "getrandom" Call(ferrite::GETRANDOM);
}

/// How many numbers [Seen] tells apart. Linux's end well below it.
const TRACKED: u32 = 512;

/// Which numbers without a call have been seen, so that each is reported once and a program cannot
/// fill the log by calling them in a loop. All numbers from [TRACKED] up count as one.
pub struct Seen([AtomicU64; TRACKED as usize / 64 + 1]);

impl Seen {
    pub const fn new() -> Seen {
        Seen([const { AtomicU64::new(0) }; TRACKED as usize / 64 + 1])
    }

    /// Is this the first time `number` is seen? True once for each, whichever CPU asks.
    pub fn first(&self, number: u32) -> bool {
        let n = number.min(TRACKED);
        let bit = 1 << (n % 64);
        self.0[n as usize / 64].fetch_or(bit, Ordering::Relaxed) & bit == 0
    }
}

impl Default for Seen {
    fn default() -> Seen {
        Seen::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sandbox::authority;

    #[test]
    fn the_table_is_sorted_and_agrees_with_the_lookup() {
        assert!(TABLE.windows(2).all(|w| w[0].0 < w[1].0));
        for &(number, call) in TABLE {
            assert_eq!(Call::from_number(number), Some(call), "{}", call.name());
        }
        let known = (0..100_000).filter(|n| Call::from_number(*n).is_some());
        assert_eq!(known.count(), TABLE.len());
        assert_eq!(Call::from_number(u32::MAX), None);
    }

    #[test]
    fn the_ferrite_calls_are_the_ones_the_sandbox_knows() {
        for &(number, name) in ferrite::ALL {
            let rule = authority::lookup(number).unwrap_or_else(|| panic!("no call {number}"));
            assert_eq!(rule.name, name);
        }
    }

    #[test]
    fn every_need_is_a_ferrite_call() {
        let known = |n: &u64| ferrite::ALL.iter().any(|(f, _)| f == n);
        for &(_, call) in TABLE {
            match call.needs() {
                Needs::Nothing => {}
                Needs::Call(n) => assert!(known(&n), "{}", call.name()),
                Needs::Handler(any) => {
                    assert!(!any.is_empty() && any.iter().all(known), "{}", call.name())
                }
            }
        }
    }

    #[test]
    fn what_writes_sleeps_or_maps_is_not_free() {
        for (call, need) in [
            (Call::Clone, ferrite::FORK),
            (Call::Wait4, ferrite::WAIT),
            (Call::Kill, ferrite::KILL),
            (Call::Nanosleep, ferrite::SLEEP),
            (Call::ClockNanosleep, ferrite::SLEEP),
            (Call::Munmap, ferrite::MUNMAP),
            (Call::Mprotect, ferrite::MPROTECT),
            (Call::Getrandom, ferrite::GETRANDOM),
        ] {
            assert_eq!(call.needs(), Needs::Call(need), "{}", call.name());
        }
        // what is written can go to the console or to the file service
        for call in [Call::Write, Call::Writev, Call::Pwrite64] {
            let Needs::Handler(needs) = call.needs() else {
                panic!("{} is free", call.name())
            };
            assert!(needs.contains(&ferrite::WRITE) && needs.contains(&ferrite::SEND));
        }
    }

    #[test]
    fn a_number_is_new_once() {
        let seen = Seen::new();
        for n in [0, 63, 64, 293, 511] {
            assert!(seen.first(n), "{n}");
            assert!(!seen.first(n), "{n} again");
        }
        assert!(seen.first(1));
        // everything beyond the table shares one report
        assert!(seen.first(512));
        assert!(!seen.first(513) && !seen.first(u32::MAX));
    }
}
