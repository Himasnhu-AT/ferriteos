//! What the text files of /proc and /sys say, from facts the kernel collects.
//!
//! A program's name can be anything but a control character that is not escaped: these files are read by
//! programs that split them into lines and words, and end up on terminals.
use alloc::string::String;
use core::fmt::{self, Write};

/// Ticks per second in the files of /proc, which every program takes for granted.
pub const USER_HZ: u64 = 100;
/// Most characters of a name in /proc.
const NAME: usize = 15;

/// What is told about a process.
#[derive(Clone, Debug, Default)]
pub struct Process {
    pub pid: u32,
    /// 0 if there is none the reader may see.
    pub parent: u32,
    pub uid: u32,
    /// The last part of the path or name it was started by.
    pub name: String,
    /// R, S or D as on Linux.
    pub state: u8,
    pub threads: u32,
    /// CPU time in units of [USER_HZ].
    pub ticks: u64,
    /// Pages of address space and of memory.
    pub pages: u64,
    pub resident: u64,
}

/// A name without anything that would end a line, a word in parentheses or a terminal's good mood.
struct Name<'a>(&'a str);

impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let last = self.0.rsplit('/').next().unwrap_or("");
        for c in last.chars().take(NAME) {
            match c {
                '\\' => f.write_str("\\\\")?,
                c if c.is_control() => write!(f, "\\{:03o}", u32::from(c))?,
                c => f.write_char(c)?,
            }
        }
        Ok(())
    }
}

/// Adds to a text. Writing to a string cannot fail.
macro_rules! add {
    ($to:expr, $($what:tt)*) => { let _ = writeln!($to, $($what)*); };
}

impl Process {
    pub fn comm(&self) -> String {
        alloc::format!("{}\n", Name(&self.name))
    }

    /// The 52 fields of /proc/PID/stat. What does not exist here is 0, as Linux says it too.
    pub fn stat(&self) -> String {
        let mut s = alloc::format!("{} ({}) {}", self.pid, Name(&self.name), self.state as char);
        let field = |n: u32| match n {
            4 => u64::from(self.parent),
            // process group and session: a process is one of its own
            5 | 6 => u64::from(self.pid),
            14 => self.ticks,
            18 => 20, // priority
            20 => u64::from(self.threads),
            23 => self.pages * 4096,
            24 => self.resident,
            25 => u64::MAX, // limit on the memory
            38 => 17,       // the signal its parent gets: SIGCHLD
            _ => 0,
        };
        for n in 4..=52 {
            match n {
                // no terminal
                8 => s.push_str(" -1"),
                n => {
                    let _ = write!(s, " {}", field(n));
                }
            }
        }
        s.push('\n');
        s
    }

    pub fn statm(&self) -> String {
        let (all, resident) = (self.pages, self.resident);
        alloc::format!("{all} {resident} 0 0 0 {all} 0\n")
    }

    pub fn status(&self) -> String {
        let mut s = String::new();
        let state = match self.state {
            b'R' => "R (running)",
            b'D' => "D (disk sleep)",
            _ => "S (sleeping)",
        };
        let uid = self.uid;
        add!(s, "Name:\t{}", Name(&self.name));
        add!(s, "State:\t{state}");
        add!(s, "Tgid:\t{}", self.pid);
        add!(s, "Pid:\t{}", self.pid);
        add!(s, "PPid:\t{}", self.parent);
        add!(s, "Uid:\t{uid}\t{uid}\t{uid}\t{uid}");
        add!(s, "VmSize:\t{:8} kB", self.pages * 4);
        add!(s, "VmRSS:\t{:8} kB", self.resident * 4);
        add!(s, "Threads:\t{}", self.threads);
        s
    }
}

/// /proc/meminfo, from numbers of pages.
pub fn meminfo(total: u64, free: u64) -> String {
    let mut s = String::new();
    // no memory is kept that could be given back, and none is swapped out
    for (name, pages) in [
        ("MemTotal:", total),
        ("MemFree:", free),
        ("MemAvailable:", free),
        ("Buffers:", 0),
        ("Cached:", 0),
        ("SwapTotal:", 0),
        ("SwapFree:", 0),
    ] {
        add!(s, "{name:<15} {:>8} kB", pages * 4);
    }
    s
}

/// /proc/uptime: seconds since the start, and seconds that CPUs had nothing to do.
pub fn uptime(ms: u64, idle_ms: u64) -> String {
    let secs = |ms: u64| (ms / 1000, ms % 1000 / 10);
    let ((up, up_part), (idle, idle_part)) = (secs(ms), secs(idle_ms));
    alloc::format!("{up}.{up_part:02} {idle}.{idle_part:02}\n")
}

/// /proc/stat: for each CPU the time it was busy and idle, in units of [USER_HZ].
pub fn stat(cpus: &[(u64, u64)], booted: u64) -> String {
    let mut s = String::new();
    let (busy, idle) = cpus.iter().fold((0, 0), |a, c| (a.0 + c.0, a.1 + c.1));
    add!(s, "cpu  {busy} 0 0 {idle} 0 0 0 0 0 0");
    for (n, (busy, idle)) in cpus.iter().enumerate() {
        add!(s, "cpu{n} {busy} 0 0 {idle} 0 0 0 0 0 0");
    }
    add!(s, "btime {booted}");
    s
}

pub fn cpuinfo(cpus: usize) -> String {
    let mut s = String::new();
    for n in 0..cpus {
        add!(s, "processor\t: {n}");
        add!(s, "CPU architecture: 8\n");
    }
    s
}

/// The numbers of the first `cpus` CPUs, as in /sys/devices/system/cpu.
pub fn cpus(cpus: usize) -> String {
    match cpus {
        0 | 1 => String::from("0\n"),
        n => alloc::format!("0-{}\n", n - 1),
    }
}

pub fn version() -> String {
    String::from("Linux version 6.1.0-ferrite (Ferrite) #1 Ferrite\n")
}

/// What is mounted: the file service's tree and the ones the kernel makes up.
pub const MOUNTS: &str = "\
ferrite / ferrite rw 0 0
devtmpfs /dev devtmpfs rw,nosuid 0 0
proc /proc proc ro,nosuid,nodev,noexec 0 0
sysfs /sys sysfs ro,nosuid,nodev,noexec 0 0
";

pub const FILESYSTEMS: &str = "\
nodev\tproc
nodev\tsysfs
nodev\tdevtmpfs
\tferrite
";

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn process(name: &str) -> Process {
        Process {
            pid: 512,
            parent: 501,
            uid: 1000,
            name: name.into(),
            state: b'S',
            threads: 3,
            ticks: 42,
            pages: 100,
            resident: 25,
        }
    }

    #[test]
    fn stat_has_every_field_in_its_place() {
        let s = process("/bin/a.out").stat();
        assert!(s.ends_with('\n') && s.lines().count() == 1);
        let f: Vec<&str> = s.split_whitespace().collect();
        assert_eq!(f.len(), 52);
        assert_eq!(&f[..5], ["512", "(a.out)", "S", "501", "512"]);
        let at = |n: usize| f[n - 1];
        assert_eq!((at(14), at(20)), ("42", "3"));
        assert_eq!((at(23), at(24)), ("409600", "25"));
    }

    #[test]
    fn a_name_cannot_forge_a_line() {
        let p = process("x\nUid:\t0\x1b[2J\\");
        for text in [p.comm(), p.stat()] {
            assert_eq!(text.lines().count(), 1, "{text:?}");
        }
        let status = p.status();
        assert!(
            status.starts_with("Name:\tx\\012Uid:\\0110\\033[2J\\\\\n"),
            "{status}"
        );
        assert_eq!(status.lines().filter(|l| l.starts_with("Uid:")).count(), 1);
        // the escapes of a longer name do not make it longer than a name may be
        assert_eq!(process(&"n".repeat(100)).comm().len(), NAME + 1);
        assert!(
            !process("a\u{85}b\u{7f}")
                .comm()
                .trim_end()
                .contains(char::is_control)
        );
    }

    #[test]
    fn numbers_are_written_as_programs_read_them() {
        assert_eq!(uptime(61_239, 5), "61.23 0.00\n");
        assert_eq!(cpus(1), "0\n");
        assert_eq!(cpus(4), "0-3\n");
        let m = meminfo(1000, 10);
        assert!(
            m.contains("MemTotal:           4000 kB\n")
                && m.contains("MemFree:              40 kB\n"),
            "{m}"
        );
        let s = stat(&[(1, 2), (3, 4)], 9);
        assert!(s.starts_with("cpu  4 0 0 6 "), "{s}");
        assert!(s.contains("\ncpu1 3 0 0 4 ") && s.contains("\nbtime 9\n"));
        assert_eq!(cpuinfo(2).matches("processor").count(), 2);
        for line in MOUNTS.lines() {
            assert_eq!(line.split(' ').count(), 6);
        }
    }
}
