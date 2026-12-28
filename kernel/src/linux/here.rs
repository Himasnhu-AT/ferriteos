//! The files the kernel makes up for Linux programs: /dev, /proc and /sys ([linuxabi::tree]).
//!
//! What they say about processes follows the rule of the process list ([sandbox::may_see]): a process
//! that the reader may not see is not there. Nothing here names a kernel address.
use super::{files, in_process, may};
use crate::sched;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use linuxabi::calls::ferrite;
use linuxabi::errno::*;
use linuxabi::files::Kind;
use linuxabi::layout::{self, Stat};
use linuxabi::proc::{self as text, USER_HZ};
use linuxabi::tree::{self, About, Device, Dir, Link, Node, Text};

/// Linux programs know a process by its id and this.
const PID_BASE: u32 = 500;

fn me() -> u32 {
    PID_BASE + sched::current_pid()
}

/// The processes the caller may see, or the one with this pid.
fn processes(pid: Option<u32>) -> Result<Vec<sched::Seen>, Errno> {
    // what a process may know of itself needs no authority
    if pid != Some(me()) {
        may(ferrite::PS)?;
    }
    let id = match pid.map(|p| p.checked_sub(PID_BASE)) {
        None => None,
        Some(Some(id)) => Some(id),
        Some(None) => return Ok(Vec::new()),
    };
    Ok(sched::visible(id))
}

fn process(pid: u32) -> Result<sched::Seen, Errno> {
    processes(Some(pid))?.pop().ok_or(ENOENT)
}

/// ENOENT if the process this is about is not there, or may not be seen.
pub fn exists(node: Node) -> Result<(), Errno> {
    match node {
        Node::Process(pid) | Node::About(pid, _) | Node::Fds(pid) => process(pid).map(drop),
        Node::Link(pid, Link::Fd(_)) if pid == me() => target(node).map(drop),
        Node::Link(pid, _) => process(pid).map(drop),
        Node::Dir(_) | Node::Device(_) | Node::Text(_) | Node::ToSelf | Node::ToMounts => Ok(()),
    }
}

/// What a process has open is shown to itself only.
pub fn may_read(node: Node) -> Result<(), Errno> {
    match node {
        Node::Fds(pid) if pid != me() => Err(EACCES),
        _ => Ok(()),
    }
}

/// The path of a file.
pub fn path(node: Node) -> String {
    let named = |dir: &str, entries: &[(&str, Node)]| {
        let found = entries.iter().find(|e| e.1 == node);
        alloc::format!("{dir}/{}", found.map_or("", |e| e.0))
    };
    match node {
        Node::Dir(Dir::Dev) => String::from("/dev"),
        Node::Dir(Dir::Proc) => String::from("/proc"),
        Node::Dir(Dir::Sys) => String::from("/sys"),
        Node::Dir(Dir::Devices) => named("/sys", Dir::Sys.entries()),
        Node::Dir(Dir::System) => named("/sys/devices", Dir::Devices.entries()),
        Node::Dir(Dir::Cpu) => named("/sys/devices/system", Dir::System.entries()),
        Node::Device(_) => named("/dev", Dir::Dev.entries()),
        Node::Text(Text::CpusOnline | Text::CpusPresent) => {
            named("/sys/devices/system/cpu", Dir::Cpu.entries())
        }
        Node::Text(_) | Node::ToSelf | Node::ToMounts => named("/proc", Dir::Proc.entries()),
        Node::Process(pid) => alloc::format!("/proc/{pid}"),
        Node::Link(pid, Link::Fd(fd)) => alloc::format!("/proc/{pid}/fd/{fd}"),
        Node::About(pid, _) | Node::Link(pid, _) | Node::Fds(pid) => {
            named(&alloc::format!("/proc/{pid}"), &tree::of_process(pid))
        }
    }
}

/// Where a link leads.
pub fn target(node: Node) -> Result<String, Errno> {
    match node {
        Node::ToSelf => Ok(me().to_string()),
        Node::ToMounts => Ok(String::from("self/mounts")),
        Node::Link(pid, link) if pid == me() => files::link_target(link),
        Node::Link(pid, _) => process(pid).and(Err(EACCES)),
        _ => Err(EINVAL),
    }
}

/// The entries of a directory: number, kind and name.
pub fn entries(dir: Node) -> Result<Vec<(u64, Kind, String)>, Errno> {
    exists(dir)?;
    may_read(dir)?;
    let parent = match dir {
        Node::Fds(pid) => Node::Process(pid),
        Node::Process(_) => Node::Dir(Dir::Proc),
        node => node,
    };
    let mut all = alloc::vec![
        (dir.ino(), Kind::Directory, String::from(".")),
        (parent.ino(), Kind::Directory, String::from("..")),
    ];
    let mut add = |name: &str, node: Node| {
        let kind = match node {
            n if n.is_dir() => Kind::Directory,
            n if n.is_link() => Kind::Link,
            Node::Device(_) => Kind::Char,
            _ => Kind::File,
        };
        all.push((node.ino(), kind, String::from(name)));
    };
    match dir {
        Node::Dir(d) => {
            d.entries().iter().for_each(|(name, node)| add(name, *node));
            if d == Dir::Proc {
                // without the authority to list processes there is still the caller
                let seen = processes(None).or_else(|_| processes(Some(me())))?;
                let mut pids: Vec<u32> = seen.iter().map(|p| PID_BASE + p.id).collect();
                pids.sort_unstable();
                pids.iter()
                    .for_each(|pid| add(&pid.to_string(), Node::Process(*pid)));
            }
        }
        Node::Process(pid) => {
            let entries = tree::of_process(pid);
            entries.iter().for_each(|(name, node)| add(name, *node));
        }
        Node::Fds(pid) => {
            for fd in in_process(|p| Ok(p.files.descriptors()))? {
                add(&fd.to_string(), Node::Link(pid, Link::Fd(fd)));
            }
        }
        _ => return Err(ENOTDIR),
    }
    Ok(all)
}

/// What stat says about the console.
pub fn console() -> Stat {
    Stat {
        dev: layout::makedev(0, 5),
        ino: 1,
        mode: layout::S_IFCHR | 0o620,
        nlink: 1,
        rdev: layout::makedev(5, 1),
        blksize: 4096,
        ..Default::default()
    }
}

pub fn stat(node: Node) -> Result<Stat, Errno> {
    exists(node)?;
    // to root, but what is about a process belongs to its user
    let uid = match node {
        Node::Process(pid) | Node::About(pid, _) | Node::Link(pid, _) | Node::Fds(pid) => {
            process(pid)?.uid
        }
        _ => 0,
    };
    let (mode, nlink) = match node {
        Node::Dir(_) | Node::Process(_) => (layout::S_IFDIR | 0o555, 2),
        Node::Fds(_) => (layout::S_IFDIR | 0o500, 2),
        Node::Device(_) => (layout::S_IFCHR | 0o666, 1),
        n if n.is_link() => (layout::S_IFLNK | 0o777, 1),
        _ => (layout::S_IFREG | 0o444, 1),
    };
    let rdev = match node {
        Node::Device(d) => {
            let (major, minor) = d.number();
            layout::makedev(major, minor)
        }
        _ => 0,
    };
    let now = crate::sys::unix_time();
    Ok(Stat {
        dev: layout::makedev(0, 5),
        ino: node.ino(),
        mode,
        nlink,
        uid,
        gid: uid,
        rdev,
        // the length of a text is not known before it is read, which Linux says with 0 too
        size: 0,
        blksize: 4096,
        blocks: 0,
        atime: now,
        mtime: now,
        ctime: now,
    })
}

/// Reads from an open file. A text is made anew each time, so a program that keeps one open and goes
/// back to its start sees what it says now.
pub fn read(node: Node, from: u64, len: usize) -> Result<Vec<u8>, Errno> {
    let mut out = Vec::new();
    match node {
        Node::Device(Device::Null) => return Ok(out),
        Node::Device(Device::Zero | Device::Full) => {
            out.try_reserve_exact(len).map_err(|_| ENOMEM)?;
            out.resize(len, 0);
            return Ok(out);
        }
        Node::Device(Device::Random | Device::Urandom) => {
            may(ferrite::GETRANDOM)?;
            out.try_reserve_exact(len).map_err(|_| ENOMEM)?;
            out.resize(len, 0);
            for part in out.chunks_mut(crate::entropy::MAX) {
                // without an entropy source there is nothing to wait for
                crate::entropy::fill(part).map_err(|_| EIO)?;
            }
            return Ok(out);
        }
        Node::Text(t) => out = system(t)?.into_bytes(),
        Node::About(pid, about) => {
            out = about_process(pid, about).map_err(|e| if e == ENOENT { ESRCH } else { e })?;
        }
        n if n.is_dir() => return Err(EISDIR),
        _ => return Err(EINVAL),
    }
    let from = usize::try_from(from).unwrap_or(usize::MAX).min(out.len());
    out.drain(..from);
    out.truncate(len);
    Ok(out)
}

/// Writes to an open file: only devices are ever open for that, and they keep nothing.
pub fn write(node: Node, len: usize) -> Result<usize, Errno> {
    match node {
        Node::Device(Device::Full) => Err(ENOSPC),
        Node::Device(_) => Ok(len),
        _ => Err(EBADF),
    }
}

/// Scheduler ticks in the unit of /proc.
fn ticks(n: u64) -> u64 {
    n.saturating_mul(USER_HZ) / crate::irq::HZ
}

fn system(what: Text) -> Result<String, Errno> {
    let cpus = crate::cpu::online_count();
    let now = crate::irq::ticks();
    let idle = |cpu| now.saturating_sub(sched::busy_ticks(cpu));
    Ok(match what {
        Text::Cpuinfo => text::cpuinfo(cpus),
        Text::Filesystems => String::from(text::FILESYSTEMS),
        Text::Meminfo => {
            let (total, free) = (crate::mm::frame::total(), crate::mm::frame::free_count());
            text::meminfo(total as u64, free as u64)
        }
        Text::Stat => {
            may(ferrite::UPTIME)?;
            let each = (0..cpus).map(|c| (ticks(sched::busy_ticks(c)), ticks(idle(c))));
            let each: Vec<(u64, u64)> = each.collect();
            let up = crate::desktop::uptime_ns() / 1_000_000_000;
            let booted = crate::sys::unix_time().saturating_sub(up);
            text::stat(&each, booted)
        }
        Text::Uptime => {
            may(ferrite::UPTIME)?;
            let idle: u64 = (0..cpus).map(idle).sum();
            let up = crate::desktop::uptime_ns() / 1_000_000;
            text::uptime(up, idle.saturating_mul(1000) / crate::irq::HZ)
        }
        Text::Version => text::version(),
        Text::CpusOnline => text::cpus(cpus),
        Text::CpusPresent => text::cpus(crate::cpu::configured()),
    })
}

fn about_process(pid: u32, what: About) -> Result<Vec<u8>, Errno> {
    let p = process(pid)?;
    // looked at one after the other: a process that ends meanwhile keeps its space until this is done
    let (pages, resident, cmdline) = {
        let space = p.space.lock();
        let cmdline = space.linux.as_ref().map(|l| l.cmdline.clone());
        (space.mapped_pages(), space.owned_pages(), cmdline)
    };
    let facts = text::Process {
        pid,
        parent: p.parent.map_or(0, |p| PID_BASE + p),
        uid: p.uid,
        state: match p.state {
            sched::State::Running | sched::State::Ready => b'R',
            _ => b'S',
        },
        threads: p.threads,
        ticks: ticks(p.ticks),
        pages: pages as u64,
        resident: resident as u64,
        name: p.name,
    };
    Ok(match what {
        // the arguments as they are, each with its end: they are the reader's own user's
        About::Cmdline => match cmdline {
            Some(args) => args.to_vec(),
            None => alloc::format!("{}\0", facts.name).into_bytes(),
        },
        About::Comm => facts.comm().into_bytes(),
        About::Mounts => text::MOUNTS.as_bytes().to_vec(),
        About::Stat => facts.stat().into_bytes(),
        About::Statm => facts.statm().into_bytes(),
        About::Status => facts.status().into_bytes(),
    })
}
