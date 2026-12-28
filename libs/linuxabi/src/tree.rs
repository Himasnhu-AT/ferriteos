//! The files under /dev, /proc and /sys, which the kernel makes up, and how a path gets to them.
//!
//! Everything else is in the file service, which knows nothing of these three. A path is therefore
//! walked here first: it stays here if it leads into one of them, and goes to the service unchanged as
//! soon as it names anything else. A path can cross over in both directions ("/proc/../etc" and, from
//! a working directory, "../dev/null"). What does not cross is a symbolic link in the service's tree
//! that points into one of the three.
use crate::errno::*;
use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

/// A device of /dev.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Device {
    Full,
    Null,
    Random,
    Urandom,
    Zero,
}

impl Device {
    /// Major and minor number, as on Linux.
    pub const fn number(self) -> (u32, u32) {
        let minor = match self {
            Device::Null => 3,
            Device::Zero => 5,
            Device::Full => 7,
            Device::Random => 8,
            Device::Urandom => 9,
        };
        (1, minor)
    }
}

/// A file with text about the system.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Text {
    Cpuinfo,
    Filesystems,
    Meminfo,
    Stat,
    Uptime,
    Version,
    /// Numbers of the CPUs that run.
    CpusOnline,
    /// Numbers of the CPUs there are.
    CpusPresent,
}

/// A file with text about a process.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum About {
    Cmdline,
    Comm,
    Mounts,
    Stat,
    Statm,
    Status,
}

/// A symbolic link in /proc that leads to where a process has something open.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Link {
    Cwd,
    Exe,
    /// A descriptor.
    Fd(u32),
}

/// A directory whose entries are always the same.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dir {
    Dev,
    /// The entries, and one for each process.
    Proc,
    Sys,
    Devices,
    System,
    Cpu,
}

/// Anything in the three trees. A pid is a Linux one, of a process that may have ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Node {
    Dir(Dir),
    Device(Device),
    Text(Text),
    /// A link to the caller's own directory in /proc.
    ToSelf,
    /// A link to the caller's own list of mounts.
    ToMounts,
    Process(u32),
    About(u32, About),
    Link(u32, Link),
    /// The directory of descriptors of a process.
    Fds(u32),
}

use Node as N;

const ROOT: &[(&str, Node)] = &[
    ("dev", N::Dir(Dir::Dev)),
    ("proc", N::Dir(Dir::Proc)),
    ("sys", N::Dir(Dir::Sys)),
];

impl Dir {
    /// The entries, sorted by name.
    pub const fn entries(self) -> &'static [(&'static str, Node)] {
        match self {
            Dir::Dev => &[
                ("full", N::Device(Device::Full)),
                ("null", N::Device(Device::Null)),
                ("random", N::Device(Device::Random)),
                ("urandom", N::Device(Device::Urandom)),
                ("zero", N::Device(Device::Zero)),
            ],
            Dir::Proc => &[
                ("cpuinfo", N::Text(Text::Cpuinfo)),
                ("filesystems", N::Text(Text::Filesystems)),
                ("meminfo", N::Text(Text::Meminfo)),
                ("mounts", N::ToMounts),
                ("self", N::ToSelf),
                ("stat", N::Text(Text::Stat)),
                ("uptime", N::Text(Text::Uptime)),
                ("version", N::Text(Text::Version)),
            ],
            Dir::Sys => &[("devices", N::Dir(Dir::Devices))],
            Dir::Devices => &[("system", N::Dir(Dir::System))],
            Dir::System => &[("cpu", N::Dir(Dir::Cpu))],
            Dir::Cpu => &[
                ("online", N::Text(Text::CpusOnline)),
                ("possible", N::Text(Text::CpusPresent)),
                ("present", N::Text(Text::CpusPresent)),
            ],
        }
    }
}

/// The entries of the directory of process `pid`.
pub const fn of_process(pid: u32) -> [(&'static str, Node); 9] {
    [
        ("cmdline", N::About(pid, About::Cmdline)),
        ("comm", N::About(pid, About::Comm)),
        ("cwd", N::Link(pid, Link::Cwd)),
        ("exe", N::Link(pid, Link::Exe)),
        ("fd", N::Fds(pid)),
        ("mounts", N::About(pid, About::Mounts)),
        ("stat", N::About(pid, About::Stat)),
        ("statm", N::About(pid, About::Statm)),
        ("status", N::About(pid, About::Status)),
    ]
}

/// The names in "/" that lead here and not to the file service.
pub fn top() -> impl Iterator<Item = (&'static str, Node)> {
    ROOT.iter().copied()
}

/// A number as a name: no sign, no leading zero.
fn number(name: &str) -> Option<u32> {
    let plain = name.bytes().all(|b| b.is_ascii_digit()) && (name == "0" || !name.starts_with('0'));
    if plain { name.parse().ok() } else { None }
}

impl Node {
    pub fn is_dir(self) -> bool {
        matches!(self, N::Dir(_) | N::Process(_) | N::Fds(_))
    }

    pub fn is_link(self) -> bool {
        matches!(self, N::ToSelf | N::ToMounts | N::Link(..))
    }

    fn child(self, name: &str) -> Result<Node, Errno> {
        fn find(entries: &[(&str, Node)], name: &str) -> Option<Node> {
            entries.iter().find(|e| e.0 == name).map(|e| e.1)
        }
        let found = match self {
            N::Dir(d) => match (d, number(name)) {
                (Dir::Proc, Some(pid)) => Some(N::Process(pid)),
                _ => find(d.entries(), name),
            },
            N::Process(pid) => find(&of_process(pid), name),
            N::Fds(pid) => number(name).map(|fd| N::Link(pid, Link::Fd(fd))),
            _ => return Err(ENOTDIR),
        };
        found.ok_or(ENOENT)
    }

    /// A number for the file that no other file here has.
    pub fn ino(self) -> u64 {
        let (kind, a, b) = match self {
            N::Dir(d) => (1, d as u32, 0),
            N::Device(d) => (2, d as u32, 0),
            N::Text(t) => (3, t as u32, 0),
            N::ToSelf => (4, 0, 0),
            N::ToMounts => (5, 0, 0),
            N::Process(pid) => (6, pid, 0),
            N::About(pid, a) => (7, pid, a as u32),
            N::Link(pid, Link::Cwd) => (8, pid, 0),
            N::Link(pid, Link::Exe) => (9, pid, 0),
            N::Link(pid, Link::Fd(fd)) => (10, pid, fd),
            N::Fds(pid) => (11, pid, 0),
        };
        // descriptors are small numbers (see [crate::files::Table])
        kind << 56 | u64::from(a) << 20 | u64::from(b & 0xf_ffff)
    }
}

/// Where a path leads.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Place<'a> {
    /// To the file service, as this path. It is relative only if the given path was, and then starts
    /// where that one did.
    Service(Cow<'a, str>),
    Here(Node),
    /// To where the process with this pid has the file `link`, and on from there along the path,
    /// which is empty if the link was the end of it.
    Through(u32, Link, String),
}

/// Must the caller find out the path of the directory a relative path starts in? Only if the path
/// begins by going up from there: otherwise it is enough to know whether that directory is "/".
pub fn needs_start(path: &str) -> bool {
    let mut names = path.split('/').filter(|n| !matches!(*n, "" | "."));
    !path.starts_with('/') && names.next() == Some("..")
}

enum At<'a> {
    /// In the service's tree, below the directories with these names.
    Service(Vec<&'a str>),
    /// In one of the trees here, below these nodes.
    Here(Vec<Node>),
}

/// Walks a path for the process `me`. `start` is the absolute path of the directory it starts in if
/// that is known; links in it have been followed. `follow` says whether a link at the end is.
pub fn walk<'a>(
    start: Option<&'a str>,
    path: &'a str,
    follow: bool,
    me: u32,
) -> Result<Place<'a>, Errno> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    let mut at = At::Service(Vec::new());
    // once it has been here, the path as it was given is of no use to the service
    let mut crossed = false;
    if !path.starts_with('/') {
        let Some(start) = start else {
            return Ok(Place::Service(path.into()));
        };
        for name in names(start) {
            at = match at {
                At::Service(up) if up.is_empty() && here(name).is_some() => {
                    crossed = true;
                    At::Here(here(name).into_iter().collect())
                }
                At::Service(mut up) => {
                    up.push(name);
                    At::Service(up)
                }
                At::Here(mut nodes) => {
                    nodes.push(nodes.last().ok_or(ENOENT)?.child(name)?);
                    At::Here(nodes)
                }
            };
        }
    }
    // a path that ends like this names a directory, also through a link
    let must_be_dir = path.ends_with('/') || path.ends_with("/.") || path == ".";
    let mut left = names(path);
    while let Some(name) = left.next() {
        at = match at {
            At::Service(mut up) if name == ".." => {
                up.pop();
                At::Service(up)
            }
            At::Service(up) => match here(name).filter(|_| up.is_empty()) {
                Some(node) => {
                    crossed = true;
                    At::Here(alloc::vec![node])
                }
                None if !crossed => return Ok(Place::Service(path.into())),
                None => {
                    let mut to = String::new();
                    for name in up.into_iter().chain([name]).chain(left) {
                        to.push('/');
                        to.push_str(name);
                    }
                    if must_be_dir {
                        to.push('/');
                    }
                    return Ok(Place::Service(to.into()));
                }
            },
            At::Here(mut nodes) if name == ".." => {
                nodes.pop();
                if nodes.is_empty() {
                    At::Service(Vec::new())
                } else {
                    At::Here(nodes)
                }
            }
            At::Here(mut nodes) => {
                let node = nodes.last().ok_or(ENOENT)?.child(name)?;
                let last = left.clone().next().is_none();
                let through = !last || follow || must_be_dir;
                match node {
                    N::ToSelf if through => {
                        nodes.truncate(1);
                        nodes.push(N::Process(me));
                    }
                    N::ToMounts if through => {
                        nodes.truncate(1);
                        nodes.push(N::Process(me));
                        nodes.push(N::About(me, About::Mounts));
                    }
                    N::Link(pid, link) if through => {
                        let mut on = String::new();
                        for name in left {
                            on.push_str(if on.is_empty() { "" } else { "/" });
                            on.push_str(name);
                        }
                        if must_be_dir {
                            on.push_str(if on.is_empty() { "." } else { "/" });
                        }
                        return Ok(Place::Through(pid, link, on));
                    }
                    node => nodes.push(node),
                }
                At::Here(nodes)
            }
        };
    }
    match at {
        At::Here(nodes) => {
            let node = *nodes.last().ok_or(ENOENT)?;
            if must_be_dir && !node.is_dir() {
                return Err(ENOTDIR);
            }
            Ok(Place::Here(node))
        }
        At::Service(_) if !crossed => Ok(Place::Service(path.into())),
        At::Service(up) => {
            let mut to = String::new();
            for name in &up {
                to.push('/');
                to.push_str(name);
            }
            if up.is_empty() {
                to.push('/');
            }
            Ok(Place::Service(to.into()))
        }
    }
}

fn names(path: &str) -> impl Iterator<Item = &str> + Clone {
    path.split('/').filter(|n| !matches!(*n, "" | "."))
}

fn here(name: &str) -> Option<Node> {
    ROOT.iter().find(|e| e.0 == name).map(|e| e.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to<'a>(start: &'a str, path: &'a str) -> Result<Place<'a>, Errno> {
        walk(Some(start), path, true, 7)
    }
    fn service(path: &str) -> Result<Place<'_>, Errno> {
        Ok(Place::Service(path.into()))
    }
    fn node(n: Node) -> Result<Place<'static>, Errno> {
        Ok(Place::Here(n))
    }

    const NULL: Node = N::Device(Device::Null);

    #[test]
    fn the_three_trees_are_here_and_the_rest_is_not() {
        for path in [
            "/dev/null",
            "//dev/./null",
            "/../dev/null",
            "/proc/../dev/null",
            "/dev/../dev/null",
        ] {
            assert_eq!(to("/home", path), node(NULL), "{path}");
        }
        for path in [
            "/",
            "/etc/passwd",
            "/devices",
            "/etc/../dev/null",
            "/..",
            "//",
        ] {
            match to("/home", path) {
                Ok(Place::Service(p)) => assert_eq!(p, path),
                other => panic!("{path}: {other:?}"),
            }
        }
        assert_eq!(to("/", "/proc/../etc/x/"), service("/etc/x/"));
        assert_eq!(to("/", "/proc/.."), service("/"));
        assert_eq!(to("/", ""), Err(ENOENT));
        assert_eq!(to("/", "/dev/nul"), Err(ENOENT));
        assert_eq!(to("/", "/dev/null/x"), Err(ENOTDIR));
        assert_eq!(to("/", "/dev/null/"), Err(ENOTDIR));
        assert_eq!(to("/", "/dev/"), node(N::Dir(Dir::Dev)));
    }

    #[test]
    fn relative_paths_cross_over_when_the_start_is_known() {
        assert_eq!(to("/", "dev/null"), node(NULL));
        assert_eq!(to("/home/u", "../../dev/null"), node(NULL));
        assert_eq!(to("/home/u", "../dev/null"), service("../dev/null"));
        assert_eq!(to("/home/u", "f"), service("f"));
        assert_eq!(to("/home/u", ".."), service(".."));
        assert_eq!(walk(None, "dev/null", true, 7), service("dev/null"));
        assert!(needs_start("../x") && needs_start("./../x") && needs_start(".."));
        assert!(!needs_start("x/..") && !needs_start("/../x") && !needs_start("..x"));
        // starting here, the service is given the whole path
        assert_eq!(to("/dev", "null"), node(NULL));
        assert_eq!(to("/dev", "../etc/x"), service("/etc/x"));
        assert_eq!(to("/dev", ".."), service("/"));
        assert_eq!(to("/proc/9/fd", "../stat"), node(N::About(9, About::Stat)));
        assert_eq!(to("/dev", "."), node(N::Dir(Dir::Dev)));
    }

    #[test]
    fn links_in_proc() {
        assert_eq!(to("/", "/proc/self/stat"), node(N::About(7, About::Stat)));
        assert_eq!(to("/", "/proc/self"), node(N::Process(7)));
        assert_eq!(walk(None, "/proc/self", false, 7), node(N::ToSelf));
        assert_eq!(walk(None, "/proc/self/", false, 7), node(N::Process(7)));
        assert_eq!(to("/", "/proc/self/../9"), node(N::Process(9)));
        assert_eq!(to("/", "/proc/mounts"), node(N::About(7, About::Mounts)));
        let through = |link, on: &str| Ok(Place::Through(7, link, on.into()));
        assert_eq!(to("/", "/proc/self/cwd/../x/"), through(Link::Cwd, "../x/"));
        assert_eq!(to("/", "/proc/self/exe"), through(Link::Exe, ""));
        assert_eq!(to("/", "/proc/self/fd/3"), through(Link::Fd(3), ""));
        assert_eq!(to("/", "/proc/self/fd/3/"), through(Link::Fd(3), "."));
        let link = walk(None, "/proc/self/fd/3", false, 7);
        assert_eq!(link, node(N::Link(7, Link::Fd(3))));
    }

    #[test]
    fn numbers_are_names_in_one_spelling() {
        assert_eq!(to("/", "/proc/12"), node(N::Process(12)));
        for bad in [
            "/proc/012",
            "/proc/+1",
            "/proc/-1",
            "/proc/99999999999",
            "/proc/1x",
        ] {
            assert_eq!(to("/", bad), Err(ENOENT), "{bad}");
        }
    }

    #[test]
    fn every_entry_is_found_by_its_name_and_has_its_own_number() {
        let mut inos = Vec::new();
        let mut todo: Vec<(String, Node)> =
            top().map(|(n, e)| (alloc::format!("/{n}"), e)).collect();
        while let Some((path, n)) = todo.pop() {
            assert_eq!(walk(None, &path, false, 7), node(n), "{path}");
            // possible and present are two names of one text
            if !path.ends_with("possible") {
                inos.push(n.ino());
            }
            let entries: Vec<(&str, Node)> = match n {
                N::Dir(d) => d.entries().to_vec(),
                N::Process(p) => of_process(p).to_vec(),
                N::Fds(p) => alloc::vec![
                    ("0", N::Link(p, Link::Fd(0))),
                    ("5", N::Link(p, Link::Fd(5)))
                ],
                _ => continue,
            };
            assert!(entries.is_sorted_by(|a, b| a.0 < b.0), "{path}");
            todo.extend(
                entries
                    .iter()
                    .map(|(n, e)| (alloc::format!("{path}/{n}"), *e)),
            );
            if n == N::Dir(Dir::Proc) {
                todo.push((alloc::format!("{path}/500"), N::Process(500)));
                todo.push((alloc::format!("{path}/501"), N::Process(501)));
            }
        }
        let count = inos.len();
        inos.sort();
        inos.dedup();
        assert_eq!(inos.len(), count);
        assert!(count > 40);
    }
}
