//! Application manifests: what an app asks for, in a form that is checked strictly and compared
//! mechanically. See docs/SANDBOXING.md for where this fits.
//!
//! A manifest is a small ASCII text in exactly one canonical form, so the bytes that are signed
//! at install time are the only bytes that mean this manifest (no comments, no blank lines, no
//! reordering, no alternative spellings). Anything else is an error that names the line; nothing
//! is repaired, defaulted or ignored:
//!
//! - every field is mandatory and appears once, in a fixed order (limits included: there is no
//!   quota-free app and no "unlimited" value);
//! - capabilities are listed in strictly increasing order, which also rejects duplicates;
//! - values are checked against hard ceilings ([Limits] ranges, [MAX_CAPS], [MAX_BYTES]);
//! - unknown keys, unknown capability kinds, upper-case, tabs, CR, non-ASCII bytes are errors.
//!
//! Capabilities form a partial order ("A covers B": A allows everything B allows). Spawning,
//! installing and granting use only that order, so authority can shrink but never grow:
//! [CapSet::covers], [Manifest::grant] and [spawn_check]. No operation here can produce a
//! capability that its inputs did not already allow.
//!
//! Pure logic, no I/O, no clock, no randomness.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{string::String, vec::Vec};
use core::fmt::Write as _;

/// Largest manifest accepted, in bytes.
pub const MAX_BYTES: usize = 4096;
/// Longest line, without its newline.
pub const MAX_LINE: usize = 120;
/// Most capability lines.
pub const MAX_CAPS: usize = 32;
/// Format version this crate reads and writes.
pub const FORMAT_VERSION: u32 = 1;

/// Service names an app can never connect to: they are the trusted computing base, or are reached
/// through a dedicated capability (files, windows) rather than by name.
pub const RESERVED_SERVICES: &[&str] = &[
    "audit",
    "authd",
    "appd",
    "compositor",
    "fs",
    "init",
    "kernel",
    "netd",
    "svcd",
    "vfsd",
];

/// What was wrong. Every variant is covered by a test that fails when its check is removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    TooLarge,
    Empty,
    /// A byte outside printable ASCII and LF (this includes CR, tab and every non-ASCII byte).
    BadByte,
    /// The text does not end with a newline.
    NoFinalNewline,
    LineTooLong,
    /// A blank line, or a line that starts with '#': the canonical form has neither.
    NotCanonical,
    /// The line does not start with the key that must appear here.
    WrongKey(&'static str),
    /// A line where only a capability or the end of input may follow, and it is something else.
    UnknownKey,
    /// A value that is not valid for its field; the name says which.
    BadValue(&'static str),
    /// A number with a sign, leading zero, non-digit or overflow.
    BadNumber,
    /// A number outside the allowed range of its field.
    OutOfRange(&'static str),
    UnknownCap,
    /// Capability lines are not strictly increasing (this includes duplicates).
    CapsNotSorted,
    TooManyCaps,
    /// A service name on [RESERVED_SERVICES].
    ReservedService,
    /// spawn capabilities and limit.spawn-depth must be both present or both absent.
    SpawnInconsistent,
    UnsupportedVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    /// 1-based line (0 when the problem is the whole input).
    pub line: usize,
    pub kind: Kind,
}

fn err<T>(line: usize, kind: Kind) -> Result<T, Error> {
    Err(Error { line, kind })
}

/// Attaches a line number to a field-level error.
fn at<T>(line: usize, r: Result<T, Kind>) -> Result<T, Error> {
    r.map_err(|kind| Error { line, kind })
}

// ---------------------------------------------------------------- names

fn is_label_char(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
}

/// A DNS-style label: lower-case letters, digits and '-', not starting or ending with '-'.
fn label_ok(l: &str, max: usize) -> bool {
    let b = l.as_bytes();
    !b.is_empty()
        && b.len() <= max
        && b.iter().all(|&c| is_label_char(c))
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

/// Reverse-DNS application id such as "org.example.notes": 2 to 8 labels, each starting with a
/// letter, 3 to 64 bytes in all.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AppId(String);

impl AppId {
    pub fn new(s: &str) -> Result<AppId, Kind> {
        let n = s.split('.').count();
        let ok = (3..=64).contains(&s.len())
            && (2..=8).contains(&n)
            && s.split('.')
                .all(|l| label_ok(l, 32) && l.as_bytes()[0].is_ascii_lowercase());
        if ok {
            Ok(AppId(s.into()))
        } else {
            Err(Kind::BadValue("id"))
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A service name: a single label of at most 32 bytes, starting with a letter, not reserved.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ServiceName(String);

impl ServiceName {
    pub fn new(s: &str) -> Result<ServiceName, Kind> {
        if !label_ok(s, 32) || !s.as_bytes()[0].is_ascii_lowercase() {
            return Err(Kind::BadValue("service"));
        }
        if RESERVED_SERVICES.contains(&s) {
            return Err(Kind::ReservedService);
        }
        Ok(ServiceName(s.into()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A host an app may talk to. Names only: IP literals are not representable (the last label may
/// not be all digits), single-label names such as "localhost" are not, and a wildcard needs at
/// least two labels behind it ("*.com" is refused), so there is no spelling of "any host".
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostPat {
    Exact(String),
    /// "*.example.com": any name with one or more labels in front of "example.com". Holds "example.com".
    Suffix(String),
}

/// True when name is one or more labels in front of domain.
fn below(name: &str, domain: &str) -> bool {
    name.len() > domain.len()
        && name.ends_with(domain)
        && name.as_bytes()[name.len() - domain.len() - 1] == b'.'
}

fn host_ok(h: &str, min_labels: usize) -> bool {
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = h.split('.').collect();
    labels.len() >= min_labels
        && labels.iter().all(|l| label_ok(l, 63))
        && !labels[labels.len() - 1].bytes().all(|b| b.is_ascii_digit())
}

impl HostPat {
    pub fn parse(s: &str) -> Result<HostPat, Kind> {
        let bad = Kind::BadValue("host");
        match s.strip_prefix("*.") {
            Some(rest) if host_ok(rest, 2) => Ok(HostPat::Suffix(rest.into())),
            Some(_) => Err(bad),
            None if host_ok(s, 2) => Ok(HostPat::Exact(s.into())),
            None => Err(bad),
        }
    }

    /// True when every name this pattern matches is also matched by self.
    pub fn covers(&self, child: &HostPat) -> bool {
        match (self, child) {
            (HostPat::Exact(p), HostPat::Exact(c)) => p == c,
            (HostPat::Exact(_), HostPat::Suffix(_)) => false,
            (HostPat::Suffix(p), HostPat::Suffix(c)) => c == p || below(c, p),
            // the bare domain is not a name below itself
            (HostPat::Suffix(p), HostPat::Exact(c)) => below(c, p),
        }
    }
    fn write_to(&self, out: &mut String) {
        match self {
            HostPat::Exact(h) => out.push_str(h),
            HostPat::Suffix(h) => {
                out.push_str("*.");
                out.push_str(h);
            }
        }
    }
}

// ---------------------------------------------------------------- capabilities

/// Directories a user can hand to an app through the picker. A closed list: an app cannot name a
/// path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dir {
    Documents,
    Downloads,
    Music,
    Pictures,
    Removable,
}

impl Dir {
    fn name(self) -> &'static str {
        match self {
            Dir::Documents => "documents",
            Dir::Downloads => "downloads",
            Dir::Music => "music",
            Dir::Pictures => "pictures",
            Dir::Removable => "removable",
        }
    }
    fn parse(s: &str) -> Option<Dir> {
        [
            Dir::Documents,
            Dir::Downloads,
            Dir::Music,
            Dir::Pictures,
            Dir::Removable,
        ]
        .into_iter()
        .find(|d| d.name() == s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Proto {
    Tcp,
    Udp,
}

/// One requested capability. The derived order is the order they must appear in a manifest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cap {
    /// Read/write root of the app's own private data directory.
    FsPrivate,
    /// A user-granted directory (the grant itself happens at run time, through the picker).
    FsGrant { dir: Dir, write: bool },
    /// Outgoing connections to a host pattern and one port.
    Net {
        proto: Proto,
        host: HostPat,
        port: u16,
    },
    /// A window on the compositor (and nothing else of the display).
    Window,
    /// A connection to a named, non-reserved service.
    Connect(ServiceName),
    /// Permission to start this other app as a child.
    Spawn(AppId),
}

impl Cap {
    /// True when self allows everything child allows.
    pub fn covers(&self, child: &Cap) -> bool {
        match (self, child) {
            (Cap::FsPrivate, Cap::FsPrivate) | (Cap::Window, Cap::Window) => true,
            (Cap::FsGrant { dir: d1, write: w1 }, Cap::FsGrant { dir: d2, write: w2 }) => {
                d1 == d2 && (*w1 || !*w2)
            }
            (
                Cap::Net {
                    proto: p1,
                    host: h1,
                    port: o1,
                },
                Cap::Net {
                    proto: p2,
                    host: h2,
                    port: o2,
                },
            ) => p1 == p2 && o1 == o2 && h1.covers(h2),
            (Cap::Connect(a), Cap::Connect(b)) => a == b,
            (Cap::Spawn(a), Cap::Spawn(b)) => a == b,
            _ => false,
        }
    }

    fn write_to(&self, out: &mut String) {
        match self {
            Cap::FsPrivate => out.push_str("fs.private"),
            Cap::FsGrant { dir, write } => {
                let _ = write!(
                    out,
                    "fs.grant {} {}",
                    dir.name(),
                    if *write { "rw" } else { "ro" }
                );
            }
            Cap::Net { proto, host, port } => {
                out.push_str(match proto {
                    Proto::Tcp => "net tcp ",
                    Proto::Udp => "net udp ",
                });
                host.write_to(out);
                let _ = write!(out, " {port}");
            }
            Cap::Window => out.push_str("window"),
            Cap::Connect(s) => {
                let _ = write!(out, "connect {}", s.as_str());
            }
            Cap::Spawn(id) => {
                let _ = write!(out, "spawn {}", id.as_str());
            }
        }
    }

    fn parse(v: &str) -> Result<Cap, Kind> {
        let t: Vec<&str> = v.split(' ').collect();
        match t.as_slice() {
            ["fs.private"] => Ok(Cap::FsPrivate),
            ["window"] => Ok(Cap::Window),
            ["fs.grant", d, m] => {
                let dir = Dir::parse(d).ok_or(Kind::BadValue("fs.grant dir"))?;
                let write = match *m {
                    "ro" => false,
                    "rw" => true,
                    _ => return Err(Kind::BadValue("fs.grant mode")),
                };
                Ok(Cap::FsGrant { dir, write })
            }
            ["net", p, h, port] => {
                let proto = match *p {
                    "tcp" => Proto::Tcp,
                    "udp" => Proto::Udp,
                    _ => return Err(Kind::BadValue("net proto")),
                };
                let port = u32_canonical(port)?;
                let port = u16::try_from(port)
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or(Kind::OutOfRange("net port"))?;
                Ok(Cap::Net {
                    proto,
                    host: HostPat::parse(h)?,
                    port,
                })
            }
            ["connect", s] => Ok(Cap::Connect(ServiceName::new(s)?)),
            ["spawn", id] => Ok(Cap::Spawn(AppId::new(id)?)),
            _ => Err(Kind::UnknownCap),
        }
    }
}

/// A sorted set of capabilities without duplicates, at most [MAX_CAPS].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapSet(Vec<Cap>);

impl CapSet {
    /// Sorts the capabilities; duplicates and more than [MAX_CAPS] are errors.
    pub fn new(mut caps: Vec<Cap>) -> Result<CapSet, Kind> {
        if caps.len() > MAX_CAPS {
            return Err(Kind::TooManyCaps);
        }
        caps.sort();
        if caps.windows(2).any(|w| w[0] == w[1]) {
            return Err(Kind::CapsNotSorted);
        }
        Ok(CapSet(caps))
    }
    pub fn empty() -> CapSet {
        CapSet(Vec::new())
    }
    pub fn as_slice(&self) -> &[Cap] {
        &self.0
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// True when some capability in self covers cap.
    pub fn allows(&self, cap: &Cap) -> bool {
        self.0.iter().any(|c| c.covers(cap))
    }
    /// True when self allows everything child allows (the empty set is covered by every set).
    pub fn covers(&self, child: &CapSet) -> bool {
        child.0.iter().all(|c| self.allows(c))
    }
}

// ---------------------------------------------------------------- limits

/// Resource limits, all mandatory. Zero is not allowed for memory, threads, handles or CPU: there
/// is no process without a quota.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// 4 KiB pages of private memory, 1..=65536 (256 MiB).
    pub memory_pages: u32,
    /// Threads, 1..=64.
    pub threads: u32,
    /// Capability handles, 1..=64 (the kernel's table size).
    pub handles: u32,
    /// Shared-memory pages the app may create, 0..=256.
    pub shm_pages: u32,
    /// CPU share in thousandths, 1..=1000.
    pub cpu_permille: u32,
    /// How many generations of children below this process, 0..=3.
    pub spawn_depth: u32,
    /// Outgoing IPC messages per second, 1..=10000.
    pub ipc_per_sec: u32,
}

const LIMIT_KEYS: [(&str, u32, u32); 7] = [
    ("limit.memory-pages", 1, 65536),
    ("limit.threads", 1, 64),
    ("limit.handles", 1, 64),
    ("limit.shm-pages", 0, 256),
    ("limit.cpu-permille", 1, 1000),
    ("limit.spawn-depth", 0, 3),
    ("limit.ipc-per-sec", 1, 10000),
];

impl Limits {
    pub fn new(v: [u32; 7]) -> Result<Limits, Kind> {
        for (x, (name, lo, hi)) in v.iter().zip(LIMIT_KEYS) {
            if !(lo..=hi).contains(x) {
                return Err(Kind::OutOfRange(name));
            }
        }
        Ok(Limits {
            memory_pages: v[0],
            threads: v[1],
            handles: v[2],
            shm_pages: v[3],
            cpu_permille: v[4],
            spawn_depth: v[5],
            ipc_per_sec: v[6],
        })
    }
    fn array(&self) -> [u32; 7] {
        [
            self.memory_pages,
            self.threads,
            self.handles,
            self.shm_pages,
            self.cpu_permille,
            self.spawn_depth,
            self.ipc_per_sec,
        ]
    }
    /// True when no field of self exceeds the same field of parent.
    pub fn within(&self, parent: &Limits) -> bool {
        self.array()
            .iter()
            .zip(parent.array())
            .all(|(c, p)| *c <= p)
    }
}

// ---------------------------------------------------------------- manifest

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// A user-visible application.
    App,
    /// A background helper with no window (it cannot hold [Cap::Window]).
    Helper,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
    pub patch: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    id: AppId,
    version: Version,
    class: Class,
    limits: Limits,
    caps: CapSet,
}

fn u32_canonical(s: &str) -> Result<u32, Kind> {
    let b = s.as_bytes();
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) || (b.len() > 1 && b[0] == b'0') {
        return Err(Kind::BadNumber);
    }
    s.parse::<u32>().map_err(|_| Kind::BadNumber)
}

fn u16_canonical(s: &str) -> Result<u16, Kind> {
    u16::try_from(u32_canonical(s)?).map_err(|_| Kind::BadNumber)
}

impl Manifest {
    /// Builds a manifest, applying every cross-field rule the parser applies.
    pub fn new(
        id: AppId,
        version: Version,
        class: Class,
        limits: Limits,
        caps: CapSet,
    ) -> Result<Manifest, Kind> {
        let spawns = caps.0.iter().any(|c| matches!(c, Cap::Spawn(_)));
        if spawns != (limits.spawn_depth > 0) {
            return Err(Kind::SpawnInconsistent);
        }
        if class == Class::Helper && caps.0.iter().any(|c| matches!(c, Cap::Window)) {
            return Err(Kind::BadValue("class"));
        }
        if caps
            .0
            .iter()
            .any(|c| matches!(c, Cap::Spawn(s) if *s == id))
        {
            return Err(Kind::BadValue("spawn"));
        }
        Ok(Manifest {
            id,
            version,
            class,
            limits,
            caps,
        })
    }

    pub fn id(&self) -> &AppId {
        &self.id
    }
    pub fn version(&self) -> Version {
        self.version
    }
    pub fn class(&self) -> Class {
        self.class
    }
    pub fn limits(&self) -> &Limits {
        &self.limits
    }
    pub fn caps(&self) -> &CapSet {
        &self.caps
    }

    /// The one canonical text of this manifest; [Manifest::parse] of it gives the manifest back.
    pub fn to_text(&self) -> String {
        let mut o = String::new();
        let _ = writeln!(o, "manifest-version = {FORMAT_VERSION}");
        let _ = writeln!(o, "id = {}", self.id.as_str());
        let v = self.version;
        let _ = writeln!(o, "version = {}.{}.{}", v.major, v.minor, v.patch);
        let _ = writeln!(
            o,
            "class = {}",
            match self.class {
                Class::App => "app",
                Class::Helper => "helper",
            }
        );
        for ((name, _, _), x) in LIMIT_KEYS.iter().zip(self.limits.array()) {
            let _ = writeln!(o, "{name} = {x}");
        }
        for c in self.caps.as_slice() {
            o.push_str("cap = ");
            c.write_to(&mut o);
            o.push('\n');
        }
        o
    }

    /// Parses the canonical text. Strict: see the crate documentation.
    pub fn parse(input: &[u8]) -> Result<Manifest, Error> {
        if input.is_empty() {
            return err(0, Kind::Empty);
        }
        if input.len() > MAX_BYTES {
            return err(0, Kind::TooLarge);
        }
        let mut line_no = 1;
        for &b in input {
            if b == b'\n' {
                line_no += 1;
            } else if !(0x20..=0x7e).contains(&b) {
                return err(line_no, Kind::BadByte);
            }
        }
        if input[input.len() - 1] != b'\n' {
            return err(line_no, Kind::NoFinalNewline);
        }
        // all bytes are ASCII now, so this cannot fail
        let text = core::str::from_utf8(input).map_err(|_| Error {
            line: 0,
            kind: Kind::BadByte,
        })?;
        let mut lines = text[..text.len() - 1]
            .split('\n')
            .enumerate()
            .map(|(i, l)| (i + 1, l));
        let mut next = |key: &'static str| -> Result<(usize, &str), Error> {
            let Some((n, l)) = lines.next() else {
                return err(0, Kind::WrongKey(key));
            };
            if l.len() > MAX_LINE {
                return err(n, Kind::LineTooLong);
            }
            if l.is_empty() || l.starts_with('#') {
                return err(n, Kind::NotCanonical);
            }
            match l.strip_prefix(key).and_then(|r| r.strip_prefix(" = ")) {
                Some(v) if !v.is_empty() => Ok((n, v)),
                _ => err(n, Kind::WrongKey(key)),
            }
        };

        let (n, v) = next("manifest-version")?;
        if at(n, u32_canonical(v))? != FORMAT_VERSION {
            return err(n, Kind::UnsupportedVersion);
        }
        let (n, v) = next("id")?;
        let id = at(n, AppId::new(v))?;
        let (n, v) = next("version")?;
        let version = at(n, parse_version(v))?;
        let (n, v) = next("class")?;
        let class = match v {
            "app" => Class::App,
            "helper" => Class::Helper,
            _ => return err(n, Kind::BadValue("class")),
        };
        let mut lim = [0u32; 7];
        let mut lim_line = 0;
        for (slot, (name, _, _)) in lim.iter_mut().zip(LIMIT_KEYS) {
            let (n, v) = next(name)?;
            lim_line = n;
            *slot = at(n, u32_canonical(v))?;
        }
        let limits = at(lim_line, Limits::new(lim))?;

        // the rest are capability lines, strictly increasing
        let mut caps: Vec<Cap> = Vec::new();
        let mut last_line = lim_line;
        for (n, l) in lines {
            last_line = n;
            if l.len() > MAX_LINE {
                return err(n, Kind::LineTooLong);
            }
            if l.is_empty() || l.starts_with('#') {
                return err(n, Kind::NotCanonical);
            }
            let Some(v) = l.strip_prefix("cap = ").filter(|v| !v.is_empty()) else {
                return err(n, Kind::UnknownKey);
            };
            if caps.len() == MAX_CAPS {
                return err(n, Kind::TooManyCaps);
            }
            let c = at(n, Cap::parse(v))?;
            if caps.last().is_some_and(|p| *p >= c) {
                return err(n, Kind::CapsNotSorted);
            }
            caps.push(c);
        }
        let caps = CapSet(caps); // sorted and unique by construction above
        Manifest::new(id, version, class, limits, caps).map_err(|kind| Error {
            line: last_line,
            kind,
        })
    }

    /// Install-time grant: what the user (or policy) approved out of what was requested. A
    /// requested capability is granted whole or denied whole; nothing is widened or rewritten.
    pub fn grant(&self, approved: &CapSet) -> Grant {
        let mut granted = Vec::new();
        let mut denied = Vec::new();
        for c in self.caps.as_slice() {
            if approved.allows(c) {
                granted.push(c.clone())
            } else {
                denied.push(c.clone())
            }
        }
        Grant {
            granted: CapSet(granted),
            denied: CapSet(denied),
        }
    }
}

fn parse_version(v: &str) -> Result<Version, Kind> {
    let p: Vec<&str> = v.split('.').collect();
    match p.as_slice() {
        [a, b, c] => Ok(Version {
            major: u16_canonical(a)?,
            minor: u16_canonical(b)?,
            patch: u16_canonical(c)?,
        }),
        _ => Err(Kind::BadValue("version")),
    }
}

/// Result of [Manifest::grant]. granted and denied partition the requested set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub granted: CapSet,
    pub denied: CapSet,
}

/// What a running process may do right now: the capabilities and limits it was started with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effective {
    pub caps: CapSet,
    pub limits: Limits,
}

/// Why a spawn is refused. Always an error, never a silent reduction: a parent that asks for more
/// than it has learns that, instead of getting a weaker child it did not expect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpawnDenied {
    /// The parent holds no [Cap::Spawn] for this app id.
    NotPermitted,
    /// The parent has no spawn depth left (its limit.spawn-depth is 0).
    DepthExhausted,
    /// The child's own spawn-depth is not strictly below the parent's.
    DepthNotDecreasing,
    /// The child asks for a capability the parent does not hold (the first such one).
    Escalation(Cap),
    /// A child limit exceeds the parent's.
    LimitExceeded,
}

/// Decides whether parent may start child with the capabilities and limits the child's manifest
/// asks for. On success returns what the child runs with: exactly its requested set, which the
/// checks above proved is covered by the parent's, with the spawn depth strictly smaller.
pub fn spawn_check(parent: &Effective, child: &Manifest) -> Result<Effective, SpawnDenied> {
    if !parent.caps.allows(&Cap::Spawn(child.id.clone())) {
        return Err(SpawnDenied::NotPermitted);
    }
    if parent.limits.spawn_depth == 0 {
        return Err(SpawnDenied::DepthExhausted);
    }
    if child.limits.spawn_depth >= parent.limits.spawn_depth {
        return Err(SpawnDenied::DepthNotDecreasing);
    }
    if let Some(c) = child
        .caps
        .as_slice()
        .iter()
        .find(|c| !parent.caps.allows(c))
    {
        return Err(SpawnDenied::Escalation(c.clone()));
    }
    if !child.limits.within(&parent.limits) {
        return Err(SpawnDenied::LimitExceeded);
    }
    Ok(Effective {
        caps: child.caps.clone(),
        limits: child.limits,
    })
}
