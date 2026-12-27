use alloc::{string::String, vec::Vec};

/// Largest unit file, in bytes.
pub const MAX_BYTES: usize = 4096;
/// Most units at once, built-in ones included.
pub const MAX_UNITS: usize = 32;
/// Longest name of a unit.
pub const MAX_NAME: usize = 32;
/// Most words in `run`, the program included.
pub const MAX_WORDS: usize = 16;
/// Most units one can need.
pub const MAX_NEEDS: usize = 8;
/// Longest time to get ready or to stop, in milliseconds.
pub const MAX_WAIT_MS: u64 = 120_000;
/// Most memory of a unit that is not built in, in MiB, and what it gets if the file does not say.
pub const MAX_MEMORY_MIB: u32 = 32;
/// The same for how many processes it can have.
pub const MAX_PROCESSES: u32 = 32;

/// Where a unit comes from, which decides what it may ask for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Origin {
    /// Part of the image: its program is in the image too, and without `user` it is a system process.
    BuiltIn,
    /// A file on the disk: it names a program on the disk and an account that is not root.
    Disk,
}

/// What happens when a unit ends without having been asked to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Restart {
    /// It stays ended. With status 0 it has done its work, and what needs it can start.
    Never,
    /// It is started again unless its status is 0.
    OnFailure,
    /// It is started again.
    Always,
}

/// When a unit counts as ready, so that what needs it can start.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ready {
    /// As soon as it runs.
    Started,
    /// When it says so.
    Told,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Unit {
    /// The program and its arguments.
    pub run: Vec<String>,
    /// The account it runs as; `None` for a part of the system.
    pub user: Option<String>,
    pub needs: Vec<String>,
    /// The unit it lives and dies with: they start together, and when one ends the other does too.
    pub with: Option<String>,
    pub restart: Restart,
    pub ready: Ready,
    /// How long it may take to get ready.
    pub start_ms: u64,
    /// How long it may take to stop after it was asked to, before it is killed.
    pub stop_ms: u64,
    pub network: bool,
    pub memory_mib: u32,
    pub processes: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    TooLarge,
    /// A byte that is neither printable ASCII nor the end of a line.
    BadByte,
    /// The line has no `=`.
    NoValue,
    UnknownKey,
    /// The key was there before.
    Twice,
    /// The value does not fit the key, which is named.
    BadValue(&'static str),
    /// A key that must be there is not.
    Missing(&'static str),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Error {
    /// Counted from 1; 0 if it is about the whole file.
    pub line: usize,
    pub kind: Kind,
}

/// Whether `name` can be a unit's: lower-case letters, digits and '-', starting with a letter, not ending
/// with '-' (what the service registry takes for a name).
pub fn valid_name(name: &str) -> bool {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    name.len() <= MAX_NAME
        && name.bytes().all(ok)
        && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && !name.ends_with('-')
}

/// The unit a file in the directory of units describes, by the file's name.
pub fn name_of_file(file: &str) -> Option<&str> {
    file.strip_suffix(".unit").filter(|n| valid_name(n))
}

/// A path that names one place whoever reads it: absolute, without empty, `.` or `..` parts.
fn plain_path(p: &str) -> bool {
    p.strip_prefix('/')
        .is_some_and(|rest| rest.split('/').all(|part| !matches!(part, "" | "." | "..")))
}

/// A number written the one way it can be: digits, no sign, no zero in front.
fn number(v: &str, most: u64) -> Option<u64> {
    let plain = v.bytes().all(|b| b.is_ascii_digit()) && (v == "0" || !v.starts_with('0'));
    v.parse().ok().filter(|n| plain && *n <= most)
}

fn at_least_one(v: &str, most: u64) -> Option<u64> {
    number(v, most).filter(|n| *n > 0)
}

fn strings<'a>(words: impl Iterator<Item = &'a str>) -> Vec<String> {
    words.map(String::from).collect()
}

fn run(v: &str, origin: Origin) -> Option<Vec<String>> {
    // there is no quoting: a quote is refused rather than handed to the program
    let words = strings(v.split(' ').filter(|w| !w.is_empty()));
    let program = words.first()?;
    let known = match origin {
        Origin::BuiltIn => valid_name(program),
        Origin::Disk => plain_path(program),
    };
    (known && words.len() <= MAX_WORDS && !v.contains(['"', '\'', '\\'])).then_some(words)
}

fn needs(v: &str) -> Option<Vec<String>> {
    let names = strings(v.split(',').map(|n| n.trim_matches(' ')));
    let twice = (1..names.len()).any(|i| names[..i].contains(&names[i]));
    (names.len() <= MAX_NEEDS && !twice && names.iter().all(|n| valid_name(n))).then_some(names)
}

const KEYS: [&str; 11] = [
    "run",
    "user",
    "needs",
    "with",
    "restart",
    "ready",
    "start-ms",
    "stop-ms",
    "network",
    "memory-mib",
    "processes",
];

impl Unit {
    pub fn parse(text: &[u8], origin: Origin) -> Result<Unit, Error> {
        let whole = |kind| Error { line: 0, kind };
        if text.len() > MAX_BYTES {
            return Err(whole(Kind::TooLarge));
        }
        let mut unit = Unit {
            run: Vec::new(),
            user: None,
            needs: Vec::new(),
            with: None,
            restart: Restart::OnFailure,
            ready: Ready::Started,
            start_ms: 10_000,
            stop_ms: 2_000,
            network: false,
            memory_mib: MAX_MEMORY_MIB,
            processes: MAX_PROCESSES,
        };
        let mut seen = [false; KEYS.len()];
        for (i, line) in text.split(|b| *b == b'\n').enumerate() {
            let err = |kind| Error { line: i + 1, kind };
            if !line.iter().all(|b| (b' '..=b'~').contains(b)) {
                return Err(err(Kind::BadByte));
            }
            let line = core::str::from_utf8(line).map_err(|_| err(Kind::BadByte))?;
            let line = line.trim_matches(' ');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line.split_once('=').ok_or(err(Kind::NoValue))?;
            let k = KEYS
                .iter()
                .position(|k| *k == key.trim_matches(' '))
                .ok_or(err(Kind::UnknownKey))?;
            if core::mem::replace(&mut seen[k], true) {
                return Err(err(Kind::Twice));
            }
            unit.set(KEYS[k], value.trim_matches(' '), origin)
                .ok_or(err(Kind::BadValue(KEYS[k])))?;
        }
        if unit.run.is_empty() {
            return Err(whole(Kind::Missing("run")));
        }
        if origin == Origin::Disk && unit.user.is_none() {
            return Err(whole(Kind::Missing("user")));
        }
        Ok(unit)
    }

    /// `None` if the value does not fit.
    fn set(&mut self, key: &str, v: &str, origin: Origin) -> Option<()> {
        match key {
            "run" => self.run = run(v, origin)?,
            // whether there is such an account is found out when the unit starts
            "user" if crate::accounts::valid_account(v) => self.user = Some(v.into()),
            "needs" => self.needs = needs(v)?,
            // a file on the disk could take a part of the system down with it
            "with" if valid_name(v) && origin == Origin::BuiltIn => self.with = Some(v.into()),
            "restart" => {
                self.restart = match v {
                    "never" => Restart::Never,
                    "on-failure" => Restart::OnFailure,
                    "always" => Restart::Always,
                    _ => return None,
                }
            }
            "ready" => {
                self.ready = match v {
                    "started" => Ready::Started,
                    "told" => Ready::Told,
                    _ => return None,
                }
            }
            "start-ms" => self.start_ms = at_least_one(v, MAX_WAIT_MS)?,
            "stop-ms" => self.stop_ms = number(v, MAX_WAIT_MS)?,
            "network" => {
                self.network = match v {
                    "yes" => true,
                    "no" => false,
                    _ => return None,
                }
            }
            "memory-mib" => self.memory_mib = at_least_one(v, MAX_MEMORY_MIB.into())? as u32,
            "processes" => self.processes = at_least_one(v, MAX_PROCESSES.into())? as u32,
            _ => return None,
        }
        Some(())
    }
}
