//! Adding and deleting accounts on a disk whose power can go out at any moment.
//!
//! An account is a line in each of /etc/passwd, /etc/group and /etc/shadow, which are three files, and
//! the strict parser accepts them only together. So a change is first written whole, in one step, to
//! [STATE]. From then on it counts, whatever the three files hold ([read] says what does), and
//! [finish] brings them up to date, as often as it takes. The installer calls it at every boot, and
//! authd before the next change.
//!
//! A file that somebody changed by hand in between is not overwritten: [finish] then does nothing until
//! a person has decided ([Unfinished::Changed]).
//!
//! [STATE] also remembers the highest id ever given out, so that a new account never gets the id, and
//! with it the leftover files, of a deleted one.
use crate::blake2b::Blake2b;
use crate::defaults::{AUTHD_GID, AUTHD_UID, Files};
use crate::sysfs::{
    Errno, GROUP, PASSWD, SHADOW, Stored, SystemFs, outcome, outcome_unknown, own, put,
};
use crate::userdb::{PEOPLE, UserDb};
use alloc::{format, string::String, vec};
use core::fmt;
use fsproto::wire;

/// Mode 0600 in authd's directory: a change holds password hashes.
pub const STATE: &str = "/var/lib/authd/accounts";
const HEADER: &str = "ferrite accounts 1\n";

/// The new contents of the three files, and the home directory to make.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Change {
    /// What the three files held when the change was made. A file that holds neither this nor the new
    /// contents was changed by hand since, and [finish] leaves it alone.
    was: [Digest; 3],
    pub files: Files,
    /// Path and id of its owner.
    pub home: Option<(String, u32)>,
}

/// BLAKE2b of a file, 32 bytes.
type Digest = [u8; 32];

fn digest(text: &str) -> Digest {
    let mut h = Blake2b::new(32);
    h.update(text.as_bytes());
    let mut d = [0; 32];
    h.finalize(&mut d);
    d
}

fn digests(f: &Files) -> [Digest; 3] {
    [&f.passwd, &f.group, &f.shadow].map(|t| digest(t))
}

/// Lower-case hexadecimal digits, and nothing else.
fn from_hex(s: &str) -> Option<Digest> {
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let (pairs, []) = s.as_bytes().as_chunks::<2>() else {
        return None;
    };
    if pairs.len() != 32 {
        return None;
    }
    let mut d = [0; 32];
    for (to, [high, low]) in d.iter_mut().zip(pairs) {
        *to = nibble(*high)? << 4 | nibble(*low)?;
    }
    Some(d)
}

impl Change {
    /// The change from the files `old` to `files`.
    pub fn new(old: &Files, files: Files, home: Option<(String, u32)>) -> Change {
        Change {
            was: digests(old),
            files,
            home,
        }
    }
}

/// What [STATE] says.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct State {
    /// The highest id given to an account so far, or 0.
    pub last_id: u32,
    /// A change that counts and is not in the three files yet, or not in all of them.
    pub pending: Option<Change>,
}

/// Why a change that counts is not in the three files.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Unfinished {
    /// This could not be read or written.
    Fs(String, Errno),
    /// This file was changed by hand after the change was made. Nothing was written: only a person can
    /// say which of the two is wanted.
    Changed {
        path: &'static str,
        /// The change can still be dropped, by deleting [STATE]: no file has its new text yet, and the
        /// three are valid together as they are. Else a sign-in depends on what [STATE] says.
        droppable: bool,
    },
}

impl fmt::Display for Unfinished {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Unfinished::Fs(path, e) => write!(f, "{path}: {}", wire::status_msg(*e)),
            Unfinished::Changed { path, droppable } => {
                write!(
                    f,
                    "{path} was changed by hand meanwhile. Undo that and restart"
                )?;
                if *droppable {
                    write!(
                        f,
                        ", or delete {STATE} and restart: that drops the change of the accounts, and ids of \
                         deleted accounts can then be given out again (look for files they left first)"
                    )?;
                }
                Ok(())
            }
        }
    }
}

/// Why [STATE] is of no use.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Trouble {
    Fs(Errno),
    Malformed,
}

fn number(s: &str) -> Option<u32> {
    let canonical = s == "0" || !s.starts_with('0');
    (canonical && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

impl State {
    pub fn encode(&self) -> String {
        let mut s = format!("{HEADER}last-id {}\n", self.last_id);
        if let Some(c) = &self.pending {
            s += &match &c.home {
                Some((path, id)) => format!("home {id} {path}\n"),
                None => String::from("home -\n"),
            };
            s += "was";
            for d in &c.was {
                s += " ";
                for b in d {
                    s += &format!("{b:02x}");
                }
            }
            s += "\n";
            let f = &c.files;
            let (p, g, h) = (f.passwd.len(), f.group.len(), f.shadow.len());
            s += &format!("files {p} {g} {h}\n{}{}{}", f.passwd, f.group, f.shadow);
        }
        s
    }

    /// The strict inverse of [State::encode]; a change whose files do not parse is none.
    pub fn decode(text: &str) -> Option<State> {
        let (line, rest) = text.strip_prefix(HEADER)?.split_once('\n')?;
        let last_id = number(line.strip_prefix("last-id ")?)?;
        if last_id != 0 && !PEOPLE.contains(&last_id) {
            return None;
        }
        if rest.is_empty() {
            return Some(State {
                last_id,
                pending: None,
            });
        }
        let (line, rest) = rest.split_once('\n')?;
        let home = match line.strip_prefix("home ")? {
            "-" => None,
            h => {
                let (id, path) = h.split_once(' ')?;
                let id = number(id).filter(|id| PEOPLE.contains(id))?;
                path.strip_prefix("/home/")
                    .filter(|name| crate::userdb::valid_name(name))?;
                Some((String::from(path), id))
            }
        };
        let (line, rest) = rest.split_once('\n')?;
        let mut hex = line.strip_prefix("was ")?.split(' ').map(from_hex);
        let was = [hex.next()??, hex.next()??, hex.next()??];
        if hex.next().is_some() {
            return None;
        }
        let (line, rest) = rest.split_once('\n')?;
        let mut sizes = line.strip_prefix("files ")?.split(' ');
        let mut size = || Some(number(sizes.next()?)? as usize);
        let (p, g, h) = (size()?, size()?, size()?);
        if sizes.next().is_some() {
            return None;
        }
        let (passwd, rest) = rest.split_at_checked(p)?;
        let (group, shadow) = rest.split_at_checked(g)?;
        if shadow.len() != h || UserDb::parse(passwd, group, shadow).is_err() {
            return None;
        }
        let files = Files {
            passwd: passwd.into(),
            group: group.into(),
            shadow: shadow.into(),
        };
        Some(State {
            last_id,
            pending: Some(Change { was, files, home }),
        })
    }
}

/// The text of a file, or None when there is nothing. The files here are written with one request, so
/// that is also the most that is read: EINVAL for more, and for what is not UTF-8.
pub fn text<F: SystemFs>(fs: &mut F, path: &str) -> Result<Option<String>, Errno> {
    let mut data = vec![0u8; wire::BUF_SIZE];
    let Some(n) = fs.read_all(path, &mut data)? else {
        return Ok(None);
    };
    data.truncate(n);
    String::from_utf8(data).map(Some).map_err(|_| wire::EINVAL)
}

/// Reads [STATE]. No such file is the state of a system that never changed its accounts.
pub fn state<F: SystemFs>(fs: &mut F) -> Result<State, Trouble> {
    match text(fs, STATE).map_err(Trouble::Fs)? {
        None => Ok(State::default()),
        Some(text) => State::decode(&text).ok_or(Trouble::Malformed),
    }
}

/// The account files, and what [STATE] says.
pub type Accounts = (Files, Result<State, Trouble>);

/// The account files as they count now, and what [STATE] says. If that is of no use, nobody's sign-in
/// depends on it: the three files count, and accounts cannot be changed. But a request without an answer
/// says nothing about the state, so that is an error like one about the files.
pub fn read<F: SystemFs>(fs: &mut F) -> Result<Accounts, (&'static str, Errno)> {
    let state = state(fs);
    if let Err(Trouble::Fs(e)) = &state
        && outcome_unknown(*e)
    {
        return Err((STATE, *e));
    }
    if let Ok(State {
        pending: Some(c), ..
    }) = &state
    {
        return Ok((c.files.clone(), state));
    }
    let mut must = |p| match text(fs, p) {
        Ok(Some(t)) => Ok(t),
        Ok(None) => Err((p, wire::ENOENT)),
        Err(e) => Err((p, e)),
    };
    let files = Files {
        passwd: must(PASSWD)?,
        group: must(GROUP)?,
        shadow: must(SHADOW)?,
    };
    Ok((files, state))
}

/// Writes [STATE], in one step. With a change in it, this is the moment the change counts. EINVAL if
/// it is too long to be written in one.
pub fn store<F: SystemFs>(fs: &mut F, state: &State) -> Result<(), Errno> {
    let text = state.encode();
    if text.len() > wire::BUF_SIZE {
        return Err(wire::EINVAL);
    }
    match fs.replace(STATE, text.as_bytes()) {
        Err(wire::ENOENT) => put(fs, STATE, &text, 0o600, Some((AUTHD_UID, AUTHD_GID))),
        r => r,
    }
}

/// [store], settled like [store_shadow_settled](crate::sysfs::store_shadow_settled): `read_back` tells what
/// [STATE] holds now, on a connection where the answer that did not come cannot be mistaken for its own.
pub fn commit<F: SystemFs>(
    fs: &mut F,
    state: &State,
    read_back: impl FnOnce(&mut F) -> Option<String>,
) -> Stored {
    let done = store(fs, state);
    outcome(fs, done, &state.encode(), read_back)
}

/// Brings the three files up to date with a change that counts, makes the new account's home
/// directory, and then forgets the change. `fs` acts as root. What was done before is not done again,
/// and if one of the files was changed by hand since, nothing is done. Whatever the error, the change
/// counts all the same.
pub fn finish<F: SystemFs>(fs: &mut F, state: &State) -> Result<(), Unfinished> {
    let Some(change) = &state.pending else {
        return Ok(());
    };
    let at = |p: &str| {
        let p = String::from(p);
        move |e| Unfinished::Fs(p, e)
    };
    let f = &change.files;
    let (mut behind, mut now) = (vec![], vec![]);
    let (mut edited, mut begun) = (None, false);
    for ((path, new), was) in [(PASSWD, &f.passwd), (GROUP, &f.group), (SHADOW, &f.shadow)]
        .into_iter()
        .zip(&change.was)
    {
        let text = text(fs, path).map_err(at(path))?;
        let old = text.as_ref().is_some_and(|t| digest(t) == *was);
        if text.as_ref() == Some(new) {
            begun |= !old; // the change may leave a file as it was
        } else if old {
            behind.push((path, new));
        } else {
            edited = edited.or(Some(path));
        }
        now.push(text);
    }
    if let Some(path) = edited {
        // An edit on top of a new text looks like any other edit. So whether the files go together is
        // asked too: authd does not start with files that do not, and then nobody signs in.
        let valid =
            matches!(&now[..], [Some(p), Some(g), Some(s)] if UserDb::parse(p, g, s).is_ok());
        return Err(Unfinished::Changed {
            path,
            droppable: !begun && valid,
        });
    }
    if let Some((home, id)) = &change.home {
        if fs.size(home).map_err(at(home))?.is_none() {
            fs.mkdir(home).map_err(at(home))?;
        }
        own(fs, home, 0o700, Some((*id, *id))).map_err(at(home))?;
    }
    for (path, text) in behind {
        fs.replace(path, text.as_bytes()).map_err(at(path))?;
    }
    let done = State {
        last_id: state.last_id,
        pending: None,
    };
    store(fs, &done).map_err(at(STATE))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firstboot;

    fn pending(home: Option<(&str, u32)>) -> State {
        State {
            last_id: 1002,
            pending: Some(Change::new(
                &Files {
                    passwd: "p".into(),
                    group: "g".into(),
                    shadow: "s".into(),
                },
                firstboot::files(),
                home.map(|(p, id)| (p.into(), id)),
            )),
        }
    }

    #[test]
    fn a_state_round_trips() {
        let quiet = State {
            last_id: 9999,
            pending: None,
        };
        for s in [
            State::default(),
            quiet,
            pending(None),
            pending(Some(("/home/carol", 1002))),
        ] {
            assert_eq!(State::decode(&s.encode()), Some(s));
        }
    }

    #[test]
    fn no_shortened_state_and_no_changed_header_is_accepted() {
        let good = pending(Some(("/home/carol", 1002))).encode();
        let was = good.lines().find(|l| l.starts_with("was ")).unwrap();
        let (two, last) = was.rsplit_once(' ').unwrap();
        for cut in 0..good.len() {
            // the one shorter text that means something is the state without a change
            let quiet = good[..cut].ends_with("last-id 1002\n");
            assert_eq!(State::decode(&good[..cut]).is_some(), quiet, "{cut}");
        }
        assert_eq!(State::decode(&format!("{good}x")), None);
        for (from, to) in [
            ("accounts 1", "accounts 2"),
            ("last-id 1002", "last-id 01002"),
            ("last-id 1002", "last-id 999"),
            ("last-id 1002", "last-id 10000"),
            ("home 1002 /home/carol", "home 0 /home/carol"),
            ("home 1002 /home/carol", "home 1002 /home/../etc"),
            ("home 1002 /home/carol", "home 1002 /etc"),
            (was, two),
            (was, &format!("{was} {last}")),
            (last, &last.to_uppercase()),
            (last, &last[1..]),
            (last, &format!("{last}00")),
            (last, &last.replacen(|c| c != 'x', "g", 1)),
            ("files ", "files 0 "),
            ("root:x:0:0", "root:x:0:1"),
        ] {
            assert!(good.contains(from), "{from}");
            assert_eq!(State::decode(&good.replacen(from, to, 1)), None, "{to}");
        }
    }
}
