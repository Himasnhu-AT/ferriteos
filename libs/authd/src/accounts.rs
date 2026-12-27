//! Adding and deleting accounts on a disk whose power can go out at any moment.
//!
//! An account is a line in each of /etc/passwd, /etc/group and /etc/shadow, which are three files, and
//! the strict parser accepts them only together. So a change is first written whole, in one step, to
//! [STATE]. From then on it counts, whatever the three files hold ([read] says what does), and
//! [finish] brings them up to date, as often as it takes. The installer calls it at every boot, and
//! authd before the next change.
//!
//! [STATE] also remembers the highest id ever given out, so that a new account never gets the id, and
//! with it the leftover files, of a deleted one.
use crate::defaults::{AUTHD_GID, AUTHD_UID, Files};
use crate::sysfs::{Errno, GROUP, PASSWD, SHADOW, SystemFs, outcome_unknown, own, put};
use crate::userdb::{PEOPLE, UserDb};
use alloc::{format, string::String, vec};
use fsproto::wire;

/// Mode 0600 in authd's directory: a change holds password hashes.
pub const STATE: &str = "/var/lib/authd/accounts";
const HEADER: &str = "ferrite accounts 1\n";

/// The new contents of the three files, and the home directory to make.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Change {
    pub files: Files,
    /// Path and id of its owner.
    pub home: Option<(String, u32)>,
}

/// What [STATE] says.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct State {
    /// The highest id given to an account so far, or 0.
    pub last_id: u32,
    /// A change that counts and is not in the three files yet, or not in all of them.
    pub pending: Option<Change>,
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
            pending: Some(Change { files, home }),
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

/// Brings the three files up to date with a change that counts, makes the new account's home
/// directory, and then forgets the change. `fs` acts as root. Whatever part of it was done before is
/// done again. Returns what could not be written; the change counts all the same.
pub fn finish<F: SystemFs>(fs: &mut F, state: &State) -> Result<(), (String, Errno)> {
    let Some(change) = &state.pending else {
        return Ok(());
    };
    let at = |p: &str| {
        let p = String::from(p);
        move |e| (p, e)
    };
    if let Some((home, id)) = &change.home {
        if fs.size(home).map_err(at(home))?.is_none() {
            fs.mkdir(home).map_err(at(home))?;
        }
        own(fs, home, 0o700, Some((*id, *id))).map_err(at(home))?;
    }
    let f = &change.files;
    for (path, text) in [(PASSWD, &f.passwd), (GROUP, &f.group), (SHADOW, &f.shadow)] {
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
            pending: Some(Change {
                files: firstboot::files(),
                home: home.map(|(p, id)| (p.into(), id)),
            }),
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
            ("files ", "files 0 "),
            ("root:x:0:0", "root:x:0:1"),
        ] {
            assert!(good.contains(from), "{from}");
            assert_eq!(State::decode(&good.replacen(from, to, 1)), None, "{to}");
        }
    }
}
