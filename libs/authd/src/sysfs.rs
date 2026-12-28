//! The system files (accounts and password hashes): what the installer and the login service do
//! to them, over [SystemFs] so that host tests can cut the power between any two requests.
use crate::defaults::{AUTHD_GID, AUTHD_UID, Files};
use alloc::{format, string::String, vec::Vec};
pub use fsproto::sysfs::{Errno, SystemFs};
use fsproto::wire;

pub const SHADOW: &str = "/etc/shadow";

/// The login service's own directory (0700, owned by it), made by the installer.
pub const STATE_DIR: &str = "/var/lib/authd";
/// The files of the service manager's units.
pub const UNITS_DIR: &str = "/etc/units";
/// The failed-login state (see [crate::lockout::Table::save]).
pub const LOCKOUT: &str = "/var/lib/authd/lockout";

/// Replaces the saved failed-login state, or makes the file. At any moment it holds the whole old
/// text or the whole new one, or does not exist yet.
pub fn store_lockout<F: SystemFs>(fs: &mut F, text: &str) -> Result<(), Errno> {
    match fs.replace(LOCKOUT, text.as_bytes()) {
        Err(wire::ENOENT) => put(fs, LOCKOUT, text, 0o600, None),
        r => r,
    }
}

/// Makes [STATE_DIR], or gives the one that is there its mode and owner (again, if a power cut came
/// between the two).
fn state_dir<F: SystemFs>(fs: &mut F) -> Result<(), InstallError> {
    for dir in ["/var", "/var/lib", STATE_DIR] {
        let found = fs.size(dir).map_err(|e| InstallError::Fs(dir, e))?;
        if found.is_none() {
            fs.mkdir(dir).map_err(|e| InstallError::Fs(dir, e))?;
        }
    }
    own(fs, STATE_DIR, 0o700, Some((AUTHD_UID, AUTHD_GID)))
        .map_err(|e| InstallError::Fs(STATE_DIR, e))
}

/// Makes the directory for the units of the service manager, root's like everything else in /etc. Root puts
/// the files there.
fn units_dir<F: SystemFs>(fs: &mut F) -> Result<(), InstallError> {
    let err = |e| InstallError::Fs(UNITS_DIR, e);
    match fs.size(UNITS_DIR).map_err(err)? {
        Some(_) => Ok(()),
        None => fs.mkdir(UNITS_DIR).map_err(err),
    }
}

/// Makes the audit log: an empty file that only `auditd` (and root) can open, in a directory where
/// only root can remove or rename it. One that has used up half of what it may become (see
/// [wire::append_limit]) becomes the old log, whose own predecessor goes.
fn audit_log<F: SystemFs>(fs: &mut F) -> Result<(), InstallError> {
    let err = |p: &'static str| move |e| InstallError::Fs(p, e);
    for dir in ["/var", "/var/log", audit::DIR] {
        if fs.size(dir).map_err(err(dir))?.is_none() {
            fs.mkdir(dir).map_err(err(dir))?;
        }
    }
    let (log, old) = (audit::LOG, audit::OLD_LOG);
    let mut size = fs.size(log).map_err(err(log))?;
    let volume = fs.volume().map_err(err(log))?;
    if size.is_some_and(|n| n > wire::append_limit(volume) / 2) {
        if fs.size(old).map_err(err(old))?.is_some() {
            fs.unlink(old).map_err(err(old))?;
        }
        fs.rename(log, old).map_err(err(old))?;
        size = None;
    }
    match size {
        Some(_) => Ok(()),
        None => put(fs, log, "", 0o600, Some((audit::UID, audit::GID))).map_err(err(log)),
    }
}

/// Replaces the text of /etc/shadow. The strict parser reads this file at every boot, so there is
/// no moment at which it may hold anything but the whole old text or the whole new one. (A
/// temporary file and a rename is not open to the login service: /etc is root's.)
pub fn store_shadow<F: SystemFs>(fs: &mut F, text: &str) -> Result<(), Errno> {
    fs.replace(SHADOW, text.as_bytes())
}

/// Whether a request that failed with `e` may have been carried out all the same. The file service
/// saves a change before it answers, so an answer that is late, lost or unreadable says nothing
/// about the change. Only the service's own refusals do; anything not known to be one counts as
/// unknown.
pub fn outcome_unknown(e: Errno) -> bool {
    !matches!(
        e,
        wire::EPERM
            | wire::ENOENT
            | wire::EACCES
            | wire::EBADF
            | wire::EEXIST
            | wire::ENOTDIR
            | wire::EISDIR
            | wire::EINVAL
            | wire::EMFILE
            | wire::ENOSPC
            | wire::EROFS
            | wire::ENAMETOOLONG
            | wire::ENOSYS
            | wire::ENOTEMPTY
            | wire::ELOOP
            | wire::EBUSY
    )
}

/// What became of a new /etc/shadow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {
    /// It is what the file holds.
    Yes,
    /// The file holds something else.
    No(Errno),
    /// The file could not be read back either. Whoever asked must not go on with either text.
    Unknown(Errno),
}

/// [store_shadow], settled: after a failure that does not say whether the text was stored,
/// `read_back` is asked what the file holds now (None if it cannot be read).
pub fn store_shadow_settled<F: SystemFs>(
    fs: &mut F,
    text: &str,
    read_back: impl FnOnce(&mut F) -> Option<String>,
) -> Stored {
    let done = store_shadow(fs, text);
    outcome(fs, done, text, read_back)
}

/// What became of `text`, given what the request (or the last of the requests) to store it returned.
pub fn outcome<F: SystemFs>(
    fs: &mut F,
    done: Result<(), Errno>,
    text: &str,
    read_back: impl FnOnce(&mut F) -> Option<String>,
) -> Stored {
    let Err(e) = done else {
        return Stored::Yes;
    };
    if !outcome_unknown(e) {
        return Stored::No(e);
    }
    match read_back(fs) {
        Some(now) if now == text => Stored::Yes,
        Some(_) => Stored::No(e),
        None => Stored::Unknown(e),
    }
}

/// Runs `attempt`, and once more if the first time ends without saying what became of the request.
///
/// `in_doubt` belongs to the connection `fs` and is kept from one call to the next: a request has had
/// no answer. The file service may have dropped the session since, and an answer that still comes
/// would be taken for that of the next request, so nothing is asked before `reattach` has succeeded.
/// `attempt` must be something that can be done twice.
pub fn settled<F, T>(
    fs: &mut F,
    in_doubt: &mut bool,
    reattach: impl Fn(&mut F) -> Result<(), Errno>,
    mut attempt: impl FnMut(&mut F) -> Result<T, Errno>,
) -> Result<T, Errno> {
    let mut again = true;
    loop {
        if *in_doubt {
            reattach(fs)?;
        }
        let r = attempt(fs);
        *in_doubt = r.as_ref().is_err_and(|e| outcome_unknown(*e));
        if !(*in_doubt && again) {
            return r;
        }
        again = false;
    }
}

/// Makes `new` the text of /etc/shadow if that is still `old` (or `new` already); false if it is
/// something else, which stays. For [settled]: `read` tells what an earlier attempt came to.
pub fn swap_shadow<F: SystemFs>(
    fs: &mut F,
    old: &str,
    new: &str,
    read: impl FnOnce(&mut F) -> Result<String, Errno>,
) -> Result<bool, Errno> {
    let now = read(fs)?;
    if now == old && old != new {
        store_shadow(fs, new)?;
        return Ok(true);
    }
    Ok(now == new)
}

/// Created last: its presence says the install finished.
pub const MARKER: &str = "/etc/installed";
pub const PASSWD: &str = "/etc/passwd";
pub const GROUP: &str = "/etc/group";

/// A home directory the installer makes: its path, owner and group.
pub type Home = (&'static str, u32, u32);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallError {
    /// The file service refused what was asked about this path.
    Fs(&'static str, Errno),
    /// An account file that must be there is not, or is empty.
    Missing(&'static str),
}

/// Installs the system files, or finishes an install that a power cut interrupted, or finds that
/// there is nothing to do; true if something was installed.
///
/// Every step can be done again, and an account file only gets its name once it is complete, mode
/// and owner included. /etc/shadow comes last of the three: while it is missing or empty nobody has
/// ever had a password on this disk and all three are written; once it has contents they are all
/// left exactly as they are, so a password that was set is never reset.
///
/// `accounts` gives the three texts and the home directories, and is only called when they are
/// needed (hashing the development passwords takes a while).
pub fn install<F: SystemFs>(
    fs: &mut F,
    accounts: impl FnOnce() -> (Files, Vec<Home>),
) -> Result<bool, InstallError> {
    let size = |fs: &mut F, p: &'static str| fs.size(p).map_err(|e| InstallError::Fs(p, e));
    if size(fs, MARKER)?.is_some() {
        for p in [PASSWD, GROUP, SHADOW] {
            size(fs, p)?.ok_or(InstallError::Missing(p))?;
        }
        // a disk from before there was such a directory; one that cannot take it still signs people in
        let added = state_dir(fs)
            .and_then(|()| audit_log(fs))
            .and_then(|()| units_dir(fs));
        return match added {
            Ok(()) | Err(InstallError::Fs(_, wire::EROFS | wire::ENOSPC)) => Ok(false),
            Err(e) => Err(e),
        };
    }
    let have_accounts = size(fs, SHADOW)?.is_some_and(|n| n > 0);
    for dir in ["/etc", "/home", "/root"] {
        if size(fs, dir)?.is_none() {
            fs.mkdir(dir).map_err(|e| InstallError::Fs(dir, e))?;
        }
    }
    fs.chmod("/root", 0o700)
        .map_err(|e| InstallError::Fs("/root", e))?;
    let authd = Some((AUTHD_UID, AUTHD_GID));
    if have_accounts {
        for p in [PASSWD, GROUP] {
            if size(fs, p)?.is_none_or(|n| n == 0) {
                return Err(InstallError::Missing(p));
            }
        }
        // an older installer set these after the contents, in requests of their own
        own(fs, SHADOW, 0o600, authd).map_err(|e| InstallError::Fs(SHADOW, e))?;
        for p in [PASSWD, GROUP] {
            own(fs, p, 0o644, None).map_err(|e| InstallError::Fs(p, e))?;
        }
    } else {
        let (files, homes) = accounts();
        for (home, uid, gid) in homes {
            if size(fs, home)?.is_none() {
                fs.mkdir(home).map_err(|e| InstallError::Fs(home, e))?;
            }
            // private before it is handed over: users do not read each other's files
            own(fs, home, 0o700, Some((uid, gid))).map_err(|e| InstallError::Fs(home, e))?;
        }
        put(fs, PASSWD, &files.passwd, 0o644, None).map_err(|e| InstallError::Fs(PASSWD, e))?;
        put(fs, GROUP, &files.group, 0o644, None).map_err(|e| InstallError::Fs(GROUP, e))?;
        put(fs, SHADOW, &files.shadow, 0o600, authd).map_err(|e| InstallError::Fs(SHADOW, e))?;
    }
    state_dir(fs)?;
    audit_log(fs)?;
    units_dir(fs)?;
    put(fs, MARKER, "installed\n", 0o644, None).map_err(|e| InstallError::Fs(MARKER, e))?;
    Ok(true)
}

pub(crate) fn own<F: SystemFs>(
    fs: &mut F,
    path: &str,
    mode: u16,
    owner: Option<(u32, u32)>,
) -> Result<(), Errno> {
    fs.chmod(path, mode)?;
    match owner {
        Some((uid, gid)) => fs.chown(path, uid, gid),
        None => Ok(()),
    }
}

/// Makes `path` a file with this text, mode and owner. A name that is free is given to a finished
/// temporary file; one that is taken (by an older installer that was cut short: the account files
/// cannot be renamed over) gets its contents in one step, after its mode and owner.
pub(crate) fn put<F: SystemFs>(
    fs: &mut F,
    path: &str,
    text: &str,
    mode: u16,
    owner: Option<(u32, u32)>,
) -> Result<(), Errno> {
    if fs.size(path)?.is_some() {
        own(fs, path, mode, owner)?;
        return fs.replace(path, text.as_bytes());
    }
    let temp = format!("{path}.new");
    if fs.size(&temp)?.is_some() {
        fs.unlink(&temp)?;
    }
    fs.write_new(&temp, text.as_bytes())?;
    own(fs, &temp, mode, owner)?;
    fs.rename(&temp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file service with one file.
    struct Fake {
        text: &'static str,
        /// For each replace in turn: whether it is done, and what the answer is.
        replaces: Vec<(bool, Result<(), Errno>)>,
        /// An answer was not taken in time: nothing more is answered until the client reattaches.
        dropped: bool,
        reattached: usize,
    }

    impl Fake {
        fn new(replaces: &[(bool, Result<(), Errno>)]) -> Fake {
            Fake {
                text: "old",
                replaces: replaces.to_vec(),
                dropped: false,
                reattached: 0,
            }
        }
        fn read(&mut self) -> Result<String, Errno> {
            if self.dropped {
                return Err(ETIMEDOUT);
            }
            Ok(self.text.into())
        }
        fn reattach(&mut self) -> Result<(), Errno> {
            self.dropped = false;
            self.reattached += 1;
            Ok(())
        }
        /// What the login service does to store a stronger hash.
        fn swap(&mut self, in_doubt: &mut bool) -> Result<bool, Errno> {
            settled(self, in_doubt, Fake::reattach, |fs| {
                swap_shadow(fs, "old", "new", Fake::read)
            })
        }
    }

    impl SystemFs for Fake {
        fn replace(&mut self, _: &str, data: &[u8]) -> Result<(), Errno> {
            if self.dropped {
                return Err(ETIMEDOUT);
            }
            let (applies, answer) = self.replaces.remove(0);
            if applies {
                assert_eq!(data, b"new");
                self.text = "new";
            }
            self.dropped = answer.is_err_and(outcome_unknown);
            answer
        }
        fn size(&mut self, _: &str) -> Result<Option<u64>, Errno> {
            unreachable!()
        }
        fn read_all(&mut self, _: &str, _: &mut [u8]) -> Result<Option<usize>, Errno> {
            unreachable!()
        }
        fn mkdir(&mut self, _: &str) -> Result<(), Errno> {
            unreachable!()
        }
        fn chmod(&mut self, _: &str, _: u16) -> Result<(), Errno> {
            unreachable!()
        }
        fn chown(&mut self, _: &str, _: u32, _: u32) -> Result<(), Errno> {
            unreachable!()
        }
        fn write_new(&mut self, _: &str, _: &[u8]) -> Result<(), Errno> {
            unreachable!()
        }
        fn rename(&mut self, _: &str, _: &str) -> Result<(), Errno> {
            unreachable!()
        }
        fn unlink(&mut self, _: &str) -> Result<(), Errno> {
            unreachable!()
        }
        fn volume(&mut self) -> Result<Option<u64>, Errno> {
            unreachable!()
        }
    }

    const ETIMEDOUT: Errno = -110;
    const EPIPE: Errno = -32;

    fn store(applies: bool, answer: Result<(), Errno>, readable: bool) -> Stored {
        let mut fs = Fake::new(&[(applies, answer)]);
        store_shadow_settled(&mut fs, "new", |fs| readable.then(|| fs.text.into()))
    }

    #[test]
    fn an_answer_that_came_too_late_is_settled_by_reading_the_file() {
        for e in [ETIMEDOUT, EPIPE, wire::EPROTO] {
            assert_eq!(store(true, Err(e), true), Stored::Yes);
            assert_eq!(store(false, Err(e), true), Stored::No(e));
            assert_eq!(store(true, Err(e), false), Stored::Unknown(e));
            assert_eq!(store(false, Err(e), false), Stored::Unknown(e));
        }
    }

    #[test]
    fn a_refusal_needs_no_second_look() {
        for e in [wire::EACCES, wire::ENOSPC, wire::EBADF] {
            let mut fs = Fake::new(&[(false, Err(e))]);
            let got = store_shadow_settled(&mut fs, "new", |_| unreachable!());
            assert_eq!(got, Stored::No(e));
        }
        assert_eq!(store(true, Ok(()), false), Stored::Yes);
    }

    #[test]
    fn a_store_without_an_answer_is_done_again_on_a_new_connection() {
        for lost in [ETIMEDOUT, EPIPE, wire::EPROTO] {
            // it was not done: once more
            let mut fs = Fake::new(&[(false, Err(lost)), (true, Ok(()))]);
            let mut in_doubt = false;
            assert_eq!(fs.swap(&mut in_doubt), Ok(true));
            assert_eq!((fs.text, fs.reattached, in_doubt), ("new", 1, false));
            // it was done, and only the answer is missing: nothing is stored a second time
            let mut fs = Fake::new(&[(true, Err(lost))]);
            assert_eq!(fs.swap(&mut in_doubt), Ok(true));
            assert_eq!((fs.text, fs.reattached, in_doubt), ("new", 1, false));
        }
    }

    #[test]
    fn a_session_the_service_dropped_earlier_does_not_fail_every_later_store() {
        let mut fs = Fake::new(&[(true, Ok(()))]);
        fs.dropped = true;
        assert_eq!(fs.swap(&mut false), Ok(true));
        assert_eq!((fs.text, fs.reattached), ("new", 1));
    }

    #[test]
    fn a_connection_in_doubt_is_made_anew_before_anything_is_asked() {
        let mut in_doubt = false;
        let lost = (false, Err(ETIMEDOUT));
        let mut fs = Fake::new(&[lost, lost, (true, Ok(()))]);
        assert_eq!(fs.swap(&mut in_doubt), Err(ETIMEDOUT), "twice is enough");
        assert_eq!((fs.text, fs.reattached, in_doubt), ("old", 1, true));
        // the service is still not there
        let r = settled(&mut fs, &mut in_doubt, |_| Err(EPIPE), |_| Ok(()));
        assert_eq!((r, in_doubt), (Err(EPIPE), true));
        // and now it is
        assert_eq!(fs.swap(&mut in_doubt), Ok(true));
        assert_eq!((fs.text, fs.reattached, in_doubt), ("new", 2, false));
    }

    #[test]
    fn a_refusal_and_a_file_somebody_changed_are_final() {
        let mut in_doubt = false;
        for e in [wire::EROFS, wire::ENOSPC] {
            let mut fs = Fake::new(&[(false, Err(e))]);
            assert_eq!(fs.swap(&mut in_doubt), Err(e));
            assert_eq!((fs.reattached, in_doubt), (0, false));
        }
        let mut fs = Fake::new(&[]);
        fs.text = "root's";
        assert_eq!(fs.swap(&mut in_doubt), Ok(false));
        assert_eq!(fs.text, "root's");
    }
}
