//! Who the service manager may start programs as. It asks the login service for a file-service session for
//! an account and says no password, so the login service decides anew each time, by a file that only root
//! can change (see [units::accounts]).
use crate::userdb::{PEOPLE, UserDb};
use alloc::string::String;
use authproto::Status;
use perm::Cred;

/// Units that can have a session at once, besides the sessions of those who sign in. The file service has
/// room for them.
pub const MAX_SESSIONS: usize = 6;

/// What the file with the accounts for units says about one: whether it is there, or that the file is not
/// one to go by.
pub type Listed = Result<bool, Unusable>;

/// The file is not one that only root can change, cannot be read, or has a mistake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unusable;

/// Whether what a file says is root's word: a plain file (or, with `dir`, a directory) that belongs to root
/// and that nobody else can write.
pub fn only_roots(kind: u8, dir: bool, mode: u16, uid: u32) -> bool {
    kind == if dir { b'd' } else { b'-' } && mode & 0o022 == 0 && uid == 0
}

/// The credentials and the home of the account `user` for a unit. Root and the services of the system are
/// refused also if they are listed.
pub fn account(db: &UserDb, user: &str, listed: Listed) -> Result<(Cred, String), Status> {
    let u = db.user(user).ok_or(Status::NoSuchUser)?;
    if !PEOPLE.contains(&u.uid) {
        return Err(Status::SystemAccount);
    }
    if !listed.map_err(|Unusable| Status::BadList)? {
        return Err(Status::NotListed);
    }
    match db.credentials(user) {
        Some(Ok(cred)) => Ok((cred, u.home.clone())),
        _ => Err(Status::Failed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "root:x:0:0:Super User:/root:/bin/sh\nauthd:x:50:50::/:/bin/false\nalice:x:1000:100:Alice A:/home/alice:/bin/sh\n";
    const GR: &str = "root:x:0:\nauthd:x:50:\nusers:x:100:alice\nwheel:x:10:alice\n";

    #[test]
    fn only_a_listed_person_is_an_account_for_units() {
        let db = UserDb::parse(PW, GR, "root:!\nauthd:!\nalice:!\n").unwrap();
        let (cred, home) = account(&db, "alice", Ok(true)).unwrap();
        assert_eq!((cred.uid(), cred.gid(), &*home), (1000, 100, "/home/alice"));
        assert_eq!(cred.supplementary(), [10]);
        let not = |user, listed| account(&db, user, listed).unwrap_err();
        assert_eq!(not("alice", Ok(false)), Status::NotListed);
        assert_eq!(not("alice", Err(Unusable)), Status::BadList);
        for listed in [Ok(true), Ok(false), Err(Unusable)] {
            assert_eq!(not("root", listed), Status::SystemAccount);
            assert_eq!(not("authd", listed), Status::SystemAccount);
            assert_eq!(not("carol", listed), Status::NoSuchUser);
            assert_eq!(not("", listed), Status::NoSuchUser);
        }
    }

    /// The kernel holds the service manager to the same ids.
    #[test]
    fn people_are_the_same_ids_for_the_kernel() {
        assert_eq!(PEOPLE, sandbox::PEOPLE);
    }

    #[test]
    fn only_what_nobody_but_root_can_change_is_roots_word() {
        assert!(only_roots(b'-', false, 0o644, 0));
        assert!(only_roots(b'-', false, 0o600, 0));
        assert!(only_roots(b'd', true, 0o755, 0));
        assert!(!only_roots(b'-', false, 0o644, 1000));
        assert!(!only_roots(b'-', false, 0o664, 0));
        assert!(!only_roots(b'-', false, 0o646, 0));
        assert!(!only_roots(b'd', false, 0o755, 0));
        assert!(!only_roots(b'-', true, 0o644, 0));
        assert!(!only_roots(b'l', false, 0o600, 0));
    }
}
