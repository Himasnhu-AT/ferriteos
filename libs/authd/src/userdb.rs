//! The user database: /etc/passwd, /etc/group and /etc/shadow, parsed strictly.
//!
//! passwd: `name:x:uid:gid:comment:home:shell` (7 fields)
//! group:  `name:x:gid:member,member` (4 fields)
//! shadow: `name:hash` (2 fields; hash is a PHC argon2id string, or `!` for an account with no
//!         password login)
//!
//! Strictness: every line ends in \n; no blank lines, comments, CR, control characters or extra
//! fields; names are `[a-z_][a-z0-9_-]{0,31}`; ids are canonical decimal u32 (not 4294967295);
//! names and ids are unique; every passwd gid, group member and shadow name must exist, and every
//! user must have exactly one shadow line. Nothing is repaired or skipped: the first problem is an
//! error naming the file and line.

use crate::phc::{PasswordHash, PhcError};
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use perm::{Cred, CredError};

pub const MAX_NAME_LEN: usize = 32;
pub const MAX_TEXT_LEN: usize = 255;
pub const NO_PASSWORD: &str = "!";
const INVALID_ID: u32 = u32::MAX;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DbFile {
    Passwd,
    Group,
    Shadow,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reason {
    MissingNewline,
    FieldCount,
    BadName,
    BadId,
    /// the password field of passwd/group must be the literal x
    BadPlaceholder,
    BadText,
    BadPath,
    DuplicateName,
    DuplicateId,
    UnknownGroup,
    UnknownUser,
    DuplicateMember,
    BadHash(PhcError),
    MissingShadow,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ParseError {
    pub file: DbFile,
    /// 1-based; 0 when the problem is about the file as a whole (a user without a shadow line)
    pub line: usize,
    pub reason: Reason,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub comment: String,
    pub home: String,
    pub shell: String,
    /// None: no password login (shadow field `!`)
    pub hash: Option<PasswordHash>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Group {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct UserDb {
    users: Vec<User>,
    groups: Vec<Group>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NoSuchUser;

/// The user and group ids of people. Those below are the system's, those above belong to applications
/// (`fsserver::BindPolicy`).
pub const PEOPLE: core::ops::RangeInclusive<u32> = 1000..=9999;

/// Why an account cannot get a new password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordError {
    NoSuchUser,
    /// The account of a service: nobody signs in as one.
    System,
    /// It had no password, and [MAX_SIGN_INS] accounts can sign in already.
    TooMany,
}

/// Accounts that can sign in there may be: the login screen has a place for each of them.
pub const MAX_SIGN_INS: usize = 16;

/// Why an account cannot be added.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AddError {
    BadName,
    /// There is a user or a group of this name.
    NameTaken,
    /// Every id of [PEOPLE] has been given out.
    NoIdLeft,
    /// There are [MAX_SIGN_INS] already.
    TooMany,
}

/// Why an account cannot be deleted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DeleteError {
    NoSuchUser,
    /// root, or the account of a service.
    System,
}

pub fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_NAME_LEN
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

fn id(s: &str) -> Option<u32> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok().filter(|v| *v != INVALID_ID)
}

fn text_ok(s: &str) -> bool {
    s.len() <= MAX_TEXT_LEN && !s.chars().any(|c| c.is_control())
}

fn path_ok(s: &str) -> bool {
    s.starts_with('/') && text_ok(s)
}

/// Splits into lines, requiring each to end in \n (so a truncated file is detected, not accepted).
fn lines(text: &str, file: DbFile) -> Result<Vec<(usize, &str)>, ParseError> {
    let mut out = Vec::new();
    let mut rest = text;
    let mut n = 0;
    while !rest.is_empty() {
        n += 1;
        let Some(i) = rest.find('\n') else {
            return Err(ParseError {
                file,
                line: n,
                reason: Reason::MissingNewline,
            });
        };
        out.push((n, &rest[..i]));
        rest = &rest[i + 1..];
    }
    Ok(out)
}

impl UserDb {
    pub fn parse(passwd: &str, group: &str, shadow: &str) -> Result<UserDb, ParseError> {
        let err = |file, line, reason| ParseError { file, line, reason };
        // groups first (members are checked against users afterwards)
        let mut groups: Vec<Group> = Vec::new();
        let mut member_lines: Vec<usize> = Vec::new();
        for (n, l) in lines(group, DbFile::Group)? {
            let f: Vec<&str> = l.split(':').collect();
            let [name, x, gid, members] = f[..] else {
                return Err(err(DbFile::Group, n, Reason::FieldCount));
            };
            if !valid_name(name) {
                return Err(err(DbFile::Group, n, Reason::BadName));
            }
            if x != "x" {
                return Err(err(DbFile::Group, n, Reason::BadPlaceholder));
            }
            let gid = id(gid).ok_or(err(DbFile::Group, n, Reason::BadId))?;
            if groups.iter().any(|g| g.name == name) {
                return Err(err(DbFile::Group, n, Reason::DuplicateName));
            }
            if groups.iter().any(|g| g.gid == gid) {
                return Err(err(DbFile::Group, n, Reason::DuplicateId));
            }
            let mut list: Vec<String> = Vec::new();
            if !members.is_empty() {
                for m in members.split(',') {
                    if !valid_name(m) {
                        return Err(err(DbFile::Group, n, Reason::BadName));
                    }
                    if list.iter().any(|x| x == m) {
                        return Err(err(DbFile::Group, n, Reason::DuplicateMember));
                    }
                    list.push(m.to_string());
                }
            }
            groups.push(Group {
                name: name.to_string(),
                gid,
                members: list,
            });
            member_lines.push(n);
        }

        let mut users: Vec<User> = Vec::new();
        for (n, l) in lines(passwd, DbFile::Passwd)? {
            let f: Vec<&str> = l.split(':').collect();
            let [name, x, uid, gid, comment, home, shell] = f[..] else {
                return Err(err(DbFile::Passwd, n, Reason::FieldCount));
            };
            if !valid_name(name) {
                return Err(err(DbFile::Passwd, n, Reason::BadName));
            }
            if x != "x" {
                return Err(err(DbFile::Passwd, n, Reason::BadPlaceholder));
            }
            let uid = id(uid).ok_or(err(DbFile::Passwd, n, Reason::BadId))?;
            let gid = id(gid).ok_or(err(DbFile::Passwd, n, Reason::BadId))?;
            if !text_ok(comment) {
                return Err(err(DbFile::Passwd, n, Reason::BadText));
            }
            if !path_ok(home) || !path_ok(shell) {
                return Err(err(DbFile::Passwd, n, Reason::BadPath));
            }
            if users.iter().any(|u| u.name == name) {
                return Err(err(DbFile::Passwd, n, Reason::DuplicateName));
            }
            if users.iter().any(|u| u.uid == uid) {
                return Err(err(DbFile::Passwd, n, Reason::DuplicateId));
            }
            if !groups.iter().any(|g| g.gid == gid) {
                return Err(err(DbFile::Passwd, n, Reason::UnknownGroup));
            }
            users.push(User {
                name: name.to_string(),
                uid,
                gid,
                comment: comment.to_string(),
                home: home.to_string(),
                shell: shell.to_string(),
                hash: None,
            });
        }
        for (g, n) in groups.iter().zip(&member_lines) {
            if g.members
                .iter()
                .any(|m| !users.iter().any(|u| &u.name == m))
            {
                return Err(err(DbFile::Group, *n, Reason::UnknownUser));
            }
        }

        let mut seen = alloc::vec![false; users.len()];
        for (n, l) in lines(shadow, DbFile::Shadow)? {
            let f: Vec<&str> = l.split(':').collect();
            let [name, hash] = f[..] else {
                return Err(err(DbFile::Shadow, n, Reason::FieldCount));
            };
            if !valid_name(name) {
                return Err(err(DbFile::Shadow, n, Reason::BadName));
            }
            let i = users.iter().position(|u| u.name == name).ok_or(err(
                DbFile::Shadow,
                n,
                Reason::UnknownUser,
            ))?;
            if seen[i] {
                return Err(err(DbFile::Shadow, n, Reason::DuplicateName));
            }
            seen[i] = true;
            users[i].hash = if hash == NO_PASSWORD {
                None
            } else {
                Some(
                    PasswordHash::parse(hash)
                        .map_err(|e| err(DbFile::Shadow, n, Reason::BadHash(e)))?,
                )
            };
        }
        if seen.iter().any(|s| !s) {
            return Err(err(DbFile::Shadow, 0, Reason::MissingShadow));
        }
        Ok(UserDb { users, groups })
    }

    pub fn to_passwd(&self) -> String {
        let mut s = String::new();
        for u in &self.users {
            s += &alloc::format!(
                "{}:x:{}:{}:{}:{}:{}\n",
                u.name,
                u.uid,
                u.gid,
                u.comment,
                u.home,
                u.shell
            );
        }
        s
    }

    pub fn to_group(&self) -> String {
        let mut s = String::new();
        for g in &self.groups {
            s += &alloc::format!("{}:x:{}:{}\n", g.name, g.gid, g.members.join(","));
        }
        s
    }

    pub fn to_shadow(&self) -> String {
        let mut s = String::new();
        for u in &self.users {
            let h = u
                .hash
                .as_ref()
                .map_or(NO_PASSWORD.to_string(), |h| h.encode());
            s += &alloc::format!("{}:{}\n", u.name, h);
        }
        s
    }

    pub fn users(&self) -> &[User] {
        &self.users
    }
    pub fn groups(&self) -> &[Group] {
        &self.groups
    }
    pub fn user(&self, name: &str) -> Option<&User> {
        self.users.iter().find(|u| u.name == name)
    }
    pub fn user_by_uid(&self, uid: u32) -> Option<&User> {
        self.users.iter().find(|u| u.uid == uid)
    }
    pub fn group(&self, name: &str) -> Option<&Group> {
        self.groups.iter().find(|g| g.name == name)
    }
    pub fn group_by_gid(&self, gid: u32) -> Option<&Group> {
        self.groups.iter().find(|g| g.gid == gid)
    }

    /// Replaces a user's password hash (None locks password login).
    pub fn set_hash(&mut self, name: &str, hash: Option<PasswordHash>) -> Result<(), NoSuchUser> {
        let u = self
            .users
            .iter_mut()
            .find(|u| u.name == name)
            .ok_or(NoSuchUser)?;
        u.hash = hash;
        Ok(())
    }

    /// The highest id of [PEOPLE] that an account or a group has, or 0. What a deleted account had must be
    /// remembered: its files keep the group too, which need not have the number of the user.
    pub fn highest_id(&self) -> u32 {
        let used = self.users.iter().flat_map(|u| [u.uid, u.gid]);
        used.chain(self.groups.iter().map(|g| g.gid))
            .filter(|id| PEOPLE.contains(id))
            .max()
            .unwrap_or(0)
    }

    /// The database with a new account, in a group of its own with the same name and number. The id is
    /// above every one in use and above `last_id`, the highest that was ever given out: files of a
    /// deleted account must not become somebody else's. Returns the id too.
    pub fn with_user(
        &self,
        name: &str,
        last_id: u32,
        hash: PasswordHash,
    ) -> Result<(UserDb, u32), AddError> {
        if !valid_name(name) {
            return Err(AddError::BadName);
        }
        if self.user(name).is_some() || self.group(name).is_some() {
            return Err(AddError::NameTaken);
        }
        if self.users.iter().filter(|u| u.hash.is_some()).count() >= MAX_SIGN_INS {
            return Err(AddError::TooMany);
        }
        let id = self
            .highest_id()
            .max(last_id)
            .saturating_add(1)
            .max(*PEOPLE.start());
        if !PEOPLE.contains(&id) {
            return Err(AddError::NoIdLeft);
        }
        let mut db = self.clone();
        db.groups.push(Group {
            name: name.to_string(),
            gid: id,
            members: Vec::new(),
        });
        db.users.push(User {
            name: name.to_string(),
            uid: id,
            gid: id,
            comment: String::new(),
            home: alloc::format!("/home/{name}"),
            shell: "/bin/sh".to_string(),
            hash: Some(hash),
        });
        Ok((db, id))
    }

    /// The database with another password for `name`, and the account's uid.
    pub fn with_password(
        &self,
        name: &str,
        hash: PasswordHash,
    ) -> Result<(UserDb, u32), PasswordError> {
        let user = self.user(name).ok_or(PasswordError::NoSuchUser)?;
        if user.uid != 0 && !PEOPLE.contains(&user.uid) {
            return Err(PasswordError::System);
        }
        let sign_ins = self.users.iter().filter(|u| u.hash.is_some()).count();
        if user.hash.is_none() && sign_ins >= MAX_SIGN_INS {
            return Err(PasswordError::TooMany);
        }
        let uid = user.uid;
        let mut db = self.clone();
        db.set_hash(name, Some(hash))
            .map_err(|_| PasswordError::NoSuchUser)?;
        Ok((db, uid))
    }

    /// The database without this account: also not as a member of any group, and without the group
    /// that was made for it.
    pub fn without_user(&self, name: &str) -> Result<UserDb, DeleteError> {
        let user = self.user(name).ok_or(DeleteError::NoSuchUser)?;
        if !PEOPLE.contains(&user.uid) {
            return Err(DeleteError::System);
        }
        let gid = user.gid;
        let mut db = self.clone();
        db.users.retain(|u| u.name != name);
        for g in &mut db.groups {
            g.members.retain(|m| m != name);
        }
        let shared = db.users.iter().any(|u| u.gid == gid);
        db.groups
            .retain(|g| g.name != name || g.gid != gid || shared || !g.members.is_empty());
        Ok(db)
    }

    /// The credentials a login as this user carries: primary gid plus every group listing the user
    /// as a member. More than perm::MAX_GROUPS is an error rather than a truncated identity.
    pub fn credentials(&self, name: &str) -> Option<Result<Cred, CredError>> {
        let u = self.user(name)?;
        let sup: Vec<u32> = self
            .groups
            .iter()
            .filter(|g| g.gid != u.gid && g.members.iter().any(|m| m == name))
            .map(|g| g.gid)
            .collect();
        Some(Cred::new(u.uid, u.gid, &sup))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::argon2::{Params, ZERO_BLOCK};

    const PW: &str = "root:x:0:0:Super User:/root:/bin/sh\nalice:x:1000:100:Alice A:/home/alice:/bin/sh\nbob:x:1001:100::/home/bob:/bin/sh\n";
    const GR: &str = "root:x:0:\nusers:x:100:alice,bob\nwheel:x:10:alice\n";

    fn hash(pw: &[u8]) -> String {
        let p = Params {
            m_kib: 16,
            t: 1,
            p: 1,
        };
        let mut mem = alloc::vec![ZERO_BLOCK; p.blocks()];
        PasswordHash::create(p, pw, &[5; 16], &mut mem)
            .unwrap()
            .encode()
    }
    fn shadow() -> String {
        alloc::format!("root:!\nalice:{}\nbob:{}\n", hash(b"a"), hash(b"b"))
    }
    fn parse(p: &str, g: &str, s: &str) -> Result<UserDb, ParseError> {
        UserDb::parse(p, g, s)
    }
    fn reason(p: &str, g: &str, s: &str) -> (DbFile, usize, Reason) {
        let e = parse(p, g, s).unwrap_err();
        (e.file, e.line, e.reason)
    }

    #[test]
    fn parses_and_roundtrips() {
        let s = shadow();
        let db = parse(PW, GR, &s).unwrap();
        assert_eq!(db.users().len(), 3);
        assert_eq!(db.user("alice").unwrap().uid, 1000);
        assert_eq!(db.user_by_uid(1001).unwrap().name, "bob");
        assert_eq!(db.group_by_gid(10).unwrap().members, ["alice"]);
        assert!(db.user("root").unwrap().hash.is_none());
        assert_eq!(db.user("bob").unwrap().comment, "");
        assert_eq!(db.to_passwd(), PW);
        assert_eq!(db.to_group(), GR);
        assert_eq!(db.to_shadow(), s);
    }

    fn reparsed(db: &UserDb) -> UserDb {
        parse(&db.to_passwd(), &db.to_group(), &db.to_shadow()).unwrap()
    }

    #[test]
    fn a_password_is_changed_for_people_and_root_only() {
        let pw = alloc::format!("{PW}svc:x:50:50::/:/bin/false\n");
        let gr = alloc::format!("{GR}svc:x:50:\n");
        let db = parse(&pw, &gr, &alloc::format!("{}svc:!\n", shadow())).unwrap();
        let new = || PasswordHash::parse(&hash(b"c")).unwrap();
        for (name, uid) in [("alice", 1000), ("root", 0)] {
            let (with, id) = db.with_password(name, new()).unwrap();
            assert_eq!(id, uid);
            assert_eq!(with.user(name).unwrap().hash, Some(new()));
            // and nothing else is different
            let mut same = with.clone();
            same.set_hash(name, db.user(name).unwrap().hash.clone())
                .unwrap();
            assert_eq!(same, db);
            assert_eq!(reparsed(&with), with);
        }
        let no = |name| db.with_password(name, new()).unwrap_err();
        assert_eq!(no("svc"), PasswordError::System);
        assert_eq!(no("carol"), PasswordError::NoSuchUser);
        // root has none here, and there is a limit to how many can sign in
        let mut full = db.clone();
        while let Ok((next, id)) =
            full.with_user(&alloc::format!("u{}", full.users().len()), 0, new())
        {
            assert!(id > 1001);
            full = next;
        }
        assert_eq!(
            full.with_password("root", new()),
            Err(PasswordError::TooMany)
        );
        assert!(full.with_password("alice", new()).is_ok());
    }

    #[test]
    fn an_account_is_added_and_deleted_and_its_id_is_not_used_again() {
        let db = parse(PW, GR, &shadow()).unwrap();
        let new = || PasswordHash::parse(&hash(b"c")).unwrap();
        let (with, id) = db.with_user("carol", 0, new()).unwrap();
        assert_eq!(id, 1002, "above every id in use");
        assert_eq!(reparsed(&with), with);
        let c = with.credentials("carol").unwrap().unwrap();
        assert_eq!((c.uid(), c.gid(), c.supplementary().len()), (id, id, 0));
        assert_eq!(with.user("carol").unwrap().home, "/home/carol");
        let without = with.without_user("carol").unwrap();
        assert_eq!(without, db, "nothing of the account is left");
        assert_eq!(without.with_user("dave", id, new()).unwrap().1, id + 1);
        // the group of a deleted account can have a higher number than any user, also one shared with it
        let high = parse(
            "root:x:0:0::/root:/bin/sh\nann:x:1000:1700::/home/ann:/bin/sh\n",
            "root:x:0:\nann:x:1700:\n",
            &alloc::format!("root:!\nann:{}\n", hash(b"a")),
        )
        .unwrap();
        assert_eq!(high.highest_id(), 1700);
        let none = high.without_user("ann").unwrap();
        assert_eq!(none.highest_id(), 0);
        assert_eq!(
            none.with_user("dave", high.highest_id(), new()).unwrap().1,
            1701
        );
        // names and ids that cannot be given
        for name in ["alice", "wheel"] {
            assert_eq!(db.with_user(name, 0, new()), Err(AddError::NameTaken));
        }
        for name in ["", "Carol", "a:b", "a/b", "..", "a\nb"] {
            assert_eq!(db.with_user(name, 0, new()), Err(AddError::BadName));
        }
        assert_eq!(db.with_user("dave", 9998, new()).unwrap().1, 9999);
        assert_eq!(db.with_user("dave", 9999, new()), Err(AddError::NoIdLeft));
        // as many as the login screen has places for; those without a password take none
        let mut full = db.clone();
        for n in 0..MAX_SIGN_INS {
            match full.with_user(&alloc::format!("u{n}"), 0, new()) {
                Ok((next, _)) => full = next,
                Err(e) => assert_eq!(e, AddError::TooMany),
            }
        }
        let can = |db: &UserDb| db.users().iter().filter(|u| u.hash.is_some()).count();
        assert_eq!(can(&full), MAX_SIGN_INS);
        assert_eq!(full.with_user("dave", 0, new()), Err(AddError::TooMany));
        let room = full.without_user("u0").unwrap();
        assert!(room.with_user("dave", 0, new()).is_ok());
        // the first person of a system without any
        let bare = parse("root:x:0:0::/root:/bin/sh\n", "root:x:0:\n", "root:!\n").unwrap();
        assert_eq!(bare.with_user("ann", 0, new()).unwrap().1, 1000);
    }

    #[test]
    fn deleting_an_account_leaves_a_database_that_parses() {
        let db = parse(PW, GR, &shadow()).unwrap();
        // alice is a member of two groups, one of which is her primary one and bob's
        let left = db.without_user("alice").unwrap();
        assert_eq!(reparsed(&left), left);
        assert_eq!(left.group("wheel").unwrap().members.len(), 0);
        assert_eq!(left.group("users").unwrap().members, ["bob"]);
        // a group somebody else is in stays, whatever its name
        let gr = "root:x:0:\nusers:x:100:\nbob:x:1001:alice\n";
        let pw = PW.replace("bob:x:1001:100", "bob:x:1001:1001");
        let db = parse(&pw, gr, &shadow()).unwrap();
        let left = db.without_user("bob").unwrap();
        assert_eq!(reparsed(&left), left);
        assert_eq!(left.group("bob").unwrap().members, ["alice"]);
        assert_eq!(db.without_user("root"), Err(DeleteError::System));
        assert_eq!(db.without_user("carol"), Err(DeleteError::NoSuchUser));
    }

    #[test]
    fn empty_database_is_valid() {
        assert_eq!(parse("", "", "").unwrap(), UserDb::default());
    }

    #[test]
    fn credentials_collect_supplementary_groups() {
        let db = parse(PW, GR, &shadow()).unwrap();
        let a = db.credentials("alice").unwrap().unwrap();
        assert_eq!((a.uid(), a.gid()), (1000, 100));
        assert_eq!(a.supplementary(), [10]); // primary group 100 not repeated
        let b = db.credentials("bob").unwrap().unwrap();
        assert!(b.supplementary().is_empty());
        let r = db.credentials("root").unwrap().unwrap();
        assert!(r.is_root());
        assert!(db.credentials("nobody").is_none());
    }

    #[test]
    fn too_many_groups_is_an_error() {
        let mut g = String::from("users:x:100:u\n");
        for i in 0..=perm::MAX_GROUPS {
            g += &alloc::format!("g{i}:x:{}:u\n", 200 + i);
        }
        let db = parse("u:x:1:100::/h:/s\n", &g, "u:!\n").unwrap();
        assert_eq!(db.credentials("u").unwrap(), Err(CredError::TooManyGroups));
    }

    #[test]
    fn passwd_rejections() {
        let bad = |line: &str| reason(&alloc::format!("{line}\n"), GR, "root:!\n");
        let cases: &[(&str, Reason)] = &[
            ("root:x:0:0:c:/root", Reason::FieldCount),
            ("root:x:0:0:c:/root:/bin/sh:extra", Reason::FieldCount),
            ("Root:x:0:0:c:/root:/bin/sh", Reason::BadName),
            (":x:0:0:c:/root:/bin/sh", Reason::BadName),
            ("1root:x:0:0:c:/root:/bin/sh", Reason::BadName),
            ("ro ot:x:0:0:c:/root:/bin/sh", Reason::BadName),
            (
                "a123456789012345678901234567890123:x:0:0:c:/r:/s",
                Reason::BadName,
            ),
            ("root:*:0:0:c:/root:/bin/sh", Reason::BadPlaceholder),
            ("root::0:0:c:/root:/bin/sh", Reason::BadPlaceholder),
            ("root:x:00:0:c:/root:/bin/sh", Reason::BadId),
            ("root:x:+0:0:c:/root:/bin/sh", Reason::BadId),
            ("root:x:-1:0:c:/root:/bin/sh", Reason::BadId),
            ("root:x::0:c:/root:/bin/sh", Reason::BadId),
            ("root:x:0x0:0:c:/root:/bin/sh", Reason::BadId),
            ("root:x:4294967295:0:c:/root:/bin/sh", Reason::BadId),
            ("root:x:4294967296:0:c:/root:/bin/sh", Reason::BadId),
            ("root:x:0:0:c\tc:/root:/bin/sh", Reason::BadText),
            ("root:x:0:0:c\r:/root:/bin/sh", Reason::BadText),
            ("root:x:0:0:c:root:/bin/sh", Reason::BadPath),
            ("root:x:0:0:c::/bin/sh", Reason::BadPath),
            ("root:x:0:0:c:/root:sh", Reason::BadPath),
            ("root:x:0:0:c:/root:", Reason::BadPath),
            ("root:x:0:77:c:/root:/bin/sh", Reason::UnknownGroup),
        ];
        for (line, want) in cases {
            assert_eq!(bad(line), (DbFile::Passwd, 1, *want), "{line:?}");
        }
    }

    #[test]
    fn passwd_duplicates_and_framing() {
        let g = "root:x:0:\n";
        let dup_name = "root:x:0:0::/r:/s\nroot:x:1:0::/r:/s\n";
        let dup_uid = "root:x:0:0::/r:/s\nother:x:0:0::/r:/s\n";
        assert_eq!(
            reason(dup_name, g, "root:!\n"),
            (DbFile::Passwd, 2, Reason::DuplicateName)
        );
        assert_eq!(
            reason(dup_uid, g, "root:!\nother:!\n"),
            (DbFile::Passwd, 2, Reason::DuplicateId)
        );
        // no trailing newline: possibly truncated, so rejected
        assert_eq!(
            reason("root:x:0:0::/r:/s", g, "root:!\n"),
            (DbFile::Passwd, 1, Reason::MissingNewline)
        );
        // a blank line is not skipped
        assert_eq!(
            reason("root:x:0:0::/r:/s\n\n", g, "root:!\n"),
            (DbFile::Passwd, 2, Reason::FieldCount)
        );
        // comments are not a thing
        assert_eq!(
            reason("# hi\nroot:x:0:0::/r:/s\n", g, "root:!\n"),
            (DbFile::Passwd, 1, Reason::FieldCount)
        );
        assert_eq!(
            reason("root:x:0:0::/r:/s\r\n", g, "root:!\n"),
            (DbFile::Passwd, 1, Reason::BadPath)
        );
    }

    #[test]
    fn group_rejections() {
        let p = "root:x:0:0::/r:/s\n";
        let sh = "root:!\n";
        let cases: &[(&str, Reason)] = &[
            ("root:x:0\n", Reason::FieldCount),
            ("root:x:0::\n", Reason::FieldCount),
            ("root:*:0:\n", Reason::BadPlaceholder),
            ("Root:x:0:\n", Reason::BadName),
            ("root:x:0x:\n", Reason::BadId),
            ("root:x:0:root,\n", Reason::BadName),
            ("root:x:0:,root\n", Reason::BadName),
            ("root:x:0:root,root\n", Reason::DuplicateMember),
            ("root:x:0:ghost\n", Reason::UnknownUser),
            ("root:x:0:\nroot:x:1:\n", Reason::DuplicateName),
            ("root:x:0:\nother:x:0:\n", Reason::DuplicateId),
        ];
        for (g, want) in cases {
            let e = parse(p, g, sh).unwrap_err();
            assert_eq!((e.file, e.reason), (DbFile::Group, *want), "{g:?}");
        }
        assert_eq!(
            parse(p, "root:x:0:", sh).unwrap_err().reason,
            Reason::MissingNewline
        );
    }

    #[test]
    fn shadow_rejections() {
        let p = "root:x:0:0::/r:/s\nbob:x:1:0::/r:/s\n";
        let g = "root:x:0:\n";
        let h = hash(b"x");
        let cases: Vec<(String, Reason)> = alloc::vec![
            ("root:!\n".into(), Reason::MissingShadow),
            ("root:!\nbob:!\nroot:!\n".into(), Reason::DuplicateName),
            ("root:!\nbob:!\nghost:!\n".into(), Reason::UnknownUser),
            ("root:!\nbob\n".into(), Reason::FieldCount),
            ("root:!\nbob:!:0\n".into(), Reason::FieldCount),
            ("root:!\nbob:\n".into(), Reason::BadHash(PhcError::Syntax)), // empty hash is not "no password"
            ("root:!\nbob:*\n".into(), Reason::BadHash(PhcError::Syntax)),
            ("root:!\nbob:!!\n".into(), Reason::BadHash(PhcError::Syntax)),
            (
                "root:!\nbob:plaintext\n".into(),
                Reason::BadHash(PhcError::Syntax)
            ),
            (
                alloc::format!("root:!\nbob:{}\n", h.replace("argon2id", "md5")),
                Reason::BadHash(PhcError::Algorithm)
            ),
            ("root:!\nBob:!\n".into(), Reason::BadName),
        ];
        for (s, want) in cases {
            assert_eq!(parse(p, g, &s).unwrap_err().reason, want, "{s:?}");
        }
        assert_eq!(
            parse(p, g, "root:!\nbob:!").unwrap_err().reason,
            Reason::MissingNewline
        );
        let e = parse(p, g, "root:!\n").unwrap_err();
        assert_eq!((e.file, e.line), (DbFile::Shadow, 0));
    }

    #[test]
    fn name_rules() {
        for ok in ["a", "_", "a-b", "a_b9", "abcdefghijklmnopqrstuvwxyz012345"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in [
            "",
            "-a",
            "9a",
            "A",
            "a b",
            "a:b",
            "a/b",
            "é",
            "abcdefghijklmnopqrstuvwxyz0123456",
            "a\n",
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn set_hash_updates_and_locks() {
        let mut db = parse(PW, GR, &shadow()).unwrap();
        assert_eq!(db.set_hash("ghost", None), Err(NoSuchUser));
        db.set_hash("alice", None).unwrap();
        assert!(db.to_shadow().contains("alice:!\n"));
        assert!(parse(PW, GR, &db.to_shadow()).is_ok());
    }
}
