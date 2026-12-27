//! The accounts the installer creates on first boot in a development build (the `dev-accounts`
//! feature): documented development defaults. A build without the feature contains none of them;
//! its accounts come from [crate::firstboot].
//!
//! These are NOT secrets and NOT for any real deployment: the passwords are public (they are in
//! this file, in the README and in the boot test) and the salts are fixed. Every default is named
//! here so that nothing about a fresh system is hidden:
//!
//! | account | uid:gid   | password     | notes                                        |
//! |---------|-----------|--------------|----------------------------------------------|
//! | root    | 0:0       | `ferrite`    | superuser, home /root                        |
//! | alice   | 1000:100  | `wonderland` | groups users, wheel; home /home/alice        |
//! | bob     | 1001:100  | `builder`    | group users; home /home/bob                  |
//! | authd   | 50:50     | (none, `!`)   | service account that owns /etc/shadow        |
//!
//! /etc/passwd and /etc/group are 0644 and /etc/shadow is 0600 owned by authd, so only authd (and
//! root) can read the hashes.
//!
//! Rendering is pure: the caller supplies the hashing function (it needs the scratch memory), and
//! the result is parsed again with the strict [UserDb] parser before anyone gets it, so an inconsistent
//! table can never be installed.
use crate::argon2::Params;
use crate::lockout::Policy;
#[cfg(any(test, feature = "dev-accounts"))]
pub use accounts::*;
use alloc::string::String;

/// Argon2id cost of a development build: 4 MiB, 2 passes, 1 lane, below OWASP's 19 MiB minimum. The
/// passwords it protects are public, and the boot tests sign in many times.
pub const DEV_PARAMS: Params = Params {
    m_kib: 4 * 1024,
    t: 2,
    p: 1,
};

/// The parameters new passwords are hashed with: the cheap ones in a build with the development
/// accounts, the production ones in every other.
pub const PARAMS: Params = params(cfg!(feature = "dev-accounts"));

const fn params(development: bool) -> Params {
    if development {
        DEV_PARAMS
    } else {
        Params::DEFAULT
    }
}

/// Failed-login policy of a development build: as [Policy::DEFAULT], but the locks start at 3 s
/// (then 6 s, 12 s ... up to 15 minutes): long enough for a scripted test to act inside the first
/// one, and short enough for it to wait for the end.
pub const DEV_POLICY: Policy = Policy {
    base_delay_ms: 3_000,
    ..Policy::DEFAULT
};

/// The failed-login policy: the production one in every build without the development accounts.
pub const POLICY: Policy = policy(cfg!(feature = "dev-accounts"));

const fn policy(development: bool) -> Policy {
    if development {
        DEV_POLICY
    } else {
        Policy::DEFAULT
    }
}

/// The service account owning /etc/shadow.
pub const AUTHD_UID: u32 = authproto::AUTHD_UID;
pub const AUTHD_GID: u32 = authproto::AUTHD_GID;

/// The three files, as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Files {
    pub passwd: String,
    pub group: String,
    pub shadow: String,
}

#[cfg(any(test, feature = "dev-accounts"))]
mod accounts {
    use super::{AUTHD_GID, AUTHD_UID, Files};
    use crate::argon2;
    use crate::phc::{NEW_SALT_LEN, PasswordHash};
    use crate::userdb::{ParseError, UserDb};
    use alloc::{format, string::String};

    pub struct DevUser {
        pub name: &'static str,
        pub uid: u32,
        pub gid: u32,
        pub comment: &'static str,
        pub home: &'static str,
        pub shell: &'static str,
        /// None: no password login.
        pub password: Option<&'static str>,
        /// Fixed development salt, so that the development images are the same on every build.
        pub salt: [u8; NEW_SALT_LEN],
    }

    pub struct DevGroup {
        pub name: &'static str,
        pub gid: u32,
        pub members: &'static [&'static str],
    }

    pub const USERS: [DevUser; 4] = [
        DevUser {
            name: "root",
            uid: 0,
            gid: 0,
            comment: "Super User",
            home: "/root",
            shell: "/bin/sh",
            password: Some("ferrite"),
            salt: *b"ferrite-dev-root",
        },
        DevUser {
            name: "alice",
            uid: 1000,
            gid: 100,
            comment: "Alice Example",
            home: "/home/alice",
            shell: "/bin/sh",
            password: Some("wonderland"),
            salt: *b"ferrite-dev-alic",
        },
        DevUser {
            name: "bob",
            uid: 1001,
            gid: 100,
            comment: "Bob Example",
            home: "/home/bob",
            shell: "/bin/sh",
            password: Some("builder"),
            salt: *b"ferrite-dev-bob_",
        },
        DevUser {
            name: "authd",
            uid: AUTHD_UID,
            gid: AUTHD_GID,
            comment: "Login service",
            home: "/",
            shell: "/bin/false",
            password: None,
            salt: *b"ferrite-dev-none",
        },
    ];

    pub const GROUPS: [DevGroup; 4] = [
        DevGroup {
            name: "root",
            gid: 0,
            members: &[],
        },
        DevGroup {
            name: "wheel",
            gid: 10,
            members: &["alice"],
        },
        DevGroup {
            name: "authd",
            gid: AUTHD_GID,
            members: &[],
        },
        DevGroup {
            name: "users",
            gid: 100,
            members: &["alice", "bob"],
        },
    ];

    /// /etc/passwd of the default accounts.
    pub fn passwd_text() -> String {
        let mut passwd = String::new();
        for u in &USERS {
            passwd += &format!(
                "{}:x:{}:{}:{}:{}:{}\n",
                u.name, u.uid, u.gid, u.comment, u.home, u.shell
            );
        }
        passwd
    }

    /// /etc/group of the default groups.
    pub fn group_text() -> String {
        let mut group = String::new();
        for g in &GROUPS {
            group += &format!("{}:x:{}:{}\n", g.name, g.gid, g.members.join(","));
        }
        group
    }

    /// /etc/shadow of the default accounts with the passwords of the table above hashed with
    /// [`DEV_PARAMS`] and the fixed development salts, computed ahead of time so the desktop does not
    /// spend three Argon2id runs at boot. The test `the_precomputed_shadow_matches_the_table` hashes
    /// again and compares, so this cannot drift from `USERS` or `DEV_PARAMS`.
    pub const SHADOW: &str = "root:$argon2id$v=19$m=4096,t=2,p=1$ZmVycml0ZS1kZXYtcm9vdA$xy9mEUZjH6/EofuoofDi6MhnO0SMTk3gkUYnZgKqWQM
alice:$argon2id$v=19$m=4096,t=2,p=1$ZmVycml0ZS1kZXYtYWxpYw$Dhi1FaeZfweGx+Ll6PK6Lr0NT1ha4cg+r7vAYFE8JkE
bob:$argon2id$v=19$m=4096,t=2,p=1$ZmVycml0ZS1kZXYtYm9iXw$VfiFYc6PZcjzdIGbDqCfjxfU2R+mKpbh63n6Rl7ND1U
authd:!
";

    /// The default accounts as a user database, from the precomputed [`SHADOW`] (no hashing).
    pub fn dev_db() -> Result<UserDb, ParseError> {
        UserDb::parse(&passwd_text(), &group_text(), SHADOW)
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RenderError {
        Hash(argon2::Error),
        /// The rendered files do not pass the strict parser (a bug in the table).
        Invalid(ParseError),
    }

    /// Renders the default files. `hash` turns (account, password) into a password hash; it is called
    /// once per account that has a password, in table order.
    pub fn render(
        mut hash: impl FnMut(&DevUser, &str) -> Result<PasswordHash, argon2::Error>,
    ) -> Result<Files, RenderError> {
        let passwd = passwd_text();
        let mut shadow = String::new();
        for u in &USERS {
            match u.password {
                Some(pw) => {
                    shadow += &format!(
                        "{}:{}\n",
                        u.name,
                        hash(u, pw).map_err(RenderError::Hash)?.encode()
                    )
                }
                None => shadow += &format!("{}:!\n", u.name),
            }
        }
        let group = group_text();
        UserDb::parse(&passwd, &group, &shadow).map_err(RenderError::Invalid)?;
        Ok(Files {
            passwd,
            group,
            shadow,
        })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::argon2::{self, ZERO_BLOCK};
    use crate::auth::{AuthError, Authenticator};
    use crate::lockout::Policy;
    use crate::phc::{NEW_SALT_LEN, PasswordHash};
    use crate::userdb::UserDb;
    use std::{vec, vec::Vec};

    const TINY: Params = Params {
        m_kib: 16,
        t: 1,
        p: 1,
    };

    fn tiny_files() -> Files {
        let mut mem = vec![ZERO_BLOCK; TINY.blocks()];
        render(|u, pw| PasswordHash::create(TINY, pw.as_bytes(), &u.salt, &mut mem)).unwrap()
    }

    #[test]
    fn the_defaults_pass_the_strict_parser_and_log_in() {
        let f = tiny_files();
        let db = UserDb::parse(&f.passwd, &f.group, &f.shadow).unwrap();
        let mut a = Authenticator::new(db, Policy::DEFAULT, TINY).unwrap();
        let mut s = vec![ZERO_BLOCK; a.scratch_blocks()];
        let alice = a.authenticate("alice", b"wonderland", 0, &mut s).unwrap();
        assert_eq!(
            (alice.uid(), alice.gid(), alice.supplementary()),
            (1000, 100, &[10][..])
        );
        assert!(
            a.authenticate("root", b"ferrite", 0, &mut s)
                .unwrap()
                .is_root()
        );
        let bob = a.authenticate("bob", b"builder", 0, &mut s).unwrap();
        assert_eq!((bob.uid(), bob.supplementary()), (1001, &[][..]));
        // wrong passwords and the passwordless service account are denied
        assert_eq!(
            a.authenticate("alice", b"Wonderland", 0, &mut s),
            Err(AuthError::Denied)
        );
        assert_eq!(
            a.authenticate("authd", b"", 0, &mut s),
            Err(AuthError::Denied)
        );
        assert_eq!(
            a.authenticate("authd", b"!", 0, &mut s),
            Err(AuthError::Denied)
        );
        assert_eq!(
            a.authenticate("mallory", b"x", 0, &mut s),
            Err(AuthError::Denied)
        );
    }

    #[test]
    fn the_files_have_the_documented_shape() {
        let f = tiny_files();
        assert!(
            f.passwd
                .starts_with("root:x:0:0:Super User:/root:/bin/sh\n")
        );
        assert!(
            f.passwd
                .contains("authd:x:50:50:Login service:/:/bin/false\n")
        );
        assert!(f.group.contains("users:x:100:alice,bob\n"));
        assert!(f.group.contains("wheel:x:10:alice\n"));
        assert!(f.shadow.contains("authd:!\n"));
        assert_eq!(f.shadow.lines().count(), USERS.len());
        for l in f.shadow.lines().filter(|l| !l.ends_with(":!")) {
            assert!(l.contains(":$argon2id$v=19$m=16,t=1,p=1$"), "{l}");
        }
        // no plain password is in any file
        for u in &USERS {
            if let Some(pw) = u.password {
                for t in [&f.passwd, &f.group, &f.shadow] {
                    assert!(!t.contains(pw));
                }
            }
        }
    }

    #[test]
    fn the_precomputed_shadow_matches_the_table() {
        let mut mem = vec![ZERO_BLOCK; DEV_PARAMS.blocks()];
        let f = render(|u, pw| PasswordHash::create(DEV_PARAMS, pw.as_bytes(), &u.salt, &mut mem))
            .unwrap();
        assert_eq!(f.shadow, SHADOW);
        assert_eq!(f.passwd, passwd_text());
        assert_eq!(f.group, group_text());
        let db = dev_db().unwrap();
        assert_eq!(db.users().len(), USERS.len());
    }

    #[test]
    fn salts_are_distinct_and_the_right_size() {
        let salts: Vec<_> = USERS.iter().map(|u| u.salt).collect();
        for (i, a) in salts.iter().enumerate() {
            assert_eq!(a.len(), NEW_SALT_LEN);
            for b in &salts[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn the_table_is_consistent() {
        // every user's primary group exists, ids are unique (the parser checks this too, but a
        // failure here names the table, not a parse error)
        for u in &USERS {
            assert!(GROUPS.iter().any(|g| g.gid == u.gid), "{}", u.name);
        }
        let mut uids: Vec<u32> = USERS.iter().map(|u| u.uid).collect();
        uids.sort();
        uids.dedup();
        assert_eq!(uids.len(), USERS.len());
        assert!(DEV_PARAMS.validate().is_ok());
        const {
            assert!(AUTHD_UID != 0 && AUTHD_GID != 0);
            assert!(DEV_POLICY.free_attempts == 3);
        }
        const {
            assert!(
                DEV_POLICY.base_delay_ms >= 3_000
                    && DEV_POLICY.max_delay_ms >= DEV_POLICY.base_delay_ms
            );
        }
    }

    // (the host tests build this crate with and without the feature, so both are asked for by name)
    #[test]
    fn only_a_build_with_the_development_accounts_hashes_cheaply() {
        assert_eq!(params(true), DEV_PARAMS);
        let production = params(false);
        assert_eq!(production.validate(), Ok(()));
        // OWASP's minimum for Argon2id
        assert!(production.m_kib >= 19 * 1024 && production.t >= 2);
        assert!(DEV_PARAMS.weaker_than(&production));
        assert_eq!(PARAMS, params(cfg!(feature = "dev-accounts")));
    }

    #[test]
    fn only_a_build_with_the_development_accounts_has_short_locks() {
        assert_eq!(policy(true), DEV_POLICY);
        assert_eq!(policy(false), Policy::DEFAULT);
        assert_eq!(POLICY, policy(cfg!(feature = "dev-accounts")));
    }

    #[test]
    fn a_failing_hasher_is_reported_not_skipped() {
        let r = render(|_, _| Err(argon2::Error::ScratchTooSmall));
        assert_eq!(r, Err(RenderError::Hash(argon2::Error::ScratchTooSmall)));
    }
}
