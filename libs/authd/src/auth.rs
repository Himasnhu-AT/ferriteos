//! Password login: lockout, hash verification and credential creation in one place.
//!
//! Every failure a caller can observe about a name or password is the same error (Denied), and
//! the work done is the same: a name that does not exist, an account with no password and a wrong
//! password all cost as much as the most expensive hash there is (what a stored hash with cheaper
//! parameters leaves of that is made up), so neither the answer nor the timing reveals which
//! usernames exist. The one thing that differs is Locked, and it is produced for any syntactically
//! valid name (existing or not) by identical bookkeeping.
//!
//! The parameters a password is checked with are the ones its hash was stored with. A hash weaker
//! than what new passwords get is [Authenticator::outdated]; the moment to replace it is right after
//! a sign-in, when the password is at hand.

use crate::argon2::{self, Block, MAX_PASSES, Params};
use crate::lockout::{BadSave, Locked, Policy, Table};
use crate::phc::{NEW_SALT_LEN, PasswordHash};
use crate::userdb::{self, UserDb};
use alloc::string::String;
use perm::{Cred, CredError};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthError {
    /// wrong name or password (indistinguishable), or an account without password login
    Denied,
    /// too many recent failures; retry later
    Locked { retry_after_ms: u64 },
    /// the lockout table is full of locked names: no new name can be tracked until a lock expires
    Busy,
    /// a password of 4 GiB or more (cannot match any stored hash; not counted as a failed login)
    PasswordTooLong,
    /// scratch memory smaller than the hash parameters need: a service configuration bug
    ScratchTooSmall,
    /// correct password but the account's groups do not fit a credential
    Cred(CredError),
}

pub struct Authenticator {
    db: UserDb,
    table: Table,
    policy: Policy,
    /// The parameters new passwords are hashed with, and the stand-in hash that is computed when
    /// there is nothing real to check.
    params: Params,
}

/// The salt of the stand-in hash: fixed, since its result is thrown away.
const DUMMY_SALT: [u8; NEW_SALT_LEN] = [0x5a; NEW_SALT_LEN];

/// The next stand-in run when `left` KiB of work are to be made up, with at most `m_kib` of memory;
/// None when what is left is too little for one.
fn stand_in(left: u64, m_kib: u32) -> Option<Params> {
    let m = u32::try_from(left).unwrap_or(u32::MAX).min(m_kib);
    let run = Params {
        m_kib: m,
        t: u32::try_from(left / u64::from(m.max(1)))
            .unwrap_or(u32::MAX)
            .min(MAX_PASSES),
        p: 1,
    };
    run.validate().is_ok().then_some(run)
}

impl Authenticator {
    pub fn new(db: UserDb, policy: Policy, params: Params) -> Result<Authenticator, argon2::Error> {
        params.validate()?;
        Ok(Authenticator {
            db,
            table: Table::new(),
            policy,
            params,
        })
    }

    /// Goes on with the lockout state that was saved as `text` (see [Table::save]). If that is not
    /// one, says so, and no name has a free attempt until some time has passed.
    pub fn restore_lockout(&mut self, text: &str, now_ms: u64) -> Result<(), BadSave> {
        let restored = Table::restore(text, now_ms, &self.policy);
        let result = restored.as_ref().map(|_| ()).map_err(|e| *e);
        self.table = restored.unwrap_or_else(|_| Table::distrusting(now_ms, &self.policy));
        result
    }

    /// As [Authenticator::restore_lockout] with a text that is not a saved state, for one that is
    /// there but cannot be read.
    pub fn distrust_everybody(&mut self, now_ms: u64) {
        self.table = Table::distrusting(now_ms, &self.policy);
    }

    /// The lockout state as text, if an attempt has changed it since it was last stored. It is to be
    /// stored before the attempt is answered, or a restart right after buys another one.
    pub fn lockout_to_save(&self, now_ms: u64) -> Option<String> {
        self.table
            .unsaved()
            .then(|| self.table.save(now_ms, &self.policy))
    }

    /// What [Authenticator::lockout_to_save] gave has been stored. Until this is said, every attempt
    /// asks for it to be stored again.
    pub fn lockout_saved(&mut self) {
        self.table.saved();
    }

    pub fn db(&self) -> &UserDb {
        &self.db
    }
    pub fn db_mut(&mut self) -> &mut UserDb {
        &mut self.db
    }

    /// Forgets the failed sign-ins of an account that is gone.
    pub fn forget(&mut self, name: &str) {
        self.table.record_success(name);
    }

    /// Blocks needed by authenticate() for the current database: the largest of every stored
    /// hash's parameters and the stand-in's.
    pub fn scratch_blocks(&self) -> usize {
        self.db
            .users()
            .iter()
            .filter_map(|u| u.hash.as_ref().map(|h| h.params().blocks()))
            .chain([self.params.blocks()])
            .max()
            .unwrap_or(0)
    }

    /// The work every failed attempt costs: that of the most expensive hash there is.
    fn work(&self) -> u64 {
        self.db
            .users()
            .iter()
            .filter_map(|u| u.hash.as_ref().map(|h| h.params().work()))
            .fold(self.params.work(), u64::max)
    }

    /// Makes up the difference between the work already `done` for a failed attempt and [Self::work].
    fn make_up(
        &self,
        done: u64,
        password: &[u8],
        scratch: &mut [Block],
    ) -> Result<(), argon2::Error> {
        let mut left = self.work().saturating_sub(done);
        while let Some(run) = stand_in(left, self.params.m_kib) {
            let mut sink = [0u8; 32];
            argon2::argon2id(&run, password, &DUMMY_SALT, &[], &[], scratch, &mut sink)?;
            left -= run.work();
        }
        Ok(())
    }

    /// The parameters `name`'s password is stored with, if a new password would get stronger ones.
    pub fn outdated(&self, name: &str) -> Option<Params> {
        let stored = *self.db.user(name)?.hash.as_ref()?.params();
        stored.weaker_than(&self.params).then_some(stored)
    }

    /// The database with `name`'s password, which must have just been accepted, hashed with the
    /// parameters for new passwords. The salt stays: it is as good as a new one, needs no entropy
    /// source, and keeps a public development password recognisable as one (see
    /// [crate::firstboot::lock_development_hashes]). None if there is no hash to replace.
    pub fn with_new_hash(
        &self,
        name: &str,
        password: &[u8],
        scratch: &mut [Block],
    ) -> Result<Option<UserDb>, argon2::Error> {
        let Some(old) = self.db.user(name).and_then(|u| u.hash.as_ref()) else {
            return Ok(None);
        };
        let new = PasswordHash::create(self.params, password, old.salt(), scratch)?;
        let mut db = self.db.clone();
        Ok(db.set_hash(name, Some(new)).is_ok().then_some(db))
    }

    pub fn authenticate(
        &mut self,
        name: &str,
        password: &[u8],
        now_ms: u64,
        scratch: &mut [Block],
    ) -> Result<Cred, AuthError> {
        // Names that cannot exist are neither tracked (unbounded memory) nor looked up, but still
        // cost the same hash and give the same answer as any other failure.
        let trackable = userdb::valid_name(name);
        if trackable && let Err(Locked { retry_after_ms }) = self.table.check(name, now_ms) {
            return Err(AuthError::Locked { retry_after_ms });
        }
        let real = if trackable {
            self.db.user(name).and_then(|u| u.hash.as_ref())
        } else {
            None
        };
        let ok = match real {
            Some(h) => h.verify(password, scratch).and_then(|ok| {
                if !ok {
                    self.make_up(h.params().work(), password, scratch)?;
                }
                Ok(ok)
            }),
            None => self.make_up(0, password, scratch).map(|()| false),
        }
        .map_err(|e| match e {
            argon2::Error::ScratchTooSmall => AuthError::ScratchTooSmall,
            argon2::Error::InputTooLong => AuthError::PasswordTooLong,
            // parameters, salt and output length were validated at parse/construction
            other => unreachable!("argon2 failed on validated parameters: {other:?}"),
        })?;
        if !ok {
            if trackable
                && self
                    .table
                    .record_failure(name, now_ms, &self.policy)
                    .is_err()
            {
                return Err(AuthError::Busy);
            }
            return Err(AuthError::Denied);
        }
        self.table.record_success(name);
        match self.db.credentials(name) {
            Some(Ok(c)) => Ok(c),
            Some(Err(e)) => Err(AuthError::Cred(e)),
            None => unreachable!("a verified hash belongs to an existing user"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::argon2::ZERO_BLOCK;
    use crate::phc::PasswordHash;

    const P: Params = Params {
        m_kib: 16,
        t: 1,
        p: 1,
    };

    fn h(pw: &[u8]) -> String {
        let mut mem = vec![ZERO_BLOCK; P.blocks()];
        PasswordHash::create(P, pw, &[7; 16], &mut mem)
            .unwrap()
            .encode()
    }

    fn auth() -> Authenticator {
        let passwd = "root:x:0:0::/root:/bin/sh\nalice:x:1000:100::/home/alice:/bin/sh\nsvc:x:50:50::/:/bin/false\n";
        let group = "root:x:0:\nusers:x:100:alice\nsvc:x:50:\nwheel:x:10:alice\n";
        let shadow = format!(
            "root:{}\nalice:{}\nsvc:!\n",
            h(b"toor"),
            h(b"correct horse")
        );
        let db = UserDb::parse(passwd, group, &shadow).unwrap();
        Authenticator::new(
            db,
            Policy {
                base_delay_ms: 1000,
                max_tracked: 8,
                ..Policy::DEFAULT
            },
            P,
        )
        .unwrap()
    }

    fn scratch(a: &Authenticator) -> Vec<Block> {
        vec![ZERO_BLOCK; a.scratch_blocks()]
    }

    #[test]
    fn success_returns_credentials() {
        let mut a = auth();
        let mut s = scratch(&a);
        let c = a
            .authenticate("alice", b"correct horse", 0, &mut s)
            .unwrap();
        assert_eq!(
            (c.uid(), c.gid(), c.supplementary()),
            (1000, 100, &[10][..])
        );
        assert!(
            a.authenticate("root", b"toor", 0, &mut s)
                .unwrap()
                .is_root()
        );
    }

    /// Whoever gets the name of a deleted account starts without its lock, also after a restart.
    #[test]
    fn a_forgotten_account_leaves_no_lock_to_the_next_one_of_its_name() {
        let mut a = auth();
        let mut s = scratch(&a);
        for _ in 0..4 {
            a.authenticate("alice", b"nope", 0, &mut s).unwrap_err();
        }
        assert!(matches!(
            a.authenticate("alice", b"correct horse", 0, &mut s),
            Err(AuthError::Locked { .. })
        ));
        let locked = a.lockout_to_save(0).expect("a lock to save");
        a.forget("alice");
        let forgotten = a.lockout_to_save(0).expect("the change is to be saved");
        // names are saved as buckets
        let line = format!("\nbucket {} ", crate::lockout::bucket("alice"));
        assert!(locked.contains(&line) && !forgotten.contains(&line));
        assert!(a.authenticate("alice", b"correct horse", 0, &mut s).is_ok());
        // the lock was saved, the machine restarted, and the account is deleted after that
        for (saved, forget, open) in [
            (&locked, false, false),
            (&locked, true, true),
            (&forgotten, false, true),
        ] {
            let mut a = auth();
            a.restore_lockout(saved, 0).unwrap();
            if forget {
                a.forget("alice");
            }
            let got = a.authenticate("alice", b"correct horse", 0, &mut s);
            assert_eq!(got.is_ok(), open);
        }
    }

    #[test]
    fn unknown_user_wrong_password_and_locked_account_look_identical() {
        let mut a = auth();
        let mut s = scratch(&a);
        for (n, pw) in [
            ("alice", &b"nope"[..]),
            ("ghost", b"nope"),
            ("svc", b"nope"),
            ("svc", b""),
            ("", b"x"),
            ("a:b", b"x"),
            ("ALICE", b"correct horse"),
        ] {
            assert_eq!(
                a.authenticate(n, pw, 0, &mut s),
                Err(AuthError::Denied),
                "{n:?}"
            );
        }
    }

    #[test]
    fn lockout_applies_equally_to_real_and_made_up_names() {
        for name in ["alice", "ghost", "svc"] {
            let mut a = auth();
            let mut s = scratch(&a);
            for i in 0..3 {
                assert_eq!(
                    a.authenticate(name, b"bad", i, &mut s),
                    Err(AuthError::Denied)
                );
            }
            // the 4th failure arms the first lock; the 5th attempt is refused outright
            assert_eq!(
                a.authenticate(name, b"bad", 3, &mut s),
                Err(AuthError::Denied)
            );
            assert_eq!(
                a.authenticate(name, b"bad", 3, &mut s),
                Err(AuthError::Locked {
                    retry_after_ms: 1000
                }),
                "{name}"
            );
            assert_eq!(
                a.authenticate(name, b"bad", 1003, &mut s),
                Err(AuthError::Denied),
                "lock expired, failure counts again and doubles the delay"
            );
            assert_eq!(
                a.authenticate(name, b"bad", 1003, &mut s),
                Err(AuthError::Locked {
                    retry_after_ms: 2000
                })
            );
        }
    }

    #[test]
    fn correct_password_is_refused_while_locked_then_accepted() {
        let mut a = auth();
        let mut s = scratch(&a);
        for _ in 0..4 {
            let _ = a.authenticate("alice", b"bad", 0, &mut s);
        }
        assert_eq!(
            a.authenticate("alice", b"correct horse", 500, &mut s),
            Err(AuthError::Locked {
                retry_after_ms: 500
            })
        );
        assert!(
            a.authenticate("alice", b"correct horse", 1000, &mut s)
                .is_ok()
        );
        // success cleared the count: three more free failures
        for _ in 0..3 {
            assert_eq!(
                a.authenticate("alice", b"bad", 1000, &mut s),
                Err(AuthError::Denied)
            );
        }
    }

    #[test]
    fn locking_one_name_does_not_affect_another() {
        let mut a = auth();
        let mut s = scratch(&a);
        for _ in 0..6 {
            let _ = a.authenticate("alice", b"bad", 0, &mut s);
        }
        assert!(a.authenticate("root", b"toor", 0, &mut s).is_ok());
    }

    #[test]
    fn a_service_that_restarts_goes_on_with_the_lockout_it_stored() {
        const T: u64 = 1_800_000_000_000;
        let mut s = scratch(&auth());
        let mut stored: Option<String> = None;
        for _ in 0..4 {
            // a new service for every attempt
            let mut a = auth();
            if let Some(text) = &stored {
                a.restore_lockout(text, T).unwrap();
            }
            assert_eq!(a.lockout_to_save(T), None, "nothing new yet");
            assert_eq!(
                a.authenticate("alice", b"bad", T, &mut s),
                Err(AuthError::Denied)
            );
            stored = a.lockout_to_save(T);
            assert!(stored.is_some(), "a failure is to be stored");
        }
        let mut a = auth();
        a.restore_lockout(&stored.unwrap(), T + 400).unwrap();
        assert_eq!(
            a.authenticate("alice", b"correct horse", T + 400, &mut s),
            Err(AuthError::Locked {
                retry_after_ms: 600
            })
        );
        assert_eq!(
            a.lockout_to_save(T + 400),
            None,
            "a refusal changes nothing"
        );
        a.authenticate("alice", b"correct horse", T + 1_000, &mut s)
            .unwrap();
        let cleared = a.lockout_to_save(T + 1_000).unwrap();
        let mut a = auth();
        a.restore_lockout(&cleared, T + 1_000).unwrap();
        assert_eq!(a.table.state("alice").failures(), 0);
    }

    #[test]
    fn a_lockout_that_could_not_be_stored_is_offered_again_at_the_next_attempt() {
        let mut a = auth();
        let mut s = scratch(&a);
        for _ in 0..4 {
            let _ = a.authenticate("alice", b"bad", 0, &mut s);
        }
        assert!(a.lockout_to_save(0).is_some());
        // the store failed, and the next attempt is refused: that changes nothing in the table
        assert!(matches!(
            a.authenticate("alice", b"bad", 1, &mut s),
            Err(AuthError::Locked { .. })
        ));
        assert!(a.lockout_to_save(1).is_some());
        a.lockout_saved();
        assert_eq!(a.lockout_to_save(1), None);
    }

    #[test]
    fn a_restart_answers_the_same_for_a_real_and_a_made_up_name() {
        const T: u64 = 1_800_000_000_000;
        // the bucket of a name is no secret, so somebody can find one that shares alice's
        let mate = (0..)
            .map(|i| format!("x{i}"))
            .find(|n| crate::lockout::bucket(n) == crate::lockout::bucket("alice"))
            .unwrap();
        let mut s = scratch(&auth());
        let mut run = |tried: [(&str, usize); 2]| {
            let mut a = auth();
            for (name, times) in tried {
                for _ in 0..times {
                    let _ = a.authenticate(name, b"bad", T, &mut s);
                }
            }
            let mut replies = Vec::new();
            for restart in 0..2 {
                let now = T + restart * 700;
                if let Some(text) = a.lockout_to_save(now) {
                    a = auth();
                    a.restore_lockout(&text, now).unwrap();
                }
                for at in [0, 600, 5_000] {
                    for (name, _) in tried {
                        replies.push(a.authenticate(name, b"bad", now + at, &mut s));
                    }
                }
            }
            replies
        };
        for i in 0..5 {
            for j in 0..5 {
                assert_eq!(
                    run([("alice", i), (&mate, j)]),
                    run([(&mate, i), ("alice", j)]),
                    "{i} {j}"
                );
            }
        }
    }

    #[test]
    fn a_stored_lockout_that_is_damaged_gives_nobody_free_attempts() {
        let mut s = scratch(&auth());
        for damaged in ["", "ferrite-lockout-v1 0\n", "no such thing"] {
            let mut a = auth();
            assert!(a.restore_lockout(damaged, 0).is_err());
            assert!(a.authenticate("root", b"toor", 0, &mut s).is_ok());
            assert_eq!(
                a.authenticate("alice", b"bad", 0, &mut s),
                Err(AuthError::Denied)
            );
            assert!(matches!(
                a.authenticate("alice", b"correct horse", 0, &mut s),
                Err(AuthError::Locked { .. })
            ));
        }
    }

    #[test]
    fn untrackable_names_do_not_grow_the_table() {
        let mut a = auth();
        let mut s = scratch(&a);
        for i in 0..50 {
            let n = format!("Bad Name {i}");
            assert_eq!(a.authenticate(&n, b"x", 0, &mut s), Err(AuthError::Denied));
        }
        assert!(a.table.is_empty());
    }

    #[test]
    fn flooding_with_locked_names_reports_busy_not_a_silent_pass() {
        let mut a = auth();
        let mut s = scratch(&a);
        for i in 0..8 {
            let n = format!("u{i}");
            for _ in 0..4 {
                let _ = a.authenticate(&n, b"x", 0, &mut s);
            }
        }
        assert_eq!(
            a.authenticate("fresh", b"x", 0, &mut s),
            Err(AuthError::Busy)
        );
        // a name that is already tracked and locked still says Locked, and a valid login for an
        // untracked, correct account still works (success needs no table slot)
        assert!(matches!(
            a.authenticate("u0", b"x", 0, &mut s),
            Err(AuthError::Locked { .. })
        ));
        assert!(a.authenticate("alice", b"correct horse", 0, &mut s).is_ok());
    }

    #[test]
    fn a_full_table_does_not_give_unlimited_guesses() {
        let mut a = auth();
        let mut s = scratch(&a);
        for i in 0..8 {
            let n = format!("u{i}");
            for _ in 0..4 {
                let _ = a.authenticate(&n, b"x", 0, &mut s);
            }
        }
        for _ in 0..4 {
            assert_eq!(
                a.authenticate("root", b"guess", 0, &mut s),
                Err(AuthError::Busy)
            );
        }
        // not checked at all any more, the right password included
        for pw in [&b"guess"[..], b"toor"] {
            assert!(matches!(
                a.authenticate("root", pw, 0, &mut s),
                Err(AuthError::Locked { .. })
            ));
        }
        // once the locks have run out so has this one
        assert!(a.authenticate("root", b"toor", 1000, &mut s).is_ok());
    }

    #[test]
    fn flooding_answers_the_same_for_a_real_and_a_made_up_name() {
        let run = |name: &str| {
            let mut a = auth();
            let mut s = scratch(&a);
            let mut replies = Vec::new();
            let mut now = 0;
            for _ in 0..3 {
                replies.push(a.authenticate(name, b"bad", now, &mut s));
            }
            for i in 0..40 {
                let n = format!("flood{i}");
                replies.push(a.authenticate(&n, b"bad", now, &mut s));
            }
            for _ in 0..3 {
                replies.push(a.authenticate(name, b"bad", now, &mut s));
            }
            now += 1_000_000;
            for i in 0..12 {
                let n = format!("locked{i}");
                for _ in 0..5 {
                    replies.push(a.authenticate(&n, b"bad", now, &mut s));
                }
            }
            for _ in 0..6 {
                replies.push(a.authenticate(name, b"bad", now, &mut s));
            }
            replies
        };
        let real = run("alice");
        assert_eq!(real, run("ghost"));
        assert!(
            matches!(real[44], Err(AuthError::Locked { .. })),
            "the failures from before the flood still count"
        );
    }

    #[test]
    fn small_scratch_is_reported_not_counted_as_a_failed_login() {
        let mut a = auth();
        let mut tiny = vec![ZERO_BLOCK; 2];
        for n in ["alice", "ghost"] {
            for _ in 0..10 {
                assert_eq!(
                    a.authenticate(n, b"x", 0, &mut tiny),
                    Err(AuthError::ScratchTooSmall)
                );
            }
        }
        let mut s = scratch(&a);
        assert!(a.authenticate("alice", b"correct horse", 0, &mut s).is_ok());
    }

    #[test]
    fn too_many_groups_after_correct_password_is_explicit() {
        let mut g = String::from("users:x:100:u\n");
        for i in 0..=perm::MAX_GROUPS {
            g += &format!("g{i}:x:{}:u\n", 200 + i);
        }
        let db = UserDb::parse("u:x:1:100::/h:/s\n", &g, &format!("u:{}\n", h(b"pw"))).unwrap();
        let mut a = Authenticator::new(db, Policy::DEFAULT, P).unwrap();
        let mut s = scratch(&a);
        assert_eq!(
            a.authenticate("u", b"pw", 0, &mut s),
            Err(AuthError::Cred(CredError::TooManyGroups))
        );
    }

    #[test]
    fn password_change_takes_effect() {
        let mut a = auth();
        let mut s = scratch(&a);
        let new = PasswordHash::parse(&h(b"new pw")).unwrap();
        a.db_mut().set_hash("alice", Some(new)).unwrap();
        assert_eq!(
            a.authenticate("alice", b"correct horse", 0, &mut s),
            Err(AuthError::Denied)
        );
        assert!(a.authenticate("alice", b"new pw", 0, &mut s).is_ok());
    }

    const STRONG: Params = Params {
        m_kib: 64,
        t: 2,
        p: 1,
    };

    /// root's hash is as new ones are, alice's is from a time of cheaper ones.
    fn mixed(salt: &[u8]) -> Authenticator {
        accounts(STRONG, salt)
    }

    fn accounts(root: Params, salt: &[u8]) -> Authenticator {
        let hash = |p: Params, pw: &[u8], salt: &[u8]| {
            let mut mem = vec![ZERO_BLOCK; p.blocks()];
            PasswordHash::create(p, pw, salt, &mut mem)
                .unwrap()
                .encode()
        };
        let db = UserDb::parse(
            "root:x:0:0::/root:/bin/sh\nalice:x:1000:0::/home/alice:/bin/sh\nsvc:x:50:0::/:/bin/false\n",
            "root:x:0:\n",
            &format!(
                "root:{}\nalice:{}\nsvc:!\n",
                hash(root, b"toor", &[3; 16]),
                hash(P, b"correct horse", salt)
            ),
        )
        .unwrap();
        Authenticator::new(db, Policy::DEFAULT, STRONG).unwrap()
    }

    #[test]
    fn a_weak_hash_is_checked_as_stored_and_replaced_by_a_strong_one() {
        let mut a = mixed(&[7; 16]);
        let mut s = scratch(&a);
        assert_eq!(a.outdated("alice"), Some(P));
        assert_eq!(a.outdated("root"), None);
        assert_eq!(a.outdated("ghost"), None);
        assert!(a.authenticate("alice", b"correct horse", 0, &mut s).is_ok());
        let db = a
            .with_new_hash("alice", b"correct horse", &mut s)
            .unwrap()
            .unwrap();
        // what is stored parses again, and only alice's line is another one
        let stored = UserDb::parse(&db.to_passwd(), &db.to_group(), &db.to_shadow()).unwrap();
        assert_eq!(stored, db);
        assert_eq!(db.user("root"), a.db().user("root"));
        assert_eq!(
            db.user("alice").unwrap().hash.as_ref().unwrap().params(),
            &STRONG
        );
        *a.db_mut() = db;
        assert_eq!(a.outdated("alice"), None);
        assert!(a.authenticate("alice", b"correct horse", 0, &mut s).is_ok());
        assert_eq!(
            a.authenticate("alice", b"correct hors", 0, &mut s),
            Err(AuthError::Denied)
        );
        assert_eq!(a.with_new_hash("ghost", b"x", &mut s), Ok(None));
    }

    #[test]
    fn a_public_development_password_stays_recognisable_when_it_is_hashed_again() {
        let a = mixed(b"ferrite-dev-alic");
        let mut s = scratch(&a);
        let mut db = a
            .with_new_hash("alice", b"correct horse", &mut s)
            .unwrap()
            .unwrap();
        crate::firstboot::lock_development_hashes(&mut db);
        assert!(db.user("alice").unwrap().hash.is_none());
        assert!(db.user("root").unwrap().hash.is_some());
    }

    #[test]
    fn weaker_means_less_memory_or_less_work() {
        let p = |m_kib, t| Params { m_kib, t, p: 1 };
        let wanted = p(64, 2);
        for (stored, weaker) in [
            (p(64, 2), false),
            (p(64, 1), true),
            (p(32, 16), true),
            (p(128, 1), false),
            (p(65, 1), true),
            (p(256, 3), false),
        ] {
            assert_eq!(stored.weaker_than(&wanted), weaker, "{stored}");
        }
    }

    #[test]
    fn every_failure_costs_the_same_work() {
        let dear = Params {
            m_kib: 36,
            t: 9,
            p: 1,
        };
        for root in [STRONG, dear] {
            let mut a = accounts(root, &[7; 16]);
            let mut s = scratch(&a);
            for (name, password) in [
                ("root", "wrong"),
                ("alice", "wrong"), // her hash is a cheap one
                ("svc", "wrong"),   // no password
                ("ghost", "wrong"), // no account
                ("No Name", "wrong"),
                ("", ""),
            ] {
                let before = argon2::FILLED.get();
                let got = a.authenticate(name, password.as_bytes(), 0, &mut s);
                let work = argon2::FILLED.get() - before;
                assert_eq!(got, Err(AuthError::Denied), "{name:?}");
                // less than the smallest hash there is
                let short = root.work() - work;
                assert!(short < 8, "{name:?}: {short} of {} KiB short", root.work());
            }
        }
    }

    #[test]
    fn what_is_made_up_reaches_the_work_of_the_most_expensive_hash() {
        let p = |m_kib, t| Params { m_kib, t, p: 1 };
        // what is made up for a hash of each kind, up to the work of the most expensive one
        for (done, work, m) in [
            (0, STRONG.work(), STRONG.m_kib),
            (P.work(), STRONG.work(), STRONG.m_kib),
            (p(4096, 2).work(), Params::DEFAULT.work(), 19 * 1024),
            (0, p(256 * 1024, 16).work(), 19 * 1024),
            (STRONG.work(), STRONG.work(), STRONG.m_kib),
        ] {
            let mut left = work - done;
            let mut runs = 0;
            while let Some(run) = stand_in(left, m) {
                assert!(run.m_kib <= m);
                left -= run.work();
                runs += 1;
            }
            assert!(left < 8, "{left} KiB of work short");
            assert!(runs <= 20);
        }
        // nothing real to check: exactly the hash a new password gets
        assert_eq!(
            stand_in(Params::DEFAULT.work(), Params::DEFAULT.m_kib),
            Some(Params::DEFAULT)
        );
        // one stored hash that is more expensive raises the work for every name
        let a = mixed(&[7; 16]);
        assert_eq!(a.work(), STRONG.work());
        let weak_default = Authenticator::new(a.db().clone(), Policy::DEFAULT, P).unwrap();
        assert_eq!(weak_default.work(), STRONG.work());
    }

    #[test]
    fn rejects_invalid_dummy_params() {
        let db = UserDb::default();
        assert!(
            Authenticator::new(
                db,
                Policy::DEFAULT,
                Params {
                    m_kib: 1,
                    t: 1,
                    p: 1
                }
            )
            .is_err()
        );
    }
}
