//! Failed-login backoff: a per-name state machine plus a bounded table of them.
//!
//! The first `free_attempts` consecutive failures cost nothing; each further failure locks the name
//! for base, 2*base, 4*base, ... up to max. While locked, attempts are refused without being
//! checked (and without extending the lock), so guessing during a lock gains nothing. A success
//! resets the count, and so does a time of `forget_after_ms` without a failure or a lock, so that
//! last month's typing errors do not lock anybody out today.
//!
//! [Policy::DEFAULT] is the production policy. Three failures are free, the fourth locks the name
//! for 30 s, and then 1, 2, 4 and 8 minutes and 15 minutes for each one after that; a day without a
//! failure forgets them. Somebody who tries a password whenever that is possible gets 9 in the first
//! 16 minutes and at most 96 a day from then on, and gains nothing by letting a day pass
//! (four quick ones). There is no lock that lasts: on a machine with one account it would let anybody
//! at the keyboard shut its owner out for good. As it is, a bystander who tries again each time a
//! lock ends can keep the owner out for as long as they go on, and for 15 minutes after that.
//!
//! Time is a caller-supplied millisecond counter; it is only compared, never assumed to start at
//! zero, and a clock that steps backwards cannot shorten a lock.
//!
//! The table treats every name alike, whether an account of that name exists or not (anything else
//! would tell a caller which names are real), and running out of room never buys guesses:
//! - to make room the unlocked names with the fewest failures are forgotten, but their count stays
//!   behind in a fixed array of counters indexed by a hash of the name, and a name that comes back
//!   starts from there, so flooding the table with names cannot reset a count (a name that shares
//!   a counter with a forgotten one can start higher, never lower);
//! - while every slot is locked, failures of names without a slot are counted together in one
//!   backoff that all such names share.
//!
//! Both of those wear off by one failure for every `max_delay_ms` that passes without the table
//! having to forget a name or turn one away. A success drops the name's own count but not the
//! shared counter (other names may depend on it), so a name that was once forgotten starts from
//! that counter again after a success.

use alloc::{collections::BTreeMap, string::String, vec::Vec};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Policy {
    pub free_attempts: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
    /// The count starts again when this much time has passed since the last failure and its lock.
    pub forget_after_ms: u64,
    /// Names tracked at once (bounds memory against someone trying endless made-up names).
    pub max_tracked: usize,
}

impl Policy {
    /// The production policy (see above).
    pub const DEFAULT: Policy = Policy {
        free_attempts: 3,
        base_delay_ms: 30 * 1_000,
        max_delay_ms: 15 * 60 * 1_000,
        forget_after_ms: 24 * 60 * 60 * 1_000,
        max_tracked: 256,
    };
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct State {
    failures: u32,
    locked_until: u64,
    /// When the last failure was.
    failed_at: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Locked {
    pub retry_after_ms: u64,
}

impl State {
    pub fn failures(&self) -> u32 {
        self.failures
    }

    pub fn check(&self, now: u64) -> Result<(), Locked> {
        if now < self.locked_until {
            Err(Locked {
                retry_after_ms: self.locked_until - now,
            })
        } else {
            Ok(())
        }
    }

    /// The failures that still count at `now`.
    fn counting(&self, now: u64, p: &Policy) -> u32 {
        let quiet_since = self.failed_at.max(self.locked_until);
        if now >= quiet_since.saturating_add(p.forget_after_ms) {
            0
        } else {
            self.failures
        }
    }

    /// Records a failed attempt made at now (callers must have passed check() first).
    pub fn record_failure(&mut self, now: u64, p: &Policy) {
        self.failures = self.counting(now, p).saturating_add(1);
        self.failed_at = now;
        if self.failures > p.free_attempts {
            let shift = (self.failures - p.free_attempts - 1).min(40);
            let delay = p
                .base_delay_ms
                .saturating_mul(1u64 << shift)
                .min(p.max_delay_ms);
            self.locked_until = now.saturating_add(delay);
        }
    }

    pub fn record_success(&mut self) {
        *self = State::default();
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TableFull;

/// Counters for names the table has forgotten.
const BUCKETS: usize = 1024;

fn bucket(name: &str) -> usize {
    // FNV-1a. It need not be secret: making another name collide only raises a count, which
    // anybody can do by failing that name directly.
    let h = name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    });
    (h % BUCKETS as u64) as usize
}

#[derive(Debug, Default)]
pub struct Table {
    map: BTreeMap<String, State>,
    /// What forgotten names leave behind: the largest failure count forgotten in each hash bucket.
    /// Empty until the first name is forgotten.
    forgotten: Vec<u8>,
    /// Failures for which there was no slot, all names together.
    overflow: State,
    /// When `forgotten` or `overflow` last grew or wore off.
    worn_at: u64,
    /// The table size of the policy last used.
    cap: usize,
}

impl Table {
    pub fn new() -> Table {
        Table::default()
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn state(&self, name: &str) -> State {
        self.map.get(name).copied().unwrap_or_default()
    }

    pub fn check(&self, name: &str, now: u64) -> Result<(), Locked> {
        match self.map.get(name) {
            Some(s) => s.check(now),
            None if self.map.len() >= self.cap
                && self.map.values().all(|s| s.check(now).is_err()) =>
            {
                self.overflow.check(now)
            }
            None => Ok(()),
        }
    }

    fn wear(&mut self, now: u64, p: &Policy) {
        let steps = now.saturating_sub(self.worn_at) / p.max_delay_ms.max(1);
        if steps > 0 {
            let n = u32::try_from(steps).unwrap_or(u32::MAX);
            let less = u8::try_from(n).unwrap_or(u8::MAX);
            for c in &mut self.forgotten {
                *c = c.saturating_sub(less);
            }
            self.overflow.failures = self.overflow.failures.saturating_sub(n);
            self.worn_at = now;
        }
    }

    pub fn record_failure(&mut self, name: &str, now: u64, p: &Policy) -> Result<(), TableFull> {
        self.wear(now, p);
        self.cap = p.max_tracked;
        if !self.map.contains_key(name) && self.map.len() >= p.max_tracked {
            // locked names are never evicted, so a lock cannot be flushed by name flooding; of the
            // others, those with the fewest failures go, and their count stays behind as the floor
            let unlocked = self.map.values().filter(|s| s.check(now).is_ok());
            let Some(fewest) = unlocked.map(|s| s.counting(now, p)).min() else {
                self.overflow.record_failure(now, p);
                self.worn_at = now;
                return Err(TableFull);
            };
            if self.forgotten.is_empty() {
                self.forgotten.resize(BUCKETS, 0);
            }
            let forgotten = &mut self.forgotten;
            let left = u8::try_from(fewest).unwrap_or(u8::MAX);
            self.map.retain(|n, s| {
                let keep = s.check(now).is_err() || s.counting(now, p) > fewest;
                if !keep {
                    let c = &mut forgotten[bucket(n)];
                    *c = (*c).max(left);
                }
                keep
            });
            self.worn_at = now;
        }
        let before = self
            .forgotten
            .get(bucket(name))
            .map_or(0, |&c| u32::from(c));
        self.map
            .entry(String::from(name))
            .or_insert(State {
                failures: before,
                locked_until: 0,
                failed_at: now,
            })
            .record_failure(now, p);
        Ok(())
    }

    pub fn record_success(&mut self, name: &str) {
        self.map.remove(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: Policy = Policy {
        free_attempts: 3,
        base_delay_ms: 1000,
        max_delay_ms: 8000,
        forget_after_ms: 1_000_000,
        max_tracked: 4,
    };

    /// How many passwords can be tried for one name from `from` up to `until`, one whenever that is
    /// possible.
    fn tries(s: &mut State, from: u64, until: u64, p: &Policy) -> u32 {
        let (mut now, mut n) = (from, 0);
        while now < until {
            match s.check(now) {
                Ok(()) => {
                    s.record_failure(now, p);
                    n += 1;
                }
                Err(l) => now += l.retry_after_ms,
            }
        }
        n
    }

    #[test]
    fn the_production_policy_is_the_documented_one() {
        const SECOND: u64 = 1000;
        const MINUTE: u64 = 60 * SECOND;
        const DAY: u64 = 24 * 60 * MINUTE;
        let p = Policy::DEFAULT;
        let (mut s, mut now) = (State::default(), 5_000);
        let locks = [
            0,
            0,
            0,
            30 * SECOND,
            MINUTE,
            2 * MINUTE,
            4 * MINUTE,
            8 * MINUTE,
            15 * MINUTE,
            15 * MINUTE,
        ];
        for (i, lock) in locks.into_iter().enumerate() {
            s.record_failure(now, &p);
            let want = if lock == 0 {
                Ok(())
            } else {
                Err(Locked {
                    retry_after_ms: lock,
                })
            };
            assert_eq!(s.check(now), want, "failure {}", i + 1);
            now += lock;
        }
        let mut s = State::default();
        assert_eq!(tries(&mut s, 0, 15 * MINUTE, &p), 8);
        assert_eq!(tries(&mut s, 15 * MINUTE, 16 * MINUTE, &p), 1);
        let rest = tries(&mut s, 16 * MINUTE, DAY, &p);
        assert!(rest <= 95, "{rest}");
        for day in 1..30 {
            assert_eq!(tries(&mut s, day * DAY, (day + 1) * DAY, &p), 96);
        }
        // somebody who waits for the count to be forgotten gets four, and then a lock again
        let quiet = s.locked_until + p.forget_after_ms;
        assert_eq!(tries(&mut s, quiet, quiet + 30 * SECOND, &p), 4);
    }

    #[test]
    fn a_quiet_time_forgets_the_failures_but_never_during_or_right_after_a_lock() {
        let locked = |at: u64| {
            let mut s = State::default();
            for _ in 0..5 {
                s.record_failure(0, &P);
            }
            assert_eq!(s.locked_until, 2000);
            s.record_failure(at, &P);
            s
        };
        assert_eq!(locked(2000).failures(), 6);
        assert_eq!(locked(2000 + P.forget_after_ms - 1).failures(), 6);
        let s = locked(2000 + P.forget_after_ms);
        assert_eq!(s.failures(), 1);
        assert!(s.check(2000 + P.forget_after_ms).is_ok());
        // free failures are forgotten as well, counted from the last one
        let mut s = State::default();
        for at in [0, 500, 1000] {
            s.record_failure(at, &P);
        }
        s.record_failure(1000 + P.forget_after_ms, &P);
        assert_eq!(s.failures(), 1);
    }

    #[test]
    fn names_whose_failures_are_forgotten_make_room_and_leave_nothing_behind() {
        let mut t = Table::new();
        for n in ["a", "b", "c", "d"] {
            for _ in 0..3 {
                t.record_failure(n, 0, &P).unwrap();
            }
        }
        let later = P.forget_after_ms;
        t.record_failure("e", later, &P).unwrap();
        assert_eq!(t.len(), 1);
        t.record_failure("a", later, &P).unwrap();
        assert_eq!(t.state("a").failures(), 1);
    }

    #[test]
    fn free_attempts_then_exponential_backoff_to_cap() {
        let mut s = State::default();
        let mut now = 10_000u64;
        for _ in 0..3 {
            assert!(s.check(now).is_ok());
            s.record_failure(now, &P);
            assert!(s.check(now).is_ok(), "free attempts do not lock");
        }
        let mut want = [1000, 2000, 4000, 8000, 8000, 8000].into_iter();
        for _ in 0..6 {
            s.record_failure(now, &P);
            let d = want.next().unwrap();
            assert_eq!(s.check(now), Err(Locked { retry_after_ms: d }));
            assert_eq!(s.check(now + d - 1), Err(Locked { retry_after_ms: 1 }));
            assert!(s.check(now + d).is_ok());
            now += d;
        }
    }

    #[test]
    fn success_resets() {
        let mut s = State::default();
        for _ in 0..5 {
            s.record_failure(0, &P);
        }
        assert!(s.check(0).is_err());
        s.record_success();
        assert_eq!(s, State::default());
        assert!(s.check(0).is_ok());
    }

    #[test]
    fn zero_free_attempts_locks_immediately() {
        let p = Policy {
            free_attempts: 0,
            ..P
        };
        let mut s = State::default();
        s.record_failure(5, &p);
        assert_eq!(
            s.check(5),
            Err(Locked {
                retry_after_ms: 1000
            })
        );
    }

    #[test]
    fn no_overflow_with_huge_counts_and_times() {
        let mut s = State::default();
        for _ in 0..200 {
            s.record_failure(u64::MAX - 10, &P);
        }
        assert!(s.check(u64::MAX - 10).is_err());
        let p = Policy {
            max_delay_ms: u64::MAX,
            ..P
        };
        let mut s = State::default();
        for _ in 0..200 {
            s.record_failure(1, &p);
        }
        assert!(s.check(2).is_err());
    }

    #[test]
    fn clock_stepping_back_does_not_unlock() {
        let mut s = State::default();
        for _ in 0..4 {
            s.record_failure(100_000, &P);
        }
        assert!(s.check(50_000).is_err());
        assert_eq!(
            s.check(0),
            Err(Locked {
                retry_after_ms: 101_000
            })
        );
    }

    #[test]
    fn table_tracks_names_independently() {
        let mut t = Table::new();
        for _ in 0..4 {
            t.record_failure("alice", 0, &P).unwrap();
        }
        assert!(t.check("alice", 0).is_err());
        assert!(t.check("bob", 0).is_ok());
        t.record_success("alice");
        assert!(t.check("alice", 0).is_ok());
        assert!(t.is_empty());
    }

    #[test]
    fn a_flood_of_new_names_does_not_reset_a_count() {
        let mut t = Table::new();
        for _ in 0..3 {
            t.record_failure("root", 0, &P).unwrap();
        }
        for i in 0..100 {
            t.record_failure(&alloc::format!("junk{i}"), 0, &P).unwrap();
        }
        assert!(t.len() <= P.max_tracked);
        t.record_failure("root", 0, &P).unwrap();
        assert!(t.check("root", 0).is_err(), "the fourth failure locks");
    }

    #[test]
    fn a_name_that_is_evicted_comes_back_with_its_count() {
        let mut t = Table::new();
        for n in ["root", "a", "b", "c"] {
            for _ in 0..3 {
                t.record_failure(n, 0, &P).unwrap();
            }
        }
        t.record_failure("d", 0, &P).unwrap();
        assert_eq!(t.state("root").failures(), 0, "root was evicted");
        t.record_failure("root", 0, &P).unwrap();
        assert!(t.check("root", 0).is_err(), "the fourth failure locks");
    }

    #[test]
    fn what_eviction_left_behind_wears_off_one_step_per_longest_lock() {
        let fill = |t: &mut Table| {
            for n in ["a", "b", "c", "d"] {
                for _ in 0..3 {
                    t.record_failure(n, 0, &P).unwrap();
                }
            }
            t.record_failure("e", 0, &P).unwrap();
        };
        let mut t = Table::new();
        fill(&mut t);
        t.record_failure("a", P.max_delay_ms - 1, &P).unwrap();
        assert_eq!(t.state("a").failures(), 4);
        let mut t = Table::new();
        fill(&mut t);
        t.record_failure("a", P.max_delay_ms, &P).unwrap();
        assert_eq!(t.state("a").failures(), 3);
        let mut t = Table::new();
        fill(&mut t);
        t.record_failure("a", 100 * P.max_delay_ms, &P).unwrap();
        assert_eq!(t.state("a").failures(), 1);
    }

    #[test]
    fn a_success_does_not_clear_what_a_forgotten_name_left_behind() {
        let mut t = Table::new();
        for n in ["root", "a", "b", "c"] {
            for _ in 0..3 {
                t.record_failure(n, 0, &P).unwrap();
            }
        }
        t.record_failure("d", 0, &P).unwrap();
        t.record_failure("root", 0, &P).unwrap();
        t.record_success("root");
        assert!(t.check("root", 0).is_ok());
        t.record_failure("root", 0, &P).unwrap();
        assert_eq!(t.state("root").failures(), 4);
    }

    #[test]
    fn failures_that_find_no_room_share_one_backoff() {
        let mut t = Table::new();
        let long = Policy {
            base_delay_ms: 8000,
            ..P
        };
        for n in ["a", "b", "c", "d"] {
            for _ in 0..4 {
                t.record_failure(n, 0, &long).unwrap();
            }
        }
        for i in 0..4 {
            let n = alloc::format!("new{i}");
            assert!(t.check(&n, 0).is_ok());
            assert_eq!(t.record_failure(&n, 0, &long), Err(TableFull));
        }
        // past the free attempts, every name without a slot waits, whether tried before or not
        assert!(t.check("new0", 0).is_err());
        assert!(t.check("never-tried", 0).is_err());
        assert_eq!(t.len(), 4);
        // once a slot can be had again, so can an attempt
        assert!(t.check("never-tried", 8000).is_ok());
    }

    #[test]
    fn table_is_bounded_and_never_evicts_locked_names() {
        let mut t = Table::new();
        for n in ["a", "b"] {
            for _ in 0..4 {
                t.record_failure(n, 0, &P).unwrap(); // locked until 1000
            }
        }
        t.record_failure("c", 0, &P).unwrap(); // one failure: not locked
        t.record_failure("d", 0, &P).unwrap();
        assert_eq!(t.len(), 4);
        // full: a new name evicts unlocked c and d, locked a and b stay
        t.record_failure("e", 0, &P).unwrap();
        assert!(t.check("a", 0).is_err() && t.check("b", 0).is_err());
        assert_eq!(t.state("c").failures(), 0);
        assert_eq!(t.len(), 3);
        // all slots locked: a new name is refused
        let mut t2 = Table::new();
        for n in ["a", "b", "c", "d"] {
            for _ in 0..4 {
                t2.record_failure(n, 0, &P).unwrap();
            }
        }
        assert_eq!(t2.record_failure("z", 0, &P), Err(TableFull));
        // once the locks expire there is room again
        assert!(t2.record_failure("z", 5_000, &P).is_ok());
    }
}
