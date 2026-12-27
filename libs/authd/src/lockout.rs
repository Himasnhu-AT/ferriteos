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
//!
//! # Across restarts
//!
//! The table can be saved as text and restored, so that neither a restart of the service nor one of
//! the machine buys guesses. The times given to it then have to be of a clock that goes on while the
//! machine is off (wall-clock time); what is saved are durations. If the clock is behind the time of
//! the save, no time counts as passed. A lock is never longer than the policy's longest.
//!
//! What is typed as a name is now and then a password, so only names of accounts are written down.
//! Every name, of an account or not, is saved as its hash bucket (one of 1024), and a name that is
//! not known otherwise goes on from its bucket. So names that share a bucket can start higher after a
//! restart, never lower, and that does not tell which of them are real. (An account that signed in
//! since then is saved as cleared, and does not start higher.)
//!
//! A saved table that does not parse is an error, and [Table::distrusting] is what to go on with:
//! every name has used up its free attempts.

use crate::userdb::valid_name;
use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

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

    /// Does this say anything about attempts from `now` on?
    fn matters(&self, now: u64, p: &Policy) -> bool {
        self.check(now).is_err() || self.counting(now, p) > 0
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
        if now >= self.quiet_since().saturating_add(p.forget_after_ms) {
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

    /// The end of the last lock or, without one, the time of the last failure.
    fn quiet_since(&self) -> u64 {
        self.failed_at.max(self.locked_until)
    }

    /// The state of a name that has to answer for both.
    fn or_worse(self, other: State) -> State {
        State {
            failures: self.failures.max(other.failures),
            locked_until: self.locked_until.max(other.locked_until),
            failed_at: self.failed_at.max(other.failed_at),
        }
    }

    /// As three numbers for [State::restore]: failures (more than 255 are as good as 255), what is
    /// left of the lock, and how long ago the last lock or failure was.
    fn save(&self, now: u64, p: &Policy) -> String {
        let left = self.locked_until.saturating_sub(now);
        let quiet = now.saturating_sub(self.quiet_since());
        format!(
            "{} {left} {}",
            self.failures.min(u32::from(u8::MAX)),
            quiet.min(p.forget_after_ms)
        )
    }

    /// The state that was saved `elapsed` ago.
    fn restore(f: [&str; 3], elapsed: u64, now: u64, p: &Policy) -> Option<State> {
        let failures = u8::try_from(number(f[0])?).ok()?;
        let (left, quiet) = (number(f[1])?, number(f[2])?);
        if left > 0 && quiet > 0 {
            return None;
        }
        if failures == 0 && left == 0 {
            return Some(State::default()); // says nothing, however long ago it was
        }
        let left = left.min(p.max_delay_ms);
        let quiet_since = now
            .saturating_add(left)
            .saturating_sub(elapsed)
            .saturating_sub(quiet);
        Some(State {
            failures: u32::from(failures),
            locked_until: if left > 0 { quiet_since } else { 0 },
            failed_at: quiet_since.min(now),
        })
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

/// The first line of a saved table, before the time it was saved at.
const SAVE_HEADER: &str = "ferrite-lockout-v1";

/// A saved table that is not one: the number of the first line that is wrong.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BadSave {
    pub line: usize,
}

/// A canonical decimal: digits only, no leading zero.
fn number(s: &str) -> Option<u64> {
    if s.is_empty() || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse().ok()
}

#[derive(Debug, Default)]
pub struct Table {
    map: BTreeMap<String, State>,
    /// What was saved, by hash bucket: for the names that are not in `map`.
    restored: BTreeMap<usize, State>,
    /// What forgotten names leave behind: the largest failure count forgotten in each hash bucket.
    /// Empty until the first name is forgotten.
    forgotten: Vec<u8>,
    /// Failures for which there was no slot, all names together.
    overflow: State,
    /// When `forgotten` or `overflow` last grew or wore off.
    worn_at: u64,
    /// The table size of the policy last used.
    cap: usize,
    /// Something changed since the table was last saved.
    unsaved: bool,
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

    /// The table to go on with when a saved one cannot be used: no name has a free attempt. That
    /// wears off like what is left behind by forgotten names.
    pub fn distrusting(now: u64, p: &Policy) -> Table {
        let used_up = u8::try_from(p.free_attempts).unwrap_or(u8::MAX);
        Table {
            forgotten: alloc::vec![used_up; BUCKETS],
            worn_at: now,
            cap: p.max_tracked,
            unsaved: true,
            ..Table::default()
        }
    }

    /// Has the table changed since it was last saved (or made)?
    pub fn unsaved(&self) -> bool {
        self.unsaved
    }

    /// The table as text for [Table::restore]. `is_account` tells which names may be written down.
    pub fn save(&mut self, now: u64, p: &Policy, is_account: impl Fn(&str) -> bool) -> String {
        self.unsaved = false;
        let mut buckets = self.restored.clone();
        for (name, s) in &self.map {
            let b = buckets.entry(bucket(name)).or_default();
            *b = b.or_worse(*s);
        }
        buckets.retain(|_, s| s.matters(now, p));
        let mut out = format!("{SAVE_HEADER} {now}\n");
        for (name, s) in &self.map {
            // one that was cleared is worth a line as long as its bucket says something else
            if is_account(name) && buckets.contains_key(&bucket(name)) {
                out += &format!("name {name} {}\n", s.save(now, p));
            }
        }
        for (b, s) in &buckets {
            out += &format!("bucket {b} {}\n", s.save(now, p));
        }
        for (b, n) in self.forgotten.iter().enumerate().filter(|(_, n)| **n > 0) {
            out += &format!("forgotten {b} {n}\n");
        }
        let worn = now.saturating_sub(self.worn_at);
        out += &format!("overflow {} {worn}\n", self.overflow.save(now, p));
        out
    }

    /// The table [Table::save] made `text` of, for going on at `now`.
    pub fn restore(text: &str, now: u64, p: &Policy) -> Result<Table, BadSave> {
        let mut t = Table {
            cap: p.max_tracked,
            ..Table::default()
        };
        let mut lines = text.split_inclusive('\n').enumerate();
        let saved = lines
            .next()
            .and_then(|(_, l)| {
                number(
                    l.strip_suffix('\n')?
                        .strip_prefix(SAVE_HEADER)?
                        .strip_prefix(' ')?,
                )
            })
            .ok_or(BadSave { line: 1 })?;
        let elapsed = now.saturating_sub(saved);
        // the overflow line is the last one, so a text that was cut short is noticed
        let mut ended = false;
        let mut last = 1;
        for (i, l) in lines {
            last = i + 1;
            if ended || t.restore_line(l, elapsed, now, p, &mut ended).is_none() {
                return Err(BadSave { line: last });
            }
        }
        if ended {
            Ok(t)
        } else {
            Err(BadSave { line: last + 1 })
        }
    }

    /// Takes in one line of a saved table; None if it is not one, or says something twice.
    fn restore_line(
        &mut self,
        line: &str,
        elapsed: u64,
        now: u64,
        p: &Policy,
        ended: &mut bool,
    ) -> Option<()> {
        let place = |b: &str| Some(usize::try_from(number(b)?).ok()?).filter(|b| *b < BUCKETS);
        let f: Vec<&str> = line.strip_suffix('\n')?.split(' ').collect();
        match f[..] {
            ["name", name, a, b, c] if valid_name(name) && self.map.len() < p.max_tracked => {
                let s = State::restore([a, b, c], elapsed, now, p)?;
                self.map.insert(String::from(name), s).is_none()
            }
            ["bucket", key, a, b, c] => {
                let s = State::restore([a, b, c], elapsed, now, p)?;
                self.restored.insert(place(key)?, s).is_none()
            }
            ["forgotten", key, n] => {
                if self.forgotten.is_empty() {
                    self.forgotten.resize(BUCKETS, 0);
                }
                let n = u8::try_from(number(n)?).ok()?;
                n > 0 && core::mem::replace(&mut self.forgotten[place(key)?], n) == 0
            }
            ["overflow", a, b, c, worn] => {
                self.overflow = State::restore([a, b, c], elapsed, now, p)?;
                self.worn_at = now.saturating_sub(elapsed).saturating_sub(number(worn)?);
                *ended = true;
                true
            }
            _ => false,
        }
        .then_some(())
    }

    /// What is known of `name`, unless it was forgotten.
    fn known(&self, name: &str) -> Option<&State> {
        self.map
            .get(name)
            .or_else(|| self.restored.get(&bucket(name)))
    }

    pub fn state(&self, name: &str) -> State {
        self.known(name).copied().unwrap_or_default()
    }

    pub fn check(&self, name: &str, now: u64) -> Result<(), Locked> {
        if let Some(s) = self.known(name) {
            s.check(now)?;
        }
        if !self.map.contains_key(name)
            && self.map.len() >= self.cap
            && self.map.values().all(|s| s.check(now).is_err())
        {
            self.overflow.check(now)?;
        }
        Ok(())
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
        self.unsaved = true;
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
        let mut before = self
            .forgotten
            .get(bucket(name))
            .map_or(0, |&c| u32::from(c));
        if let Some(s) = self.restored.get(&bucket(name)) {
            before = before.max(s.counting(now, p));
        }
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
        let was = self.map.remove(name);
        // the bucket stays, for the other names in it: that this one is cleared is noted, if there
        // is room for it
        let cleared = self.restored.contains_key(&bucket(name)) && self.map.len() < self.cap;
        if cleared {
            self.map.insert(String::from(name), State::default());
        }
        if was != cleared.then(State::default) {
            self.unsaved = true;
        }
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

    /// The table as it is after a restart that took `off`.
    fn restarted(t: &mut Table, at: u64, off: u64, p: &Policy) -> Table {
        let text = t.save(at, p, |n| ACCOUNTS.contains(&n));
        Table::restore(&text, at + off, p).unwrap_or_else(|e| panic!("{e:?}\n{text}"))
    }

    const ACCOUNTS: [&str; 2] = ["root", "alice"];
    /// A wall clock is far from zero.
    const T: u64 = 1_800_000_000_000;

    fn fail(t: &mut Table, name: &str, times: usize, now: u64) {
        for _ in 0..times {
            t.record_failure(name, now, &P).unwrap();
        }
    }

    /// Another name in the bucket of `name`.
    fn bucket_mate(name: &str) -> String {
        (0..)
            .map(|i| format!("x{i}"))
            .find(|n| bucket(n) == bucket(name))
            .unwrap()
    }

    #[test]
    fn a_restart_does_not_unlock_and_time_goes_on_while_it_lasts() {
        for name in ["root", "nobody-of-that-name"] {
            let mut t = Table::new();
            fail(&mut t, name, 5, T); // locked for 2 s
            let left = |t: &Table, now| t.check(name, now).map_err(|l| l.retry_after_ms);
            let again = restarted(&mut t, T + 100, 0, &P);
            assert_eq!(left(&again, T + 100), Err(1900));
            let again = restarted(&mut t, T + 100, 500, &P);
            assert_eq!(left(&again, T + 600), Err(1400));
            // when the lock has run out the count is still there: the next failure locks for longer
            let mut again = restarted(&mut t, T + 100, 5_000, &P);
            assert_eq!(left(&again, T + 5_100), Ok(()));
            assert_eq!(again.state(name).failures(), 5);
            fail(&mut again, name, 1, T + 5_100);
            assert_eq!(left(&again, T + 5_100), Err(4000));
            // and it is forgotten when it would have been
            let end = T + 2_000 + P.forget_after_ms;
            for (now, failures) in [(end - 1, 6), (end, 1)] {
                let mut again = restarted(&mut t, T + 3_000, now - T - 3_000, &P);
                fail(&mut again, name, 1, now);
                assert_eq!(again.state(name).failures(), failures);
            }
        }
    }

    #[test]
    fn restarting_between_all_attempts_buys_no_guesses() {
        let (mut t, mut now, mut n) = (Table::new(), T, 0);
        while now < T + 100_000 {
            match t.check("root", now) {
                Ok(()) => {
                    fail(&mut t, "root", 1, now);
                    n += 1;
                }
                Err(l) => now += l.retry_after_ms,
            }
            t = restarted(&mut t, now, 0, &P);
        }
        assert_eq!(n, tries(&mut State::default(), T, T + 100_000, &P));
    }

    #[test]
    fn a_clock_that_is_behind_the_save_neither_unlocks_nor_locks_for_longer() {
        let mut t = Table::new();
        fail(&mut t, "root", 5, T);
        let text = t.save(T, &P, |_| true);
        for now in [0, 1, 1_000, T - 1] {
            let t = Table::restore(&text, now, &P).unwrap();
            assert_eq!(
                t.check("root", now),
                Err(Locked {
                    retry_after_ms: 2000
                })
            );
            assert_eq!(t.state("root").failures(), 5);
        }
        // a save under a policy with longer locks
        let strict = Policy {
            max_delay_ms: 500,
            ..P
        };
        let t = Table::restore(&text, T, &strict).unwrap();
        assert_eq!(
            t.check("root", T),
            Err(Locked {
                retry_after_ms: 500
            })
        );
    }

    #[test]
    fn only_names_of_accounts_are_written_down() {
        let mut t = Table::new();
        fail(&mut t, "root", 1, T);
        fail(&mut t, "hunter2", 4, T);
        let text = t.save(T, &P, |n| ACCOUNTS.contains(&n));
        assert!(text.contains("name root 1 "), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
    }

    #[test]
    fn a_restart_does_not_tell_which_names_have_an_account() {
        // whichever of two names in a bucket failed, and whichever has an account, the other one
        // looks the same afterwards
        let mate = bucket_mate("root");
        for (failed, other) in [("root", mate.as_str()), (mate.as_str(), "root")] {
            let mut t = Table::new();
            fail(&mut t, failed, 4, T);
            assert!(t.check(other, T).is_ok());
            let mut t = restarted(&mut t, T, 0, &P);
            for n in [failed, other] {
                assert!(t.check(n, T).is_err(), "{n}");
                assert_eq!(t.state(n).failures(), 4, "{n}");
            }
            fail(&mut t, other, 1, T + 1_000);
            assert_eq!(t.state(other).failures(), 5);
            assert_eq!(t.state(failed).failures(), 4);
        }
    }

    #[test]
    fn a_success_clears_a_name_across_restarts_and_nobody_else() {
        let mate = bucket_mate("root");
        let mut t = Table::new();
        fail(&mut t, "root", 4, T);
        let now = T + 1_000;
        let mut t = restarted(&mut t, T, 1_000, &P);
        assert!(!t.unsaved());
        t.record_success("root");
        assert!(t.unsaved());
        for _ in 0..3 {
            t = restarted(&mut t, now, 0, &P);
            assert_eq!(t.state("root").failures(), 0);
            assert_eq!(t.state(&mate).failures(), 4);
            // nothing changes with the next one, so nothing has to be stored
            t.record_success("root");
            assert!(!t.unsaved());
        }
        fail(&mut t, "root", 3, now);
        assert!(t.check("root", now).is_ok());
    }

    #[test]
    fn what_was_forgotten_or_found_no_room_survives_a_restart() {
        let mut t = Table::new();
        for n in ["root", "a", "b", "c"] {
            fail(&mut t, n, 3, T);
        }
        fail(&mut t, "d", 1, T); // the others make room
        let mut t = restarted(&mut t, T, 0, &P);
        fail(&mut t, "root", 1, T);
        assert!(t.check("root", T).is_err(), "the fourth failure locks");

        let long = Policy {
            base_delay_ms: 8000,
            ..P
        };
        let mut t = Table::new();
        for n in ["a", "b", "c", "d"] {
            for _ in 0..4 {
                t.record_failure(n, T, &long).unwrap();
            }
        }
        for _ in 0..4 {
            assert_eq!(t.record_failure("new", T, &long), Err(TableFull));
        }
        let text = t.save(T, &long, |_| true);
        let t = Table::restore(&text, T, &long).unwrap();
        assert!(t.check("never-tried", T).is_err());
    }

    #[test]
    fn a_full_table_turns_away_a_name_that_was_restored_too() {
        let mut t = Table::new();
        fail(&mut t, "stranger", 1, T);
        let mut t = restarted(&mut t, T, 0, &P);
        for n in ["a", "b", "c", "d"] {
            fail(&mut t, n, 7, T); // locked for 8 s
        }
        for _ in 0..4 {
            assert_eq!(t.record_failure("stranger", T, &P), Err(TableFull));
        }
        assert!(t.check("stranger", T).is_err());
    }

    #[test]
    fn what_is_saved_is_read_back_the_same() {
        let mut t = Table::new();
        for (i, n) in ["root", "alice", "a", "b", "c", "d", "e"]
            .iter()
            .enumerate()
        {
            fail(&mut t, n, 1 + i % 5, T + 300 * i as u64);
        }
        let now = T + 2_000;
        let text = t.save(now, &P, |n| ACCOUNTS.contains(&n));
        let mut again = Table::restore(&text, now, &P).unwrap();
        assert_eq!(again.save(now, &P, |n| ACCOUNTS.contains(&n)), text);
    }

    #[test]
    fn a_saved_table_is_read_strictly() {
        let good = "ferrite-lockout-v1 5000\nname root 4 1000 0\nbucket 7 4 1000 0\nforgotten 9 3\noverflow 0 0 0 0\n";
        assert!(Table::restore(good, 5000, &P).is_ok());
        // cut short anywhere
        for n in 0..good.len() {
            assert!(Table::restore(&good[..n], 5000, &P).is_err(), "{n}");
        }
        for (from, to, line) in [
            ("v1", "v2", 1),
            ("v1 5000", "v1 05000", 1),
            ("v1 5000", "v1  5000", 1),
            ("root 4", "Root 4", 2),
            ("root 4", "root 256", 2),
            ("root 4", "root +4", 2),
            ("root 4", "root -4", 2),
            ("root 4 1000 0", "root 4 1000", 2),
            ("root 4 1000 0", "root 4 1000 0 0", 2),
            ("root 4 1000 0", "root 4 1000 1", 2),
            ("root 4 1000 0", "root 4 99999999999999999999 0", 2),
            ("bucket 7", "bucket 1024", 3),
            ("bucket 7", "name root", 3),
            ("bucket 7", "pail 7", 3),
            ("forgotten 9 3", "forgotten 9 0", 4),
            ("forgotten 9 3", "forgotten 9 3\nforgotten 9 3", 5),
            ("forgotten 9 3", "", 4),
            ("overflow 0 0 0 0\n", "overflow 0 0 0 0\n\n", 6),
            (
                "overflow 0 0 0 0\n",
                "overflow 0 0 0 0\noverflow 0 0 0 0\n",
                6,
            ),
        ] {
            let bad = good.replacen(from, to, 1);
            assert_ne!(bad, good);
            let got = Table::restore(&bad, 5000, &P).map(|_| ());
            assert_eq!(got, Err(BadSave { line }), "{bad}");
        }
    }

    #[test]
    fn a_table_that_trusts_nobody_locks_at_the_first_failure_and_calms_down() {
        let mut t = Table::distrusting(T, &P);
        assert!(t.unsaved());
        assert!(t.check("root", T).is_ok());
        fail(&mut t, "root", 1, T);
        assert!(t.check("root", T).is_err());
        let mut t = Table::distrusting(T, &P);
        fail(&mut t, "root", 3, T + 3 * P.max_delay_ms);
        assert!(t.check("root", T + 3 * P.max_delay_ms).is_ok());
    }

    #[test]
    fn the_largest_table_fits_in_one_request_to_the_file_service() {
        let p = Policy::DEFAULT;
        // as long as the numbers get: not locked, and almost forgotten
        let old = State {
            failures: u32::MAX,
            locked_until: 0,
            failed_at: T + 1 - p.forget_after_ms,
        };
        let mut t = Table {
            map: (0..p.max_tracked)
                .map(|i| (format!("{i:a>32}"), old))
                .collect(),
            restored: (0..BUCKETS).map(|b| (b, old)).collect(),
            forgotten: alloc::vec![u8::MAX; BUCKETS],
            overflow: old,
            cap: p.max_tracked,
            ..Table::default()
        };
        let text = t.save(T, &p, |_| true);
        assert_eq!(text.lines().count(), 1 + p.max_tracked + 2 * BUCKETS + 1);
        assert!(text.len() <= fsproto::wire::BUF_SIZE, "{}", text.len());
        assert!(Table::restore(&text, T, &p).is_ok());
    }
}
