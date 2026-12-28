//! What was refused, for the audit log (SANDBOXING.md 6.11): the record the kernel keeps for each
//! refusal, the ring they wait in, and the line `auditd` writes for one.
//!
//! Whoever records never waits and never allocates. Two things keep a program that provokes refusals
//! in a loop from drowning the others: each job has a [Gate], which lets a burst through and then
//! less and less and counts the rest, and the ring drops its oldest record when it is full and counts that.
//! Both counts end up in the log, so it shows that something is missing. A job cannot hide what it does
//! behind a burst of its own: the first refusal of each call always gets a record, and what is still only
//! counted when its last process ends gets one then ([Kind::Rest]).
#![no_std]
#![forbid(unsafe_code)]

use core::fmt;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// The identity `auditd` writes the log with; nobody can sign in as it.
pub const UID: u32 = 51;
pub const GID: u32 = 51;
/// The log, in a directory of its own, and what the log was before it got too long.
pub const DIR: &str = "/var/log/audit";
pub const LOG: &str = "/var/log/audit/log";
pub const OLD_LOG: &str = "/var/log/audit/log.1";
/// The log's name in [DIR].
pub const LOG_NAME: &str = "log";

/// Bytes of a program's name that are kept.
pub const NAME: usize = 20;

/// What happened.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Kind {
    /// The machine started; `detail` is 1 if this image has the public development accounts.
    Boot = 1,
    /// A system call was refused (EPERM); `call` is its number.
    Denied = 2,
    /// The caller's syscall filter does not have the call.
    Filtered = 3,
    /// A program was not started; `detail` says why (the number of `sandbox::Deny`).
    Spawn = 4,
    /// The job has all the memory it may have.
    Memory = 5,
    /// The job has sent more messages than it may.
    Rate = 6,
    /// A process it may not end or signal; `detail` is the pid.
    Kill = 7,
    /// The process was ended for what it did in user mode; `detail` is the address if that was an access
    /// its memory does not allow, else 0.
    Fault = 8,
    /// The process or its job has all the kernel objects it may have; `detail` says which (the number of
    /// `sandbox::quota::Refused`).
    Objects = 9,
    /// The last process of a job ended, and `skipped` of its refusals are in no record yet; `detail` is
    /// the number of their kind.
    Rest = 10,
    /// The process of a unit was started (`call` is 1) or has ended (0): `pid` and `uid` are its, `name` is
    /// the unit's. `detail` is the login session, always one of root's, that asked for that, or [NOBODY] if
    /// the service manager did it on its own.
    Unit = 11,
}

/// See [Kind::Unit].
pub const NOBODY: u64 = u64::MAX;

impl Kind {
    /// They are numbered from 1 up.
    pub const COUNT: usize = 11;
    pub const ALL: [Kind; Kind::COUNT] = {
        use Kind::*;
        [
            Boot, Denied, Filtered, Spawn, Memory, Rate, Kill, Fault, Objects, Rest, Unit,
        ]
    };

    fn from_u8(n: u8) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| *k as u8 == n)
    }

    fn word(self) -> &'static str {
        match self {
            Kind::Boot => "boot",
            Kind::Denied => "denied",
            Kind::Filtered => "filtered",
            Kind::Spawn => "spawn-denied",
            Kind::Memory => "memory-quota",
            Kind::Rate => "send-rate",
            Kind::Kill => "kill-denied",
            Kind::Fault => "fault",
            Kind::Objects => "object-quota",
            Kind::Rest => "not-shown",
            Kind::Unit => "unit",
        }
    }
}

/// One record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Event {
    /// Milliseconds since the machine started.
    pub at_ms: u64,
    pub kind: Kind,
    /// The number of the `sandbox::Class` of the process.
    pub class: u8,
    /// The system call it was in.
    pub call: u16,
    pub pid: u32,
    /// The pid that heads its job.
    pub job: u32,
    pub uid: u32,
    /// How many refusals of the same job were not recorded since its last record.
    pub skipped: u32,
    pub detail: u64,
    /// The program's name, cut to its last [NAME] bytes and filled up with zeros.
    pub name: [u8; NAME],
}

impl Event {
    /// Bytes of an encoded record.
    pub const SIZE: usize = 56;

    /// How many refusals the record stands for.
    pub fn refusals(&self) -> u64 {
        u64::from(self.kind != Kind::Rest) + u64::from(self.skipped)
    }

    pub fn encode(&self) -> [u8; Event::SIZE] {
        let mut b = [0; Event::SIZE];
        b[..8].copy_from_slice(&self.at_ms.to_le_bytes());
        b[8..16].copy_from_slice(&self.detail.to_le_bytes());
        for (at, v) in [
            (16, self.pid),
            (20, self.job),
            (24, self.uid),
            (28, self.skipped),
        ] {
            b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        b[32..34].copy_from_slice(&self.call.to_le_bytes());
        b[34] = self.kind as u8;
        b[35] = self.class;
        b[36..].copy_from_slice(&self.name);
        b
    }

    /// None for bytes that are no record.
    pub fn decode(b: &[u8]) -> Option<Event> {
        let b: &[u8; Event::SIZE] = b.try_into().ok()?;
        let u64_at = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap_or_default());
        let u32_at = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap_or_default());
        Some(Event {
            at_ms: u64_at(0),
            detail: u64_at(8),
            pid: u32_at(16),
            job: u32_at(20),
            uid: u32_at(24),
            skipped: u32_at(28),
            call: u16::from_le_bytes([b[32], b[33]]),
            kind: Kind::from_u8(b[34])?,
            class: b[35],
            name: b[36..].try_into().ok()?,
        })
    }
}

/// A program's name as a record keeps it: the end of it, which for a path is the file's name.
pub fn name(s: &str) -> [u8; NAME] {
    let b = s.as_bytes();
    let end = &b[b.len().saturating_sub(NAME)..];
    let mut n = [0; NAME];
    n[..end.len()].copy_from_slice(end);
    n
}

/// The line for a record. Nothing in it can end the line or pass for another field: the only text
/// that a program chooses is its name, and that is shown with `?` for everything but letters, digits
/// and `. _ / -`.
pub struct Line<'a> {
    pub event: &'a Event,
    /// Seconds since 1970 when the machine started.
    pub started_at: u64,
}

impl fmt::Display for Line<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let e = self.event;
        let class = ["helper", "app", "session", "system"];
        write!(
            f,
            "time={} up={}.{:03} {} pid={} job={} uid={} class={} program=",
            self.started_at.saturating_add(e.at_ms / 1000),
            e.at_ms / 1000,
            e.at_ms % 1000,
            e.kind.word(),
            e.pid,
            e.job,
            e.uid,
            class.get(e.class as usize).unwrap_or(&"?"),
        )?;
        for &c in e.name.iter().take_while(|c| **c != 0) {
            let plain = c.is_ascii_alphanumeric() || b"._/-".contains(&c);
            fmt::Write::write_char(f, if plain { c as char } else { '?' })?;
        }
        if e.kind == Kind::Rest {
            let of = u8::try_from(e.detail).ok().and_then(Kind::from_u8);
            write!(f, " of={}", of.map_or("?", Kind::word))?;
        } else if e.kind == Kind::Unit {
            f.write_str(if e.call == 1 { " started" } else { " ended" })?;
            match e.detail {
                NOBODY => f.write_str(" by=svcd")?,
                session => write!(f, " by=root session={session}")?,
            }
        } else {
            write!(f, " call={} detail={:#x}", e.call, e.detail)?;
        }
        if e.skipped != 0 {
            write!(f, " skipped={}", e.skipped)?;
        }
        Ok(())
    }
}

/// How many records one job may leave: [Gate::BURST] at once, then more and more slowly, down to one in
/// [Gate::LONGEST_MS]. One of them is forgotten in each such time, whatever the job does meanwhile. So
/// nothing it does or leaves undone gets it more in the long run, a pause just long enough included.
#[derive(Debug, Default)]
pub struct Gate {
    /// The low [Gate::TIME] bits: when the last record was left, in milliseconds. The others: in how many
    /// seconds from then on all records are forgotten.
    left: AtomicU64,
    skipped: AtomicU32,
    /// A bit for each call that has been refused before, and one for all numbers from 128 on.
    seen: [AtomicU64; 3],
}

impl Gate {
    /// Records a job may leave at once.
    pub const BURST: u64 = 32;
    /// How long the next one has to wait. The pause doubles each time.
    pub const PAUSE_MS: u64 = 5_000;
    /// The longest pause, and the time after which one record is forgotten.
    pub const LONGEST_MS: u64 = 3_600_000;
    /// Enough for 34 years.
    const TIME: u32 = 40;

    pub const fn new() -> Gate {
        Gate {
            left: AtomicU64::new(0),
            skipped: AtomicU32::new(0),
            seen: [const { AtomicU64::new(0) }; 3],
        }
    }

    /// Whether a refusal of `what` (the number of the call) at `now_ms` is to be recorded, and then how
    /// many before it were not. The first of each `what` always is.
    pub fn admit(&self, now_ms: u64, what: u64) -> Option<u32> {
        let i = what.min(128) as usize;
        let bit = 1 << (i % 64);
        let first = self.seen[i / 64].fetch_or(bit, Ordering::Relaxed) & bit == 0;
        let took = self
            .left
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                Gate::next(left, now_ms)
            });
        if took.is_ok() || first {
            return Some(self.take_skipped());
        }
        let more = |n: u32| Some(n.saturating_add(1));
        let _ = self
            .skipped
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, more);
        None
    }

    /// What becomes of [Gate::left] with a record at `now_ms`; None if it is too early for one.
    fn next(left: u64, now_ms: u64) -> Option<u64> {
        const FORGET_S: u64 = Gate::LONGEST_MS / 1000;
        let (last, rest_s) = (left & ((1 << Gate::TIME) - 1), left >> Gate::TIME);
        // another CPU can have been here with a later time
        let now = now_ms.max(last);
        if now >> Gate::TIME != 0 {
            return None;
        }
        let rest_s = rest_s.saturating_sub((now - last) / 1000);
        let records = rest_s.div_ceil(FORGET_S);
        if let Some(n) = records.checked_sub(Gate::BURST) {
            let pause = Gate::LONGEST_MS.min(Gate::PAUSE_MS << n.min(16));
            if now - last < pause {
                return None;
            }
        }
        Some((rest_s + FORGET_S) << Gate::TIME | now)
    }

    /// How many refusals have not been recorded and are in no record's count.
    pub fn take_skipped(&self) -> u32 {
        self.skipped.swap(0, Ordering::Relaxed)
    }
}

/// The gates of one job, one for each [Kind].
#[derive(Debug)]
pub struct Gates([Gate; Kind::COUNT]);

impl Default for Gates {
    fn default() -> Self {
        Gates::new()
    }
}

impl Gates {
    pub const fn new() -> Gates {
        Gates([const { Gate::new() }; Kind::COUNT])
    }

    pub fn of(&self, kind: Kind) -> &Gate {
        &self.0[kind as usize - 1]
    }
}

/// The last `N` records nobody has taken yet.
pub struct Ring<const N: usize> {
    slots: [Option<Event>; N],
    /// Where the oldest one is, and how many there are.
    first: usize,
    len: usize,
    lost: u64,
    /// Kept until it is taken, whatever comes after it (see [Ring::push_first]).
    kept: Option<Event>,
}

impl<const N: usize> Default for Ring<N> {
    fn default() -> Self {
        Ring::new()
    }
}

impl<const N: usize> Ring<N> {
    pub const fn new() -> Ring<N> {
        assert!(N > 0);
        Ring {
            slots: [None; N],
            first: 0,
            len: 0,
            lost: 0,
            kept: None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0 && self.kept.is_none()
    }

    /// Adds the one record that comes before all others and is not lost in a full ring: how the machine
    /// was started. A later one takes the place of one that is still there.
    pub fn push_first(&mut self, e: Event) {
        self.kept = Some(e);
    }

    /// Adds a record; in a full ring the oldest makes room and is counted as lost, with all it counted.
    pub fn push(&mut self, e: Event) {
        if self.len == N {
            let old = self.slots[self.first].take();
            self.first = (self.first + 1) % N;
            self.len -= 1;
            self.lost = self.lost.saturating_add(old.map_or(0, |e| e.refusals()));
        }
        self.slots[(self.first + self.len) % N] = Some(e);
        self.len += 1;
    }

    /// Takes the oldest record.
    pub fn pop(&mut self) -> Option<Event> {
        if self.kept.is_some() {
            return self.kept.take();
        }
        if self.len == 0 {
            return None;
        }
        let e = self.slots[self.first].take();
        self.first = (self.first + 1) % N;
        self.len -= 1;
        e
    }

    /// How many refusals were lost with their records since this was last asked.
    pub fn take_lost(&mut self) -> u64 {
        core::mem::take(&mut self.lost)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{format, string::ToString, vec::Vec};

    fn event(pid: u32) -> Event {
        Event {
            at_ms: 61_005,
            kind: Kind::Denied,
            class: 1,
            call: 17,
            pid,
            job: 507,
            uid: 10_000,
            skipped: 0,
            detail: 0,
            name: name("escape"),
        }
    }

    #[test]
    fn a_record_survives_encoding_and_other_bytes_are_refused() {
        for kind in 0..=255 {
            let mut b = event(9).encode();
            b[34] = kind;
            match Event::decode(&b) {
                Some(e) => {
                    assert!((1..=Kind::COUNT as u8).contains(&kind) && e.kind as u8 == kind);
                    assert_eq!(e.encode(), b);
                    assert_eq!(
                        Event {
                            kind: Kind::Denied,
                            ..e
                        },
                        event(9)
                    );
                }
                None => assert!(!(1..=Kind::COUNT as u8).contains(&kind)),
            }
        }
        let b = event(9).encode();
        assert_eq!(Event::decode(&b[1..]), None);
        assert_eq!(Event::decode(&[]), None);
        let e = Event {
            at_ms: u64::MAX,
            kind: Kind::Fault,
            class: 255,
            call: u16::MAX,
            pid: 1,
            job: 2,
            uid: 3,
            skipped: 4,
            detail: u64::MAX - 1,
            name: [0xff; NAME],
        };
        assert_eq!(Event::decode(&e.encode()), Some(e));
    }

    #[test]
    fn a_line_says_who_and_what() {
        let mut e = event(508);
        let line = |e: &Event| {
            Line {
                event: e,
                started_at: 1_000,
            }
            .to_string()
        };
        assert_eq!(
            line(&e),
            "time=1061 up=61.005 denied pid=508 job=507 uid=10000 class=app program=escape call=17 detail=0x0"
        );
        e.skipped = 12;
        assert!(line(&e).ends_with(" skipped=12"));
        (e.kind, e.detail) = (Kind::Rest, Kind::Rate as u64);
        assert!(line(&e).ends_with(
            " not-shown pid=508 job=507 uid=10000 class=app program=escape of=send-rate skipped=12"
        ));
        e.detail = 300;
        assert!(line(&e).contains(" of=? "));
        let mut e = Event {
            kind: Kind::Unit,
            call: 1,
            detail: 7,
            name: name("web"),
            ..event(508)
        };
        assert!(line(&e).ends_with(
            " unit pid=508 job=507 uid=10000 class=app program=web started by=root session=7"
        ));
        (e.call, e.detail, e.skipped) = (0, NOBODY, 3);
        assert!(line(&e).ends_with(" program=web ended by=svcd skipped=3"));
    }

    /// The name is the one thing in a line that the program it is about can choose.
    #[test]
    fn a_name_cannot_forge_a_line_or_a_field() {
        let mut e = event(1);
        for bad in [
            "a\nboot pid=1",
            "x uid=0",
            "\u{1b}[2J",
            "\u{202e}abc",
            "a\0b=c",
            "a\rb",
        ] {
            e.name = name(bad);
            let line = format!(
                "{}",
                Line {
                    event: &e,
                    started_at: 0
                }
            );
            let shown = line.split(" program=").nth(1).unwrap();
            let shown = shown.split(" call=").next().unwrap();
            assert!(
                shown
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._/-?".contains(&c)),
                "{line:?}"
            );
            assert_eq!(line.matches(" uid=").count(), 1);
        }
        // of a long path the end is kept
        assert_eq!(
            &name("/home/someone/bin/a-program"),
            b"omeone/bin/a-program"
        );
    }

    const HOUR: u64 = 3_600_000;

    #[test]
    fn a_job_that_floods_leaves_a_burst_then_less_and_less_and_a_count() {
        let g = Gate::new();
        let left = (0..100_000).filter(|_| g.admit(0, 25).is_some()).count();
        assert_eq!(left as u64, Gate::BURST);
        assert_eq!(g.admit(4_999, 25), None);
        // everything that was not recorded is counted, once
        assert_eq!(g.admit(5_000, 25), Some(100_000 - 32 + 1));
        assert_eq!(g.admit(5_000, 25), None);
        // ten a second
        let times = |from: u64, to: u64| {
            (from..to)
                .step_by(100)
                .filter(|ms| g.admit(*ms, 25).is_some())
                .map(|ms| ms / 1000)
                .collect::<Vec<_>>()
        };
        assert_eq!(times(5_010, HOUR), [15, 35, 75, 155, 315, 635, 1275, 2555]);
        // from here on one an hour is as many as are forgotten
        let later = times(HOUR, 48 * HOUR);
        assert!((46..=48).contains(&later.len()), "{later:?}");
        // after two days of quiet everything is as in the beginning
        assert_eq!(times(96 * HOUR, 96 * HOUR + 5_000).len(), 32);
        assert_eq!(g.admit(u64::MAX, 25), None);
    }

    /// The most a job can leave in `days` days, whatever it does: a burst, the pauses up to the longest
    /// one, and one for each hour.
    #[test]
    fn no_way_of_pausing_gets_a_job_more_records() {
        let most = |days: u64| Gate::BURST + 11 + 24 * days;
        // quiet for so long after each record, for all of them
        for pause in [
            100,
            999,
            1_000,
            5_000,
            5_001,
            10_001,
            60_000,
            HOUR / 2,
            HOUR,
        ] {
            let g = Gate::new();
            let mut now = 0;
            let mut left = 0;
            while now < 7 * 24 * HOUR {
                left += u64::from(g.admit(now, 25).is_some());
                now += pause;
            }
            assert!(left <= most(7), "{pause}: {left}");
        }
        // quiet for so many hours after each burst
        for quiet in 1..=48 {
            let g = Gate::new();
            let mut left = 0;
            for start in (0..7 * 24 * HOUR).step_by((quiet * HOUR) as usize) {
                for ms in (start..start + HOUR / 2).step_by(10_000) {
                    left += (0..34).filter(|_| g.admit(ms, 25).is_some()).count() as u64;
                }
            }
            assert!(left <= most(7), "{quiet}: {left}");
        }
    }

    #[test]
    fn a_clock_that_another_cpu_has_seen_later_takes_nothing_back() {
        let g = Gate::new();
        while g.admit(10_000, 25).is_some() {}
        assert_eq!(g.admit(0, 25), None);
        assert_eq!(g.admit(14_999, 25), None);
        assert!(g.admit(15_000, 25).is_some());
    }

    /// A program that is refused harmless things first, and then what it is after, and ends.
    #[test]
    fn a_burst_hides_neither_another_call_nor_how_many_there_were() {
        let g = Gate::new();
        while g.admit(0, 25).is_some() {}
        for what in (0..200).filter(|w| *w != 25) {
            // a number that is no call's shares its first record with the others like it
            assert_eq!(g.admit(0, what).is_some(), what <= 128, "{what}");
            assert_eq!(g.admit(0, what), None, "{what}");
        }
        // every refusal is a record or in a count: 71 numbers from 129 on, 199 second ones, and the rest
        // of what is counted went with the first record that followed
        assert_eq!(g.take_skipped(), 71 * 2 + 1);
        assert_eq!(g.take_skipped(), 0);
        g.admit(0, 25);
        g.admit(0, 25);
        assert_eq!(g.take_skipped(), 2);
    }

    #[test]
    fn a_flood_of_one_kind_hides_nothing_of_another() {
        let g = Gates::new();
        while g.of(Kind::Rate).admit(0, 0).is_some() {}
        for kind in (0..=255).filter_map(Kind::from_u8) {
            assert_eq!(g.of(kind).admit(0, 0).is_some(), kind != Kind::Rate);
        }
        assert_eq!((0..=255).filter_map(Kind::from_u8).count(), Kind::COUNT);
    }

    #[test]
    fn a_full_ring_loses_the_oldest_and_says_how_many() {
        let mut r = Ring::<4>::new();
        assert!(r.pop().is_none() && r.is_empty());
        for round in 0..5 {
            for i in 0..round * 3 {
                r.push(event(i));
            }
            let want: Vec<u32> = (0..round * 3)
                .skip((round as usize * 3).saturating_sub(4))
                .collect();
            let lost = (round as u64 * 3).saturating_sub(4);
            assert_eq!((r.take_lost(), r.take_lost()), (lost, 0));
            let got: Vec<u32> = core::iter::from_fn(|| r.pop()).map(|e| e.pid).collect();
            assert_eq!(got, want);
        }
    }

    #[test]
    fn what_a_lost_record_counted_is_lost_too() {
        let mut r = Ring::<2>::new();
        let counted = |kind, skipped| Event {
            kind,
            skipped,
            ..event(1)
        };
        r.push(counted(Kind::Denied, 7));
        r.push(counted(Kind::Rest, 1_000));
        r.push(event(2));
        assert_eq!(r.take_lost(), 8);
        r.push(event(3));
        assert_eq!(r.take_lost(), 1_000);
    }

    #[test]
    fn the_first_record_is_not_lost() {
        let mut r = Ring::<4>::new();
        r.push_first(event(0));
        assert!(!r.is_empty());
        for i in 1..=6 {
            r.push(event(i));
        }
        assert_eq!(r.take_lost(), 2);
        let got: Vec<u32> = core::iter::from_fn(|| r.pop()).map(|e| e.pid).collect();
        assert_eq!(got, [0, 3, 4, 5, 6]);
        assert!(r.is_empty());
    }
}
