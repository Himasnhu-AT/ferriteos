//! Clocks and the structures times travel in.
use crate::errno::{EINVAL, EOPNOTSUPP, Errno};

pub const NSEC: u64 = 1_000_000_000;

/// The clocks clock_gettime can read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Clock {
    /// Time of day.
    Real,
    /// Time since the machine started.
    Monotonic,
    /// CPU time the process (or the thread) has used.
    Cpu,
}

impl Clock {
    pub fn from_id(id: u32) -> Result<Clock, Errno> {
        match id {
            0 | 5 => Ok(Clock::Real),              // REALTIME, REALTIME_COARSE
            1 | 4 | 6 | 7 => Ok(Clock::Monotonic), // MONOTONIC, _RAW, _COARSE, BOOTTIME
            2 | 3 => Ok(Clock::Cpu),               // PROCESS_CPUTIME_ID, THREAD_CPUTIME_ID
            _ => Err(EINVAL),
        }
    }

    /// The clock a clock_nanosleep call waits by.
    pub fn for_sleep(id: u32) -> Result<Clock, Errno> {
        match id {
            0 | 1 | 7 => Clock::from_id(id),
            2 | 4 | 5 | 6 => Err(EOPNOTSUPP),
            _ => Err(EINVAL),
        }
    }

    /// Nanoseconds between two values it can show; `tick` is the length of a scheduler tick.
    pub fn resolution(self, tick: u64) -> u64 {
        match self {
            Clock::Real | Clock::Monotonic => 1,
            Clock::Cpu => tick,
        }
    }
}

/// A `struct timespec` with this many nanoseconds.
pub fn timespec(ns: u64) -> [u8; 16] {
    pair(ns / NSEC, ns % NSEC)
}

/// A `struct timeval` with this many nanoseconds, rounded down.
pub fn timeval(ns: u64) -> [u8; 16] {
    pair(ns / NSEC, ns % NSEC / 1000)
}

fn pair(a: u64, b: u64) -> [u8; 16] {
    let mut out = [0; 16];
    out[..8].copy_from_slice(&a.to_le_bytes());
    out[8..].copy_from_slice(&b.to_le_bytes());
    out
}

/// A time in a call to utimensat.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stamp {
    Now,
    /// Leave the time as it is.
    Leave,
    /// Seconds since 1970: files are not dated more finely.
    At(u64),
}

/// Reads a `struct timespec` of utimensat, whose nanoseconds can also be one of two orders.
pub fn from_utime(b: &[u8; 16]) -> Result<Stamp, Errno> {
    const UTIME_NOW: u64 = 0x3fff_ffff;
    const UTIME_OMIT: u64 = 0x3fff_fffe;
    let [secs, ns] = words(b);
    match ns {
        UTIME_NOW => Ok(Stamp::Now),
        UTIME_OMIT => Ok(Stamp::Leave),
        // a file cannot be older than 1970 here
        _ if ns >= NSEC || secs > i64::MAX as u64 => Err(EINVAL),
        _ => Ok(Stamp::At(secs)),
    }
}

fn words(b: &[u8; 16]) -> [u64; 2] {
    [0, 8].map(|i| {
        let mut w = [0; 8];
        w.copy_from_slice(&b[i..i + 8]);
        u64::from_le_bytes(w)
    })
}

/// The nanoseconds a program's `struct timespec` says; more than fit (584 years) are as many as fit.
pub fn from_timespec(b: &[u8; 16]) -> Result<u64, Errno> {
    let [a, b] = words(b);
    // both are signed; a negative one is a huge one here
    if a > i64::MAX as u64 || b >= NSEC {
        return Err(EINVAL);
    }
    Ok(a.saturating_mul(NSEC).saturating_add(b))
}

/// The time of day in nanoseconds, from a real-time clock that only shows seconds and a counter that
/// shows nanoseconds since the start.
///
/// What it returns is always within the second the real-time clock shows. When the next second
/// starts is not known at first, so the time can be up to a second behind; every time the clock is
/// seen to have moved on earlier than expected, it catches up.
pub struct WallClock {
    /// What to add to the counter.
    offset: Option<i128>,
}

impl WallClock {
    pub const fn new() -> WallClock {
        WallClock { offset: None }
    }

    pub fn now(&mut self, rtc_secs: u64, counter_ns: u64) -> u64 {
        let first = i128::from(rtc_secs) * i128::from(NSEC);
        let last = first + i128::from(NSEC) - 1;
        let counter = i128::from(counter_ns);
        let guess = self.offset.map_or(first, |o| o + counter);
        let now = guess.clamp(first, last);
        self.offset = Some(now - counter);
        u64::try_from(now).unwrap_or(u64::MAX)
    }
}

impl Default for WallClock {
    fn default() -> WallClock {
        WallClock::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_split_and_joined() {
        assert_eq!(timespec(NSEC + 5), pair(1, 5));
        assert_eq!(timeval(2 * NSEC + 1999), pair(2, 1));
        for ns in [0, 1, NSEC - 1, NSEC, 123 * NSEC + 456] {
            assert_eq!(from_timespec(&timespec(ns)), Ok(ns));
        }
        assert_eq!(from_timespec(&pair(0, NSEC)), Err(EINVAL));
        assert_eq!(from_timespec(&pair(0, u64::MAX)), Err(EINVAL));
        assert_eq!(from_timespec(&pair(u64::MAX, 0)), Err(EINVAL));
        assert_eq!(from_timespec(&pair(i64::MAX as u64, 5)), Ok(u64::MAX));
    }

    #[test]
    fn clocks_by_number() {
        assert_eq!(Clock::from_id(0), Ok(Clock::Real));
        assert_eq!(Clock::from_id(1), Ok(Clock::Monotonic));
        assert_eq!(Clock::from_id(7), Ok(Clock::Monotonic));
        assert_eq!(Clock::from_id(3), Ok(Clock::Cpu));
        for id in [8, 9, 11, 12, u32::MAX] {
            assert_eq!(Clock::from_id(id), Err(EINVAL), "{id}");
        }
        assert_eq!(Clock::for_sleep(1), Ok(Clock::Monotonic));
        assert_eq!(Clock::for_sleep(2), Err(EOPNOTSUPP));
        assert_eq!(Clock::for_sleep(3), Err(EINVAL));
        assert_eq!(Clock::for_sleep(77), Err(EINVAL));
        assert_eq!(Clock::Cpu.resolution(10_000_000), 10_000_000);
    }

    #[test]
    fn the_wall_clock_stays_in_the_second_the_rtc_shows() {
        let mut w = WallClock::new();
        // the machine starts at 100.7 s; the first look is at counter 0
        let rtc = |counter: u64| (100 * NSEC + 7 * NSEC / 10 + counter) / NSEC;
        let mut before = 0;
        for i in 0..500 {
            let counter = i * NSEC / 100;
            let now = w.now(rtc(counter), counter);
            assert_eq!(now / NSEC, rtc(counter), "at {counter}");
            assert!(now >= before, "the clock went back at {counter}");
            before = now;
        }
        // it has seen seconds start, so it is right to one step of this test
        let real = 100 * NSEC + 7 * NSEC / 10 + 499 * NSEC / 100;
        assert!(real - before <= NSEC / 100, "{} behind", real - before);
    }

    #[test]
    fn the_wall_clock_follows_an_rtc_that_is_set() {
        let mut w = WallClock::new();
        assert_eq!(w.now(100, 5), 100 * NSEC);
        assert_eq!(w.now(100, 5 + NSEC / 2), 100 * NSEC + NSEC / 2);
        assert_eq!(w.now(5000, 6 + NSEC / 2), 5000 * NSEC);
        assert_eq!(w.now(50, 7 + NSEC / 2), 51 * NSEC - 1);
        assert_eq!(w.now(0, u64::MAX), NSEC - 1);
        // a counter that runs ahead of a clock that stands still waits for it
        let mut w = WallClock::new();
        w.now(9, 0);
        assert_eq!(w.now(9, 3 * NSEC), 10 * NSEC - 1);
    }

    #[test]
    fn file_times_can_be_now_or_left_alone() {
        assert_eq!(from_utime(&pair(0, 0x3fff_ffff)), Ok(Stamp::Now));
        assert_eq!(from_utime(&pair(u64::MAX, 0x3fff_fffe)), Ok(Stamp::Leave));
        assert_eq!(from_utime(&pair(77, 999_999_999)), Ok(Stamp::At(77)));
        assert_eq!(from_utime(&pair(u64::MAX, 0)), Err(EINVAL));
        assert_eq!(from_utime(&pair(1, NSEC)), Err(EINVAL));
    }
}
