//! How many messages a job may send in a time (SANDBOXING.md 6.6): a token bucket. A send takes one
//! token, tokens come back at a steady rate, and an empty bucket refuses the send at once.
//!
//! Atomics only, so that the processes of a job share one without a lock.
use core::sync::atomic::{AtomicU64, Ordering};

/// Messages per second a job that is not a system process may send. A file operation is one message
/// for up to 64 KiB, so ordinary programs stay far below it; a loop that only sends does not.
pub const JOB_SENDS_PER_SEC: u32 = 10_000;
/// Messages it may send at once after being quiet.
pub const JOB_SEND_BURST: u32 = 2_000;

/// Time is in milliseconds since any fixed moment.
#[derive(Debug)]
pub struct Bucket {
    /// When the bucket was or will be full, in units of one token's worth of time, counted so that
    /// `full_at - now` is the number of tokens taken.
    full_at: AtomicU64,
    per_sec: u32,
    burst: u32,
}

/// Tokens are counted in thousandths, which makes a rate per second a whole number per millisecond.
const UNIT: u64 = 1000;

impl Bucket {
    /// `per_sec` and `burst` are at least 1.
    pub const fn new(per_sec: u32, burst: u32) -> Bucket {
        assert!(per_sec > 0 && burst > 0);
        Bucket {
            full_at: AtomicU64::new(0),
            per_sec,
            burst,
        }
    }

    /// Takes a token at the time `now_ms`; false if there is none.
    pub fn take(&self, now_ms: u64) -> bool {
        let now = now_ms.saturating_mul(self.per_sec as u64);
        self.full_at
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |full_at| {
                let next = full_at.max(now).checked_add(UNIT)?;
                (next - now <= self.burst as u64 * UNIT).then_some(next)
            })
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn taken(b: &Bucket, now: u64) -> usize {
        let mut n = 0;
        while b.take(now) {
            n += 1;
        }
        n
    }

    #[test]
    fn a_burst_and_then_the_rate() {
        let b = Bucket::new(1000, 50);
        assert_eq!(taken(&b, 0), 50);
        assert_eq!(taken(&b, 0), 0);
        assert_eq!(taken(&b, 1), 1);
        assert_eq!(taken(&b, 11), 10);
        // a long quiet time fills it to the burst and no further
        assert_eq!(taken(&b, 1_000_000), 50);
    }

    #[test]
    fn a_rate_below_one_token_per_millisecond_works() {
        let b = Bucket::new(3, 1);
        let got = (0..10_000).filter(|ms| b.take(*ms)).count();
        assert_eq!(got, 30);
    }

    #[test]
    fn over_any_time_it_gives_the_rate_and_one_burst_at_most() {
        let b = Bucket::new(JOB_SENDS_PER_SEC, JOB_SEND_BURST);
        let total: usize = (5_000..7_000).map(|ms| taken(&b, ms)).sum();
        let most = 2 * JOB_SENDS_PER_SEC as usize + JOB_SEND_BURST as usize;
        assert!((most - 10..=most).contains(&total), "{total}");
    }

    #[test]
    fn a_clock_that_steps_back_or_runs_out_gives_nothing_extra() {
        let b = Bucket::new(1000, 5);
        assert_eq!(taken(&b, 100), 5);
        assert_eq!(taken(&b, 50), 0);
        assert_eq!(taken(&b, u64::MAX), 0);
    }

    #[test]
    fn senders_on_several_cpus_share_it() {
        extern crate std;
        let b = Bucket::new(1, 10_000);
        let total: usize = std::thread::scope(|s| {
            let all: [_; 4] = core::array::from_fn(|_| s.spawn(|| taken(&b, 0)));
            all.into_iter().map(|t| t.join().unwrap()).sum()
        });
        assert_eq!(total, 10_000);
    }
}
