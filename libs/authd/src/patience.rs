//! How long the login service waits for the clients of one session to come for their answers.
//!
//! It serves everybody from one thread, and anybody who is signed in can ask something and come for the
//! answer late, or never, while others wait to sign in. What is limited is therefore the time spent on
//! waiting for one session, whether it came in the end or not. A client that is only a moment behind uses
//! up next to nothing of it.

/// Time spent on waiting for one session, at most, in [WINDOW_MS].
pub const PATIENCE_MS: u64 = 100;
pub const WINDOW_MS: u64 = 2000;

#[derive(Clone, Copy, Default, Debug)]
pub struct Patience {
    since: u64,
    used: u64,
}

impl Patience {
    /// How long an answer may wait for its client at `now`, in milliseconds. 0: only one that is there
    /// gets it.
    pub fn left(&mut self, now: u64) -> u64 {
        if now.saturating_sub(self.since) >= WINDOW_MS {
            *self = Patience {
                since: now,
                used: 0,
            };
        }
        PATIENCE_MS.saturating_sub(self.used)
    }

    /// The client was waited for, for so long. It never counts for nothing.
    pub fn waited(&mut self, ms: u64) {
        self.used = self.used.saturating_add(ms.max(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A client that asks again as soon as it has an answer, and lets each one wait for `late` ms: how
    /// much of a minute the service waits for it.
    fn waits(late: u64) -> u64 {
        let mut p = Patience::default();
        let (mut now, mut all) = (5000, 0);
        while now < 65_000 {
            let ms = p.left(now).min(late);
            if ms > 0 {
                p.waited(ms);
            }
            all += ms;
            now += ms + 1;
        }
        all
    }

    #[test]
    fn a_client_costs_the_others_no_more_whether_it_comes_late_or_never() {
        for late in [1, 9, 10, 99, 100, 5000] {
            let all = waits(late);
            assert!(all <= 30 * PATIENCE_MS, "{late}: {all}");
            assert!(all >= 25 * PATIENCE_MS, "{late}: {all}");
        }
    }

    #[test]
    fn being_a_moment_behind_now_and_then_uses_nothing_up() {
        let mut p = Patience::default();
        for now in (5000..60_000).step_by(50) {
            assert!(p.left(now) >= PATIENCE_MS / 2);
            p.waited(0);
        }
    }

    #[test]
    fn a_wait_with_no_length_counts_too() {
        let mut p = Patience::default();
        for _ in 0..PATIENCE_MS {
            assert!(p.left(10) > 0);
            p.waited(0);
        }
        assert_eq!(p.left(WINDOW_MS - 1), 0);
        assert_eq!(p.left(WINDOW_MS + 10), PATIENCE_MS);
    }
}
