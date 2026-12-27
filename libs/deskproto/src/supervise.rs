//! When a session daemon that ended is started again ([crate::link] does it), or a compositor (the kernel does);
//! the decision is here, where host tests can run it.

/// The pause before the first, second, ... restart in a row. After the last, the daemon is left
/// stopped.
pub const DELAYS_MS: [u64; 5] = [500, 1000, 2000, 4000, 8000];
/// A daemon that served this long before it ended starts a new row. The time a daemon takes to
/// get ready does not count: one that hangs until it gives up has not been stable.
pub const STABLE_MS: u64 = 120_000;

#[derive(Debug, Default)]
pub struct Restarts {
    in_a_row: usize,
    /// When the running daemon said it was ready, if it has.
    ready_ms: Option<u64>,
    /// A daemon has served with its files on the disk.
    disk_worked: bool,
}

impl Restarts {
    pub fn ready(&mut self, now_ms: u64) {
        self.ready_ms = Some(now_ms);
    }

    /// The daemon that is ready has its files on the disk.
    pub fn served_from_disk(&mut self) {
        self.disk_worked = true;
    }

    /// Whether a daemon that says it cannot use the disk is the last one. It is when the disk has
    /// never worked: the next daemon would find the same. A disk that has worked may only have
    /// stalled, so there it is a failure like any other, retried as often as [Restarts::failed]
    /// allows.
    pub fn no_disk_is_final(&self) -> bool {
        !self.disk_worked
    }

    /// The daemon ended, or could not be started: how long to wait before the next try, or None to
    /// give up.
    pub fn failed(&mut self, now_ms: u64) -> Option<u64> {
        let ready = self.ready_ms.take();
        if ready.is_some_and(|t| now_ms.saturating_sub(t) >= STABLE_MS) {
            self.in_a_row = 0;
        }
        let delay = DELAYS_MS.get(self.in_a_row).copied();
        self.in_a_row = self.in_a_row.saturating_add(1);
        delay
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pause_grows_and_then_it_gives_up() {
        let mut r = Restarts::default();
        let mut now = 0;
        for want in DELAYS_MS {
            r.ready(now);
            now += 50;
            assert_eq!(r.failed(now), Some(want));
            now += want;
        }
        r.ready(now);
        assert_eq!(r.failed(now + 50), None);
        assert_eq!(r.failed(now + 60), None);
    }

    #[test]
    fn a_daemon_that_served_for_a_while_starts_a_new_row() {
        let mut r = Restarts::default();
        r.ready(0);
        assert_eq!(r.failed(10), Some(500));
        r.ready(510);
        assert_eq!(r.failed(520), Some(1000));
        r.ready(1520);
        assert_eq!(r.failed(1520 + STABLE_MS), Some(500));
    }

    #[test]
    fn a_daemon_that_never_gets_ready_is_given_up_however_long_it_takes() {
        let mut r = Restarts::default();
        let mut now = 0;
        for want in DELAYS_MS {
            now += 2 * STABLE_MS;
            assert_eq!(r.failed(now), Some(want));
        }
        assert_eq!(r.failed(now + 2 * STABLE_MS), None);
    }

    #[test]
    fn a_disk_that_never_worked_is_not_tried_again() {
        let mut r = Restarts::default();
        assert!(r.no_disk_is_final());
        // being ready is not enough: that daemon may have kept its files in memory
        r.ready(0);
        assert!(r.no_disk_is_final());
    }

    #[test]
    fn a_disk_that_has_worked_is_tried_again_until_the_retries_are_used_up() {
        let mut r = Restarts::default();
        r.ready(0);
        r.served_from_disk();
        let mut now = 12_000;
        // the daemon that served dies, and its successors report the disk as unusable
        for want in DELAYS_MS {
            assert_eq!(r.failed(now), Some(want));
            assert!(!r.no_disk_is_final());
            now += want + 1000;
        }
        assert_eq!(r.failed(now), None);
    }

    #[test]
    fn failures_to_start_after_a_long_run_still_back_off() {
        let mut r = Restarts::default();
        r.ready(0);
        let now = 10 * STABLE_MS;
        for (n, want) in DELAYS_MS.into_iter().enumerate() {
            assert_eq!(r.failed(now + n as u64), Some(want));
        }
        assert_eq!(r.failed(now + 100), None);
    }
}
