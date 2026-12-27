//! What a TCP sender knows about data that arrived out of order (RFC 2018), and what follows from it
//! for loss recovery (RFC 6675): which gaps count as lost, how much is still on the way, and what to
//! send again next.
//!
//! The list of ranges is bounded. A report that finds no room is forgotten, which is safe: the data is
//! then sent once more than necessary.
use crate::tcp::{ge, gt, le, lt};

/// Ranges that are remembered for one connection.
pub const MAX_RANGES: usize = 16;
/// How many ranges (or segments' worth of data) above a gap make it a loss and not a reordering.
const DUP_THRESH: usize = 3;

/// The ranges the receiver holds above the acknowledged data: sorted, disjoint, not adjacent.
#[derive(Debug, Clone, Copy)]
pub struct Scoreboard {
    r: [(u32, u32); MAX_RANGES],
    n: usize,
}

impl Default for Scoreboard {
    fn default() -> Self {
        Scoreboard::new()
    }
}

impl Scoreboard {
    pub const fn new() -> Scoreboard {
        Scoreboard {
            r: [(0, 0); MAX_RANGES],
            n: 0,
        }
    }

    pub fn ranges(&self) -> &[(u32, u32)] {
        &self.r[..self.n]
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    pub fn clear(&mut self) {
        self.n = 0;
    }

    /// Everything before `una` was acknowledged, and the byte at `una` was not: a range that holds it
    /// is no longer true (the peer threw the data away) and goes too.
    pub fn trim(&mut self, una: u32) {
        let gone = self.ranges().iter().take_while(|r| le(r.0, una)).count();
        self.r.copy_within(gone..self.n, 0);
        self.n -= gone;
    }

    /// Notes that [first, end) arrived. True if any of it is news.
    pub fn add(&mut self, first: u32, end: u32) -> bool {
        // the ranges it overlaps or touches become one with it
        let from = self.ranges().iter().take_while(|r| lt(r.1, first)).count();
        let to = self.ranges().iter().take_while(|r| le(r.0, end)).count();
        if from == to {
            if self.n == MAX_RANGES {
                return false;
            }
            self.r.copy_within(from..self.n, from + 1);
            self.r[from] = (first, end);
            self.n += 1;
            return true;
        }
        let (a, b) = (self.r[from].0, self.r[to - 1].1);
        if to - from == 1 && le(a, first) && ge(b, end) {
            return false;
        }
        self.r[from] = (
            if lt(first, a) { first } else { a },
            if gt(end, b) { end } else { b },
        );
        self.r.copy_within(to..self.n, from + 1);
        self.n -= to - from - 1;
        true
    }

    /// Is what lies directly before range `k` lost? (IsLost of RFC 6675)
    fn lost_before(&self, k: usize, mss: u32) -> bool {
        let above = &self.r[k..self.n];
        let bytes: u32 = above.iter().map(|r| r.1.wrapping_sub(r.0)).sum();
        above.len() >= DUP_THRESH || bytes > (DUP_THRESH as u32 - 1) * mss
    }

    /// Is the first byte that is not acknowledged lost?
    pub fn first_lost(&self, mss: u32) -> bool {
        self.lost_before(0, mss)
    }

    /// Bytes below `end` that have arrived.
    pub fn arrived(&self, end: u32) -> u32 {
        self.ranges()
            .iter()
            .take_while(|r| lt(r.0, end))
            .map(|r| if gt(r.1, end) { end } else { r.1 }.wrapping_sub(r.0))
            .sum()
    }

    /// How much of [una, nxt) is still on the way (SetPipe of RFC 6675): what has not arrived and is
    /// not lost, and what was sent again, which is everything missing below `high_rxt`.
    pub fn pipe(&self, una: u32, nxt: u32, high_rxt: u32, mss: u32) -> u32 {
        let (mut at, mut pipe) = (una, 0u32);
        for k in 0..=self.n {
            let end = match self.ranges().get(k) {
                Some(r) if lt(r.0, nxt) => r.0,
                _ => nxt,
            };
            if !lt(at, end) {
                break;
            }
            if !self.lost_before(k, mss) {
                pipe += end.wrapping_sub(at);
            }
            if gt(high_rxt, at) {
                pipe += if lt(high_rxt, end) { high_rxt } else { end }.wrapping_sub(at);
            }
            if end == nxt {
                break;
            }
            at = self.r[k].1;
        }
        pipe
    }

    /// The first gap below the highest range that has something at or after `from`: that part of it.
    /// With `lost` only a gap that counts as lost.
    pub fn gap(&self, una: u32, from: u32, mss: u32, lost: bool) -> Option<(u32, u32)> {
        let mut at = una;
        for (k, r) in self.ranges().iter().enumerate() {
            let start = if gt(from, at) { from } else { at };
            if lt(start, r.0) && (!lost || self.lost_before(k, mss)) {
                return Some((start, r.0));
            }
            at = r.1;
        }
        None
    }

    /// Where the data after the highest range begins.
    pub fn top(&self, una: u32) -> u32 {
        self.ranges().last().map_or(una, |r| r.1)
    }
}
