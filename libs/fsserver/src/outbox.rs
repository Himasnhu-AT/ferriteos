//! Answers that their clients have not taken yet.
//!
//! A reply is delivered by rendezvous: it goes out only while the client is waiting in receive. The
//! file service serves everybody from one thread, so it must not wait long for a client. It tries once
//! ([Outbox::offer]), and an answer that is not taken is parked here; between requests [Outbox::turn]
//! retries one parked answer at a time, without waiting, and gives up on it at its deadline.
//!
//! A client that asked a moment ago is on its way to its receive. If it is not there yet, a second attempt
//! may wait for it that moment. A client that comes late, or never, could cost everybody else that moment
//! with every request it sends, so whoever was waited for once is not waited for again for [IMPATIENT_MS],
//! whether it came or not: a client can hold up the others for one moment in that time, however many
//! requests it sends and from however many threads.

use alloc::vec::Vec;
use core::ops::Range;

/// What one attempt to hand an answer over came to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sent {
    /// The client has it.
    Taken,
    /// The client is not receiving (yet).
    Waiting,
    /// It can never be delivered (the capability to answer on is no good).
    Gone,
}

/// How long a client is not waited for after it has been waited for once. It counts for the key
/// and not for the client, so that starting a new session does not end it.
pub const IMPATIENT_MS: u64 = 2000;

struct Parked<T> {
    key: usize,
    deadline: u64,
    item: T,
}

/// Parked answers, at most one per key (a session slot, say).
#[derive(Default)]
pub struct Outbox<T> {
    parked: Vec<Parked<T>>,
    /// Whose turn it is.
    next: usize,
    /// Keys whose client was waited for, and until when it is not waited for again.
    impatient: Vec<(usize, u64)>,
}

impl<T> Outbox<T> {
    pub const fn new() -> Outbox<T> {
        Outbox {
            parked: Vec::new(),
            next: 0,
            impatient: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.parked.is_empty()
    }

    /// Hands `item` to the client of `key`, which must not have an answer parked. `try_send` is called without
    /// leave to wait first, and once more with it if the client was not there and may be waited for. Returns
    /// the answer if that settled it, and what the last attempt came to; else it is parked until `deadline`.
    pub fn offer(
        &mut self,
        key: usize,
        (now, deadline): (u64, u64),
        item: T,
        mut try_send: impl FnMut(&T, bool) -> Sent,
    ) -> Option<(T, Sent)> {
        let mut sent = try_send(&item, false);
        if sent == Sent::Waiting {
            self.impatient.retain(|(_, until)| now < *until);
            if !self.impatient.iter().any(|(k, _)| *k == key) {
                // before the wait: it has cost the others the moment however it ends
                self.impatient.push((key, now + IMPATIENT_MS));
                sent = try_send(&item, true);
            }
        }
        if sent == Sent::Waiting {
            self.park(key, deadline, item);
            return None;
        }
        Some((item, sent))
    }

    /// Keeps `item` for retrying until `deadline` (same clock as the `now` of [Outbox::turn]). The
    /// key must not have an answer parked already.
    pub fn park(&mut self, key: usize, deadline: u64, item: T) {
        debug_assert!(!self.parked.iter().any(|p| p.key == key));
        self.parked.push(Parked {
            key,
            deadline,
            item,
        });
    }

    /// Takes back what is parked under `key`, if anything (its session is over).
    pub fn take(&mut self, key: usize) -> Option<T> {
        let i = self.parked.iter().position(|p| p.key == key)?;
        Some(self.parked.remove(i).item)
    }

    /// A key in `keys` with nothing parked under it.
    pub fn free_key(&self, mut keys: Range<usize>) -> Option<usize> {
        keys.find(|k| !self.parked.iter().any(|p| p.key == *k))
    }

    /// Makes at most one delivery attempt: for an answer whose deadline has passed if there is
    /// one (its last chance), otherwise for the next in turn. Returns the answer if that settled
    /// it, with its key and whether the client took it; it is no longer parked then.
    pub fn turn(
        &mut self,
        now: u64,
        mut try_send: impl FnMut(&T) -> Sent,
    ) -> Option<(usize, T, bool)> {
        if self.parked.is_empty() {
            return None;
        }
        let expired = self.parked.iter().position(|p| now >= p.deadline);
        let i = expired.unwrap_or(self.next % self.parked.len());
        match try_send(&self.parked[i].item) {
            Sent::Waiting if expired.is_none() => {
                self.next = i + 1;
                None
            }
            outcome => {
                let p = self.parked.remove(i);
                self.next = i;
                Some((p.key, p.item, outcome == Sent::Taken))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_turn_is_one_attempt_however_many_clients_do_not_read() {
        let mut o = Outbox::new();
        for k in 0..16 {
            o.park(k, 1000, k);
        }
        let mut attempts = 0;
        assert!(
            o.turn(0, |_| {
                attempts += 1;
                Sent::Waiting
            })
            .is_none()
        );
        assert_eq!(attempts, 1);
    }

    #[test]
    fn a_client_that_does_not_come_is_waited_for_once_in_a_while() {
        let mut o = Outbox::new();
        let mut waited = 0;
        for now in 0..2 * IMPATIENT_MS {
            let r = o.offer(3, (now, now + 100), 'w', |_, wait| {
                waited += u32::from(wait);
                Sent::Waiting
            });
            assert!(r.is_none());
            // it asks again without having taken the answer, or its slot goes to another session
            assert!(o.take(3).is_some());
        }
        assert_eq!(waited, 2);
        // one that is there gets its answers without a wait, and the others are still waited for
        for now in 0..10 {
            let got = o.offer(4, (now, now + 100), 'x', |_, wait| {
                assert!(!wait);
                Sent::Taken
            });
            assert_eq!(got, Some(('x', Sent::Taken)));
        }
        let got = o.offer(4, (10, 110), 'x', |_, wait| {
            if wait { Sent::Taken } else { Sent::Waiting }
        });
        assert_eq!(got, Some(('x', Sent::Taken)));
        assert!(o.is_empty());
    }

    #[test]
    fn a_client_that_always_comes_late_is_waited_for_once_in_a_while() {
        let mut o = Outbox::new();
        let mut waits = Vec::new();
        for now in 0..3 * IMPATIENT_MS {
            let r = o.offer(3, (now, now + 100), 'l', |_, wait| {
                if wait {
                    waits.push(now);
                    Sent::Taken
                } else {
                    Sent::Waiting
                }
            });
            // without a wait the answer is parked, and the client fetches it when it does come
            assert_eq!(r.is_some(), waits.last() == Some(&now));
            assert_eq!(o.take(3).is_some(), r.is_none());
        }
        assert_eq!(waits, [0, IMPATIENT_MS, 2 * IMPATIENT_MS]);
    }

    #[test]
    fn a_client_that_does_not_read_does_not_keep_others_from_their_answers() {
        let mut o = Outbox::new();
        o.park(0, 1000, "stuck");
        o.park(1, 1000, "slow");
        o.park(2, 1000, "stuck");
        let try_send = |what: &&str| {
            if *what == "stuck" {
                Sent::Waiting
            } else {
                Sent::Taken
            }
        };
        let settled: Vec<_> = (0..3).filter_map(|_| o.turn(0, try_send)).collect();
        assert_eq!(settled, [(1, "slow", true)]);
    }

    #[test]
    fn everyone_gets_a_turn() {
        let mut o = Outbox::new();
        for k in 0..4 {
            o.park(k, 1000, k);
        }
        let mut tried = Vec::new();
        for _ in 0..8 {
            o.turn(0, |k| {
                tried.push(*k);
                Sent::Waiting
            });
        }
        assert_eq!(tried, [0, 1, 2, 3, 0, 1, 2, 3]);
    }

    #[test]
    fn an_answer_is_given_up_at_its_deadline() {
        let mut o = Outbox::new();
        o.park(3, 200, ());
        assert!(o.turn(199, |_| Sent::Waiting).is_none());
        assert_eq!(o.turn(200, |_| Sent::Waiting), Some((3, (), false)));
        assert!(o.is_empty());
    }

    #[test]
    fn there_is_a_last_attempt_at_the_deadline() {
        let mut o = Outbox::new();
        o.park(3, 200, ());
        assert_eq!(o.turn(5000, |_| Sent::Taken), Some((3, (), true)));
    }

    #[test]
    fn an_expired_answer_goes_first() {
        let mut o = Outbox::new();
        o.park(0, 1000, 0);
        o.park(1, 100, 1);
        assert_eq!(o.turn(100, |_| Sent::Waiting), Some((1, 1, false)));
    }

    #[test]
    fn an_undeliverable_answer_is_not_retried() {
        let mut o = Outbox::new();
        o.park(0, 1000, ());
        assert_eq!(o.turn(0, |_| Sent::Gone), Some((0, (), false)));
    }

    #[test]
    fn take_and_free_keys() {
        let mut o = Outbox::new();
        o.park(16, 1000, 'a');
        o.park(17, 1000, 'b');
        assert_eq!(o.free_key(16..19), Some(18));
        assert_eq!(o.free_key(16..18), None);
        assert_eq!(o.take(16), Some('a'));
        assert_eq!(o.take(16), None);
        assert_eq!(o.free_key(16..18), Some(16));
    }
}
