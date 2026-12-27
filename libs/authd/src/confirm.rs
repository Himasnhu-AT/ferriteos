//! That a session has just said its own password, which it needs to change it.
//!
//! It is good for one attempt to change the password, whatever comes of that, and for a few minutes. So a
//! session that is left open is not one in which anybody who comes by can set a new password.

/// How long a session that said its password can take to type a new one.
pub const CONFIRMED_MS: u64 = 5 * 60_000;

/// Until when, on the clock that the caller asks with; 0 for not at all.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Confirmation(u64);

impl Confirmation {
    /// The password was said, and is right.
    pub fn give(&mut self, now_ms: u64) {
        self.0 = now_ms.saturating_add(CONFIRMED_MS);
    }

    /// Uses it up. Whether there was one.
    pub fn take(&mut self, now_ms: u64) -> bool {
        now_ms < core::mem::take(&mut self.0)
    }

    pub fn withdraw(&mut self) {
        self.0 = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_confirmation_is_good_once_and_for_five_minutes() {
        const NOW: u64 = 1_000;
        let mut c = Confirmation::default();
        assert!(!c.take(0) && !c.take(NOW));
        for (later, good) in [
            (0, true),
            (299_999, true),
            (300_000, false),
            (u64::MAX - NOW, false),
        ] {
            c.give(NOW);
            assert_eq!(c.take(NOW + later), good, "{later}");
            assert!(!c.take(NOW), "a second change after one confirmation");
        }
        c.give(NOW);
        c.withdraw();
        assert!(!c.take(NOW));
    }
}
