//! Capabilities that are given for a time (SANDBOXING.md 6.10): whoever lends one keeps the [Loan] and can
//! end it, and then every copy of what was lent is dead, wherever it went and however often it was
//! copied on.
//!
//! A copy that is lent on in turn has a loan of its own under the first. Ending a loan ends those under
//! it and none above it, so the second lender can take back what it gave and not what others hold.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

/// How many loans can be under each other. A capability is looked up on every use and the whole chain
/// is asked each time, and each capability can keep this many alive (see the kernel's `mm::heap`).
pub const MAX_DEPTH: u8 = 4;

/// One act of lending. `T` is what it keeps as long as anybody knows of it (its charge).
#[derive(Debug)]
pub struct Loan<T> {
    over: AtomicBool,
    under: Option<Arc<Loan<T>>>,
    depth: u8,
    _held: T,
}

/// There would be more than [MAX_DEPTH] loans under each other.
#[derive(Debug, PartialEq, Eq)]
pub struct TooDeep;

impl<T> Loan<T> {
    /// A loan of something that was itself lent under `under`, if it was.
    pub fn new(under: Option<Arc<Loan<T>>>, held: T) -> Result<Arc<Loan<T>>, TooDeep> {
        let depth = under.as_ref().map_or(1, |u| u.depth + 1);
        if depth > MAX_DEPTH {
            return Err(TooDeep);
        }
        Ok(Arc::new(Loan {
            over: AtomicBool::new(false),
            under,
            depth,
            _held: held,
        }))
    }

    /// Ends it, for good.
    pub fn end(&self) {
        self.over.store(true, Ordering::SeqCst);
    }

    /// This loan and those it is under, from the inside out.
    fn chain(&self) -> impl Iterator<Item = &Loan<T>> {
        core::iter::successors(Some(self), |l| l.under.as_deref())
    }

    /// Whether what was lent is dead: this loan was ended or one it is under.
    pub fn is_over(&self) -> bool {
        self.chain().any(|l| l.over.load(Ordering::SeqCst))
    }

    /// Whether ending `other` ends this one.
    pub fn ends_with(&self, other: &Loan<T>) -> bool {
        self.chain().any(|l| core::ptr::eq(l, other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ending_a_loan_ends_those_under_it_and_no_other() {
        let first = Loan::new(None, ()).unwrap();
        let second = Loan::new(Some(first.clone()), ()).unwrap();
        let third = Loan::new(Some(second.clone()), ()).unwrap();
        let beside = Loan::new(Some(first.clone()), ()).unwrap();
        let other = Loan::new(None, ()).unwrap();
        second.end();
        assert!(second.is_over() && third.is_over());
        assert!(!first.is_over() && !beside.is_over() && !other.is_over());
        first.end();
        assert!(first.is_over() && beside.is_over() && !other.is_over());
    }

    #[test]
    fn a_loan_knows_what_it_ends_with() {
        let first = Loan::new(None, ()).unwrap();
        let second = Loan::new(Some(first.clone()), ()).unwrap();
        let other = Loan::new(None, ()).unwrap();
        assert!(second.ends_with(&first) && second.ends_with(&second));
        assert!(!first.ends_with(&second) && !second.ends_with(&other));
    }

    #[test]
    fn the_chain_is_bounded() {
        let mut l = Loan::new(None, ()).unwrap();
        for _ in 1..MAX_DEPTH {
            l = Loan::new(Some(l), ()).unwrap();
        }
        assert_eq!(Loan::new(Some(l), ()).err(), Some(TooDeep));
    }

    #[test]
    fn a_loan_keeps_its_charge_until_nobody_knows_of_it() {
        let charge = Arc::new(());
        let first = Loan::new(None, charge.clone()).unwrap();
        let second = Loan::new(Some(first.clone()), charge.clone()).unwrap();
        first.end();
        drop(first);
        assert_eq!(
            Arc::strong_count(&charge),
            3,
            "the one under it still asks it"
        );
        drop(second);
        assert_eq!(Arc::strong_count(&charge), 1);
    }
}
