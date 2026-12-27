//! Capabilities that are given for a time (SANDBOXING.md 6.13): whoever lends one keeps the [Loan] and can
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
/// is asked each time, and each loan keeps the marks of those it is under (see the kernel's `mm::heap`).
pub const MAX_DEPTH: usize = 4;

/// One act of lending. `T` is what it keeps for as long as anybody has the loan itself (its charge). A
/// loan under it does not: it only shares the mark that says whether this one is over, so a borrower
/// that lends on cannot keep the lender's charge.
#[derive(Debug)]
pub struct Loan<T> {
    /// Set when this loan was ended.
    over: Arc<AtomicBool>,
    /// The marks of the loans it is under, the outermost first.
    under: [Option<Arc<AtomicBool>>; MAX_DEPTH - 1],
    _held: T,
}

/// There would be more than [MAX_DEPTH] loans under each other.
#[derive(Debug, PartialEq, Eq)]
pub struct TooDeep;

impl<T> Loan<T> {
    /// A loan of something that was itself lent under `outer`, if it was.
    pub fn new(outer: Option<&Loan<T>>, held: T) -> Result<Arc<Loan<T>>, TooDeep> {
        let mut under = [const { None }; MAX_DEPTH - 1];
        if let Some(outer) = outer {
            under = outer.under.clone();
            let free = under.iter_mut().find(|m| m.is_none()).ok_or(TooDeep)?;
            *free = Some(outer.over.clone());
        }
        Ok(Arc::new(Loan {
            over: Arc::new(AtomicBool::new(false)),
            under,
            _held: held,
        }))
    }

    /// Ends it, for good.
    pub fn end(&self) {
        self.over.store(true, Ordering::SeqCst);
    }

    /// The marks of this loan and of those it is under.
    fn marks(&self) -> impl Iterator<Item = &Arc<AtomicBool>> {
        core::iter::once(&self.over).chain(self.under.iter().flatten())
    }

    /// Whether what was lent is dead: this loan was ended or one it is under.
    pub fn is_over(&self) -> bool {
        self.marks().any(|m| m.load(Ordering::SeqCst))
    }

    /// Whether ending `other` ends this one.
    pub fn ends_with(&self, other: &Loan<T>) -> bool {
        self.marks().any(|m| Arc::ptr_eq(m, &other.over))
    }

    /// Whether there is a loan under this one.
    pub fn has_others_under(&self) -> bool {
        Arc::strong_count(&self.over) > 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ending_a_loan_ends_those_under_it_and_no_other() {
        let first = Loan::new(None, ()).unwrap();
        let second = Loan::new(Some(&first), ()).unwrap();
        let third = Loan::new(Some(&second), ()).unwrap();
        let beside = Loan::new(Some(&first), ()).unwrap();
        let other = Loan::new(None, ()).unwrap();
        second.end();
        assert!(second.is_over() && third.is_over());
        assert!(!first.is_over() && !beside.is_over() && !other.is_over());
        first.end();
        assert!(first.is_over() && beside.is_over() && !other.is_over());
    }

    #[test]
    fn a_loan_made_under_one_that_is_over_is_over() {
        let first = Loan::new(None, ()).unwrap();
        first.end();
        assert!(Loan::new(Some(&first), ()).unwrap().is_over());
    }

    #[test]
    fn a_loan_knows_what_it_ends_with() {
        let first = Loan::new(None, ()).unwrap();
        let second = Loan::new(Some(&first), ()).unwrap();
        let third = Loan::new(Some(&second), ()).unwrap();
        let other = Loan::new(None, ()).unwrap();
        assert!(third.ends_with(&first) && third.ends_with(&second) && third.ends_with(&third));
        assert!(!first.ends_with(&second) && !third.ends_with(&other));
        assert!(first.has_others_under() && !third.has_others_under());
        drop((second, third));
        assert!(!first.has_others_under());
    }

    #[test]
    fn the_chain_is_bounded() {
        let mut l = Loan::new(None, ()).unwrap();
        for _ in 1..MAX_DEPTH {
            l = Loan::new(Some(&l), ()).unwrap();
        }
        assert_eq!(Loan::new(Some(&l), ()).err(), Some(TooDeep));
    }

    #[test]
    fn a_loan_under_it_does_not_keep_its_charge() {
        let charge = Arc::new(());
        let first = Loan::new(None, charge.clone()).unwrap();
        let second = Loan::new(Some(&first), charge.clone()).unwrap();
        first.end();
        drop(first);
        assert_eq!(
            Arc::strong_count(&charge),
            2,
            "the lender has its place back"
        );
        assert!(second.is_over());
        drop(second);
        assert_eq!(Arc::strong_count(&charge), 1);
    }
}
