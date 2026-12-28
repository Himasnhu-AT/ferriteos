//! The table behind a process's handles (SANDBOXING.md G7).
//!
//! A handle is a slot number and, above it, how often that slot was used before. Closing one makes its
//! number dead for good: what is stored in the slot next has another number, so a stale handle is an
//! error and never somebody else's object. The first use of a slot has the plain slot number, which is
//! why a new process finds what its parent gave it at handles 0, 1, 2 and so on.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;
use alloc::vec::Vec;

/// Bits of a handle that are the slot number.
const SLOT_BITS: u32 = 8;

#[derive(Clone)]
struct Slot<T> {
    /// Times this slot was emptied.
    used: u32,
    /// The slot has had every number it can have and stays empty.
    spent: bool,
    item: Option<T>,
}

/// At most `MAX` items, each under a handle of its own.
#[derive(Clone)]
pub struct Handles<T, const MAX: usize> {
    slots: Vec<Slot<T>>,
}

impl<T, const MAX: usize> Default for Handles<T, MAX> {
    fn default() -> Self {
        const { assert!(MAX <= 1 << SLOT_BITS) };
        Handles { slots: Vec::new() }
    }
}

impl<T, const MAX: usize> Handles<T, MAX> {
    fn number(slot: usize, used: u32) -> u64 {
        (used as u64) << SLOT_BITS | slot as u64
    }

    /// Stores an item in the first free slot; a full table hands it back.
    pub fn insert(&mut self, item: T) -> Result<u64, T> {
        if let Some((i, s)) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, s)| s.item.is_none() && !s.spent)
        {
            s.item = Some(item);
            return Ok(Self::number(i, s.used));
        }
        if self.slots.len() >= MAX {
            return Err(item);
        }
        self.slots.push(Slot {
            used: 0,
            spent: false,
            item: Some(item),
        });
        Ok(Self::number(self.slots.len() - 1, 0))
    }

    /// The slot that `handle` is the current number of.
    fn slot(&self, handle: u64) -> Option<usize> {
        let i = (handle & ((1 << SLOT_BITS) - 1)) as usize;
        let s = self.slots.get(i)?;
        (handle >> SLOT_BITS == s.used as u64).then_some(i)
    }

    pub fn get(&self, handle: u64) -> Option<&T> {
        self.slots[self.slot(handle)?].item.as_ref()
    }

    /// Takes an item out; its handle never names anything again.
    pub fn remove(&mut self, handle: u64) -> Option<T> {
        self.empty(self.slot(handle)?)
    }

    /// Takes out the first item that `which` holds for, as [Handles::remove] does.
    pub fn remove_first(&mut self, which: impl Fn(&T) -> bool) -> Option<T> {
        self.empty(
            self.slots
                .iter()
                .position(|s| s.item.as_ref().is_some_and(&which))?,
        )
    }

    fn empty(&mut self, slot: usize) -> Option<T> {
        let s = &mut self.slots[slot];
        let item = s.item.take()?;
        match s.used.checked_add(1) {
            Some(n) => s.used = n,
            None => s.spent = true,
        }
        Some(item)
    }

    /// How many more items fit.
    pub fn free(&self) -> usize {
        MAX - self
            .slots
            .iter()
            .filter(|s| s.item.is_some() || s.spent)
            .count()
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.slots.iter().filter_map(|s| s.item.as_ref())
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.slots.iter_mut().filter_map(|s| s.item.as_mut())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_uses_are_numbered_from_zero() {
        let mut t = Handles::<_, 4>::default();
        for want in 0..4 {
            assert_eq!(t.free(), 4 - want as usize);
            assert_eq!(t.insert(want), Ok(want));
        }
        assert_eq!(t.insert(9), Err(9));
        assert_eq!(t.iter().copied().collect::<Vec<_>>(), [0, 1, 2, 3]);
    }

    #[test]
    fn a_closed_handle_stays_dead_when_its_slot_is_used_again() {
        let mut t = Handles::<_, 2>::default();
        let mut closed = Vec::new();
        for round in 0..1000 {
            let h = t.insert(round).unwrap();
            assert!(!closed.contains(&h));
            assert_eq!(t.get(h), Some(&round));
            for old in &closed {
                assert_eq!(t.get(*old), None);
                assert_eq!(t.remove(*old), None);
            }
            assert_eq!(t.remove(h), Some(round));
            assert_eq!(t.remove(h), None);
            closed.push(h);
        }
        assert_eq!(t.free(), 2);
    }

    #[test]
    fn numbers_that_were_never_handed_out_name_nothing() {
        let mut t = Handles::<_, 3>::default();
        let a = t.insert('a').unwrap();
        let b = t.insert('b').unwrap();
        t.remove(a).unwrap();
        let c = t.insert('c').unwrap();
        let mut found = Vec::new();
        for h in (0..2048).chain([1 << 40, 1 << 40 | b, u64::MAX, u64::MAX - 1, 1 << 63 | c]) {
            if t.get(h).is_some() {
                found.push(h);
            }
        }
        found.sort_unstable();
        let mut held = [b, c];
        held.sort_unstable();
        assert_eq!(found, held);
    }

    #[test]
    fn a_slot_that_ran_out_of_numbers_is_not_used_again() {
        let mut t = Handles::<_, 2>::default();
        let first = t.insert(0).unwrap();
        t.slots[0].used = u32::MAX;
        assert_eq!(t.get(first), None);
        let last = Handles::<u32, 2>::number(0, u32::MAX);
        assert!(i64::try_from(last).is_ok(), "a handle is never an error");
        assert_eq!(t.remove(last), Some(0));
        assert_eq!((t.get(last), t.free()), (None, 1));
        assert_eq!(t.insert(1), Ok(1));
        assert_eq!(t.insert(2), Err(2));
    }

    #[test]
    fn items_taken_out_by_what_they_are_leave_dead_handles() {
        let mut t = Handles::<_, 4>::default();
        let h: Vec<u64> = (0..4).map(|n| t.insert(n).unwrap()).collect();
        assert_eq!(t.remove_first(|n| n % 2 == 1), Some(1));
        assert_eq!(t.remove_first(|n| n % 2 == 1), Some(3));
        assert_eq!(t.remove_first(|n| n % 2 == 1), None);
        let again = t.insert(9).unwrap();
        assert!(!h.contains(&again));
        assert_eq!(
            h.iter().map(|h| t.get(*h)).collect::<Vec<_>>(),
            [Some(&0), None, Some(&2), None]
        );
    }

    #[test]
    fn a_copy_has_the_same_handles() {
        let mut t = Handles::<_, 4>::default();
        let a = t.insert(1).unwrap();
        t.remove(a);
        let b = t.insert(2).unwrap();
        let mut copy = t.clone();
        assert_eq!(copy.get(b), Some(&2));
        copy.remove(b);
        assert_eq!(t.get(b), Some(&2));
    }
}
