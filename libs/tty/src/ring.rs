//! A queue of a fixed size: its memory is allocated once. What leaves it is overwritten, for it may have
//! been a password.
use alloc::{boxed::Box, vec};

#[cfg(test)]
std::thread_local! {
    /// How often a cell was touched: the work under the lock of a terminal.
    pub static WORK: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

pub struct Ring<T: Copy + Default> {
    cells: Box<[T]>,
    first: usize,
    len: usize,
}

impl<T: Copy + Default> Ring<T> {
    pub fn new(size: usize) -> Ring<T> {
        Ring {
            cells: vec![T::default(); size].into_boxed_slice(),
            first: 0,
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn room(&self) -> usize {
        self.cells.len() - self.len
    }

    fn place(&self, i: usize) -> usize {
        #[cfg(test)]
        WORK.set(WORK.get() + 1);
        (self.first + i) % self.cells.len()
    }

    /// The `i`th oldest.
    pub fn get(&self, i: usize) -> T {
        assert!(i < self.len);
        self.cells[self.place(i)]
    }

    /// False if there is no room.
    pub fn push(&mut self, v: T) -> bool {
        if self.room() == 0 {
            return false;
        }
        self.cells[self.place(self.len)] = v;
        self.len += 1;
        true
    }

    /// Another value for the `i`th oldest.
    pub fn set(&mut self, i: usize, v: T) {
        assert!(i < self.len);
        self.cells[self.place(i)] = v;
    }

    pub fn pop_first(&mut self) -> T {
        let v = self.get(0);
        self.set(0, T::default());
        self.first = self.place(1);
        self.len -= 1;
        v
    }

    pub fn pop_last(&mut self) -> Option<T> {
        let last = self.len.checked_sub(1)?;
        let v = self.get(last);
        self.set(last, T::default());
        self.len = last;
        Some(v)
    }

    pub fn clear(&mut self) {
        self.shorten(0);
    }

    /// Drops all but the `len` oldest.
    fn shorten(&mut self, len: usize) {
        for i in len..self.len {
            self.set(i, T::default());
        }
        self.len = len;
    }

    /// Drops the values for which `keep` is false.
    pub fn retain(&mut self, keep: impl Fn(T) -> bool) {
        let mut kept = 0;
        for i in 0..self.len {
            let v = self.get(i);
            if keep(v) {
                self.set(kept, v);
                kept += 1;
            }
        }
        self.shorten(kept);
    }
}

impl<T: Copy + Default> Drop for Ring<T> {
    fn drop(&mut self) {
        self.clear();
        // nobody reads the cells again, which must not make the compiler leave that out
        core::hint::black_box(&self.cells);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_given_up_is_overwritten() {
        let left = |r: &Ring<u8>| r.cells.iter().filter(|&&c| c != 0).count();
        let mut r = Ring::new(5);
        for round in 0..7 {
            while r.push(b'x') {}
            assert_eq!((r.len(), left(&r)), (5, 5), "{round}");
            r.pop_first();
            r.pop_last();
            assert_eq!((r.len(), left(&r)), (3, 3), "{round}");
            r.set(1, b'y');
            r.retain(|c| c == b'y');
            assert_eq!((r.get(0), r.len(), left(&r)), (b'y', 1, 1), "{round}");
            if round % 2 == 0 {
                r.clear();
                assert_eq!((r.len(), left(&r)), (0, 0), "{round}");
            }
        }
    }
}
