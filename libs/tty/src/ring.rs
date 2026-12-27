//! A queue of a fixed size: its memory is allocated once.
use alloc::{boxed::Box, vec};

pub struct Ring<T> {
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

    pub fn pop_first(&mut self) -> T {
        let v = self.get(0);
        self.first = self.place(1);
        self.len -= 1;
        v
    }

    pub fn pop_last(&mut self) -> Option<T> {
        let last = self.len.checked_sub(1)?;
        let v = self.get(last);
        self.len = last;
        Some(v)
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Drops the values for which `keep` is false.
    pub fn retain(&mut self, keep: impl Fn(T) -> bool) {
        let mut kept = 0;
        for i in 0..self.len {
            let v = self.get(i);
            if keep(v) {
                self.cells[self.place(kept)] = v;
                kept += 1;
            }
        }
        self.len = kept;
    }
}
