//! Bytes that somebody typed. They can be a password (for `useradd` in the shell, or for signing in), so
//! whoever passes them on leaves no copy behind.
use alloc::vec::Vec;

/// Overwrites bytes that have done their job.
pub fn wipe(b: &mut [u8]) {
    b.fill(0);
    core::hint::black_box(b);
}

/// A queue of bytes that were typed, or that hold something typed. What was taken out, and every place the bytes were moved from, is overwritten.
#[derive(Default)]
pub struct Typed {
    /// Zero behind `len`.
    buf: Vec<u8>,
    len: usize,
}

impl Typed {
    pub fn new() -> Typed {
        Typed::default()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn push(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        if end > self.buf.len() {
            // a Vec that grows by itself leaves its old memory as it is
            let mut larger = alloc::vec![0; end.next_power_of_two()];
            larger[..self.len].copy_from_slice(self.as_slice());
            wipe(&mut self.buf);
            self.buf = larger;
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
    }

    /// Takes the first `n` bytes out.
    pub fn take(&mut self, n: usize) {
        self.buf.copy_within(n..self.len, 0);
        let left = self.len - n;
        wipe(&mut self.buf[left..self.len]);
        self.len = left;
    }
}

impl core::fmt::Debug for Typed {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write!(f, "Typed({} bytes)", self.len)
    }
}

impl Drop for Typed {
    fn drop(&mut self) {
        wipe(&mut self.buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_taken_out_is_not_in_memory_any_more() {
        let mut t = Typed::new();
        assert!(t.is_empty());
        for round in 0..5 {
            t.push(b"correct horse");
            t.push(b" battery staple");
            assert_eq!(t.as_slice(), b"correct horse battery staple");
            t.take(8);
            assert_eq!(t.as_slice(), b"horse battery staple");
            assert!(t.buf[t.len..].iter().all(|b| *b == 0), "{round}");
            t.take(0);
            t.take(20);
            assert!(t.is_empty() && t.buf.iter().all(|b| *b == 0), "{round}");
        }
    }
}
