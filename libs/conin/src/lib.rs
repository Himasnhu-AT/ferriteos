//! Console input: the kernel's receive ring and the classification of PL011 data-register words.
//!
//! The UART is drained by the timer interrupt into a small ring; a reader (the console-read system
//! call) takes bytes out. Nothing is lost silently: when the ring is full the newest byte is dropped
//! and a "lost" flag is set, and a byte the UART itself flagged as damaged (framing, parity, break,
//! overrun) is dropped and sets the same flag. The next read reports the loss once (instead of
//! returning data), so the line editor can throw away the line it was building.
#![no_std]
#![forbid(unsafe_code)]

/// Bytes the ring holds: more than the longest line the shell accepts, so a line pasted at once fits.
pub const RING_SIZE: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxError {
    Framing,
    Parity,
    Break,
    Overrun,
}

/// Splits a PL011 UARTDR read into the data byte or the error the UART flagged (bits 8..11).
pub fn classify(dr: u32) -> Result<u8, RxError> {
    if dr & (1 << 8) != 0 {
        Err(RxError::Framing)
    } else if dr & (1 << 9) != 0 {
        Err(RxError::Parity)
    } else if dr & (1 << 10) != 0 {
        Err(RxError::Break)
    } else if dr & (1 << 11) != 0 {
        Err(RxError::Overrun)
    } else {
        Ok((dr & 0xff) as u8)
    }
}

pub struct RxRing {
    buf: [u8; RING_SIZE],
    head: usize,
    len: usize,
    lost: bool,
}

impl Default for RxRing {
    fn default() -> Self {
        Self::new()
    }
}

impl RxRing {
    pub const fn new() -> RxRing {
        RxRing {
            buf: [0; RING_SIZE],
            head: 0,
            len: 0,
            lost: false,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Queues a byte. When full the byte is dropped, the lost flag is set and false is returned.
    pub fn push(&mut self, b: u8) -> bool {
        if self.len == RING_SIZE {
            self.lost = true;
            return false;
        }
        self.buf[(self.head + self.len) % RING_SIZE] = b;
        self.len += 1;
        true
    }

    /// Records bytes the hardware reported as damaged or that were lost elsewhere.
    pub fn note_lost(&mut self) {
        self.lost = true;
    }

    /// True once after any loss since the last call.
    pub fn take_lost(&mut self) -> bool {
        core::mem::take(&mut self.lost)
    }

    /// Moves up to out.len() bytes, oldest first, into out; returns how many.
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.len);
        for o in out.iter_mut().take(n) {
            *o = self.buf[self.head];
            self.head = (self.head + 1) % RING_SIZE;
        }
        self.len -= n;
        n
    }

    /// Feeds one UARTDR word: a good byte is queued, a damaged one marks the loss.
    pub fn feed_dr(&mut self, dr: u32) {
        match classify(dr) {
            Ok(b) => {
                self.push(b);
            }
            Err(_) => self.note_lost(),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    #[test]
    fn fifo_order_and_partial_reads() {
        let mut r = RxRing::new();
        for b in b"hello" {
            assert!(r.push(*b));
        }
        let mut two = [0u8; 2];
        assert_eq!(r.read(&mut two), 2);
        assert_eq!(&two, b"he");
        let mut big = [0u8; 16];
        assert_eq!(r.read(&mut big), 3);
        assert_eq!(&big[..3], b"llo");
        assert_eq!(r.read(&mut big), 0);
        assert!(r.is_empty());
        assert!(!r.take_lost());
    }

    #[test]
    fn zero_length_read_takes_nothing() {
        let mut r = RxRing::new();
        r.push(1);
        assert_eq!(r.read(&mut []), 0);
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn overflow_drops_the_newest_and_reports_once() {
        let mut r = RxRing::new();
        for i in 0..RING_SIZE {
            assert!(r.push(i as u8));
        }
        assert!(!r.push(0xaa));
        assert!(!r.push(0xbb));
        assert_eq!(r.len(), RING_SIZE);
        assert!(r.take_lost());
        assert!(!r.take_lost(), "reported once");
        let mut out = [0u8; RING_SIZE];
        assert_eq!(r.read(&mut out), RING_SIZE);
        let want: Vec<u8> = (0..RING_SIZE).map(|i| i as u8).collect();
        assert_eq!(out.to_vec(), want, "the old bytes are intact");
    }

    #[test]
    fn wraps_around_many_times() {
        let mut r = RxRing::new();
        let mut next = 0u32;
        let mut seen = 0u32;
        for round in 0..1000 {
            let k = (round * 7) % 50 + 1;
            for _ in 0..k {
                assert!(r.push(next as u8));
                next += 1;
            }
            let mut out = [0u8; 64];
            let n = r.read(&mut out);
            assert_eq!(n, k);
            for b in &out[..n] {
                assert_eq!(*b, seen as u8);
                seen += 1;
            }
        }
    }

    #[test]
    fn full_ring_becomes_usable_again_after_a_read() {
        let mut r = RxRing::new();
        for _ in 0..RING_SIZE {
            r.push(1);
        }
        let mut one = [0u8; 1];
        assert_eq!(r.read(&mut one), 1);
        assert!(r.push(2));
        assert!(!r.push(3));
    }

    #[test]
    fn classify_separates_data_from_each_error_bit() {
        assert_eq!(classify(0x41), Ok(0x41));
        assert_eq!(classify(0xff), Ok(0xff));
        assert_eq!(classify(0x100 | 0x41), Err(RxError::Framing));
        assert_eq!(classify(0x200 | 0x41), Err(RxError::Parity));
        assert_eq!(classify(0x400), Err(RxError::Break));
        assert_eq!(classify(0x800 | 0x41), Err(RxError::Overrun));
        // bits above the error field are not part of the word
        assert_eq!(classify(0x1_0041), Ok(0x41));
    }

    #[test]
    fn damaged_bytes_are_dropped_and_flagged() {
        let mut r = RxRing::new();
        r.feed_dr(b'a' as u32);
        r.feed_dr(0x100 | b'b' as u32);
        r.feed_dr(b'c' as u32);
        assert!(r.take_lost());
        let mut out = [0u8; 4];
        assert_eq!(r.read(&mut out), 2);
        assert_eq!(&out[..2], b"ac");
    }
}
