//! Console input: the kernel's receive ring and the classification of PL011 data-register words.
//!
//! The UART is drained by the timer interrupt into a small ring; a reader (the console-read system
//! call) takes bytes out. Nothing is lost silently: when the ring is full the newest byte is dropped,
//! and so is one that the UART itself flagged as damaged (framing, parity, break, overrun). The ring keeps
//! a mark where bytes are missing. A read ends there and the next one reports the loss (instead of
//! returning data), so whoever reads can throw away the line that has the gap, and no other.
//!
//! The keys that send signals are never dropped: a ^C must end a program however much was pasted before.
//! A byte that was read, which may be one of a password, is overwritten.
#![no_std]
#![forbid(unsafe_code)]

/// Bytes the ring holds: more than the longest line the shell accepts, so a line pasted at once fits.
pub const RING_SIZE: usize = 2048;
/// Behind a full ring there is room for each of the keys that send signals once, with a mark before, between
/// and behind them.
const LATE: usize = 2 * SIGNALS.len() + 1;
const CELLS: usize = RING_SIZE + LATE;
/// ^C, ^Z and ^\.
const SIGNALS: [u8; 3] = [0x03, 0x1a, 0x1c];
/// A cell of the ring that is no byte: here some are missing.
const LOST: u16 = 0x100;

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
    /// Bytes and [LOST] marks.
    cells: [u16; CELLS],
    head: usize,
    len: usize,
}

impl Default for RxRing {
    fn default() -> Self {
        Self::new()
    }
}

impl RxRing {
    pub const fn new() -> RxRing {
        RxRing {
            cells: [0; CELLS],
            head: 0,
            len: 0,
        }
    }

    /// Nothing to read and no loss to report.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn cell(&self, i: usize) -> u16 {
        self.cells[(self.head + i) % CELLS]
    }

    fn put(&mut self, cell: u16) {
        self.cells[(self.head + self.len) % CELLS] = cell;
        self.len += 1;
    }

    fn take(&mut self) -> u16 {
        let cell = core::mem::take(&mut self.cells[self.head]);
        self.head = (self.head + 1) % CELLS;
        self.len -= 1;
        cell
    }

    /// Queues a byte. When the ring is full it is dropped, which leaves a mark, and false is returned. A key
    /// that sends a signal is queued all the same, unless the same one waits behind the last other byte.
    pub fn push(&mut self, b: u8) -> bool {
        if self.len < RING_SIZE {
            self.put(b.into());
            return true;
        }
        let late = |cell: u16| cell == LOST || SIGNALS.iter().any(|&s| u16::from(s) == cell);
        let waits = || {
            let last = (0..self.len).rev().map(|i| self.cell(i));
            last.take_while(|&c| late(c)).any(|c| c == u16::from(b))
        };
        if !SIGNALS.contains(&b) {
            self.note_lost();
            return false;
        }
        if !waits() {
            self.put(b.into());
        }
        true
    }

    /// Records bytes the hardware reported as damaged or that were lost elsewhere.
    pub fn note_lost(&mut self) {
        if self.len == 0 || self.cell(self.len - 1) != LOST {
            self.put(LOST);
        }
    }

    /// Are bytes missing before the next one? True once for each gap.
    pub fn take_lost(&mut self) -> bool {
        let lost = self.len > 0 && self.cell(0) == LOST;
        if lost {
            self.take();
        }
        lost
    }

    /// Moves up to out.len() bytes, oldest first, into out, but none from behind a gap; returns how many.
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        let mut n = 0;
        while n < out.len() && self.len > 0 {
            let Ok(b) = u8::try_from(self.cell(0)) else {
                break;
            };
            out[n] = b;
            n += 1;
            self.take();
        }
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
        assert!(!r.is_empty());
    }

    /// Everything that can be read, with '?' for a gap.
    fn all(r: &mut RxRing) -> Vec<u8> {
        let mut got = Vec::new();
        while !r.is_empty() {
            if r.take_lost() {
                got.push(b'?');
            }
            let mut out = [0u8; 100];
            let n = r.read(&mut out);
            got.extend(&out[..n]);
        }
        got
    }

    #[test]
    fn overflow_drops_the_newest_and_is_reported_where_it_happened() {
        let mut r = RxRing::new();
        for i in 0..RING_SIZE {
            assert!(r.push(i as u8));
        }
        assert!(!r.push(0xaa));
        assert!(!r.push(0xbb));
        assert!(!r.take_lost(), "the bytes before the gap come first");
        let mut out = [0u8; RING_SIZE + 1];
        assert_eq!(r.read(&mut out), RING_SIZE);
        let want: Vec<u8> = (0..RING_SIZE).map(|i| i as u8).collect();
        assert_eq!(out[..RING_SIZE].to_vec(), want, "the old bytes are intact");
        assert_eq!(r.read(&mut out), 0);
        assert!(r.push(b'n'));
        assert_eq!(r.read(&mut out), 0, "read across a gap");
        assert!(r.take_lost());
        assert!(!r.take_lost(), "reported once");
        assert_eq!(all(&mut r), b"n");
    }

    #[test]
    fn a_signal_is_kept_however_full_the_ring_is() {
        let mut r = RxRing::new();
        let paste = [b'0'; 3 * RING_SIZE];
        let full = [&paste[..RING_SIZE], b"?"].concat();
        for b in paste {
            r.push(b);
        }
        assert!(r.push(0x03));
        assert_eq!(all(&mut r), [&full[..], b"\x03"].concat());
        // in their order, each once, and what is lost between or behind them shows
        for _ in 0..3 {
            for b in [&paste[..], b"\x1a\x03\x03more\x1a\x1c\x03more"].concat() {
                r.push(b);
            }
        }
        assert_eq!(all(&mut r), [&full[..], b"\x1a\x03?\x1c?"].concat());
        // one that was read makes room for the next
        for b in paste {
            r.push(b);
        }
        for _ in 0..5 {
            assert!(r.push(0x03));
            let mut one = [0u8; 1];
            assert_eq!(r.read(&mut one), 1);
        }
        assert!(all(&mut r).starts_with(&[&full[5..], b"\x03"].concat()));
    }

    #[test]
    fn there_is_room_for_whatever_comes() {
        let mut r = RxRing::new();
        let mut x = 1u32;
        for _ in 0..200_000 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            match x >> 16 & 15 {
                0..=2 => drop(r.push(SIGNALS[(x >> 20) as usize % 3])),
                3 => r.note_lost(),
                4 => drop(r.read(&mut [0; 3])),
                5 => drop(r.take_lost()),
                _ => drop(r.push(b'x')),
            }
            assert!(r.len <= CELLS);
        }
        all(&mut r);
        assert!(r.cells.iter().all(|&c| c == 0), "what was read is left");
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
        assert!(r.push(b'2'));
        assert!(!r.push(b'3'));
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
        assert_eq!(all(&mut r), b"a?c");
    }
}
