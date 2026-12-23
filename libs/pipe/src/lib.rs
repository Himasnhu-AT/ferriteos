//! The state machine of a byte pipe: a bounded ring buffer with two ends.
//!
//! The kernel owns the blocking (it parks a process when [Pipe::read] says [ReadOutcome::Empty] or
//! [Pipe::write] says [WriteOutcome::Full] and wakes it when the other side changes the state); this
//! crate owns the rules, so they are testable on the host:
//!
//! - Data is delivered in order, once, with no loss or duplication, whatever the sizes of the reads
//!   and writes.
//! - Backpressure: a write stores at most the free space and says how much it took; with no space it
//!   reports [WriteOutcome::Full] and the writer must wait. Memory use is bounded by the capacity.
//! - End of file: after the write end is closed and the buffer is drained, reads report
//!   [ReadOutcome::Eof] (always, not once). Buffered data is still delivered first.
//! - Broken pipe: once the read end is closed, writes report [WriteOutcome::Broken] and whatever was
//!   buffered is discarded (nobody can read it any more).
//! - A write after the write end was closed is a bug of the caller and is reported as
//!   [WriteOutcome::Closed], never accepted.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{vec, vec::Vec};

/// Result of a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOutcome {
    /// This many bytes (at least one unless the output buffer was empty) were copied out.
    Data(usize),
    /// Nothing is buffered but the write end is still open: wait.
    Empty,
    /// Nothing is buffered and the write end is closed: end of file.
    Eof,
}

/// Result of a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOutcome {
    /// This many bytes (at least one unless the input was empty) were stored; fewer than offered
    /// means the pipe is now full.
    Wrote(usize),
    /// No space: wait for a reader.
    Full,
    /// The read end is closed: nobody will ever read this.
    Broken,
    /// The write end itself was closed.
    Closed,
}

#[derive(Debug)]
pub struct Pipe {
    buf: Vec<u8>,
    /// Index of the oldest byte.
    head: usize,
    len: usize,
    read_open: bool,
    write_open: bool,
}

impl Pipe {
    /// A pipe holding at most `capacity` bytes. A zero capacity could never make progress and is
    /// refused.
    pub fn new(capacity: usize) -> Option<Pipe> {
        if capacity == 0 {
            return None;
        }
        Some(Pipe {
            buf: vec![0; capacity],
            head: 0,
            len: 0,
            read_open: true,
            write_open: true,
        })
    }

    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Bytes buffered.
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn read_closed(&self) -> bool {
        !self.read_open
    }

    pub fn write_closed(&self) -> bool {
        !self.write_open
    }

    /// Both ends are closed: nothing can happen to this pipe any more.
    pub fn is_dead(&self) -> bool {
        !self.read_open && !self.write_open
    }

    /// Copies out up to `out.len()` buffered bytes.
    pub fn read(&mut self, out: &mut [u8]) -> ReadOutcome {
        if !self.read_open {
            // the reader itself closed: it can only get what is already gone
            return ReadOutcome::Eof;
        }
        if out.is_empty() {
            return ReadOutcome::Data(0);
        }
        if self.len == 0 {
            return if self.write_open {
                ReadOutcome::Empty
            } else {
                ReadOutcome::Eof
            };
        }
        let n = out.len().min(self.len);
        let cap = self.buf.len();
        let first = n.min(cap - self.head);
        out[..first].copy_from_slice(&self.buf[self.head..self.head + first]);
        out[first..n].copy_from_slice(&self.buf[..n - first]);
        self.head = (self.head + n) % cap;
        self.len -= n;
        ReadOutcome::Data(n)
    }

    /// Stores as much of `data` as fits.
    pub fn write(&mut self, data: &[u8]) -> WriteOutcome {
        if !self.write_open {
            return WriteOutcome::Closed;
        }
        if !self.read_open {
            return WriteOutcome::Broken;
        }
        if data.is_empty() {
            return WriteOutcome::Wrote(0);
        }
        let cap = self.buf.len();
        let free = cap - self.len;
        if free == 0 {
            return WriteOutcome::Full;
        }
        let n = data.len().min(free);
        let tail = (self.head + self.len) % cap;
        let first = n.min(cap - tail);
        self.buf[tail..tail + first].copy_from_slice(&data[..first]);
        self.buf[..n - first].copy_from_slice(&data[first..n]);
        self.len += n;
        WriteOutcome::Wrote(n)
    }

    /// The write end is gone: readers see the buffered data, then end of file.
    pub fn close_write(&mut self) {
        self.write_open = false;
    }

    /// The read end is gone: writers get [WriteOutcome::Broken]; the buffered data is dropped.
    pub fn close_read(&mut self) {
        self.read_open = false;
        self.len = 0;
        self.head = 0;
    }
}

/// Processes parked on one side of a pipe. A process is listed at most once.
#[derive(Debug, Default)]
pub struct WaitList {
    ids: Vec<u32>,
}

impl WaitList {
    pub fn add(&mut self, id: u32) {
        if !self.ids.contains(&id) {
            self.ids.push(id);
        }
    }

    pub fn remove(&mut self, id: u32) {
        self.ids.retain(|&i| i != id);
        // pipes are many: a list does not stay as large as its busiest moment
        if self.ids.capacity() > 4 && self.ids.len() < self.ids.capacity() / 4 {
            self.ids.shrink_to((self.ids.len() * 2).max(4));
        }
    }

    /// Empties the list and returns who was in it, oldest first.
    pub fn take_all(&mut self) -> Vec<u32> {
        core::mem::take(&mut self.ids)
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pipe(n: usize) -> Pipe {
        Pipe::new(n).unwrap()
    }

    #[test]
    fn zero_capacity_is_refused() {
        assert!(Pipe::new(0).is_none());
    }

    #[test]
    fn empty_pipe_waits_then_reports_eof() {
        let mut p = pipe(8);
        let mut b = [0u8; 4];
        assert_eq!(p.read(&mut b), ReadOutcome::Empty);
        p.close_write();
        assert_eq!(p.read(&mut b), ReadOutcome::Eof);
        assert_eq!(
            p.read(&mut b),
            ReadOutcome::Eof,
            "EOF is not a one-shot event"
        );
    }

    #[test]
    fn data_survives_close_of_the_writer() {
        let mut p = pipe(8);
        assert_eq!(p.write(b"abc"), WriteOutcome::Wrote(3));
        p.close_write();
        let mut b = [0u8; 2];
        assert_eq!(p.read(&mut b), ReadOutcome::Data(2));
        assert_eq!(&b, b"ab");
        assert_eq!(p.read(&mut b), ReadOutcome::Data(1));
        assert_eq!(b[0], b'c');
        assert_eq!(p.read(&mut b), ReadOutcome::Eof);
    }

    #[test]
    fn backpressure_is_exact() {
        let mut p = pipe(4);
        assert_eq!(p.write(b"abcdef"), WriteOutcome::Wrote(4));
        assert_eq!(p.write(b"x"), WriteOutcome::Full);
        let mut b = [0u8; 1];
        assert_eq!(p.read(&mut b), ReadOutcome::Data(1));
        assert_eq!(p.write(b"xyz"), WriteOutcome::Wrote(1));
        assert_eq!(p.len(), 4);
        assert_eq!(p.write(b"q"), WriteOutcome::Full);
    }

    #[test]
    fn wrap_around_keeps_order() {
        let mut p = pipe(5);
        let mut b = [0u8; 8];
        assert_eq!(p.write(b"abcd"), WriteOutcome::Wrote(4));
        assert_eq!(p.read(&mut b[..3]), ReadOutcome::Data(3));
        assert_eq!(p.write(b"efgh"), WriteOutcome::Wrote(4)); // wraps
        assert_eq!(p.read(&mut b), ReadOutcome::Data(5));
        assert_eq!(&b[..5], b"defgh");
    }

    #[test]
    fn broken_pipe_discards_and_stays_broken() {
        let mut p = pipe(4);
        assert_eq!(p.write(b"ab"), WriteOutcome::Wrote(2));
        p.close_read();
        assert_eq!(p.len(), 0);
        assert_eq!(p.write(b"c"), WriteOutcome::Broken);
        assert_eq!(p.write(b""), WriteOutcome::Broken);
        assert_eq!(p.write(b"c"), WriteOutcome::Broken);
        let mut b = [0u8; 1];
        assert_eq!(p.read(&mut b), ReadOutcome::Eof);
    }

    #[test]
    fn write_after_close_is_refused() {
        let mut p = pipe(4);
        p.close_write();
        assert_eq!(p.write(b"a"), WriteOutcome::Closed);
        assert_eq!(p.write(b""), WriteOutcome::Closed);
    }

    #[test]
    fn closing_twice_is_harmless_and_both_closed_is_dead() {
        let mut p = pipe(4);
        assert!(!p.is_dead());
        p.close_write();
        p.close_write();
        p.close_read();
        p.close_read();
        assert!(p.is_dead());
        assert!(p.read_closed() && p.write_closed());
    }

    #[test]
    fn empty_buffers_do_not_change_state() {
        let mut p = pipe(2);
        assert_eq!(p.write(b""), WriteOutcome::Wrote(0));
        assert_eq!(p.read(&mut []), ReadOutcome::Data(0));
        assert_eq!(p.write(b"ab"), WriteOutcome::Wrote(2));
        // a full pipe still accepts an empty write and an empty read
        assert_eq!(p.write(b""), WriteOutcome::Wrote(0));
        assert_eq!(p.read(&mut []), ReadOutcome::Data(0));
        assert_eq!(p.len(), 2);
    }

    #[test]
    fn capacity_one_makes_progress() {
        let mut p = pipe(1);
        let mut out = Vec::new();
        let mut b = [0u8; 3];
        for &c in b"hello" {
            assert_eq!(p.write(&[c]), WriteOutcome::Wrote(1));
            assert_eq!(p.write(&[c]), WriteOutcome::Full);
            assert_eq!(p.read(&mut b), ReadOutcome::Data(1));
            out.push(b[0]);
        }
        assert_eq!(out, b"hello");
    }

    #[test]
    fn stream_of_odd_sizes_arrives_intact() {
        // a writer and a reader with unrelated chunk sizes move 100000 bytes through 61 bytes of buffer
        let src: Vec<u8> = (0..100_000u32)
            .map(|i| (i.wrapping_mul(31) >> 3) as u8)
            .collect();
        let mut p = pipe(61);
        let (mut w, mut r) = (0usize, 0usize);
        let mut got = Vec::new();
        let mut buf = [0u8; 97];
        let mut step = 0usize;
        while r < src.len() {
            step += 1;
            let want = 1 + (step * 7) % 83;
            let end = (w + want).min(src.len());
            match p.write(&src[w..end]) {
                WriteOutcome::Wrote(n) => w += n,
                WriteOutcome::Full => {}
                other => panic!("{other:?}"),
            }
            if w == src.len() {
                p.close_write();
            }
            let take = 1 + (step * 13) % 97;
            match p.read(&mut buf[..take]) {
                ReadOutcome::Data(n) => {
                    got.extend_from_slice(&buf[..n]);
                    r += n;
                }
                ReadOutcome::Empty => {}
                ReadOutcome::Eof => break,
            }
        }
        assert_eq!(got, src);
        assert_eq!(p.read(&mut buf), ReadOutcome::Eof);
    }

    #[test]
    fn wait_list_has_no_duplicates() {
        let mut w = WaitList::default();
        w.add(3);
        w.add(4);
        w.add(3);
        assert_eq!(w.len(), 2);
        w.remove(4);
        w.remove(9);
        assert_eq!(w.take_all(), [3]);
        assert!(w.is_empty());
        assert!(w.take_all().is_empty());
    }
}
