//! IPv4 reassembly (RFC 791) with bounds on everything a sender controls.
//!
//! - Memory: a fixed number of packets is put together at a time, in buffers from the caller. A sender
//!   can hold [`PER_SOURCE`] of them; its next packet replaces its own oldest one. When all places are
//!   taken the oldest of all is given up. So somebody who makes up two sender addresses can keep the
//!   kernel's 8 places full, and packets of others that come in fragments are then lost: TCP sends them
//!   again, a UDP datagram is gone. What does not come in fragments is not affected.
//! - Time: a packet that is not complete [`TIMEOUT_MS`] after its first part is forgotten. No part
//!   that comes later makes it live longer.
//! - Overlaps: parts of a packet never overlap unless somebody forges one, to get data past a filter
//!   or into a datagram of somebody else. A part that overlaps what is there, and is not an exact
//!   copy of it, ends the whole packet. So does one that contradicts the length of the packet.
use crate::ipv4::{Header, Part};
use crate::{Error, Ipv4};

/// How many packets of one sender can be incomplete at a time.
pub const PER_SOURCE: usize = 4;
pub const TIMEOUT_MS: u64 = 15_000;
/// Parts begin at multiples of this many bytes.
const UNIT: usize = 8;
/// Bits for the units of the longest packet.
const WORDS: usize = (65536 / UNIT).div_ceil(64);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    src: Ipv4,
    dst: Ipv4,
    proto: u8,
    id: u16,
}

/// One packet in progress.
pub struct Slot {
    key: Option<Key>,
    started: u64,
    /// Order of arrival, for two that started in the same millisecond.
    seq: u64,
    /// Which units are there.
    have: [u64; WORDS],
    units: usize,
    /// End of the part that reaches furthest.
    end: usize,
    /// The part that ends there was the last one, so this is the length of the packet.
    last_seen: bool,
    buf: &'static mut [u8],
}

impl Slot {
    /// `buf` limits how long a packet can be: [`crate::ipv4::MAX_PAYLOAD`] bytes take the longest.
    pub fn new(buf: &'static mut [u8]) -> Slot {
        Slot {
            key: None,
            started: 0,
            seq: 0,
            have: [0; WORDS],
            units: 0,
            end: 0,
            last_seen: false,
            buf,
        }
    }

    fn clear(&mut self) {
        self.key = None;
        self.have = [0; WORDS];
        self.units = 0;
        self.end = 0;
        self.last_seen = false;
    }

    /// Adds a part that ends at `end`; true when the packet is complete.
    fn add(&mut self, part: Part, end: usize, data: &[u8]) -> Result<bool, Error> {
        // only the last part ends where the packet does
        let contradicts = if self.last_seen {
            end > self.end || (end == self.end) == part.more
        } else {
            !part.more && end <= self.end
        };
        if contradicts {
            return Err(Error::Overlap);
        }
        let units = part.offset / UNIT..end.div_ceil(UNIT);
        let there = units
            .clone()
            .filter(|u| self.have[u / 64] >> (u % 64) & 1 != 0)
            .count();
        if there > 0 {
            let copy = there == units.len() && self.buf[part.offset..end] == *data;
            return if copy { Ok(false) } else { Err(Error::Overlap) };
        }
        for u in units.clone() {
            self.have[u / 64] |= 1 << (u % 64);
        }
        self.units += units.len();
        self.buf[part.offset..end].copy_from_slice(data);
        self.end = self.end.max(end);
        self.last_seen |= !part.more;
        Ok(self.last_seen && self.units == self.end.div_ceil(UNIT))
    }
}

pub struct Reassembler {
    slots: &'static mut [Slot],
    seq: u64,
}

impl Reassembler {
    pub fn new(slots: &'static mut [Slot]) -> Result<Reassembler, Error> {
        if slots.is_empty() {
            return Err(Error::NoSpace);
        }
        Ok(Reassembler { slots, seq: 0 })
    }

    /// Packets of which some parts have arrived.
    pub fn pending(&self) -> usize {
        self.slots.iter().filter(|s| s.key.is_some()).count()
    }

    /// Takes one part; the payload of the packet when this was the last one missing.
    pub fn add(
        &mut self,
        now: u64,
        h: &Header,
        part: Part,
        data: &[u8],
    ) -> Result<Option<&[u8]>, Error> {
        for s in self.slots.iter_mut() {
            if s.key.is_some() && now.saturating_sub(s.started) >= TIMEOUT_MS {
                s.clear();
            }
        }
        if data.is_empty() || (part.more && !data.len().is_multiple_of(UNIT)) {
            return Err(Error::BadField);
        }
        let key = Key {
            src: h.src,
            dst: h.dst,
            proto: h.proto,
            id: h.id,
        };
        let found = self.slots.iter().position(|s| s.key == Some(key));
        let end = part.offset + data.len();
        if self.slots.iter().any(|s| end > s.buf.len()) {
            if let Some(i) = found {
                self.slots[i].clear();
            }
            return Err(Error::TooLong);
        }
        let i = match found {
            Some(i) => i,
            None => {
                let i = self.place(h.src);
                self.seq += 1;
                let s = &mut self.slots[i];
                s.clear();
                s.key = Some(key);
                s.started = now;
                s.seq = self.seq;
                i
            }
        };
        let s = &mut self.slots[i];
        match s.add(part, end, data) {
            Ok(false) => Ok(None),
            Ok(true) => {
                let n = s.end;
                s.clear();
                Ok(Some(&s.buf[..n]))
            }
            Err(e) => {
                s.clear();
                Err(e)
            }
        }
    }

    /// The slot for a new packet from `src`.
    fn place(&self, src: Ipv4) -> usize {
        let of_source = |s: &Slot| s.key.is_some_and(|k| k.src == src);
        let full = self.slots.iter().filter(|s| of_source(s)).count() >= PER_SOURCE;
        let free = self.slots.iter().position(|s| s.key.is_none());
        match free {
            Some(i) if !full => i,
            _ => self
                .slots
                .iter()
                .enumerate()
                .filter(|(_, s)| !full || of_source(s))
                .min_by_key(|(_, s)| s.seq)
                .map_or(0, |(i, _)| i),
        }
    }

    /// Forgets everything, when the address of this host changes.
    pub fn clear(&mut self) {
        for s in self.slots.iter_mut() {
            s.clear();
        }
    }
}
