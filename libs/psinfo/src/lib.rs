//! Wire format of the process-list system call (SYS_PS), shared by the kernel and user space.
//!
//! The kernel fills a user buffer with fixed-size records; there is no pointer and no variable-length
//! field, so decoding needs no trust beyond the lengths checked here. Names longer than [NAME_MAX]
//! are cut and flagged ([FLAG_NAME_CUT]); they are never cut silently.
#![no_std]
#![forbid(unsafe_code)]

/// Size of one record in bytes.
pub const RECORD_SIZE: usize = 32;
/// Longest name stored in a record.
pub const NAME_MAX: usize = 16;
/// Set in [PsEntry::flags] when the name did not fit and was cut to [NAME_MAX] bytes.
pub const FLAG_NAME_CUT: u8 = 1;

pub const STATE_READY: u8 = 0;
pub const STATE_RUNNING: u8 = 1;
pub const STATE_SLEEPING: u8 = 2;
pub const STATE_BLOCKED: u8 = 3;
/// Stopped by a signal until it is continued.
pub const STATE_STOPPED: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsError {
    /// The buffer is shorter than a record.
    Short,
    /// A field holds a value no encoder produces (unknown state or flag bits, name length too big,
    /// non-zero padding, name bytes past the length that are not zero).
    Malformed,
    /// The name is not valid UTF-8.
    BadName,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PsEntry {
    pub pid: u64,
    pub state: u8,
    pub flags: u8,
    /// Scheduler ticks the process has run, saturated at u32::MAX.
    pub ticks: u32,
    name_len: u8,
    name: [u8; NAME_MAX],
}

impl PsEntry {
    /// Builds an entry; a name longer than [NAME_MAX] is cut at a character boundary and flagged.
    pub fn new(pid: u64, state: u8, ticks: u64, name: &str) -> PsEntry {
        let mut end = name.len().min(NAME_MAX);
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        let mut buf = [0u8; NAME_MAX];
        buf[..end].copy_from_slice(&name.as_bytes()[..end]);
        PsEntry {
            pid,
            state,
            flags: if end < name.len() { FLAG_NAME_CUT } else { 0 },
            ticks: u32::try_from(ticks).unwrap_or(u32::MAX),
            name_len: end as u8,
            name: buf,
        }
    }

    pub fn name(&self) -> &str {
        // new() and decode() only store valid UTF-8
        core::str::from_utf8(&self.name[..self.name_len as usize]).unwrap_or("")
    }

    pub fn state_char(&self) -> char {
        match self.state {
            STATE_RUNNING => 'R',
            STATE_READY => 'r',
            STATE_SLEEPING => 'S',
            STATE_STOPPED => 'T',
            _ => 'B',
        }
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<(), PsError> {
        let out = out.get_mut(..RECORD_SIZE).ok_or(PsError::Short)?;
        out[0..8].copy_from_slice(&self.pid.to_le_bytes());
        out[8] = self.state;
        out[9] = self.flags;
        out[10] = self.name_len;
        out[11] = 0;
        out[12..16].copy_from_slice(&self.ticks.to_le_bytes());
        out[16..].copy_from_slice(&self.name);
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<PsEntry, PsError> {
        let b = buf.get(..RECORD_SIZE).ok_or(PsError::Short)?;
        let state = b[8];
        let flags = b[9];
        let name_len = b[10] as usize;
        if state > STATE_STOPPED || flags & !FLAG_NAME_CUT != 0 || b[11] != 0 || name_len > NAME_MAX
        {
            return Err(PsError::Malformed);
        }
        if b[16 + name_len..].iter().any(|&c| c != 0) {
            return Err(PsError::Malformed);
        }
        let name: [u8; NAME_MAX] = b[16..].try_into().map_err(|_| PsError::Short)?;
        core::str::from_utf8(&name[..name_len]).map_err(|_| PsError::BadName)?;
        Ok(PsEntry {
            pid: u64::from_le_bytes(b[0..8].try_into().map_err(|_| PsError::Short)?),
            state,
            flags,
            ticks: u32::from_le_bytes(b[12..16].try_into().map_err(|_| PsError::Short)?),
            name_len: name_len as u8,
            name,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let e = PsEntry::new(503, STATE_SLEEPING, 77, "vfsd");
        let mut b = [0xAAu8; RECORD_SIZE];
        e.encode(&mut b).unwrap();
        let d = PsEntry::decode(&b).unwrap();
        assert_eq!(d, e);
        assert_eq!(
            (d.pid, d.name(), d.ticks, d.flags, d.state_char()),
            (503, "vfsd", 77, 0, 'S')
        );
    }

    #[test]
    fn every_state_has_its_letter() {
        let states = [
            STATE_READY,
            STATE_RUNNING,
            STATE_SLEEPING,
            STATE_BLOCKED,
            STATE_STOPPED,
        ];
        let letters = states.map(|s| {
            let mut b = [0u8; RECORD_SIZE];
            PsEntry::new(1, s, 0, "x").encode(&mut b).unwrap();
            PsEntry::decode(&b).unwrap().state_char()
        });
        assert_eq!(letters, ['r', 'R', 'S', 'B', 'T']);
    }

    #[test]
    fn name_edges() {
        let exact = "0123456789abcdef";
        assert_eq!(PsEntry::new(1, 0, 0, exact).flags, 0);
        assert_eq!(PsEntry::new(1, 0, 0, exact).name(), exact);
        let long = PsEntry::new(1, 0, 0, "0123456789abcdefX");
        assert_eq!((long.flags, long.name()), (FLAG_NAME_CUT, exact));
        // cut inside a multi-byte character backs up to the boundary
        let e = PsEntry::new(1, 0, 0, "0123456789abcde\u{e9}x");
        assert_eq!((e.name(), e.flags), ("0123456789abcde", FLAG_NAME_CUT));
        let empty = PsEntry::new(1, 0, 0, "");
        assert_eq!(empty.name(), "");
        let mut b = [0u8; RECORD_SIZE];
        empty.encode(&mut b).unwrap();
        assert_eq!(PsEntry::decode(&b).unwrap(), empty);
    }

    #[test]
    fn ticks_saturate() {
        assert_eq!(PsEntry::new(1, 0, u64::MAX, "x").ticks, u32::MAX);
    }

    #[test]
    fn short_buffers() {
        let e = PsEntry::new(1, 0, 0, "x");
        assert_eq!(e.encode(&mut [0u8; RECORD_SIZE - 1]), Err(PsError::Short));
        assert_eq!(
            PsEntry::decode(&[0u8; RECORD_SIZE - 1]),
            Err(PsError::Short)
        );
        assert_eq!(PsEntry::decode(&[]), Err(PsError::Short));
    }

    #[test]
    fn hostile_records_are_rejected() {
        let mut good = [0u8; RECORD_SIZE];
        PsEntry::new(9, STATE_READY, 1, "ab")
            .encode(&mut good)
            .unwrap();
        assert!(PsEntry::decode(&good).is_ok());
        let patch = |i: usize, v: u8| {
            let mut b = good;
            b[i] = v;
            PsEntry::decode(&b)
        };
        assert_eq!(patch(8, STATE_STOPPED + 1), Err(PsError::Malformed)); // unknown state
        assert_eq!(patch(9, 2), Err(PsError::Malformed)); // unknown flag bit
        assert_eq!(patch(10, 17), Err(PsError::Malformed)); // name length > NAME_MAX
        assert_eq!(patch(11, 1), Err(PsError::Malformed)); // padding
        assert_eq!(patch(20, b'z'), Err(PsError::Malformed)); // data past the name length
        assert_eq!(patch(16, 0xff), Err(PsError::BadName));
        // length that cuts a multi-byte character in half
        let mut b = [0u8; RECORD_SIZE];
        b[10] = 1;
        b[16] = 0xc3;
        assert_eq!(PsEntry::decode(&b), Err(PsError::BadName));
    }
}
