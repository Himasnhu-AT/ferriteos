//! Strict ELF64 (aarch64, little endian) program loader parser. No unsafe, no allocation.
//! Rejects anything suspicious: segments outside the user window, overlaps, writable+executable.
//!
//! Two kinds of program are loaded. A Ferrite program is linked at a fixed address inside the image
//! window ([parse]). Every other one is a Linux program ([parse_linux]): static, at the low address it
//! was linked for or position independent. [abi] tells them apart by that one rule.
#![no_std]
#![forbid(unsafe_code)]

pub const MAX_SEGMENTS: usize = 8;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    TooShort,
    BadMagic,
    Unsupported,
    BadHeader,
    OutOfWindow,
    Overlap,
    WriteExec,
    BadEntry,
    TooManySegments,
    NoSegments,
    /// The program asks for an interpreter (a dynamic linker), which is not supported.
    Interpreter,
}

/// The system a program was built for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Abi {
    Ferrite,
    Linux,
}

#[derive(Clone, Copy, Debug)]
pub struct Segment<'a> {
    pub vaddr: u64,
    pub mem_size: u64,
    pub file: &'a [u8],
    pub flags: u32,
}

impl Segment<'_> {
    pub fn writable(&self) -> bool {
        self.flags & PF_W != 0
    }
    pub fn executable(&self) -> bool {
        self.flags & PF_X != 0
    }
}

#[derive(Debug)]
pub struct Elf<'a> {
    pub entry: u64,
    segs: [Option<Segment<'a>>; MAX_SEGMENTS],
    count: usize,
}

impl<'a> Elf<'a> {
    pub fn segments(&self) -> impl Iterator<Item = &Segment<'a>> {
        self.segs[..self.count].iter().flatten()
    }

    /// Pages the loadable segments occupy once mapped (no two share a page), for charging them to a
    /// quota before any of them is allocated. Page tables are not included.
    pub fn pages(&self) -> u64 {
        self.segments()
            .map(|s| (s.vaddr + s.mem_size).div_ceil(0x1000) - s.vaddr / 0x1000)
            .sum()
    }
}

/// n bytes at offset o; an offset so large that o + n overflows is out of range, not a wrap-around.
fn field(d: &[u8], o: usize, n: usize) -> Result<&[u8], Error> {
    d.get(o..o.checked_add(n).ok_or(Error::TooShort)?)
        .ok_or(Error::TooShort)
}

fn u16le(d: &[u8], o: usize) -> Result<u64, Error> {
    let b = field(d, o, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]) as u64)
}
fn u32le(d: &[u8], o: usize) -> Result<u64, Error> {
    let b = field(d, o, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64)
}
fn u64le(d: &[u8], o: usize) -> Result<u64, Error> {
    let b = field(d, o, 8)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(b);
    Ok(u64::from_le_bytes(a))
}

const ET_EXEC: u64 = 2;
const ET_DYN: u64 = 3;
const PT_LOAD: u64 = 1;
const PT_INTERP: u64 = 3;
/// Bytes of one program header.
pub const PHENT: usize = 56;

/// The fields of the file header the loader uses.
struct Header {
    kind: u64,
    entry: u64,
    phoff: usize,
    phnum: usize,
}

fn header(data: &[u8]) -> Result<Header, Error> {
    if data.len() < 64 {
        return Err(Error::TooShort);
    }
    if data[..4] != [0x7f, b'E', b'L', b'F'] {
        return Err(Error::BadMagic);
    }
    // class 64-bit, little endian, version 1
    if data[4] != 2 || data[5] != 1 || data[6] != 1 {
        return Err(Error::Unsupported);
    }
    let kind = u16le(data, 16)?;
    // for EM_AARCH64 only
    if !matches!(kind, ET_EXEC | ET_DYN) || u16le(data, 18)? != 183 {
        return Err(Error::Unsupported);
    }
    let entry = u64le(data, 24)?;
    let phoff = usize::try_from(u64le(data, 32)?).map_err(|_| Error::BadHeader)?;
    let phentsize = u16le(data, 54)? as usize;
    let phnum = u16le(data, 56)? as usize;
    if phentsize != PHENT || phnum == 0 || phnum > 64 {
        return Err(Error::BadHeader);
    }
    Ok(Header {
        kind,
        entry,
        phoff,
        phnum,
    })
}

impl Header {
    /// Offset of the i-th program header.
    fn ph(&self, i: usize) -> Result<usize, Error> {
        self.phoff.checked_add(i * PHENT).ok_or(Error::BadHeader)
    }
}

/// Which system the program was built for. The rule: a Ferrite program has a fixed address, and its
/// first segment lies in the image window [lo, hi); everything else is a Linux program. This only
/// says which parser is to look at the file, not that the file is valid.
pub fn abi(data: &[u8], lo: u64, hi: u64) -> Result<Abi, Error> {
    let h = header(data)?;
    for i in 0..h.phnum {
        let o = h.ph(i)?;
        if u32le(data, o)? != PT_LOAD || u64le(data, o + 40)? == 0 {
            continue;
        }
        let native = h.kind == ET_EXEC && (lo..hi).contains(&u64le(data, o + 16)?);
        return Ok(if native { Abi::Ferrite } else { Abi::Linux });
    }
    Err(Error::NoSegments)
}

/// The window Ferrite programs are linked into: [start, end).
pub const FERRITE_WINDOW: (u64, u64) = (0x1_0000_0000, 0x1_4000_0000);

/// Whether the system would start this file as a Linux program (or refuse it as one).
pub fn is_linux(data: &[u8]) -> bool {
    abi(data, FERRITE_WINDOW.0, FERRITE_WINDOW.1) == Ok(Abi::Linux)
}

/// Parses and validates a Ferrite executable. All loadable segments must lie inside [lo, hi).
pub fn parse(data: &[u8], lo: u64, hi: u64) -> Result<Elf<'_>, Error> {
    let h = header(data)?;
    if h.kind != ET_EXEC {
        return Err(Error::Unsupported);
    }
    load(data, &h, 0, |a, b| a >= lo && b <= hi)
}

/// Where the segments of a Linux program may lie.
#[derive(Clone, Copy, Debug)]
pub struct LinuxLayout {
    /// The user half: [lo, hi).
    pub lo: u64,
    pub hi: u64,
    /// A range inside it that is not for Linux programs: [start, end).
    pub hole: (u64, u64),
    /// Where address 0 of a position-independent program goes (page aligned).
    pub pie_base: u64,
}

/// A Linux program, with its segments at the addresses they are loaded at.
#[derive(Debug)]
pub struct LinuxElf<'a> {
    pub elf: Elf<'a>,
    /// What was added to the addresses in the file (0 for a program with a fixed address).
    pub bias: u64,
    /// The address the program headers have in memory, if a segment loads them. A static C
    /// library finds its thread-local storage through them.
    pub phdr: Option<u64>,
    pub phnum: u64,
    /// One past the last byte of the highest segment: the heap starts after it.
    pub end: u64,
}

impl LinuxElf<'_> {
    /// Pages that hold bytes of the file, which have to exist before the program starts. The rest
    /// of the segments is zero and gets its pages when it is touched.
    pub fn file_pages(&self) -> u64 {
        self.elf
            .segments()
            .filter(|s| !s.file.is_empty())
            .map(|s| (s.vaddr + s.file.len() as u64).div_ceil(0x1000) - s.vaddr / 0x1000)
            .sum()
    }
}

/// Parses and validates a static Linux executable. A program with a fixed address (ET_EXEC) keeps it;
/// a position-independent one (ET_DYN) is placed at the layout's base.
pub fn parse_linux<'a>(data: &'a [u8], at: &LinuxLayout) -> Result<LinuxElf<'a>, Error> {
    let h = header(data)?;
    let bias = if h.kind == ET_DYN { at.pie_base } else { 0 };
    for i in 0..h.phnum {
        if u32le(data, h.ph(i)?)? == PT_INTERP {
            return Err(Error::Interpreter);
        }
    }
    let elf = load(data, &h, bias, |a, b| {
        a >= at.lo && b <= at.hi && (b <= at.hole.0 || a >= at.hole.1)
    })?;
    // the headers are in memory if one segment's part of the file holds all of them
    let (from, to) = (h.phoff, h.phoff.checked_add(h.phnum * PHENT));
    let to = to.ok_or(Error::BadHeader)?;
    let mut phdr = None;
    for i in 0..h.phnum {
        let o = h.ph(i)?;
        if u32le(data, o)? != PT_LOAD {
            continue;
        }
        // load() has checked that these do not overflow
        let (offset, vaddr) = (u64le(data, o + 8)?, u64le(data, o + 16)?);
        let filesz = u64le(data, o + 32)?;
        if offset <= from as u64 && to as u64 <= offset.saturating_add(filesz) {
            phdr = vaddr
                .checked_add(bias)
                .and_then(|v| v.checked_add(from as u64 - offset));
            break;
        }
    }
    let end = elf.segments().map(|s| s.vaddr + s.mem_size).max();
    Ok(LinuxElf {
        end: end.ok_or(Error::NoSegments)?,
        elf,
        bias,
        phdr,
        phnum: h.phnum as u64,
    })
}

/// Collects the loadable segments, moved by `bias`. `allowed` says whether a segment may lie at
/// [start, end).
fn load<'a>(
    data: &'a [u8],
    h: &Header,
    bias: u64,
    allowed: impl Fn(u64, u64) -> bool,
) -> Result<Elf<'a>, Error> {
    let entry = h.entry.checked_add(bias).ok_or(Error::BadEntry)?;
    let mut elf = Elf {
        entry,
        segs: [None; MAX_SEGMENTS],
        count: 0,
    };
    for i in 0..h.phnum {
        let o = h.ph(i)?;
        if u32le(data, o)? != PT_LOAD {
            continue;
        }
        let flags = u32le(data, o + 4)? as u32;
        let offset = u64le(data, o + 8)?;
        let vaddr = u64le(data, o + 16)?
            .checked_add(bias)
            .ok_or(Error::OutOfWindow)?;
        let filesz = u64le(data, o + 32)?;
        let memsz = u64le(data, o + 40)?;
        if memsz == 0 {
            continue;
        }
        if filesz > memsz {
            return Err(Error::BadHeader);
        }
        let vend = vaddr.checked_add(memsz).ok_or(Error::OutOfWindow)?;
        // whole pages are mapped, so whole pages have to be allowed
        let (pa, pb) = (vaddr & !0xfff, vend.saturating_add(0xfff) & !0xfff);
        if !allowed(vaddr, vend) || !allowed(pa, pb) {
            return Err(Error::OutOfWindow);
        }
        if flags & PF_W != 0 && flags & PF_X != 0 {
            return Err(Error::WriteExec);
        }
        let fend = offset.checked_add(filesz).ok_or(Error::BadHeader)?;
        let file = usize::try_from(offset)
            .ok()
            .zip(usize::try_from(fend).ok())
            .and_then(|(a, b)| data.get(a..b))
            .ok_or(Error::TooShort)?;
        if elf.count == MAX_SEGMENTS {
            return Err(Error::TooManySegments);
        }
        // reject overlaps at page granularity (two segments sharing a page would need merged perms)
        for s in elf.segments() {
            let (sa, sb) = (
                s.vaddr & !0xfff,
                s.vaddr.saturating_add(s.mem_size).saturating_add(0xfff) & !0xfff,
            );
            if pa < sb && sa < pb {
                return Err(Error::Overlap);
            }
        }
        elf.segs[elf.count] = Some(Segment {
            vaddr,
            mem_size: memsz,
            file,
            flags,
        });
        elf.count += 1;
    }
    if elf.count == 0 {
        return Err(Error::NoSegments);
    }
    // the entry point must be inside an executable segment
    let ok = elf
        .segments()
        .any(|s| s.executable() && entry >= s.vaddr && entry < s.vaddr + s.mem_size);
    if !ok {
        return Err(Error::BadEntry);
    }
    Ok(elf)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;

    const LO: u64 = 0x1_0000_0000;
    const HI: u64 = 0x1_4000_0000;

    /// Builds an ELF with the given (vaddr, memsz, flags, data) segments.
    fn build(entry: u64, segs: &[(u64, u64, u32, &[u8])]) -> Vec<u8> {
        let mut h = Vec::new();
        h.extend([0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
        h.extend([0u8; 8]);
        h.extend(2u16.to_le_bytes());
        h.extend(183u16.to_le_bytes());
        h.extend(1u32.to_le_bytes());
        h.extend(entry.to_le_bytes());
        h.extend(64u64.to_le_bytes());
        h.extend(0u64.to_le_bytes());
        h.extend(0u32.to_le_bytes());
        h.extend(64u16.to_le_bytes());
        h.extend(56u16.to_le_bytes());
        h.extend((segs.len() as u16).to_le_bytes());
        h.extend([0u8; 6]);
        let mut off = 64 + 56 * segs.len() as u64;
        let mut body: Vec<u8> = Vec::new();
        for (v, m, f, d) in segs {
            h.extend(1u32.to_le_bytes());
            h.extend(f.to_le_bytes());
            h.extend(off.to_le_bytes());
            h.extend(v.to_le_bytes());
            h.extend(v.to_le_bytes());
            h.extend((d.len() as u64).to_le_bytes());
            h.extend(m.to_le_bytes());
            h.extend(4096u64.to_le_bytes());
            body.extend(*d);
            off += d.len() as u64;
        }
        h.extend(body);
        h
    }

    #[test]
    fn loads_valid_program() {
        let e = build(
            LO,
            &[
                (LO, 0x1000, PF_R | PF_X, &[1, 2, 3, 4]),
                (LO + 0x1000, 0x2000, PF_R | PF_W, &[9]),
            ],
        );
        let p = parse(&e, LO, HI).unwrap();
        assert_eq!(p.entry, LO);
        let v: Vec<_> = p.segments().collect();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].file, &[1, 2, 3, 4]);
        assert!(v[1].writable() && !v[1].executable());
    }

    #[test]
    fn rejects_bad_inputs() {
        let ok = build(LO, &[(LO, 0x1000, PF_R | PF_X, &[0; 4])]);
        assert_eq!(parse(&ok[..10], LO, HI).err(), Some(Error::TooShort));
        let mut bad = ok.clone();
        bad[0] = 0;
        assert_eq!(parse(&bad, LO, HI).err(), Some(Error::BadMagic));
        let mut bad = ok.clone();
        bad[18] = 62; // x86-64
        assert_eq!(parse(&bad, LO, HI).err(), Some(Error::Unsupported));
        // kernel address
        let k = build(0x4008_0000, &[(0x4008_0000, 0x1000, PF_R | PF_X, &[0; 4])]);
        assert_eq!(parse(&k, LO, HI).err(), Some(Error::OutOfWindow));
        // wraps around
        let w = build(LO, &[(u64::MAX - 8, 0x1000, PF_R | PF_X, &[0; 4])]);
        assert_eq!(parse(&w, LO, HI).err(), Some(Error::OutOfWindow));
        // W+X
        let wx = build(LO, &[(LO, 0x1000, PF_R | PF_W | PF_X, &[0; 4])]);
        assert_eq!(parse(&wx, LO, HI).err(), Some(Error::WriteExec));
        // overlap
        let ov = build(
            LO,
            &[
                (LO, 0x2000, PF_R | PF_X, &[0; 4]),
                (LO + 0x1000, 0x1000, PF_R, &[0; 4]),
            ],
        );
        assert_eq!(parse(&ov, LO, HI).err(), Some(Error::Overlap));
        // entry outside code
        let en = build(LO + 0x5000, &[(LO, 0x1000, PF_R | PF_X, &[0; 4])]);
        assert_eq!(parse(&en, LO, HI).err(), Some(Error::BadEntry));
        // file range beyond the image
        let mut tr = ok.clone();
        tr.truncate(64 + 56 + 2);
        assert_eq!(parse(&tr, LO, HI).err(), Some(Error::TooShort));
    }

    #[test]
    fn huge_header_offsets_do_not_overflow() {
        // found by the fuzzer: a program-header offset near usize::MAX made o + 2 wrap
        let mut e = build(LO, &[(LO, 0x1000, PF_R | PF_X, &[0; 4])]);
        e[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(parse(&e, LO, HI).err(), Some(Error::TooShort));
        e[32..40].copy_from_slice(&(u64::MAX - 1).to_le_bytes());
        assert_eq!(parse(&e, LO, HI).err(), Some(Error::TooShort));
    }

    #[test]
    fn pages_counts_every_page_a_segment_touches() {
        let e = build(
            LO,
            &[
                (LO, 0x1000, PF_R | PF_X, &[0; 4]),
                (LO + 0x1ff0, 0x20, PF_R, &[0; 4]), // straddles a boundary: two pages
                (LO + 0x4000, 0x5001, PF_R | PF_W, &[1]),
            ],
        );
        assert_eq!(parse(&e, LO, HI).unwrap().pages(), 1 + 2 + 6);
    }

    #[test]
    fn every_truncation_is_refused() {
        let e = build(
            LO,
            &[
                (LO, 0x1000, PF_R | PF_X, &[7; 40]),
                (LO + 0x1000, 0x1000, PF_R | PF_W, &[1; 24]),
            ],
        );
        for n in 0..e.len() {
            assert!(
                parse(&e[..n], LO, HI).is_err(),
                "accepted {n} of {} bytes",
                e.len()
            );
        }
        assert!(parse(&e, LO, HI).is_ok());
    }

    #[test]
    fn overlapping_segments_are_refused_in_any_order() {
        let code = (LO, 0x1000, PF_R | PF_X, &[0u8; 4][..]);
        for other in [
            (LO, 0x1000, PF_R, &[0u8; 4][..]),                // the same range
            (LO + 0xfff, 1, PF_R | PF_W, &[0u8; 1][..]),      // the same page, last byte
            (LO + 0x800, 0x4000, PF_R | PF_W, &[0u8; 4][..]), // starts inside
        ] {
            for segs in [[code, other], [other, code]] {
                assert_eq!(parse(&build(LO, &segs), LO, HI).err(), Some(Error::Overlap));
            }
        }
        // a segment that encloses an earlier one
        let inner = (LO + 0x2000, 0x1000, PF_R, &[0u8; 4][..]);
        let outer = (LO + 0x1000, 0x4000, PF_R | PF_X, &[0u8; 4][..]);
        assert_eq!(
            parse(&build(LO + 0x1000, &[inner, outer]), LO, HI).err(),
            Some(Error::Overlap)
        );
    }

    #[test]
    fn huge_header_fields_are_refused() {
        let ok = build(LO, &[(LO, 0x1000, PF_R | PF_X, &[0; 4])]);
        let with = |at: usize, v: &[u8]| {
            let mut e = ok.clone();
            e[at..at + v.len()].copy_from_slice(v);
            parse(&e, LO, HI).err()
        };
        let p = 64; // the program header
        let max = u64::MAX.to_le_bytes();
        assert_eq!(with(54, &u16::MAX.to_le_bytes()), Some(Error::BadHeader)); // phentsize
        assert_eq!(with(56, &u16::MAX.to_le_bytes()), Some(Error::BadHeader)); // phnum
        assert_eq!(with(56, &0u16.to_le_bytes()), Some(Error::BadHeader));
        assert_eq!(with(56, &64u16.to_le_bytes()), Some(Error::TooShort)); // more headers than bytes
        assert_eq!(with(p + 8, &max), Some(Error::BadHeader)); // p_offset + p_filesz overflows
        assert_eq!(
            with(p + 8, &(1u64 << 62).to_le_bytes()),
            Some(Error::TooShort)
        );
        assert_eq!(with(p + 16, &max), Some(Error::OutOfWindow)); // p_vaddr
        assert_eq!(with(p + 32, &max), Some(Error::BadHeader)); // p_filesz > p_memsz
        assert_eq!(with(p + 40, &max), Some(Error::OutOfWindow)); // p_memsz
        assert_eq!(
            with(p + 40, &(HI - LO + 1).to_le_bytes()),
            Some(Error::OutOfWindow)
        );
        assert_eq!(with(24, &max), Some(Error::BadEntry)); // e_entry
    }

    #[test]
    fn mutated_headers_never_panic() {
        let base = build(
            LO,
            &[
                (LO, 0x1000, PF_R | PF_X, &[7; 16]),
                (LO + 0x1000, 0x1000, PF_R | PF_W, &[1]),
            ],
        );
        for i in 0..base.len() {
            for v in [0u8, 0xff, 0x7f, 0x80] {
                let mut m = base.clone();
                m[i] = v;
                let _ = parse(&m, LO, HI);
            }
        }
    }

    const LINUX: LinuxLayout = LinuxLayout {
        lo: 0x10_0000,
        hi: 1 << 39,
        hole: (LO, HI),
        pie_base: 0x55_5000_0000,
    };

    /// The same file as a position-independent program.
    fn dynamic(mut e: Vec<u8>) -> Vec<u8> {
        e[16] = 3;
        e
    }

    #[test]
    fn the_address_of_the_first_segment_decides_the_system() {
        let at = |v: u64| build(v, &[(v, 0x1000, PF_R | PF_X, &[0; 4])]);
        assert_eq!(abi(&at(LO), LO, HI), Ok(Abi::Ferrite));
        assert_eq!(abi(&at(HI - 0x1000), LO, HI), Ok(Abi::Ferrite));
        assert_eq!(abi(&at(0x40_0000), LO, HI), Ok(Abi::Linux));
        assert_eq!(abi(&at(HI), LO, HI), Ok(Abi::Linux));
        // a position-independent program is a Linux program whatever its addresses say
        assert_eq!(abi(&dynamic(at(LO)), LO, HI), Ok(Abi::Linux));
        // an empty segment does not count
        let e = build(LO, &[(0, 0, PF_R, &[]), (LO, 0x1000, PF_R | PF_X, &[0; 4])]);
        assert_eq!(abi(&e, LO, HI), Ok(Abi::Ferrite));
        assert_eq!(
            abi(&build(LO, &[(LO, 0, PF_R, &[])]), LO, HI),
            Err(Error::NoSegments)
        );
        assert_eq!(abi(b"#!/bin/sh\n", LO, HI), Err(Error::TooShort));
    }

    #[test]
    fn neither_parser_takes_the_other_systems_programs() {
        let native = build(LO, &[(LO, 0x1000, PF_R | PF_X, &[0; 4])]);
        assert_eq!(parse_linux(&native, &LINUX).err(), Some(Error::OutOfWindow));
        let linux = build(0x40_0000, &[(0x40_0000, 0x1000, PF_R | PF_X, &[0; 4])]);
        assert_eq!(parse(&linux, LO, HI).err(), Some(Error::OutOfWindow));
        let pie = dynamic(build(0, &[(0, 0x1000, PF_R | PF_X, &[0; 4])]));
        assert_eq!(parse(&pie, LO, HI).err(), Some(Error::Unsupported));
    }

    #[test]
    fn a_linux_program_with_a_fixed_address_keeps_it() {
        let e = build(
            0x40_0010,
            &[
                (0x40_0000, 0x2000, PF_R | PF_X, &[7; 0x1800]),
                (0x41_1f00, 0x9000, PF_R | PF_W, &[1; 0x200]),
            ],
        );
        let p = parse_linux(&e, &LINUX).unwrap();
        assert_eq!((p.bias, p.elf.entry, p.end), (0, 0x40_0010, 0x41_af00));
        // the test builder puts the headers before the first segment's bytes: nothing loads them
        assert_eq!((p.phdr, p.phnum), (None, 2));
        // two pages of code; the data starts late in one page and reaches into the next
        assert_eq!(p.file_pages(), 2 + 2);
    }

    #[test]
    fn a_position_independent_program_moves_to_the_base() {
        let mut e = dynamic(build(
            0x120,
            &[
                (0, 0x1000, PF_R | PF_X, &[7; 0x400]),
                (0x2000, 0x1000, PF_R | PF_W, &[]),
            ],
        ));
        // the first segment loads the file from its start, headers included, as linkers make it
        e[64 + 8..64 + 16].fill(0);
        let p = parse_linux(&e, &LINUX).unwrap();
        let base = LINUX.pie_base;
        assert_eq!((p.bias, p.elf.entry), (base, base + 0x120));
        assert_eq!(p.phdr, Some(base + 64));
        assert_eq!(p.end, base + 0x3000);
        let at: Vec<u64> = p.elf.segments().map(|s| s.vaddr).collect();
        assert_eq!(at, [base, base + 0x2000]);
        assert_eq!(p.file_pages(), 1);
    }

    #[test]
    fn a_linux_program_stays_out_of_what_is_not_its_own() {
        let one = |v: u64, len: u64| {
            let e = build(v, &[(v, len, PF_R | PF_X, &[0; 4])]);
            parse_linux(&e, &LINUX).err()
        };
        assert_eq!(one(0x1000, 0x1000), Some(Error::OutOfWindow)); // near the null page
        assert_eq!(one(LO - 0x1000, 0x1000), None);
        assert_eq!(one(LO - 0x1000, 0x1001), Some(Error::OutOfWindow)); // into the hole
        assert_eq!(one(LO - 0x1000, HI), Some(Error::OutOfWindow)); // over it
        assert_eq!(one(HI, 0x1000), None);
        assert_eq!(one(LINUX.hi - 0x800, 0x800), None);
        assert_eq!(one(LINUX.hi - 0x800, 0x801), Some(Error::OutOfWindow));
        assert_eq!(one(0xffff_ff80_4008_0000, 0x1000), Some(Error::OutOfWindow));
        // the base pushes a high address over the end instead of wrapping it around
        for v in [u64::MAX - 0xfff, u64::MAX - LINUX.pie_base, LINUX.hi] {
            let e = dynamic(build(v, &[(v, 0x1000, PF_R | PF_X, &[0; 4])]));
            assert!(parse_linux(&e, &LINUX).is_err(), "{v:#x}");
        }
        let wx = build(
            0x40_0000,
            &[(0x40_0000, 0x1000, PF_R | PF_W | PF_X, &[0; 4])],
        );
        assert_eq!(parse_linux(&wx, &LINUX).err(), Some(Error::WriteExec));
    }

    #[test]
    fn a_program_that_needs_an_interpreter_is_refused_as_such() {
        let mut e = build(
            0x40_0000,
            &[
                (0x40_0000, 0x1000, PF_R | PF_X, &[0; 4]),
                (0x40_0100, 0x1c, PF_R, b"/lib/ld-linux-aarch64.so.1"),
            ],
        );
        e[64 + PHENT] = 3;
        assert_eq!(parse_linux(&e, &LINUX).err(), Some(Error::Interpreter));
    }

    #[test]
    fn mutated_linux_headers_never_panic() {
        let fixed = build(
            0x40_0000,
            &[
                (0x40_0000, 0x1000, PF_R | PF_X, &[7; 16]),
                (0x40_1000, 0x1000, PF_R | PF_W, &[1]),
            ],
        );
        let pie = dynamic(build(0, &[(0, 0x1000, PF_R | PF_X, &[7; 16])]));
        for base in [fixed, pie] {
            for i in 0..base.len() {
                for v in [0u8, 0xff, 0x7f, 0x80] {
                    let mut m = base.clone();
                    m[i] = v;
                    let _ = abi(&m, LO, HI);
                    if let Ok(p) = parse_linux(&m, &LINUX) {
                        let _ = p.file_pages();
                    }
                }
            }
            for n in 0..base.len() {
                assert!(
                    parse_linux(&base[..n], &LINUX).is_err(),
                    "accepted {n} bytes"
                );
            }
        }
    }
}
