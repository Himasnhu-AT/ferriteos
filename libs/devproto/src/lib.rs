//! What the kernel and the compositor say to each other through `SYS_DEVICE`: the operations, the
//! records that go through memory, and the checks the kernel makes on them.
//!
//! The kernel drives the devices itself. The compositor holds one capability for each [Device] and
//! can ask for the size of the screen, have rectangles of a picture in its own shared memory shown,
//! read what was typed and pointed at, read a few numbers about the machine, and switch it off. It
//! never sees a device register, a queue or a physical address, and no request names one.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

/// What a device capability is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Device {
    /// The screen: [op::MODE] and [op::PRESENT].
    Display,
    /// Keyboards and pointers: [op::EVENTS].
    Input,
    /// The machine as a whole: [op::STATS] and [op::POWER].
    Machine,
}

/// The operations of `SYS_DEVICE` (its second argument). Every one belongs to one [Device].
pub mod op {
    /// Takes note of a change of the host's window and returns the mode ([super::Mode::pack]).
    pub const MODE: u64 = 0;
    /// Shows rectangles of a picture: a2 = shared memory with the picture, a3 = the rectangles
    /// ([super::Area], one after the other), a4 = how many, a5 = the mode it was drawn for.
    pub const PRESENT: u64 = 1;
    /// Fills a2 with at most a3 events ([super::InputEvent]) and returns how many. Does not wait.
    pub const EVENTS: u64 = 2;
    /// Writes a [super::Stats] to a2.
    pub const STATS: u64 = 3;
    /// Switches the machine off (a2 = [super::POWER_OFF]) or restarts it ([super::POWER_RESTART]).
    /// Returns only if that was not possible.
    pub const POWER: u64 = 4;
}
pub const POWER_OFF: u64 = 0;
pub const POWER_RESTART: u64 = 1;

/// The device that operation `op` belongs to.
pub fn device_of(op: u64) -> Option<Device> {
    match op {
        op::MODE | op::PRESENT => Some(Device::Display),
        op::EVENTS => Some(Device::Input),
        op::STATS | op::POWER => Some(Device::Machine),
        _ => None,
    }
}

pub const MAX_W: u32 = 3840;
pub const MAX_H: u32 = 2160;
pub const MIN_W: u32 = 640;
pub const MIN_H: u32 = 400;

/// The size of the screen in pixels, and how many of them make a logical one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Mode {
    pub w: u32,
    pub h: u32,
    pub scale: u32,
}

impl Mode {
    /// The mode for a host window of `w` x `h`: within the limits, two pixels to a logical one on
    /// large screens, and a whole number of logical pixels.
    pub fn fit(w: u32, h: u32) -> Mode {
        let (w, h) = (w.clamp(MIN_W, MAX_W), h.clamp(MIN_H, MAX_H));
        let scale = if w >= 2560 && h >= 1400 { 2 } else { 1 };
        Mode {
            w: w / scale * scale,
            h: h / scale * scale,
            scale,
        }
    }

    pub fn pixels(&self) -> usize {
        self.w as usize * self.h as usize
    }

    /// Pages of 4 KiB that a picture of this size takes.
    pub fn pages(&self) -> usize {
        self.pixels().div_ceil(PAGE_PX)
    }

    pub fn logical(&self) -> (i32, i32) {
        ((self.w / self.scale) as i32, (self.h / self.scale) as i32)
    }

    /// The mode as one number, which is never negative as an i64.
    pub fn pack(&self) -> u64 {
        u64::from(self.w) | u64::from(self.h) << 16 | u64::from(self.scale) << 32
    }

    /// The mode in a number; None for a number that is not a mode the kernel sets.
    pub fn unpack(v: u64) -> Option<Mode> {
        let m = Mode {
            w: (v & 0xffff) as u32,
            h: (v >> 16 & 0xffff) as u32,
            scale: u32::try_from(v >> 32).ok()?,
        };
        (Mode::fit(m.w, m.h) == m).then_some(m)
    }
}

/// Pixels in one page.
pub const PAGE_PX: usize = 1024;
/// Most rectangles in one [op::PRESENT].
pub const MAX_AREAS: usize = 64;

/// A rectangle of the screen, in pixels.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Area {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AreaError {
    /// None, more than [MAX_AREAS], or bytes that are not whole rectangles.
    Count,
    /// One is empty or reaches past the edge of the screen.
    Outside,
}

impl Area {
    pub const BYTES: usize = 8;

    pub fn encode(&self, out: &mut [u8; Self::BYTES]) -> Result<(), AreaError> {
        for (to, v) in out
            .chunks_exact_mut(2)
            .zip([self.x, self.y, self.w, self.h])
        {
            let v = u16::try_from(v).map_err(|_| AreaError::Outside)?;
            to.copy_from_slice(&v.to_le_bytes());
        }
        Ok(())
    }

    fn decode(b: &[u8]) -> Area {
        let at = |i: usize| u32::from(u16::from_le_bytes([b[2 * i], b[2 * i + 1]]));
        Area {
            x: at(0),
            y: at(1),
            w: at(2),
            h: at(3),
        }
    }

    /// The smallest rectangle around both.
    pub fn join(&self, o: &Area) -> Area {
        let (x, y) = (self.x.min(o.x), self.y.min(o.y));
        Area {
            x,
            y,
            w: (self.x + self.w).max(o.x + o.w) - x,
            h: (self.y + self.h).max(o.y + o.h) - y,
        }
    }

    /// The pieces to copy, row by row: a picture lies in the shared memory without gaps, and a row
    /// can go over the edge of a page.
    pub fn pieces(self, mode: Mode) -> impl Iterator<Item = Piece> {
        let width = mode.w as usize;
        (self.y..self.y + self.h).flat_map(move |y| {
            let first = y as usize * width + self.x as usize;
            let end = first + self.w as usize;
            let mut at = first;
            core::iter::from_fn(move || {
                let len = (end - at).min(PAGE_PX - at % PAGE_PX);
                let piece = Piece { at, len };
                at += len;
                (len > 0).then_some(piece)
            })
        })
    }
}

/// Pixels next to each other, all in one page: `len` from number `at` of the picture on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Piece {
    pub at: usize,
    pub len: usize,
}

/// Checks the rectangles of an [op::PRESENT] against the screen. All of them are good or none is
/// used.
pub fn areas(bytes: &[u8], mode: Mode) -> Result<impl Iterator<Item = Area> + Clone, AreaError> {
    if bytes.is_empty()
        || bytes.len() > MAX_AREAS * Area::BYTES
        || !bytes.len().is_multiple_of(Area::BYTES)
    {
        return Err(AreaError::Count);
    }
    let all = bytes.chunks_exact(Area::BYTES).map(Area::decode);
    // the numbers are 16 bits wide, so the sums do not overflow
    let inside = |a: Area| a.w > 0 && a.h > 0 && a.x + a.w <= mode.w && a.y + a.h <= mode.h;
    if all.clone().all(inside) {
        Ok(all)
    } else {
        Err(AreaError::Outside)
    }
}

/// Something that happened at a keyboard or pointer, in the numbers of Linux's evdev.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct InputEvent {
    pub kind: u16,
    pub code: u16,
    pub value: u32,
}

/// Most events one [op::EVENTS] returns.
pub const MAX_EVENTS: usize = 64;

impl InputEvent {
    pub const BYTES: usize = 8;

    pub fn encode(&self) -> [u8; Self::BYTES] {
        let mut b = [0; Self::BYTES];
        b[..2].copy_from_slice(&self.kind.to_le_bytes());
        b[2..4].copy_from_slice(&self.code.to_le_bytes());
        b[4..].copy_from_slice(&self.value.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8; Self::BYTES]) -> InputEvent {
        InputEvent {
            kind: u16::from_le_bytes([b[0], b[1]]),
            code: u16::from_le_bytes([b[2], b[3]]),
            value: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        }
    }
}

/// The numbers the System Monitor shows and only the kernel knows.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Stats {
    /// Page frames of 4 KiB.
    pub frames_used: u64,
    pub frames_total: u64,
    /// The kernel's heap, in KiB.
    pub heap_used_kib: u64,
    pub heap_total_kib: u64,
    /// Threads, the kernel's included.
    pub tasks: u64,
}

impl Stats {
    pub const BYTES: usize = 40;

    pub fn encode(&self) -> [u8; Self::BYTES] {
        let mut b = [0; Self::BYTES];
        let all = [
            self.frames_used,
            self.frames_total,
            self.heap_used_kib,
            self.heap_total_kib,
            self.tasks,
        ];
        for (to, v) in b.chunks_exact_mut(8).zip(all) {
            to.copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    pub fn decode(b: &[u8; Self::BYTES]) -> Stats {
        let at = |i: usize| {
            let mut v = [0; 8];
            v.copy_from_slice(&b[8 * i..8 * i + 8]);
            u64::from_le_bytes(v)
        };
        Stats {
            frames_used: at(0),
            frames_total: at(1),
            heap_used_kib: at(2),
            heap_total_kib: at(3),
            tasks: at(4),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: Mode = Mode {
        w: 1280,
        h: 800,
        scale: 1,
    };

    fn bytes(all: &[Area]) -> Vec<u8> {
        let mut out = Vec::new();
        for a in all {
            let mut b = [0; Area::BYTES];
            a.encode(&mut b).unwrap();
            out.extend(b);
        }
        out
    }

    fn area(x: u32, y: u32, w: u32, h: u32) -> Area {
        Area { x, y, w, h }
    }

    #[test]
    fn a_mode_fits_the_limits_and_survives_packing() {
        for (w, h, want) in [
            (1280, 800, (1280, 800, 1)),
            (0, 0, (640, 400, 1)),
            (u32::MAX, u32::MAX, (3840, 2160, 2)),
            (2561, 1401, (2560, 1400, 2)),
            (2559, 1400, (2559, 1400, 1)),
            (2560, 1399, (2560, 1399, 1)),
        ] {
            let m = Mode::fit(w, h);
            assert_eq!((m.w, m.h, m.scale), want);
            assert_eq!(Mode::unpack(m.pack()), Some(m));
            assert!(m.pack() as i64 > 0);
        }
        assert_eq!(Mode::fit(3840, 2160).logical(), (1920, 1080));
        assert_eq!(Mode::fit(3840, 2160).pages(), 8100);
        assert_eq!(Mode::fit(641, 401).pages(), 252);
    }

    #[test]
    fn a_number_that_is_no_mode_is_refused() {
        let m = SMALL.pack();
        for bad in [
            0,
            u64::MAX,
            m | 1 << 48,
            m & !(3 << 32),
            m ^ 3 << 32,
            m - 1280 + 639,
        ] {
            assert_eq!(Mode::unpack(bad), None, "{bad:#x}");
        }
    }

    #[test]
    fn areas_are_checked_against_the_screen() {
        let ok = [
            area(0, 0, 1280, 800),
            area(1279, 799, 1, 1),
            area(5, 6, 7, 8),
        ];
        let got: Vec<_> = areas(&bytes(&ok), SMALL).unwrap().collect();
        assert_eq!(got, ok);
        for bad in [
            area(0, 0, 0, 1),
            area(0, 0, 1, 0),
            area(1, 0, 1280, 1),
            area(0, 1, 1, 800),
            area(1280, 0, 1, 1),
            area(0, 800, 1, 1),
            area(65535, 65535, 65535, 65535),
        ] {
            // one bad one among good ones
            let sent = bytes(&[ok[0], bad, ok[1]]);
            let r = areas(&sent, SMALL);
            assert_eq!(r.err(), Some(AreaError::Outside), "{bad:?}");
        }
    }

    #[test]
    fn the_number_of_areas_is_limited() {
        let many = |n: usize| bytes(&vec![area(0, 0, 1, 1); n]);
        assert_eq!(areas(&many(MAX_AREAS), SMALL).unwrap().count(), MAX_AREAS);
        for bad in [&many(0)[..], &many(MAX_AREAS + 1), &many(2)[..15], &[0; 1]] {
            assert_eq!(areas(bad, SMALL).err(), Some(AreaError::Count));
        }
    }

    #[test]
    fn a_rectangle_too_large_for_the_record_is_refused() {
        let r = area(0, 0, 65536, 1).encode(&mut [0; 8]);
        assert_eq!(r, Err(AreaError::Outside));
    }

    #[test]
    fn the_pieces_are_exactly_the_rectangle_and_stay_in_their_page() {
        for mode in [SMALL, Mode::fit(641, 401), Mode::fit(3840, 2160)] {
            for a in [
                area(0, 0, mode.w, 3),
                area(mode.w - 1, 0, 1, mode.h),
                area(100, 7, 333, 5),
                area(0, mode.h - 1, mode.w, 1),
            ] {
                let mut got = Vec::new();
                for p in a.pieces(mode) {
                    assert!(p.len > 0);
                    assert_eq!(p.at / PAGE_PX, (p.at + p.len - 1) / PAGE_PX);
                    got.extend(p.at..p.at + p.len);
                }
                let mut want = Vec::new();
                for y in a.y..a.y + a.h {
                    want.extend((a.x..a.x + a.w).map(|x| (y * mode.w + x) as usize));
                }
                assert_eq!(got, want, "{a:?}");
                assert!(*got.last().unwrap() < mode.pages() * PAGE_PX);
            }
        }
    }

    #[test]
    fn join_is_the_box_around_both() {
        let j = area(10, 20, 5, 5).join(&area(12, 0, 1, 1));
        assert_eq!(j, area(10, 0, 5, 25));
        assert_eq!(j.join(&area(11, 1, 1, 1)), j);
    }

    #[test]
    fn events_and_stats_survive_their_bytes() {
        let e = InputEvent {
            kind: 3,
            code: 0x110,
            value: 0xdead_beef,
        };
        assert_eq!(e.encode(), [3, 0, 0x10, 1, 0xef, 0xbe, 0xad, 0xde]);
        assert_eq!(InputEvent::decode(&e.encode()), e);
        let s = Stats {
            frames_used: 1,
            frames_total: 2,
            heap_used_kib: 3,
            heap_total_kib: u64::MAX,
            tasks: 5,
        };
        assert_eq!(Stats::decode(&s.encode()), s);
    }

    #[test]
    fn every_operation_has_one_device() {
        let all: Vec<_> = (0..6).map(device_of).collect();
        use Device::*;
        let want = [Display, Display, Input, Machine, Machine].map(Some);
        assert_eq!(all[..5], want);
        assert_eq!(all[5], None);
        assert_eq!(device_of(u64::MAX), None);
    }
}
