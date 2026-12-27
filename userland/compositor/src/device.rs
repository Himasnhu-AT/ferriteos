//! The devices, through the capabilities the kernel gave the compositor (see `libs/devproto`).
use alloc::vec::Vec;
use deskui::Rect;
use devproto::{Area, InputEvent, MAX_AREAS, MAX_EVENTS, Mode, Stats, op};
use userland::*;

/// Where the kernel puts the capabilities.
const DISPLAY: u64 = 0;
const INPUT: u64 = 1;
const MACHINE: u64 = 2;

/// The screen now has another mode than the picture was drawn for.
const EAGAIN: i64 = -11;
/// The kernel is using the screen itself at the moment.
const EBUSY: i64 = -16;

/// An operation on the screen, made again as long as the kernel is using it.
fn screen(op: u64, args: [u64; 4]) -> i64 {
    loop {
        match device(DISPLAY, op, args) {
            EBUSY => yield_now(),
            r => return r,
        }
    }
}

/// The mode of the screen. It follows the host's window.
pub fn mode() -> Result<Mode, i64> {
    let r = screen(op::MODE, [0; 4]);
    let packed = u64::try_from(r).map_err(|_| r)?;
    Mode::unpack(packed).ok_or(r)
}

/// What happened since the last call.
pub fn events() -> Vec<InputEvent> {
    let mut bytes = [0u8; MAX_EVENTS * InputEvent::BYTES];
    let at = bytes.as_mut_ptr() as u64;
    let n = device(INPUT, op::EVENTS, [at, MAX_EVENTS as u64, 0, 0]);
    let n = usize::try_from(n).unwrap_or(0);
    let (events, _) = bytes.as_chunks::<{ InputEvent::BYTES }>();
    events.iter().take(n).map(InputEvent::decode).collect()
}

pub fn stats() -> Stats {
    let mut b = [0u8; Stats::BYTES];
    let r = device(MACHINE, op::STATS, [b.as_mut_ptr() as u64, 0, 0, 0]);
    assert!(r == 0, "the kernel gives no numbers");
    Stats::decode(&b)
}

/// Switches the machine off or restarts it. Returns only if that was not possible.
pub fn power(restart: bool) -> i64 {
    let how = if restart {
        devproto::POWER_RESTART
    } else {
        devproto::POWER_OFF
    };
    device(MACHINE, op::POWER, [how, 0, 0, 0])
}

/// The picture the desktop is drawn into, as large as the screen, in memory the kernel copies from.
pub struct Picture {
    cap: u64,
    at: u64,
    mode: Mode,
}

impl Picture {
    pub fn new(mode: Mode) -> Result<Picture, i64> {
        let cap = shm_create(mode.pages() as u64);
        if cap < 0 {
            return Err(cap);
        }
        let len = mode.pages() as u64 * PAGE_SIZE;
        let at = mmap(0, len, PROT_READ | PROT_WRITE | MAP_SHARED, cap as u64, 0);
        if at < 0 {
            cap_close(cap as u64);
            return Err(at);
        }
        Ok(Picture {
            cap: cap as u64,
            at: at as u64,
            mode,
        })
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn canvas(&mut self) -> gfx::Canvas<&mut [u32]> {
        // SAFETY: `at` is a page-aligned mapping of all the pixels that new() made and only drop()
        // removes. This is the only place that makes a reference to it, and it borrows self. The
        // kernel reads the frames only during `present`, which borrows self too.
        let px =
            unsafe { core::slice::from_raw_parts_mut(self.at as *mut u32, self.mode.pixels()) };
        let (w, h) = (self.mode.w as i32, self.mode.h as i32);
        gfx::Canvas::from_buffer(px, w, h, self.mode.w as usize)
            .unwrap_or_else(|_| unreachable!("the memory was made for this size"))
    }

    /// Shows these parts of the picture. If the screen has changed its size meanwhile nothing is
    /// shown, which the next look at [mode] tells.
    pub fn present(&mut self, parts: &[Rect]) -> Result<(), i64> {
        let areas: Vec<Area> = parts.iter().filter_map(|r| self.clip(r)).collect();
        for some in areas.chunks(MAX_AREAS) {
            let mut bytes = [0u8; MAX_AREAS * Area::BYTES];
            for (to, a) in bytes.as_chunks_mut().0.iter_mut().zip(some) {
                a.encode(to)
                    .unwrap_or_else(|_| unreachable!("inside the screen"));
            }
            let at = bytes.as_ptr() as u64;
            let args = [self.cap, at, some.len() as u64, self.mode.pack()];
            match screen(op::PRESENT, args) {
                0 => {}
                EAGAIN => return Ok(()),
                e => return Err(e),
            }
        }
        Ok(())
    }

    /// The part of a rectangle that is on the screen.
    fn clip(&self, r: &Rect) -> Option<Area> {
        let r = r.intersect(&Rect::new(0, 0, self.mode.w, self.mode.h))?;
        (r.w > 0 && r.h > 0).then_some(Area {
            x: r.x as u32, // inside the screen, so not negative
            y: r.y as u32,
            w: r.w,
            h: r.h,
        })
    }
}

impl Drop for Picture {
    fn drop(&mut self) {
        munmap(self.at, self.mode.pages() as u64 * PAGE_SIZE);
        cap_close(self.cap);
    }
}
