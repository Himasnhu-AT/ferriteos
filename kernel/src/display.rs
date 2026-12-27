//! The screen: virtio-gpu (which follows the host's window) or ramfb (one size). The framebuffer and
//! the device belong to the kernel for good. The compositor's picture is copied into it, so nothing
//! the device reads ever belongs to a process, and the kernel can draw on the screen at any time.
use crate::mm::{frame, phys_to_virt, uspace::Shm};
use crate::{fwcfg, gpu::Gpu, sched};
use alloc::vec::Vec;
use devproto::{Area, MAX_H, MAX_W, Mode, PAGE_PX, Piece};

#[allow(clippy::large_enum_variant)] // there is one of these, in a static
enum Backend {
    Gpu(Gpu),
    Ramfb,
    /// No device: the framebuffer is all there is, and the boot test looks at it.
    #[cfg(all(feature = "selftest", feature = "dev-accounts"))]
    Memory,
}

pub struct Display {
    backend: Backend,
    /// Physical address of the framebuffer, which has `room` pixels.
    fb: usize,
    room: usize,
    mode: Mode,
}

/// Rows copied between two looks at whether interrupts wait.
const ROWS_PER_CHECK: u32 = 64;

impl Display {
    /// Finds the display device and sets a mode. Interrupts must be masked, as for everything here.
    pub fn init() -> Option<Display> {
        let room = (MAX_W * MAX_H) as usize;
        let fb = frame::alloc_contig(room.div_ceil(PAGE_PX))?;
        if let Some(mut g) = Gpu::init() {
            let (w, h) = g.display_size().unwrap_or_else(|| {
                // the host has no enabled scanout yet (e.g. window not shown); we pick the mode ourselves
                crate::println!(
                    "display: host reported no usable size, creating a 1280x800 scanout"
                );
                (1280, 800)
            });
            let mode = Mode::fit(w, h);
            if g.set_mode(mode.w, mode.h, fb) {
                crate::println!(
                    "display: virtio-gpu {}x{} (ui scale {}x, follows host window)",
                    mode.w,
                    mode.h,
                    mode.scale
                );
                return Some(Display {
                    backend: Backend::Gpu(g),
                    fb,
                    room,
                    mode,
                });
            }
        }
        if fwcfg::ramfb_init(fb as u64, 1280, 800) {
            crate::println!("display: ramfb 1280x800 (fixed size)");
            return Some(Display {
                backend: Backend::Ramfb,
                fb,
                room,
                mode: Mode::fit(1280, 800),
            });
        }
        None
    }

    /// The mode, after a look at whether the size of the host's window has changed.
    pub fn poll_mode(&mut self) -> Mode {
        if let Backend::Gpu(g) = &mut self.backend
            && g.take_display_event()
            && let Some((w, h)) = g.display_size()
        {
            let m = Mode::fit(w, h);
            // the picture of the old size must not be seen in the new one
            if m != self.mode && g.set_mode(m.w, m.h, self.fb) {
                self.mode = m;
                self.clear();
                crate::println!(
                    "display: resized to {}x{} (ui scale {}x)",
                    m.w,
                    m.h,
                    m.scale
                );
            }
        }
        self.mode
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Copies pixels to number `at` of the framebuffer on.
    ///
    /// # Safety
    /// `from` must be readable for `len` pixels and not lie in the framebuffer.
    unsafe fn put(&mut self, at: usize, from: *const u32, len: usize) {
        assert!(at + len <= self.room);
        // SAFETY: the destination is inside the framebuffer (asserted above), which this owns; the
        // caller vouches for the source.
        unsafe {
            core::ptr::copy_nonoverlapping(from, (phys_to_virt(self.fb) as *mut u32).add(at), len);
        }
    }

    /// Shows `areas` of a picture that is as large as the screen. The areas are inside it, and the
    /// memory has the pages that takes. False if the device did not take them.
    pub fn present(&mut self, picture: &Shm, areas: impl Iterator<Item = Area>) -> bool {
        assert!(picture.frames.len() == self.mode.pages());
        let mut all: Option<Area> = None;
        let mut rows = 0;
        for a in areas {
            all = Some(all.map_or(a, |b| b.join(&a)));
            for Piece { at, len } in a.pieces(self.mode) {
                let page = phys_to_virt(picture.frames[at / PAGE_PX]) as *const u32;
                // SAFETY: the piece lies in this one page, which the object, borrowed here, keeps
                // allocated and which is not the framebuffer's. The process may write it meanwhile:
                // no reference to it is made, and whatever is read is a colour.
                unsafe { self.put(at, page.add(at % PAGE_PX), len) };
                rows += 1;
                if rows % ROWS_PER_CHECK == 0 {
                    sched::preempt_point();
                    if sched::killed_user() {
                        return true; // the kernel is about to clear the screen
                    }
                }
            }
        }
        all.is_none_or(|a| self.flush(a))
    }

    fn flush(&mut self, a: Area) -> bool {
        match &mut self.backend {
            Backend::Gpu(g) => g.flush(a),
            Backend::Ramfb => true,
            #[cfg(all(feature = "selftest", feature = "dev-accounts"))]
            Backend::Memory => true,
        }
    }

    fn whole(&self) -> Area {
        Area {
            x: 0,
            y: 0,
            w: self.mode.w,
            h: self.mode.h,
        }
    }

    /// Makes the screen black, whatever the device was doing: if it does not take the picture in the
    /// normal way it is reset. False if that did not help either.
    pub fn clear(&mut self) -> bool {
        // SAFETY: the framebuffer is `room` pixels that this owns.
        unsafe { core::ptr::write_bytes(phys_to_virt(self.fb) as *mut u32, 0, self.room) };
        self.refresh()
    }

    /// Shows all of the framebuffer, with a reset of the device if it takes one.
    fn refresh(&mut self) -> bool {
        let (whole, mode, fb) = (self.whole(), self.mode, self.fb);
        if self.flush(whole) {
            return true;
        }
        match &mut self.backend {
            Backend::Gpu(g) => g.restart(mode.w, mode.h, fb) && g.flush(whole),
            _ => true,
        }
    }

    /// Clears the screen and writes one line in the middle, for when there is no compositor.
    pub fn say(&mut self, text: &str) -> bool {
        let Mode { w, h, scale, .. } = self.mode;
        let size = scale as i32;
        let (tw, th) = (text.chars().count() as i32 * 8 * size, 8 * size);
        let mut c: gfx::Canvas<Vec<u32>> = gfx::Canvas::new(tw, th, 0);
        c.text(0, 0, text, 0x00ff_ffff, size);
        self.clear();
        let (tw, th) = (tw as usize, th as usize);
        let (x, y) = ((w as usize).saturating_sub(tw) / 2, (h as usize - th) / 2);
        let shown = tw.min(w as usize);
        for (row, px) in c.px.chunks_exact(tw).enumerate() {
            // SAFETY: `px` is a row of the canvas above and has at least `shown` pixels.
            unsafe { self.put((y + row) * w as usize + x, px.as_ptr(), shown) };
        }
        self.refresh()
    }
}

#[cfg(all(feature = "selftest", feature = "dev-accounts"))]
impl Display {
    /// A display without a device.
    pub fn in_memory(mode: Mode) -> Option<Display> {
        let mut d = Display {
            backend: Backend::Memory,
            fb: frame::alloc_contig(mode.pages())?,
            room: mode.pixels(),
            mode,
        };
        d.clear();
        Some(d)
    }

    pub fn pixel(&self, x: u32, y: u32) -> u32 {
        assert!(x < self.mode.w && y < self.mode.h);
        let at = (y * self.mode.w + x) as usize;
        // SAFETY: inside the framebuffer, which this owns.
        unsafe { (phys_to_virt(self.fb) as *const u32).add(at).read() }
    }

    pub fn free(self) {
        assert!(matches!(self.backend, Backend::Memory));
        for i in 0..self.mode.pages() {
            frame::free(self.fb + i * 4096);
        }
    }
}

/// Boot test of the way back from a device that hangs, on a real virtio-gpu (`ferrite.display-test=1`).
/// The kernel must be able to take the screen over whatever the driver was doing.
#[cfg(feature = "selftest")]
pub fn selftest() {
    let mut d = Display::init().expect("a display to test");
    let whole = d.whole();
    assert!(d.clear() && d.say("Ferrite"), "the display works");
    for round in 0..3 {
        let Backend::Gpu(g) = &mut d.backend else {
            panic!("the test is for virtio-gpu")
        };
        g.hang();
        assert!(!g.flush(whole), "a hanging device shows nothing");
        assert!(d.clear(), "round {round}: it was not brought back");
        assert!(d.flush(whole) && d.say("Ferrite"), "it works as before");
    }
    let Mode { w, h, .. } = d.poll_mode();
    assert!(w >= 640 && h >= 400);
    for outside in [
        Area { x: w, ..whole },
        Area { h: h + 1, ..whole },
        Area {
            y: u32::MAX,
            ..whole
        },
    ] {
        assert!(!d.flush(outside), "{outside:?} is not on the screen");
    }
    assert!(d.flush(whole));
    crate::println!("selftest: display OK (taken over three times from a device that hung)");
}
