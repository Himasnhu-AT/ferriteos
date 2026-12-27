//! Software 2D renderer on an xrgb8888 pixel buffer: rects, anti-aliased rounded rects, strokes and
//! soft shadows, gradients, alpha blending, anti-aliased proportional and monospace fonts (`font`),
//! the arrow pointer, and a small 8x8 bitmap font and cursor for programs that do without the proportional fonts. Pure code with no hardware access, so it is
//! unit-tested on the host; the kernel only owns the framebuffer pointer and presents the result.
//!
//! Every drawing call clips against the canvas and the clip rectangle, so out-of-bounds,
//! negative-size or zero-size requests draw nothing and never touch memory outside the buffer.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;
use font8x8::legacy::BASIC_LEGACY;

mod font;
mod shapes;

pub use font::{Ellipsized, Font, FontError, Fonts, GlyphBitmap, Q6, q6_ceil};
pub use shapes::{Corners, Pointer, isqrt};

/// Packs 8-bit channels into xrgb8888.
pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    ((r as u32) << 16) | ((g as u32) << 8) | b as u32
}

/// Blends `src` over `dst` with alpha 0..=255 (255 = opaque, 0 = keep `dst`).
///
/// Alpha values above 255 are outside the domain; they are treated as 255 (fully opaque) rather
/// than wrapping, which is the only value that is monotone with the input.
pub fn blend(dst: u32, src: u32, a: u32) -> u32 {
    let a = a.min(255);
    let ia = 255 - a;
    let ch = |s: u32| {
        let v = ((src >> s) & 255) * a + ((dst >> s) & 255) * ia + 128;
        ((v + (v >> 8)) >> 8) << s
    };
    ch(16) | ch(8) | ch(0)
}

/// Why a buffer cannot back a canvas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferError {
    /// Width or height is negative.
    NegativeSize,
    /// Stride (pixels per row) is smaller than the width.
    StrideTooSmall,
    /// The buffer is shorter than `(h - 1) * stride + w` pixels.
    BufferTooSmall,
}

impl fmt::Display for BufferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            BufferError::NegativeSize => "negative canvas size",
            BufferError::StrideTooSmall => "stride smaller than width",
            BufferError::BufferTooSmall => "pixel buffer too small for size and stride",
        })
    }
}

/// Number of pixels a `w` x `h` canvas with row pitch `stride` needs, or an error if the geometry is invalid.
fn required_len(w: i32, h: i32, stride: usize) -> Result<usize, BufferError> {
    if w < 0 || h < 0 {
        return Err(BufferError::NegativeSize);
    }
    if stride < w as usize {
        return Err(BufferError::StrideTooSmall);
    }
    if w == 0 || h == 0 {
        return Ok(0);
    }
    (h as usize - 1)
        .checked_mul(stride)
        .and_then(|n| n.checked_add(w as usize))
        .ok_or(BufferError::BufferTooSmall)
}

/// A drawing surface over pixel storage `S` (`&mut [u32]`, `Vec<u32>`, ...).
///
/// Invariant (established by the constructors, kept by `resize`): `px` holds at least
/// `(h - 1) * stride + w` pixels and `stride >= w`, and the clip rectangle lies inside the canvas.
pub struct Canvas<S> {
    pub w: i32,
    pub h: i32,
    /// Pixels per row in `px` (>= `w`).
    pub stride: usize,
    pub px: S,
    clip: (i32, i32, i32, i32), // x0, y0, x1, y1 (exclusive)
}

impl<S: AsRef<[u32]>> Canvas<S> {
    /// Wraps an existing buffer; rejects geometry the buffer cannot hold.
    pub fn from_buffer(px: S, w: i32, h: i32, stride: usize) -> Result<Self, BufferError> {
        if px.as_ref().len() < required_len(w, h, stride)? {
            return Err(BufferError::BufferTooSmall);
        }
        Ok(Canvas {
            w,
            h,
            stride,
            px,
            clip: (0, 0, w, h),
        })
    }
}

impl Canvas<Vec<u32>> {
    /// Creates a zeroed canvas with room reserved for `max_px` pixels so resizing never reallocates.
    ///
    /// Panics on a negative size: that is a caller bug, not a runtime condition.
    pub fn new(w: i32, h: i32, max_px: usize) -> Self {
        assert!(w >= 0 && h >= 0, "canvas size must not be negative");
        let n = w as usize * h as usize;
        let mut px = Vec::with_capacity(max_px.max(n));
        px.resize(n, 0);
        Canvas {
            w,
            h,
            stride: w as usize,
            px,
            clip: (0, 0, w, h),
        }
    }

    /// Resizes to `w` x `h` (tightly packed) and resets the clip. Panics on a negative size.
    pub fn resize(&mut self, w: i32, h: i32) {
        assert!(w >= 0 && h >= 0, "canvas size must not be negative");
        self.w = w;
        self.h = h;
        self.stride = w as usize;
        self.px.resize(w as usize * h as usize, 0);
        self.clip = (0, 0, w, h);
    }
}

impl<S: AsRef<[u32]> + AsMut<[u32]>> Canvas<S> {
    /// Restricts all drawing to a rectangle (intersected with the canvas).
    pub fn set_clip(&mut self, x: i32, y: i32, w: i32, h: i32) {
        self.clip = (
            x.max(0),
            y.max(0),
            x.saturating_add(w).min(self.w),
            y.saturating_add(h).min(self.h),
        );
    }

    pub fn reset_clip(&mut self) {
        self.clip = (0, 0, self.w, self.h);
    }

    /// The current clip rectangle as (x0, y0, x1, y1), x1 and y1 exclusive.
    pub fn clip_rect(&self) -> (i32, i32, i32, i32) {
        self.clip
    }

    /// Narrows the clip to its intersection with (x, y, w, h) and returns the previous clip, to be
    /// handed back to [`Canvas::restore_clip`]. An empty intersection clips everything.
    pub fn push_clip(&mut self, x: i32, y: i32, w: i32, h: i32) -> (i32, i32, i32, i32) {
        let old = self.clip;
        let x0 = x.max(old.0);
        let y0 = y.max(old.1);
        let x1 = x.saturating_add(w).min(old.2);
        let y1 = y.saturating_add(h).min(old.3);
        self.clip = (x0, y0, x1.max(x0), y1.max(y0));
        old
    }

    /// Restores a clip returned by [`Canvas::push_clip`].
    pub fn restore_clip(&mut self, old: (i32, i32, i32, i32)) {
        self.clip = old;
    }

    /// Vertical gradient from `c0` to `c1` with a 4x4 ordered dither, so a shallow gradient over
    /// many rows shows no visible bands.
    pub fn vgrad_dither(&mut self, x: i32, y: i32, w: i32, h: i32, c0: u32, c1: u32) {
        const BAYER: [[i64; 4]; 4] = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]];
        let (cx0, _, cx1, _) = self.clip;
        let (x0, x1) = (x.max(cx0), x.saturating_add(w).min(cx1));
        if x0 >= x1 {
            return;
        }
        for yy in self.visible_rows(y, h) {
            let t = (yy as i64 - y as i64) * 65535 / (h as i64 - 1).max(1);
            // each channel in 1/16 levels: value = (c0*(65535-t) + c1*t) / 65535, scaled by 16
            let ch = |s: u32| {
                let (a, b) = (((c0 >> s) & 255) as i64, ((c1 >> s) & 255) as i64);
                (a * (65535 - t) + b * t) * 16 / 65535
            };
            let (r, g, b) = (ch(16), ch(8), ch(0));
            let base = yy as usize * self.stride;
            let by = (yy & 3) as usize;
            let row = &mut self.px.as_mut()[base + x0 as usize..base + x1 as usize];
            for (i, p) in row.iter_mut().enumerate() {
                let th = BAYER[by][(x0 as usize + i) & 3];
                let q = |v: i64| ((v + th) >> 4).clamp(0, 255) as u32;
                *p = (q(r) << 16) | (q(g) << 8) | q(b);
            }
        }
    }

    /// Plots one pixel (alpha 255 = opaque), clipped.
    #[inline]
    pub fn put(&mut self, x: i32, y: i32, c: u32, a: u32) {
        let (cx0, cy0, cx1, cy1) = self.clip;
        if x >= cx0 && y >= cy0 && x < cx1 && y < cy1 {
            let i = y as usize * self.stride + x as usize;
            let p = &mut self.px.as_mut()[i];
            *p = if a >= 255 { c } else { blend(*p, c, a) };
        }
    }

    /// The pixel at (x, y), or `None` outside the canvas.
    pub fn get(&self, x: i32, y: i32) -> Option<u32> {
        if x < 0 || y < 0 || x >= self.w || y >= self.h {
            return None;
        }
        self.px
            .as_ref()
            .get(y as usize * self.stride + x as usize)
            .copied()
    }

    /// The pixels `x0..x1` of row `y`, to be written directly; `None` unless they all lie inside the
    /// clip and there is at least one.
    pub fn row_mut(&mut self, y: i32, x0: i32, x1: i32) -> Option<&mut [u32]> {
        let (cx0, cy0, cx1, cy1) = self.clip;
        if y < cy0 || y >= cy1 || x0 < cx0 || x1 > cx1 || x0 >= x1 {
            return None;
        }
        let base = y as usize * self.stride;
        (self.px.as_mut()).get_mut(base + x0 as usize..base + x1 as usize)
    }

    /// Rows of `y..y+h` that can be visible (inside the clip), without overflowing for huge inputs.
    fn visible_rows(&self, y: i32, h: i32) -> core::ops::Range<i32> {
        let (_, cy0, _, cy1) = self.clip;
        y.max(cy0)..y.saturating_add(h).min(cy1)
    }

    pub fn rect_a(&mut self, x: i32, y: i32, w: i32, h: i32, c: u32, a: u32) {
        let x1 = x.saturating_add(w);
        for yy in self.visible_rows(y, h) {
            self.span(yy, x, x1, c, a);
        }
    }

    /// Fills pixels x0..x1 on one row, clipped.
    #[inline]
    fn span(&mut self, y: i32, x0: i32, x1: i32, c: u32, a: u32) {
        let (cx0, cy0, cx1, cy1) = self.clip;
        let (x0, x1) = (x0.max(cx0), x1.min(cx1));
        if y < cy0 || y >= cy1 || x0 >= x1 {
            return;
        }
        let base = y as usize * self.stride;
        let row = &mut self.px.as_mut()[base + x0 as usize..base + x1 as usize];
        if a >= 255 {
            row.fill(c);
        } else {
            for p in row {
                *p = blend(*p, c, a);
            }
        }
    }

    pub fn rect(&mut self, x: i32, y: i32, w: i32, h: i32, c: u32) {
        self.rect_a(x, y, w, h, c, 255)
    }

    #[allow(clippy::too_many_arguments)]
    /// Rounded rectangle; r is the corner radius; top_only rounds just the top corners.
    pub fn rrect(
        &mut self,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        r: i32,
        c: u32,
        a: u32,
        top_only: bool,
    ) {
        let x1 = x.saturating_add(w);
        let rows = self.visible_rows(y, h);
        for yy in rows {
            let dy = yy - y;
            let edge = if dy < r {
                r - dy
            } else if !top_only && dy >= h - r {
                dy - (h - r) + 1
            } else {
                0
            };
            let inset = if edge == 0 {
                0
            } else {
                (0..=r)
                    .find(|&i| (r - i) * (r - i) + edge * edge <= r * r)
                    .unwrap_or(r)
            };
            self.span(yy, x.saturating_add(inset), x1.saturating_sub(inset), c, a);
        }
    }

    pub fn vgrad(&mut self, x: i32, y: i32, w: i32, h: i32, c0: u32, c1: u32) {
        for yy in self.visible_rows(y, h) {
            let dy = yy as i64 - y as i64;
            let c = blend(c0, c1, (dy * 255 / h.max(1) as i64) as u32);
            self.rect(x, yy, w, 1, c);
        }
    }

    pub fn shadow(&mut self, x: i32, y: i32, w: i32, h: i32) {
        for i in [4, 8, 12] {
            self.rrect(
                x.saturating_sub(i - 2),
                y.saturating_sub(i - 8),
                w.saturating_add(2 * i - 4),
                h.saturating_add(2 * i - 4),
                10 + i,
                0,
                18,
                false,
            );
        }
    }

    /// Draws one glyph at integer scale `s` (each font pixel becomes an s x s block; s <= 0 draws
    /// nothing). Characters outside the 8x8 font's range (above U+007F) render as `?`, the font's
    /// visible replacement glyph.
    pub fn glyph(&mut self, x: i32, y: i32, ch: char, c: u32, s: i32) {
        let g = BASIC_LEGACY
            .get(ch as usize)
            .unwrap_or(&BASIC_LEGACY[b'?' as usize]);
        for (row, bits) in g.iter().enumerate() {
            for col in 0..8i32 {
                if bits >> col & 1 == 1 {
                    self.rect(
                        x.saturating_add(col.saturating_mul(s)),
                        y.saturating_add((row as i32).saturating_mul(s)),
                        s,
                        s,
                        c,
                    );
                }
            }
        }
    }

    /// Draws text, returns the x position after the last glyph.
    pub fn text(&mut self, x: i32, y: i32, t: &str, c: u32, s: i32) -> i32 {
        let mut cx = x;
        for ch in t.chars() {
            self.glyph(cx, y, ch, c, s);
            cx = cx.saturating_add(s.saturating_mul(8));
        }
        cx
    }
}

const CURSOR: [&str; 16] = [
    "X..........",
    "XX.........",
    "XXX........",
    "XXXX.......",
    "XXXXX......",
    "XXXXXX.....",
    "XXXXXXX....",
    "XXXXXXXX...",
    "XXXXXXXXX..",
    "XXXXXXXXXX.",
    "XXXXXX.....",
    "XXX.XX.....",
    "XX..XX.....",
    "X....XX....",
    ".....XX....",
    "......XX...",
];

/// Draws the arrow cursor (soft shadow, black outline, white fill) with its tip at (x, y).
pub fn cursor<S: AsRef<[u32]> + AsMut<[u32]>>(c: &mut Canvas<S>, x: i32, y: i32) {
    for (dy, row) in CURSOR.iter().enumerate() {
        for (dx, ch) in row.bytes().enumerate() {
            if ch == b'X' {
                c.put(
                    x.saturating_add(dx as i32 + 1),
                    y.saturating_add(dy as i32 + 1),
                    0,
                    90,
                );
            }
        }
    }
    for (dy, row) in CURSOR.iter().enumerate() {
        for (dx, ch) in row.bytes().enumerate() {
            if ch == b'X' {
                let edge = dx == 0
                    || dy == 0
                    || row.as_bytes().get(dx + 1) != Some(&b'X')
                    || CURSOR.get(dy + 1).and_then(|r| r.as_bytes().get(dx)) != Some(&b'X');
                c.put(
                    x.saturating_add(dx as i32),
                    y.saturating_add(dy as i32),
                    if edge { 0 } else { 0xffffff },
                    255,
                );
            }
        }
    }
}
