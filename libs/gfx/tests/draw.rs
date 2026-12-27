//! Host tests for the gfx crate: blend maths, clipping, degenerate input, text, scaling and
//! golden images.
use gfx::{BufferError, Canvas, blend, cursor, rgb};

const SENTINEL: u32 = 0xdead_beef;

/// A canvas view into the middle of a sentinel-filled buffer, so any write outside the view
/// (before, after, or in the stride padding) is detected.
struct Guarded {
    buf: Vec<u32>,
    w: i32,
    h: i32,
    stride: usize,
    off: usize,
}

impl Guarded {
    fn new(w: i32, h: i32) -> Self {
        let stride = w as usize + 3;
        let off = 5;
        let buf = vec![SENTINEL; off + stride * h as usize + 7];
        Guarded {
            buf,
            w,
            h,
            stride,
            off,
        }
    }

    fn draw(&mut self, f: impl FnOnce(&mut Canvas<&mut [u32]>)) {
        let (w, h, stride, off) = (self.w, self.h, self.stride, self.off);
        let mut c = Canvas::from_buffer(&mut self.buf[off..], w, h, stride).unwrap();
        // Start from a known colour inside the view.
        c.rect(0, 0, w, h, 0);
        f(&mut c);
    }

    fn pixel(&self, x: i32, y: i32) -> u32 {
        self.buf[self.off + y as usize * self.stride + x as usize]
    }

    /// Every word outside the visible w x h area must still be the sentinel.
    fn assert_untouched_outside(&self) {
        for (i, &p) in self.buf.iter().enumerate() {
            let inside = i >= self.off
                && (i - self.off) / self.stride < self.h as usize
                && (i - self.off) % self.stride < self.w as usize;
            if !inside {
                assert_eq!(p, SENTINEL, "write outside the canvas at buffer index {i}");
            }
        }
    }

    fn count(&self, c: u32) -> usize {
        let mut n = 0;
        for y in 0..self.h {
            for x in 0..self.w {
                n += (self.pixel(x, y) == c) as usize;
            }
        }
        n
    }

    /// ASCII picture: '.' = 0, '#' = 0xffffff, other colours by the given legend.
    fn ascii(&self, legend: &[(u32, char)]) -> String {
        let mut s = String::new();
        for y in 0..self.h {
            for x in 0..self.w {
                let p = self.pixel(x, y);
                s.push(match p {
                    0 => '.',
                    0xffffff => '#',
                    _ => legend.iter().find(|l| l.0 == p).map_or('?', |l| l.1),
                });
            }
            s.push('\n');
        }
        s
    }
}

const WHITE: u32 = 0xffffff;

// ---- blend ----

#[test]
fn blend_endpoints() {
    assert_eq!(blend(0x123456, 0xabcdef, 0), 0x123456);
    assert_eq!(blend(0x123456, 0xabcdef, 255), 0xabcdef);
}

#[test]
fn blend_midpoint_and_rounding() {
    // 255 * 128 + 0 * 127 + 128 = 32768 -> 128 per channel.
    assert_eq!(blend(0, 0xffffff, 128), 0x808080);
    assert_eq!(blend(0xffffff, 0, 128), 0x7f7f7f);
    // Channels are independent.
    assert_eq!(
        blend(rgb(0, 100, 200), rgb(200, 100, 0), 255),
        rgb(200, 100, 0)
    );
    assert_eq!(blend(rgb(0, 0, 0), rgb(255, 0, 0), 128), rgb(128, 0, 0));
}

#[test]
fn blend_is_monotone_and_never_overflows_channels() {
    let mut prev = 0;
    for a in 0..=255 {
        let v = blend(0, 0xffffff, a);
        assert_eq!(v & 0xff00_0000, 0, "alpha byte must stay clear");
        assert!((v & 255) >= prev);
        prev = v & 255;
    }
    assert_eq!(prev, 255);
}

#[test]
fn blend_alpha_above_255_is_opaque_not_a_panic() {
    assert_eq!(blend(0x111111, 0xabcdef, 256), 0xabcdef);
    assert_eq!(blend(0x111111, 0xabcdef, u32::MAX), 0xabcdef);
}

// ---- construction ----

#[test]
fn from_buffer_validates_geometry() {
    let mut b = [0u32; 12];
    assert_eq!(
        Canvas::from_buffer(&mut b[..], -1, 2, 4).err(),
        Some(BufferError::NegativeSize)
    );
    assert_eq!(
        Canvas::from_buffer(&mut b[..], 2, -1, 4).err(),
        Some(BufferError::NegativeSize)
    );
    assert_eq!(
        Canvas::from_buffer(&mut b[..], 5, 2, 4).err(),
        Some(BufferError::StrideTooSmall)
    );
    // (h-1)*stride + w = 2*4 + 4 = 12 fits, 13 does not.
    assert!(Canvas::from_buffer(&mut b[..], 4, 3, 4).is_ok());
    assert_eq!(
        Canvas::from_buffer(&mut b[..], 5, 3, 5).err(),
        Some(BufferError::BufferTooSmall)
    );
    assert_eq!(
        Canvas::from_buffer(&mut b[..], 1, i32::MAX, usize::MAX).err(),
        Some(BufferError::BufferTooSmall)
    );
    // Zero-size canvases are valid, even on an empty buffer.
    assert!(Canvas::from_buffer(&mut [][..], 0, 0, 0).is_ok());
}

#[test]
#[should_panic(expected = "negative")]
fn new_rejects_negative_size() {
    let _ = Canvas::new(-1, 4, 16);
}

#[test]
fn owned_canvas_resize_and_reserve() {
    let mut c = Canvas::new(4, 3, 100);
    assert_eq!(c.px.len(), 12);
    assert!(c.px.capacity() >= 100);
    let cap = c.px.capacity();
    c.rect(0, 0, 4, 3, WHITE);
    c.resize(10, 5);
    assert_eq!((c.w, c.h, c.stride, c.px.len()), (10, 5, 10, 50));
    assert_eq!(
        c.px.capacity(),
        cap,
        "resize within max_px must not reallocate"
    );
    c.rect(0, 0, 10, 5, 7);
    assert!(c.px.iter().all(|&p| p == 7));
}

// ---- clipping ----

#[test]
fn rect_fills_exactly_inside() {
    let mut g = Guarded::new(8, 6);
    g.draw(|c| c.rect(2, 1, 3, 2, WHITE));
    assert_eq!(g.count(WHITE), 6);
    assert_eq!(g.pixel(2, 1), WHITE);
    assert_eq!(g.pixel(4, 2), WHITE);
    assert_eq!(g.pixel(5, 2), 0);
    assert_eq!(g.pixel(1, 1), 0);
    g.assert_untouched_outside();
}

#[test]
fn rect_clips_at_each_edge_and_corner() {
    // (x, y, expected visible pixels) for a 6x6 rect drawn over the 8x6 canvas edges.
    let cases = [
        (-3, 0, 6 * 3),  // left edge
        (5, 0, 6 * 3),   // right edge (columns 5..8 visible)
        (0, -3, 3 * 6),  // top (x 0..6 -> 6 wide, 3 rows)
        (0, 3, 3 * 6),   // bottom
        (-3, -3, 3 * 3), // top-left corner
        (5, -3, 3 * 3),  // top-right corner
        (-3, 3, 3 * 3),  // bottom-left corner
        (5, 3, 3 * 3),   // bottom-right corner
    ];
    for (x, y, want) in cases {
        let mut g = Guarded::new(8, 6);
        g.draw(|c| c.rect(x, y, 6, 6, WHITE));
        assert_eq!(g.count(WHITE), want, "rect at ({x},{y})");
        g.assert_untouched_outside();
    }
}

#[test]
fn rect_far_outside_draws_nothing() {
    let mut g = Guarded::new(8, 6);
    g.draw(|c| {
        c.rect(100, 100, 5, 5, WHITE);
        c.rect(-100, -100, 5, 5, WHITE);
        c.rect(8, 0, 5, 5, WHITE);
        c.rect(0, 6, 5, 5, WHITE);
        c.rect(-5, 0, 5, 5, WHITE);
        c.rect(0, -5, 5, 5, WHITE);
    });
    assert_eq!(g.count(WHITE), 0);
    g.assert_untouched_outside();
}

#[test]
fn degenerate_sizes_and_extreme_coordinates_do_not_panic() {
    let mut g = Guarded::new(8, 6);
    g.draw(|c| {
        c.rect(1, 1, 0, 0, WHITE);
        c.rect(1, 1, 0, 3, WHITE);
        c.rect(1, 1, 3, 0, WHITE);
        c.rect(1, 1, -4, 4, WHITE);
        c.rect(1, 1, 4, -4, WHITE);
        c.rect_a(i32::MAX, i32::MAX, i32::MAX, i32::MAX, WHITE, 128);
        c.rect(i32::MIN, i32::MIN, i32::MAX, i32::MAX, WHITE);
        c.rect(i32::MAX - 1, 0, i32::MAX, 3, WHITE);
        c.rrect(
            i32::MAX,
            i32::MAX,
            i32::MAX,
            i32::MAX,
            10,
            WHITE,
            255,
            false,
        );
        c.rrect(1, 1, 0, 0, 5, WHITE, 255, false);
        c.rrect(1, 1, 4, 4, 0, WHITE, 255, false);
        c.rrect(1, 1, 4, 4, -3, WHITE, 255, false);
        c.vgrad(1, 1, 0, 5, 0, WHITE);
        c.vgrad(1, 1, 5, 0, 0, WHITE);
        c.vgrad(i32::MIN, i32::MIN, i32::MAX, i32::MAX, 0, WHITE);
        c.set_clip(i32::MAX, i32::MAX, i32::MAX, i32::MAX);
        c.rect(0, 0, 8, 6, WHITE);
        c.set_clip(-5, -5, i32::MAX, i32::MAX);
        c.set_clip(3, 3, -2, -2);
        c.rect(0, 0, 8, 6, WHITE);
        c.reset_clip();
        c.put(i32::MIN, i32::MAX, WHITE, 255);
        c.glyph(i32::MAX, i32::MAX, 'A', WHITE, i32::MAX);
        c.text(i32::MIN, 0, "wrap?", WHITE, i32::MAX);
        c.shadow(i32::MAX - 3, i32::MIN + 3, 10, 10);
    });
    g.assert_untouched_outside();
}

#[test]
fn zero_size_canvas_is_safe_to_draw_on() {
    let mut empty: [u32; 0] = [];
    let mut c = Canvas::from_buffer(&mut empty[..], 0, 0, 0).unwrap();
    c.rect(0, 0, 10, 10, WHITE);
    c.rrect(0, 0, 10, 10, 3, WHITE, 255, false);
    c.vgrad(0, 0, 10, 10, 0, WHITE);
    c.text(0, 0, "hi", WHITE, 2);
    cursor(&mut c, 0, 0);
    c.shadow(0, 0, 4, 4);
    assert_eq!(c.get(0, 0), None);
}

#[test]
fn set_clip_restricts_and_is_intersected_with_canvas() {
    let mut g = Guarded::new(8, 6);
    g.draw(|c| {
        c.set_clip(2, 2, 3, 2);
        c.rect(0, 0, 8, 6, WHITE);
    });
    assert_eq!(g.count(WHITE), 6);
    assert_eq!(g.pixel(2, 2), WHITE);
    assert_eq!(g.pixel(4, 3), WHITE);
    assert_eq!(g.pixel(1, 2), 0);
    assert_eq!(g.pixel(5, 2), 0);
    assert_eq!(g.pixel(2, 4), 0);
    g.draw(|c| {
        c.set_clip(-4, -4, 100, 100); // larger than the canvas
        c.rect(-10, -10, 100, 100, WHITE);
    });
    assert_eq!(g.count(WHITE), 48);
    g.assert_untouched_outside();
    g.draw(|c| {
        c.set_clip(2, 2, 3, 2);
        c.reset_clip();
        c.rect(0, 0, 8, 6, WHITE);
    });
    assert_eq!(g.count(WHITE), 48);
}

#[test]
fn put_respects_clip_and_alpha() {
    let mut g = Guarded::new(4, 4);
    g.draw(|c| {
        c.set_clip(1, 1, 2, 2);
        c.put(0, 0, WHITE, 255);
        c.put(1, 1, WHITE, 255);
        c.put(2, 2, WHITE, 128);
        c.put(3, 3, WHITE, 255);
    });
    assert_eq!(g.pixel(0, 0), 0);
    assert_eq!(g.pixel(1, 1), WHITE);
    assert_eq!(g.pixel(2, 2), 0x808080);
    assert_eq!(g.pixel(3, 3), 0);
    g.assert_untouched_outside();
}

// ---- alpha / shapes / gradients ----

#[test]
fn rect_a_blends_over_existing_pixels() {
    let mut g = Guarded::new(4, 2);
    g.draw(|c| {
        c.rect(0, 0, 4, 2, rgb(200, 0, 0));
        c.rect_a(1, 0, 2, 2, rgb(0, 0, 200), 128);
    });
    assert_eq!(g.pixel(0, 0), rgb(200, 0, 0));
    assert_eq!(g.pixel(1, 0), blend(rgb(200, 0, 0), rgb(0, 0, 200), 128));
    assert_eq!(g.pixel(2, 1), blend(rgb(200, 0, 0), rgb(0, 0, 200), 128));
    assert_eq!(g.pixel(3, 1), rgb(200, 0, 0));
}

#[test]
fn vgrad_interpolates_top_to_bottom() {
    let mut g = Guarded::new(2, 4);
    g.draw(|c| c.vgrad(0, 0, 2, 4, 0, rgb(255, 255, 255)));
    assert_eq!(g.pixel(0, 0), 0, "first row is the start colour");
    for y in 0..4 {
        let want = blend(0, WHITE, (y * 255 / 4) as u32);
        assert_eq!(g.pixel(0, y), want);
        assert_eq!(g.pixel(1, y), want);
    }
    assert!(g.pixel(0, 3) > g.pixel(0, 2));
    g.assert_untouched_outside();
}

#[test]
fn vgrad_clipped_rows_keep_their_gradient_position() {
    // Drawing a gradient partly above the canvas must give the visible rows the colours they
    // would have had unclipped.
    let mut full = Guarded::new(2, 8);
    full.draw(|c| c.vgrad(0, 0, 2, 8, 0, WHITE));
    let mut part = Guarded::new(2, 4);
    part.draw(|c| c.vgrad(0, -4, 2, 8, 0, WHITE));
    for y in 0..4 {
        assert_eq!(part.pixel(0, y), full.pixel(0, y + 4));
    }
}

#[test]
fn rrect_rounds_corners() {
    let mut g = Guarded::new(10, 8);
    g.draw(|c| c.rrect(0, 0, 10, 8, 3, WHITE, 255, false));
    assert_eq!(g.pixel(0, 0), 0, "top-left corner is cut");
    assert_eq!(g.pixel(9, 0), 0);
    assert_eq!(g.pixel(0, 7), 0);
    assert_eq!(g.pixel(9, 7), 0);
    assert_eq!(g.pixel(5, 0), WHITE);
    assert_eq!(g.pixel(0, 4), WHITE);
    let mut top = Guarded::new(10, 8);
    top.draw(|c| c.rrect(0, 0, 10, 8, 3, WHITE, 255, true));
    assert_eq!(top.pixel(0, 0), 0);
    assert_eq!(
        top.pixel(0, 7),
        WHITE,
        "top_only keeps the bottom corners square"
    );
    assert_eq!(top.pixel(9, 7), WHITE);
}

#[test]
fn shadow_darkens_around_but_clips_to_canvas() {
    let mut g = Guarded::new(30, 30);
    g.draw(|c| {
        c.rect(0, 0, 30, 30, WHITE);
        c.shadow(8, 8, 10, 10);
    });
    assert!(g.pixel(12, 20) < WHITE, "shadow below the box");
    assert_eq!(g.pixel(0, 0), WHITE, "far corner untouched");
    g.assert_untouched_outside();
}

// ---- text ----

#[test]
fn glyph_draws_font_pixels_at_scale_1() {
    // '!' in font8x8: a vertical bar with a dot.
    let mut g = Guarded::new(8, 8);
    g.draw(|c| c.glyph(0, 0, '!', WHITE, 1));
    assert_eq!(
        g.ascii(&[]),
        "\
...##...
..####..
..####..
...##...
...##...
........
...##...
........
"
    );
}

#[test]
fn glyph_scale_factors() {
    let base = {
        let mut g = Guarded::new(8, 8);
        g.draw(|c| c.glyph(0, 0, 'A', WHITE, 1));
        g.count(WHITE)
    };
    assert!(base > 0);
    for s in 1..=4 {
        let mut g = Guarded::new(8 * s, 8 * s);
        g.draw(|c| c.glyph(0, 0, 'A', WHITE, s));
        assert_eq!(g.count(WHITE), base * (s * s) as usize, "scale {s}");
        g.assert_untouched_outside();
    }
    // Scale 2 is exactly pixel doubling of scale 1.
    let mut g1 = Guarded::new(8, 8);
    g1.draw(|c| c.glyph(0, 0, 'A', WHITE, 1));
    let mut g2 = Guarded::new(16, 16);
    g2.draw(|c| c.glyph(0, 0, 'A', WHITE, 2));
    for y in 0..16 {
        for x in 0..16 {
            assert_eq!(g2.pixel(x, y), g1.pixel(x / 2, y / 2));
        }
    }
}

#[test]
fn glyph_scale_zero_or_negative_draws_nothing() {
    for s in [0, -1, i32::MIN] {
        let mut g = Guarded::new(8, 8);
        g.draw(|c| c.glyph(0, 0, 'A', WHITE, s));
        assert_eq!(g.count(WHITE), 0, "scale {s}");
        g.assert_untouched_outside();
    }
}

#[test]
fn non_ascii_renders_as_question_mark() {
    let mut a = Guarded::new(8, 8);
    a.draw(|c| c.glyph(0, 0, '?', WHITE, 1));
    let mut b = Guarded::new(8, 8);
    b.draw(|c| c.glyph(0, 0, '\u{1F980}', WHITE, 1));
    assert!(a.count(WHITE) > 0);
    for y in 0..8 {
        for x in 0..8 {
            assert_eq!(a.pixel(x, y), b.pixel(x, y));
        }
    }
}

#[test]
fn text_advances_8_per_char_times_scale() {
    let mut g = Guarded::new(64, 16);
    g.draw(|c| {
        assert_eq!(c.text(3, 0, "abc", WHITE, 1), 3 + 24);
        assert_eq!(c.text(0, 0, "", WHITE, 3), 0);
        assert_eq!(c.text(0, 8, "ab", WHITE, 2), 32);
    });
    g.assert_untouched_outside();
}

#[test]
fn text_clips_at_all_edges() {
    // Text partly off every side of the canvas must stay inside the buffer.
    for (x, y) in [
        (-12, 2),
        (28, 2),
        (4, -5),
        (4, 12),
        (-12, -5),
        (28, 12),
        (-400, 0),
        (400, 0),
    ] {
        let mut g = Guarded::new(32, 16);
        g.draw(|c| {
            c.text(x, y, "Clip me", WHITE, 1);
            c.text(x, y, "Big", WHITE, 3);
        });
        g.assert_untouched_outside();
    }
    // A glyph half off the left edge shows exactly its right half.
    let mut full = Guarded::new(8, 8);
    full.draw(|c| c.glyph(0, 0, 'A', WHITE, 1));
    let mut half = Guarded::new(8, 8);
    half.draw(|c| c.glyph(-4, 0, 'A', WHITE, 1));
    for y in 0..8 {
        for x in 0..4 {
            assert_eq!(half.pixel(x, y), full.pixel(x + 4, y));
        }
    }
    for y in 0..8 {
        for x in 4..8 {
            assert_eq!(half.pixel(x, y), 0);
        }
    }
}

#[test]
fn text_respects_clip_rect() {
    let mut g = Guarded::new(32, 8);
    g.draw(|c| {
        c.set_clip(8, 0, 8, 8);
        c.text(0, 0, "HHHH", WHITE, 1);
    });
    for y in 0..8 {
        for x in (0..8).chain(16..32) {
            assert_eq!(g.pixel(x, y), 0, "({x},{y}) is outside the clip");
        }
    }
    assert!(g.count(WHITE) > 0);
}

// ---- golden images ----

#[test]
fn golden_rect_and_blend() {
    let red = rgb(200, 0, 0);
    let mut g = Guarded::new(8, 5);
    g.draw(|c| {
        c.rect(1, 1, 6, 3, red);
        c.rect_a(3, 0, 4, 3, WHITE, 255);
        c.rect_a(0, 4, 8, 1, WHITE, 128);
    });
    let legend = [(red, 'r'), (0x808080, 'g')];
    assert_eq!(
        g.ascii(&legend),
        "\
...####.
.rr####.
.rr####.
.rrrrrr.
gggggggg
"
    );
}

#[test]
fn golden_rounded_rect() {
    let mut g = Guarded::new(10, 7);
    g.draw(|c| c.rrect(0, 0, 10, 7, 3, WHITE, 255, false));
    assert_eq!(
        g.ascii(&[]),
        "\
...####...
.########.
.########.
##########
.########.
.########.
...####...
"
    );
}

#[test]
fn golden_text_scale_2() {
    let mut g = Guarded::new(16, 16);
    g.draw(|c| {
        c.text(0, 0, "I", WHITE, 2);
    });
    let got = g.ascii(&[]);
    let mut g1 = Guarded::new(8, 8);
    g1.draw(|c| c.glyph(0, 0, 'I', WHITE, 1));
    let one = g1.ascii(&[]);
    let doubled: String = one
        .lines()
        .flat_map(|l| {
            let w: String = l.chars().flat_map(|ch| [ch, ch]).collect();
            [w.clone(), w]
        })
        .map(|l| l + "\n")
        .collect();
    assert_eq!(got, doubled);
    // And the 1x image itself is pinned.
    assert_eq!(
        one,
        "\
.####...
..##....
..##....
..##....
..##....
..##....
.####...
........
"
    );
}

#[test]
fn golden_cursor() {
    let mut g = Guarded::new(14, 18);
    g.draw(|c| cursor(c, 1, 1));
    // Row 0 of the sprite: only the tip pixel is black, with a soft shadow diagonal below-right.
    assert_eq!(g.pixel(1, 1), 0, "tip outline");
    assert_eq!(g.pixel(1, 2), 0, "left edge outline");
    // Interior pixel of the arrow is white: sprite row 5 ("XXXXXX....."), column 2.
    assert_eq!(g.pixel(1 + 2, 1 + 5), WHITE);
    // Outline pixel on the right edge of that row is black.
    assert_eq!(g.pixel(1 + 5, 1 + 5), 0);
    // Pixels beyond the sprite stay untouched (0 from the clear).
    assert_eq!(g.pixel(13, 0), 0);
    // Cursor near the edges clips without writing outside.
    for (x, y) in [
        (-5, -5),
        (10, 0),
        (0, 10),
        (12, 16),
        (100, 100),
        (i32::MAX, i32::MAX),
    ] {
        let mut e = Guarded::new(14, 18);
        e.draw(|c| cursor(c, x, y));
        e.assert_untouched_outside();
    }
}

#[test]
fn a_row_is_handed_out_only_inside_the_clip() {
    let mut c = Canvas::new(8, 4, 0);
    c.set_clip(2, 1, 5, 2); // columns 2..7, rows 1..3
    for (y, x0, x1) in [
        (0, 2, 7),
        (3, 2, 7),
        (-1, 2, 7),
        (i32::MAX, 2, 7),
        (1, 1, 7),
        (1, 2, 8),
        (1, -3, 4),
        (1, 4, 4),
        (1, 5, 4),
        (1, 2, i32::MAX),
        (1, i32::MIN, i32::MAX),
    ] {
        assert!(c.row_mut(y, x0, x1).is_none(), "row {y}, {x0}..{x1}");
    }
    c.row_mut(2, 2, 7).unwrap().fill(9);
    assert_eq!(c.row_mut(1, 3, 4).unwrap().len(), 1);
    c.reset_clip();
    let set: Vec<i32> = (0..32).filter(|i| c.get(i % 8, i / 8) == Some(9)).collect();
    assert_eq!(set, [18, 19, 20, 21, 22]);
}
