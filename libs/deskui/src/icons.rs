//! Vector dock icons drawn from anti-aliased primitives (no bitmaps).
use crate::gx::Gx;
use crate::theme::*;
use gfx::{Corners, Font, rgb};

/// Pixels to 1/16 pixel units.
const fn f(v: i32) -> i32 {
    v * 16
}

/// Same, from tenths of a pixel.
const fn t(v: i32) -> i32 {
    v * 16 / 10
}

fn tile<S: AsRef<[u32]> + AsMut<[u32]>>(
    c: &mut Gx<'_, S>,
    x: i32,
    y: i32,
    top: u32,
    bottom: u32,
    a: u32,
) {
    c.rrect_grad_aa(x, y, DOCK_ICON, DOCK_ICON, 14, top, bottom, a, Corners::ALL);
    c.rrect_stroke(
        x,
        y,
        DOCK_ICON,
        DOCK_ICON,
        14,
        1,
        rgb(255, 255, 255),
        a * 40 / 255,
        Corners::ALL,
    );
}

/// The icon of a program: its initial on a tile whose colour follows from the name, so that two
/// programs are told apart and one looks the same every time.
pub fn app_icon<S: AsRef<[u32]> + AsMut<[u32]>>(
    c: &mut Gx<'_, S>,
    f: &Font<'_>,
    label: &str,
    x: i32,
    y: i32,
) {
    const TILES: [(u32, u32); 6] = [
        (rgb(86, 190, 212), rgb(36, 122, 150)),
        (rgb(240, 132, 92), rgb(190, 78, 48)),
        (rgb(138, 196, 84), rgb(82, 138, 40)),
        (rgb(196, 118, 220), rgb(136, 66, 164)),
        (rgb(98, 158, 240), rgb(46, 98, 188)),
        (rgb(222, 164, 84), rgb(166, 108, 36)),
    ];
    let sum = label
        .bytes()
        .fold(0u32, |n, b| n.wrapping_mul(31).wrapping_add(b as u32));
    let (top, bottom) = TILES[sum as usize % TILES.len()];
    tile(c, x, y, top, bottom, 255);
    let initial = label.chars().next().unwrap_or('?');
    let mut b = [0u8; 4];
    let ty = y + (DOCK_ICON - c.lh(f)) / 2;
    c.text_centered(
        f,
        x + DOCK_ICON / 2,
        ty,
        initial.encode_utf8(&mut b),
        rgb(255, 255, 255),
    );
}

/// Draws dock icon `i` (see `DOCK`) with its tile's top-left corner at (x, y). `a` is the opacity.
pub fn dock_icon<S: AsRef<[u32]> + AsMut<[u32]>>(
    c: &mut Gx<'_, S>,
    i: usize,
    x: i32,
    y: i32,
    a: u32,
) {
    let w = rgb(255, 255, 255);
    match i {
        0 => {
            // Terminal: a prompt chevron and a cursor bar
            tile(c, x, y, rgb(52, 58, 78), rgb(24, 26, 36), a);
            c.capsule16(f(x + 17), f(y + 19), f(x + 27), f(y + 28), t(36), w, a);
            c.capsule16(f(x + 27), f(y + 28), f(x + 17), f(y + 37), t(36), w, a);
            c.capsule16(
                f(x + 31),
                f(y + 38),
                f(x + 40),
                f(y + 38),
                t(36),
                rgb(118, 206, 156),
                a,
            );
        }
        1 => {
            // Monitor: a heartbeat trace
            tile(c, x, y, rgb(70, 206, 150), rgb(28, 136, 98), a);
            let pts = [(11, 30), (19, 30), (24, 16), (31, 42), (37, 27), (45, 27)];
            for p in pts.windows(2) {
                c.capsule16(
                    f(x + p[0].0),
                    f(y + p[0].1),
                    f(x + p[1].0),
                    f(y + p[1].1),
                    t(34),
                    w,
                    a,
                );
            }
        }
        2 => {
            // About: an "i" in a ring
            tile(c, x, y, ACCENT, ACCENT_DEEP, a);
            c.ring16(f(x + 28), f(y + 28), f(14), t(30), w, a);
            c.disc16(f(x + 28), f(y + 20), t(24), w, a);
            c.capsule16(f(x + 28), f(y + 27), f(x + 28), f(y + 36), t(40), w, a);
        }
        3 => {
            // Files: a folder
            tile(c, x, y, rgb(246, 188, 76), rgb(214, 134, 40), a);
            c.rrect_aa(x + 14, y + 16, 14, 8, 3, w, a * 200 / 255, Corners::TOP);
            c.rrect_aa(x + 14, y + 21, 28, 20, 4, w, a, Corners::ALL);
        }
        4 => {
            // Editor: a pencil
            tile(c, x, y, rgb(232, 108, 152), rgb(176, 62, 108), a);
            c.capsule16(f(x + 19), f(y + 37), f(x + 36), f(y + 20), t(70), w, a);
            c.capsule16(
                f(x + 15),
                f(y + 42),
                f(x + 24),
                f(y + 42),
                t(26),
                w,
                a * 200 / 255,
            );
        }
        5 => {
            // Settings: a gear
            tile(c, x, y, rgb(150, 156, 176), rgb(96, 102, 124), a);
            const DIR: [(i32, i32); 8] = [
                (1000, 0),
                (707, 707),
                (0, 1000),
                (-707, 707),
                (-1000, 0),
                (-707, -707),
                (0, -1000),
                (707, -707),
            ];
            let (cx, cy) = (f(x + 28), f(y + 28));
            for (dx, dy) in DIR {
                let at = |r: i32| (cx + dx * r / 1000, cy + dy * r / 1000);
                let (x0, y0) = at(f(11));
                let (x1, y1) = at(f(15));
                c.capsule16(x0, y0, x1, y1, t(46), w, a);
            }
            c.ring16(cx, cy, f(10), t(50), w, a);
        }
        _ => {
            // Calculator: a display and a grid of keys
            tile(c, x, y, rgb(126, 108, 232), rgb(78, 62, 176), a);
            c.rrect_aa(x + 14, y + 12, 28, 10, 3, w, a, Corners::ALL);
            for r in 0..2 {
                for k in 0..3 {
                    c.rrect_aa(
                        x + 14 + k * 10,
                        y + 27 + r * 9,
                        8,
                        7,
                        2,
                        w,
                        a * 200 / 255,
                        Corners::ALL,
                    );
                }
            }
        }
    }
}
