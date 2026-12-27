//! A fixed desktop rendered into memory and reduced to a checksum. The host tests and the boot-tested
//! EL0 program `wm-demo` run exactly this code and compare against the same constant, so the
//! desktop's pixels are pinned on the host and on aarch64 (all drawing is integer arithmetic).
use crate::desk::{Desk, Kind, Launcher, Pixels, Stats};
use alloc::vec::Vec;
use gfx::Canvas;
use wm::server::WindowId;

pub const DEMO_W: i32 = 1152;
pub const DEMO_H: i32 = 720;

/// FNV-1a over the little-endian bytes of every pixel.
pub fn fnv1a(fb: &Canvas<Vec<u32>>) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for p in &fb.px {
        for b in p.to_le_bytes() {
            h = (h ^ b as u64).wrapping_mul(0x100_0000_01b3);
        }
    }
    h
}

pub use crate::paint::{monitor_bars, monitor_rows};

/// Number of About rows and the content height (below the title bar) their text needs in a window
/// `win_w` wide, including the title bar: what `Desk` sizes the About window to.
pub fn about_layout(f: &gfx::Fonts, scale: i32, win_w: i32) -> (usize, i32) {
    crate::paint::about_rows_and_height(f, scale, win_w)
}

/// The fixed statistics shown by the demo's System Monitor.
pub fn demo_stats() -> Stats {
    Stats {
        uptime_s: 754,
        frames_used: 11_800,
        frames_total: 131_072,
        heap_used_kib: 1_340,
        heap_total_kib: 8_192,
        tasks: 7,
        // Sun 6 Dec 2026 14:03:09 UTC
        unix_time: 1_796_565_789,
        net: crate::Net::Up { ip: [10, 0, 2, 15] },
        ..Stats::default()
    }
}

/// Builds the demo desktop (three windows, a typed command, the pointer over a dock icon) in the
/// state `tick` leaves it at 12 min 34.25 s after boot.
pub fn demo_desk() -> Desk {
    demo_desk_at(1)
}

/// The demo desktop on a screen `scale` times denser: the same logical layout, drawn natively.
pub fn demo_desk_at(scale: i32) -> Desk {
    let mut d = Desk::new(DEMO_W, DEMO_H, scale, "0.1.0");
    let cols = d.term_cols();
    for (text, err) in [
        (
            "Ferrite OS 0.1.0 - fsh with 40 commands. Type 'help'.",
            false,
        ),
        ("alice@ferrite:~$ ls -l", false),
        (
            "drwxr-xr-x        0 docs\n-rw-r--r--       24 notes.txt\n-rw-r--r--     2048 caf\u{e9}.txt",
            false,
        ),
        ("alice@ferrite:~$ cat missing", false),
        ("cat: missing: no such file or directory", true),
        ("alice@ferrite:~$ echo \u{65e5}\u{672c} wide", false),
        ("\u{65e5}\u{672c} wide", false),
    ] {
        d.term.push_text(text, err, cols);
    }
    d.term.prompt = "alice@ferrite:~$ ".into();
    d.term.input = "uname -a".into();
    d.frames = 1_234;
    d.adopt_session_unchecked(
        "alice",
        perm::Cred::new(1000, 100, &[10]).expect("demo credential"),
    );
    d.tick(754_250, demo_stats);
    let (x, y, w, h) = d.dock_icon(1);
    d.pointer_to(x + w / 2, y + h / 2);
    d.open(Kind::Terminal);
    d
}

/// Renders the demo desktop in full.
pub fn render_demo() -> Canvas<Vec<u32>> {
    render_demo_at(1)
}

/// Renders the demo desktop in full at the given scale (a canvas `scale` times larger).
pub fn render_demo_at(scale: i32) -> Canvas<Vec<u32>> {
    let mut d = demo_desk_at(scale);
    let mut fb = Canvas::new(DEMO_W * scale, DEMO_H * scale, 0);
    d.render_full(&mut fb);
    fb
}

/// Checksum of [`render_demo`].
pub fn demo_checksum() -> u64 {
    fnv1a(&render_demo())
}

/// Checksum of the 2x render: [`render_demo_at`] with scale 2 (native 2x fonts and shapes).
pub fn demo_checksum_2x() -> u64 {
    fnv1a(&render_demo_at(2))
}

/// Contents for the two programs' windows of [`render_windows_at`]: a pattern in which every pixel
/// tells where it belongs, with rubbish in the top byte, which must not reach the screen.
struct Pattern {
    scale: u32,
}

impl Pixels for Pattern {
    fn size(&self, window: WindowId) -> Option<(u32, u32)> {
        let s = self.scale;
        match window {
            1 => Some((360 * s, 240 * s)),
            // smaller than its window, as after the user made it larger
            2 => Some((420 * s, 300 * s)),
            _ => None,
        }
    }
    fn row(&self, window: WindowId, x: u32, y: u32, out: &mut [u32]) -> bool {
        for (i, p) in out.iter_mut().enumerate() {
            let (px, py) = ((x + i as u32) / self.scale, y / self.scale);
            *p = 0xff00_0000 | (window * 90) << 16 | (px & 0xff) << 8 | (py & 0xff);
        }
        true
    }
}

/// The demo desktop with the windows of two programs on it, painted from their buffers.
pub fn render_windows_at(scale: i32) -> Canvas<Vec<u32>> {
    let mut d = demo_desk_at(scale);
    let size = |w: i32, h: i32| ((w * scale) as u32, (h * scale) as u32);
    d.set_launchers(alloc::vec![Launcher {
        app: "sketch".into(),
        label: "Sketch".into(),
    }]);
    d.open_client(2, "chart", "Chart", size(480, 360), true);
    d.open_client(1, "sketch", "Sketch", size(360, 240), true);
    let mut fb = Canvas::new(DEMO_W * scale, DEMO_H * scale, 0);
    let px = Pattern {
        scale: scale as u32,
    };
    d.render_full_with(&mut fb, &px);
    fb
}

/// Checksum of [`render_windows_at`] at scale 1.
pub fn windows_checksum() -> u64 {
    fnv1a(&render_windows_at(1))
}

/// The expected checksum of the desktop with programs' windows, pinned by
/// `libs/deskui/tests/clients.rs` and checked at boot by `wm-demo`.
pub const WINDOWS_CHECKSUM: u64 = 18380110581331036071;

/// The expected checksum, pinned by `libs/deskui/tests/render.rs` and checked at boot by `wm-demo`.
pub const DESK_CHECKSUM: u64 = 1559353874338171441;

/// The expected 2x checksum, pinned by `libs/deskui/tests/hidpi.rs`.
pub const DESK_CHECKSUM_2X: u64 = 2883112401846401975;
