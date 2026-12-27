//! Painting: wallpaper, windows (chrome and contents), top bar, dock and pointer.
//!
//! Everything is drawn through the canvas clip, so painting with the clip set to a damaged
//! rectangle gives exactly the pixels a full repaint would put there.
use crate::desk::{Desk, DockItem, Kind, Mode, Pixels, Stats, Win, fmt_mib, fmt_uptime};
use crate::gx::Gx;
use crate::icons;
use crate::theme::*;
use alloc::{format, string::String, vec::Vec};
use gfx::{Corners, Font, Fonts, Q6, isqrt, rgb};
use wm::server::WindowId;

const ABOUT_W: i32 = 440;
const ABOUT_LABEL_W: i32 = 80;
const ABOUT_LINE: i32 = 20;
const ABOUT_ROWS: [(&str, &str); 4] = [
    ("Kernel", "Rust, aarch64, QEMU virt"),
    ("Memory", "W^X paging, frame allocator, heap"),
    ("Display", "virtio-gpu, software-rendered desktop"),
    (
        "System",
        "Preemptive scheduler, user mode, IPC, a file service and login",
    ),
];
const MONITOR_W: i32 = 440;
const MONITOR_CONTENT_H: i32 = PAD + 4 * ROW + 8 + 2 * 44 - 16 + PAD;

fn a_lines(f: &Font<'_>, scale: i32, text: &'static str, width: i32) -> Vec<&'static str> {
    // wrapped at device resolution: the width in device pixels
    f.wrap(text, width * scale * Q6)
        .into_iter()
        .map(|r| &text[r])
        .collect()
}

/// The About rows laid out for a window `win_w` wide: label and the wrapped value lines.
pub(crate) fn about_rows(
    f: &Fonts,
    scale: i32,
    win_w: i32,
) -> Vec<(&'static str, Vec<&'static str>)> {
    let vw = win_w - 2 * PAD - ABOUT_LABEL_W;
    ABOUT_ROWS
        .iter()
        .map(|(l, v)| (*l, a_lines(&f.ui, scale, v, vw)))
        .collect()
}

fn about_content_h(f: &Fonts, scale: i32, win_w: i32) -> i32 {
    let rows = about_rows(f, scale, win_w);
    let body: i32 = rows
        .iter()
        .map(|(_, l)| l.len() as i32 * ABOUT_LINE)
        .sum::<i32>()
        + (rows.len() as i32 - 1) * 8;
    PAD + 56 + 24 + body + PAD
}

pub(crate) fn about_rows_and_height(f: &Fonts, scale: i32, win_w: i32) -> (usize, i32) {
    (
        about_rows(f, scale, win_w).len(),
        TITLE_H + about_content_h(f, scale, win_w),
    )
}

/// Size the About window needs so none of its text is cut off.
pub(crate) fn about_size(f: &Fonts, scale: i32) -> (i32, i32) {
    (ABOUT_W, TITLE_H + about_content_h(f, scale, ABOUT_W))
}

/// The strips of System Monitor window `w` that hold its changing numbers: the label and value
/// rows, then the two usage bars. Each is as wide as the window, clipped to the window's contents.
pub(crate) fn monitor_strips(w: &Win) -> [(i32, i32, i32, i32); 6] {
    let y0 = w.y + TITLE_H + PAD;
    let bottom = w.y + w.h - 1;
    let strip = |y: i32, h: i32| (w.x + 1, y, w.w - 2, h.min(bottom - y).max(0));
    core::array::from_fn(|i| match i as i32 {
        i @ 0..4 => strip(y0 + i * ROW, ROW),
        i => strip(y0 + 4 * ROW + 8 + (i - 4) * 44, 36),
    })
}

pub(crate) fn monitor_size() -> (i32, i32) {
    (MONITOR_W, TITLE_H + MONITOR_CONTENT_H)
}

/// The label and value rows of the System Monitor.
pub fn monitor_rows(s: &Stats) -> [(&'static str, String); 4] {
    [
        ("Uptime", fmt_uptime(s.uptime_s)),
        ("Tasks", format!("{}", s.tasks)),
        ("Frames drawn", format!("{}", s.redraws)),
        (
            "Display",
            format!(
                "{}x{}{}",
                s.screen_w,
                s.screen_h,
                if s.scale > 1 { " @2x" } else { "" }
            ),
        ),
    ]
}

/// The two usage bars: label, value text, fraction in 0..=1000.
pub fn monitor_bars(s: &Stats) -> [(&'static str, String, usize); 2] {
    let frac = |used: usize, total: usize| (used * 1000).checked_div(total).unwrap_or(0).min(1000);
    [
        (
            "Memory",
            format!(
                "{} of {}",
                fmt_mib(s.frames_used * 4),
                fmt_mib(s.frames_total * 4)
            ),
            frac(s.frames_used, s.frames_total),
        ),
        (
            "Kernel heap",
            format!(
                "{} of {}",
                fmt_mib(s.heap_used_kib),
                fmt_mib(s.heap_total_kib)
            ),
            frac(s.heap_used_kib, s.heap_total_kib),
        ),
    ]
}

impl Desk {
    /// Paints the whole scene into the canvas, limited to its current clip.
    pub fn paint<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>, px: &impl Pixels) {
        c.vgrad_dither(0, 0, self.w, self.h, WALL_TOP, WALL_BOTTOM);
        if self.mode() == Mode::Desktop {
            let (cx0, cy0, cx1, cy1) = c.clip_rect();
            let top = self.wins.iter().rposition(|w| !w.is_minimized());
            for (i, w) in self.wins.iter().enumerate() {
                if w.is_minimized() {
                    continue;
                }
                let (x0, y0) = (w.x - SHADOW_MARGIN, w.y - SHADOW_MARGIN);
                let (x1, y1) = (w.x + w.w + SHADOW_MARGIN, w.y + w.h + SHADOW_MARGIN);
                if x1 <= cx0 || x0 >= cx1 || y1 <= cy0 || y0 >= cy1 {
                    continue;
                }
                self.draw_win(c, w, Some(i) == top, px);
            }
            self.draw_bar(c);
            self.draw_dock(c);
            self.draw_popup(c);
            self.draw_switcher(c);
        } else {
            self.draw_login_screen(c);
            // the only popup these screens have is the question about unsaved text
            self.draw_popup(c);
        }
        c.pointer(&self.pointer, self.mx, self.my);
    }

    fn draw_dock<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>) {
        let (px, py, pw, ph) = self.dock_panel();
        let (cx0, cy0, cx1, cy1) = c.clip_rect();
        let (ax, ay, aw, ah) = self.dock_area();
        if ax >= cx1 || ax + aw <= cx0 || ay >= cy1 || ay + ah <= cy0 {
            return;
        }
        c.shadow_soft(px, py, pw, ph, 24, 6, 20, 90);
        c.rrect_aa(px, py, pw, ph, 24, rgb(24, 26, 38), 190, Corners::ALL);
        c.rrect_stroke(px, py, pw, ph, 24, 1, rgb(255, 255, 255), 44, Corners::ALL);
        let hot = self.dock_hit(self.mx, self.my);
        for i in 0..self.dock_len() {
            let Some(item) = self.dock_item(i) else {
                continue;
            };
            let (x, y, ..) = self.dock_icon(i);
            let lift = if hot == Some(i) { 4 } else { 0 };
            let (name, usable) = match item {
                DockItem::Own(name, kind) => {
                    let a = if kind.is_some() { 255 } else { 120 };
                    icons::dock_icon(c, i, x, y - lift, a);
                    (name, kind.is_some())
                }
                DockItem::App(l) => {
                    icons::app_icon(c, &self.fonts.display, &l.label, x, y - lift);
                    (l.label.as_str(), true)
                }
            };
            let open = self.dock_win(item);
            match open {
                Some(w) if w.is_minimized() => {
                    // minimised: a smaller, dimmer dot; clicking the icon restores the window
                    c.disc16((x + 28) * 16, (y + 56 + 8) * 16, 28, TEXT, 120);
                }
                Some(_) => c.disc16((x + 28) * 16, (y + 56 + 8) * 16, 40, TEXT, 230),
                None => {}
            }
            if hot == Some(i) {
                let label = if open.is_some_and(Win::is_minimized) {
                    format!("{name} (minimised)")
                } else if usable {
                    String::from(name)
                } else {
                    format!("{name} (not available yet)")
                };
                let f = &self.fonts.small;
                let tw = c.measure(f, &label) + 20;
                let tx = (x + 28 - tw / 2).clamp(4, (self.w - tw - 4).max(4));
                let ty = y - lift - 12 - 28;
                c.shadow_soft(tx, ty, tw, 28, 8, 3, 10, 80);
                c.rrect_aa(tx, ty, tw, 28, 8, rgb(14, 16, 24), 235, Corners::ALL);
                c.rrect_stroke(tx, ty, tw, 28, 8, 1, rgb(255, 255, 255), 40, Corners::ALL);
                c.text_row(f, tx + 10, ty, 28, &label, TEXT);
            }
        }
    }

    /// Copies what a program shows into its window: at the top left, cut off at the window's size
    /// and at its rounded lower corners.
    fn draw_client<S: AsRef<[u32]> + AsMut<[u32]>>(
        &self,
        c: &mut Gx<'_, S>,
        w: &Win,
        window: WindowId,
        px: &impl Pixels,
    ) {
        let Some((bw, bh)) = px.size(window) else {
            return;
        };
        let s = self.scale;
        let (x, y, cw, ch) = w.content();
        let (x, y, cw, ch) = (x * s, y * s, cw * s, ch * s);
        let shown = |v: u32, room: i32| i32::try_from(v).unwrap_or(i32::MAX).min(room);
        let (right, bottom) = (x + shown(bw, cw), y + shown(bh, ch));
        let canvas = c.canvas();
        let (x0, y0, x1, y1) = canvas.clip_rect();
        let r = (RADIUS - 1) * s; // inside the frame's own pixel
        for yy in y.max(y0)..bottom.min(y1) {
            let up = y + ch - 1 - yy;
            let inset = if up < r {
                let v = r - up;
                r - isqrt((r * r - v * v) as u64) as i32
            } else {
                0
            };
            let from = (x + inset).max(x0);
            let to = right.min(x + cw - inset).min(x1);
            if let Some(row) = canvas.row_mut(yy, from, to)
                && px.row(window, (from - x) as u32, (yy - y) as u32, row)
            {
                for p in row {
                    *p &= 0x00ff_ffff; // the top byte is the program's to waste
                }
            }
        }
    }

    fn draw_win<S: AsRef<[u32]> + AsMut<[u32]>>(
        &self,
        c: &mut Gx<'_, S>,
        w: &Win,
        focused: bool,
        px: &impl Pixels,
    ) {
        let f = &self.fonts;
        let (x, y, ww, wh) = (w.x, w.y, w.w, w.h);
        c.shadow_soft(
            x,
            y,
            ww,
            wh,
            RADIUS,
            SHADOW_DY,
            SHADOW_BLUR,
            if focused { 150 } else { 76 },
        );
        let body = match w.kind {
            Kind::Terminal => TERM_BG,
            Kind::Monitor => BODY,
            Kind::About => BODY,
            Kind::Files | Kind::Calculator | Kind::Settings | Kind::Client(_) => BODY,
            Kind::Editor => TERM_BG,
        };
        c.rrect_aa(x, y, ww, wh, RADIUS, body, 255, Corners::ALL);
        let tb = if focused { TITLE_ON } else { TITLE_OFF };
        c.rrect_aa(x, y, ww, TITLE_H, RADIUS, tb, 255, Corners::TOP);
        c.rect(x, y + TITLE_H - 1, ww, 1, SEPARATOR);
        // traffic lights: colour only on the focused window
        let ty = y + TITLE_H / 2;
        for (k, col) in [BTN_CLOSE, BTN_MIN, BTN_MAX].into_iter().enumerate() {
            let col = if focused { col } else { BTN_OFF };
            c.disc16((x + 20 + 20 * k as i32) * 16, ty * 16, 6 * 16, col, 255);
        }
        // title, centred to a fraction of a pixel; shortened with an ellipsis when it does not fit
        let inner = ww - 2 * 84;
        let (tf, tc) = (&f.ui_bold, if focused { TEXT } else { TEXT_FAINT });
        let tyy = y + (TITLE_H - c.lh(tf)) / 2;
        let tw = c.measure_q6(tf, &w.title);
        if tw <= inner * Q6 {
            c.draw_text_q6(tf, (x + ww / 2) * Q6 - tw / 2, tyy, &w.title, tc, 255);
        } else if inner > 0 {
            c.draw_text_fit(tf, x + 84, tyy, inner, &w.title, tc, 255);
        }
        // frame highlight
        c.rrect_stroke(
            x,
            y,
            ww,
            wh,
            RADIUS,
            1,
            rgb(255, 255, 255),
            if focused { 46 } else { 20 },
            Corners::ALL,
        );
        // contents, clipped to the body below the title bar
        let old = c.push_clip(x + 1, y + TITLE_H, ww - 2, wh - TITLE_H - 1);
        match w.kind {
            Kind::Terminal => self.draw_terminal(c, w, focused),
            Kind::Monitor => self.draw_monitor(c, w),
            Kind::About => self.draw_about(c, w),
            Kind::Client(window) => self.draw_client(c, w, window, px),
            Kind::Files | Kind::Editor | Kind::Calculator | Kind::Settings => {
                self.draw_app(c, w, focused)
            }
        }
        c.restore_clip(old);
        // resize grip
        for k in 0..3 {
            let o = 5 + 4 * k;
            c.capsule16(
                (x + ww - 4) * 16,
                (y + wh - 4 - o) * 16,
                (x + ww - 4 - o) * 16,
                (y + wh - 4) * 16,
                24,
                TEXT_FAINT,
                if focused { 150 } else { 70 },
            );
        }
    }

    fn draw_terminal<S: AsRef<[u32]> + AsMut<[u32]>>(
        &self,
        c: &mut Gx<'_, S>,
        w: &Win,
        focused: bool,
    ) {
        let f = &self.fonts.mono;
        let (ox, oy, cols, rows) = Desk::grid_of(w);
        let t = &self.term;
        let shown = t.lines.len().min(rows - 1);
        for (n, (l, err)) in t.lines[t.lines.len() - shown..].iter().enumerate() {
            let col = if *err { TERM_ERR } else { TERM_FG };
            c.draw_text(f, ox, oy + n as i32 * TERM_ROW + 1, l, col, 255);
        }
        // the input line: prompt then input, the tail when longer than the window
        let y = oy + shown as i32 * TERM_ROW;
        let total = t.prompt.chars().count() + t.input.chars().count();
        let skip = (total + 1).saturating_sub(cols);
        let pskip = skip.min(t.prompt.chars().count());
        let prompt: String = t.prompt.chars().skip(pskip).collect();
        let input: String = t.input.chars().skip(skip - pskip).collect();
        let x = c.draw_text(f, ox, y + 1, &prompt, TERM_PROMPT, 255);
        let end = c.draw_text(f, x, y + 1, &input, TERM_INPUT, 255);
        if self.caret_on || !focused {
            c.rect_a(
                end,
                y + 2,
                8,
                TERM_ROW - 4,
                TERM_FG,
                if focused { 190 } else { 80 },
            );
        }
    }

    fn draw_monitor<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>, w: &Win) {
        let f = &self.fonts;
        let (x0, mut y) = (w.x + PAD, w.y + TITLE_H + PAD);
        let right = w.x + w.w - PAD;
        for (i, (label, value)) in monitor_rows(&self.stats).iter().enumerate() {
            c.text_row(&f.ui, x0, y, ROW, label, TEXT_DIM);
            c.text_right(&f.ui_bold, right, y, ROW, value, TEXT);
            if i < 3 {
                c.rect_a(x0, y + ROW - 1, right - x0, 1, rgb(255, 255, 255), 14);
            }
            y += ROW;
        }
        y += 8;
        let track = (right - x0).max(8);
        for (i, (label, value, frac)) in monitor_bars(&self.stats).iter().enumerate() {
            c.text_row(&f.small, x0, y, 20, label, TEXT_DIM);
            c.text_right(&f.small, right, y, 20, value, TEXT_DIM);
            let by = y + 24;
            c.rrect_aa(x0, by, track, 8, 4, rgb(255, 255, 255), 28, Corners::ALL);
            let fw = (track as i64 * *frac as i64 / 1000) as i32;
            if fw > 0 {
                let (c0, c1) = if i == 0 {
                    (rgb(96, 224, 168), GOOD)
                } else {
                    (ACCENT, ACCENT_DEEP)
                };
                c.rrect_grad_aa(x0, by, fw.max(8), 8, 4, c0, c1, 255, Corners::ALL);
            }
            y += 44;
        }
    }

    fn draw_about<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>, w: &Win) {
        let f = &self.fonts;
        let (x0, mut y) = (w.x + PAD, w.y + TITLE_H + PAD);
        c.rrect_grad_aa(x0, y, 56, 56, 14, ACCENT, ACCENT_DEEP, 255, Corners::ALL);
        let gw = c.measure_q6(&f.display, "F");
        c.draw_text_q6(
            &f.display,
            (x0 + 28) * Q6 - gw / 2,
            y + 12,
            "F",
            rgb(255, 255, 255),
            255,
        );
        let tx = x0 + 56 + PAD;
        c.draw_text(&f.display, tx, y + 4, "Ferrite OS", TEXT, 255);
        let ver = format!("Version {}", self.version);
        c.draw_text(&f.ui, tx, y + 36, &ver, TEXT_DIM, 255);
        y += 56 + 24;
        for (label, lines) in about_rows(f, self.scale, w.w) {
            c.draw_text(&f.ui, x0, y + 2, label, TEXT_FAINT, 255);
            for (n, l) in lines.iter().enumerate() {
                c.draw_text(
                    &f.ui,
                    x0 + ABOUT_LABEL_W,
                    y + 2 + n as i32 * ABOUT_LINE,
                    l,
                    TEXT,
                    255,
                );
            }
            y += lines.len() as i32 * ABOUT_LINE + 8;
        }
    }
}
