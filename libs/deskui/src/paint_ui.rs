//! Painting of the session chrome: top bar and tray, quick settings, user menu, window switcher
//! and the login / lock screen. Positions come from [crate::layout].
use crate::desk::{Desk, Mode, Net, Popup};
use crate::gx::Gx;
use crate::layout::{R, UserItem};
use crate::login::Field;
use crate::theme::*;
use alloc::{format, string::String};
use audio::View;
use gfx::{Corners, Font, rgb};
use power::{Charge, Mains};

/// Pixels to 1/16 pixel units.
const fn f16(v: i32) -> i32 {
    v * 16
}

fn white(a: u32) -> (u32, u32) {
    (rgb(255, 255, 255), a)
}

impl Desk {
    pub(crate) fn draw_bar<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>) {
        let f = &self.fonts;
        let b = self.bar_layout();
        c.rect_a(0, 0, self.w, TOP_BAR, 0, 120);
        c.rect_a(0, TOP_BAR - 1, self.w, 1, rgb(255, 255, 255), 22);
        c.rrect_grad_aa(PAD, 8, 16, 16, 5, ACCENT, ACCENT_DEEP, 255, Corners::ALL);
        let x = c.text_row(&f.ui_bold, PAD + 16 + 8, 0, TOP_BAR, "Ferrite", TEXT);
        if let Some(top) = self.wins.iter().rev().find(|w| !w.is_minimized()) {
            c.text_row(&f.ui, x + 16, 0, TOP_BAR, &top.title, TEXT_DIM);
        }
        // date and time (or the uptime, labelled as such when there is no usable RTC)
        c.text_right(
            &f.ui,
            b.clock_right,
            0,
            TOP_BAR,
            &self.wall.bar_text(),
            TEXT,
        );
        // the status tray
        let hot = self.popup == Popup::Quick;
        self.pill(c, b.tray, hot);
        self.net_icon(c, b.net);
        self.volume_icon(c, b.vol);
        self.power_item(c, b.power);
        if let (Some(u), Some(user)) = (b.user, self.user()) {
            self.pill(c, u, self.popup == Popup::User);
            c.text_row(&f.ui_bold, u.0 + 12, u.1, u.3, &user.name, TEXT);
            // a small down chevron
            let (cx, cy) = (u.0 + u.2 - 14, u.1 + u.3 / 2);
            c.capsule16(
                f16(cx - 3),
                f16(cy - 1),
                f16(cx),
                f16(cy + 2),
                28,
                TEXT_DIM,
                255,
            );
            c.capsule16(
                f16(cx),
                f16(cy + 2),
                f16(cx + 3),
                f16(cy - 1),
                28,
                TEXT_DIM,
                255,
            );
        }
    }

    fn pill<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>, r: R, active: bool) {
        let (col, a) = white(if active { 46 } else { 20 });
        c.rrect_aa(r.0, r.1, r.2, r.3, r.3 / 2, col, a, Corners::ALL);
    }

    fn net_icon<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>, r: R) {
        let base = r.1 + r.3 / 2 + 7;
        let (lit, slash) = match self.stats.net {
            Net::Up { .. } => (3, false),
            Net::NoLease => (1, false),
            Net::NoDevice => (0, true),
        };
        for i in 0..3 {
            let h = 6 + 4 * i;
            let col = if i < lit { TEXT } else { TEXT_FAINT };
            let a = if i < lit { 255 } else { 110 };
            c.rrect_aa(r.0 + 3 + i * 5, base - h, 4, h, 1, col, a, Corners::ALL);
        }
        if slash {
            c.capsule16(
                f16(r.0 + 2),
                f16(base - 14),
                f16(r.0 + 18),
                f16(base),
                28,
                TEXT_DIM,
                255,
            );
        }
    }

    fn volume_icon<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>, r: R) {
        let cy = r.1 + r.3 / 2;
        let x = r.0 + 2;
        let (col, a, slash, waves) = match self.volume() {
            View::Unavailable => (TEXT_FAINT, 130, true, false),
            View::Muted { .. } => (TEXT_DIM, 255, true, false),
            View::Level { .. } => (TEXT, 255, false, true),
        };
        c.rect_a(x, cy - 3, 4, 6, col, a);
        c.capsule16(f16(x + 4), f16(cy - 3), f16(x + 9), f16(cy - 7), 24, col, a);
        c.capsule16(f16(x + 4), f16(cy + 3), f16(x + 9), f16(cy + 7), 24, col, a);
        c.capsule16(f16(x + 9), f16(cy - 7), f16(x + 9), f16(cy + 7), 24, col, a);
        if waves {
            c.capsule16(
                f16(x + 12),
                f16(cy - 3),
                f16(x + 12),
                f16(cy + 3),
                22,
                col,
                a,
            );
            c.capsule16(
                f16(x + 15),
                f16(cy - 6),
                f16(x + 15),
                f16(cy + 6),
                22,
                col,
                a,
            );
        }
        if slash {
            c.capsule16(
                f16(x + 1),
                f16(cy - 8),
                f16(x + 17),
                f16(cy + 8),
                28,
                ERROR,
                255,
            );
        }
    }

    fn power_item<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>, r: R) {
        let f = &self.fonts.ui;
        match self.power.battery {
            None => {
                // no battery exists (QEMU): say so with "AC" when mains is up, a dim "?" otherwise
                let (t, col) = match self.power.mains {
                    Mains::Online => ("AC", TEXT_DIM),
                    Mains::Offline => ("!", WARN),
                    Mains::Unknown => ("?", TEXT_FAINT),
                };
                c.text_row(f, r.0, r.1, r.3, t, col);
            }
            Some(b) => {
                let cy = r.1 + r.3 / 2;
                c.rrect_stroke(r.0, cy - 6, 22, 12, 3, 1, TEXT, 220, Corners::ALL);
                c.rect_a(r.0 + 22, cy - 3, 2, 6, TEXT, 220);
                let fill = 18 * b.percent() as i32 / 100;
                let col = if b.is_low() {
                    ERROR
                } else if b.charge != Charge::Discharging {
                    GOOD
                } else {
                    TEXT
                };
                if fill > 0 {
                    c.rrect_aa(r.0 + 2, cy - 4, fill, 8, 1, col, 255, Corners::ALL);
                }
                c.text_row(f, r.0 + 30, r.1, r.3, &format!("{}%", b.percent()), TEXT);
            }
        }
    }

    pub(crate) fn draw_popup<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>) {
        match self.popup {
            Popup::None => {}
            Popup::Quick => self.draw_quick(c),
            Popup::User => self.draw_user_menu(c),
            Popup::Confirm(item) => self.draw_confirm(c, item),
        }
    }

    fn draw_confirm<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>, item: UserItem) {
        let f = &self.fonts;
        let l = self.confirm_layout();
        self.panel(c, l.panel);
        c.text_row(
            &f.ui_bold,
            l.title.0,
            l.title.1,
            l.title.3,
            "Unsaved changes",
            TEXT,
        );
        let what = if self.mode() != Mode::Login && self.editor().unsaved() {
            "The Text Editor has changes that were not saved."
        } else {
            "A Text Editor still holds text from a session that ended."
        };
        let ask = format!("{} anyway and lose them?", item.label());
        for (r, text, col) in [(l.lines[0], what, TEXT_DIM), (l.lines[1], &ask, TEXT_DIM)] {
            c.draw_text_fit(&f.small, r.0, r.1, r.2, text, col, 255);
        }
        for (r, label, fill) in [
            (l.cancel, "Cancel", TITLE_ON),
            (l.proceed, item.label(), rgb(150, 60, 60)),
        ] {
            c.rrect_aa(r.0, r.1, r.2, r.3, 10, fill, 255, Corners::ALL);
            c.text_centered(
                &f.ui_bold,
                r.0 + r.2 / 2,
                r.1 + (r.3 - c.lh(&f.ui_bold)) / 2,
                label,
                TEXT,
            );
        }
    }

    fn panel<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>, r: R) {
        c.shadow_soft(r.0, r.1, r.2, r.3, 14, 8, 24, 140);
        c.rrect_aa(r.0, r.1, r.2, r.3, 14, rgb(24, 26, 38), 240, Corners::ALL);
        c.rrect_stroke(
            r.0,
            r.1,
            r.2,
            r.3,
            14,
            1,
            rgb(255, 255, 255),
            44,
            Corners::ALL,
        );
    }

    fn draw_quick<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>) {
        let f = &self.fonts;
        let q = self.quick_layout();
        self.panel(c, q.panel);
        c.text_row(
            &f.ui_bold,
            q.title.0,
            q.title.1,
            q.title.3,
            "Quick settings",
            TEXT,
        );
        let net = match self.stats.net {
            Net::Up { ip } => format!("Connected, {}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
            Net::NoLease => String::from("Waiting for a DHCP lease"),
            Net::NoDevice => String::from("No network device"),
        };
        let mut power = String::new();
        let _ = self.power.describe(&mut power);
        let rows = [
            ("Network", net, q.net),
            ("Power", power, q.power),
            ("Clock", String::from(self.wall.source_label()), q.clock),
        ];
        for (label, value, r) in rows {
            c.text_row(&f.ui, r.0, r.1, r.3, label, TEXT_DIM);
            let vx = r.0 + 72;
            c.draw_text_fit(
                &f.ui,
                vx,
                r.1 + (r.3 - c.lh(&f.ui)) / 2,
                r.2 - 72,
                &value,
                TEXT,
                255,
            );
        }
        // volume
        let r = q.vol_row;
        c.text_row(&f.ui, r.0, r.1, r.3, "Volume", TEXT_DIM);
        let (txt, level, enabled) = match self.volume() {
            View::Unavailable => (String::from("No audio device"), 0, false),
            View::Muted { volume } => (format!("Muted ({volume}%)"), volume as i32, true),
            View::Level { volume } => (format!("{volume}%"), volume as i32, true),
        };
        c.text_right(
            &f.ui_bold,
            r.0 + r.2,
            r.1,
            r.3,
            &txt,
            if enabled { TEXT } else { TEXT_FAINT },
        );
        let s = q.slider;
        let ty = s.1 + s.3 / 2 - 3;
        c.rrect_aa(
            s.0,
            ty,
            s.2,
            6,
            3,
            rgb(255, 255, 255),
            if enabled { 40 } else { 18 },
            Corners::ALL,
        );
        if enabled && level > 0 {
            let w = (s.2 * level / 100).max(6);
            let col = if matches!(self.volume(), View::Muted { .. }) {
                TEXT_FAINT
            } else {
                ACCENT
            };
            c.rrect_aa(s.0, ty, w, 6, 3, col, 255, Corners::ALL);
            c.disc16(f16(s.0 + w), f16(ty + 3), f16(7), TEXT, 255);
        } else if enabled {
            c.disc16(f16(s.0), f16(ty + 3), f16(7), TEXT, 255);
        }
        let m = q.mute;
        c.rrect_aa(
            m.0,
            m.1,
            m.2,
            m.3,
            8,
            rgb(255, 255, 255),
            if enabled { 30 } else { 12 },
            Corners::ALL,
        );
        let label = if matches!(self.volume(), View::Muted { .. }) {
            "Unmute"
        } else {
            "Mute"
        };
        c.text_centered(
            &f.small,
            m.0 + m.2 / 2,
            m.1 + (m.3 - c.lh(&f.small)) / 2,
            label,
            if enabled { TEXT } else { TEXT_FAINT },
        );
    }

    fn draw_user_menu<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>) {
        let f = &self.fonts;
        let m = self.menu_layout();
        self.panel(c, m.panel);
        if let Some(u) = self.user() {
            c.text_row(
                &f.ui_bold,
                m.header.0 + 16,
                m.header.1 + 8,
                24,
                &u.name,
                TEXT,
            );
            let sub = if u.cred.is_root() {
                format!("uid {} (administrator)", u.cred.uid())
            } else {
                format!("uid {}", u.cred.uid())
            };
            c.text_row(
                &f.small,
                m.header.0 + 16,
                m.header.1 + 30,
                20,
                &sub,
                TEXT_DIM,
            );
        }
        c.rect_a(
            m.panel.0 + 12,
            m.header.1 + 52,
            m.panel.2 - 24,
            1,
            rgb(255, 255, 255),
            24,
        );
        for (it, r) in &m.items {
            if *it == UserItem::Shutdown {
                c.rect_a(
                    m.panel.0 + 12,
                    r.1 - 5,
                    m.panel.2 - 24,
                    1,
                    rgb(255, 255, 255),
                    24,
                );
            }
            c.text_row(&f.ui, r.0 + 8, r.1, r.3, it.label(), TEXT);
        }
    }

    pub(crate) fn draw_switcher<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>) {
        let Some(sel) = self.switcher_state() else {
            return;
        };
        let f = &self.fonts;
        let (panel, cells) = self.switcher_layout();
        self.panel(c, panel);
        let n = self.wins.len();
        for (k, cell) in cells.iter().enumerate() {
            // cell k shows the window k places from the top of the stack
            let Some(w) = n.checked_sub(1 + k).and_then(|i| self.wins.get(i)) else {
                continue;
            };
            if k == sel {
                c.rrect_aa(
                    cell.0,
                    cell.1,
                    cell.2,
                    cell.3,
                    10,
                    ACCENT_DEEP,
                    255,
                    Corners::ALL,
                );
            } else {
                c.rrect_aa(
                    cell.0,
                    cell.1,
                    cell.2,
                    cell.3,
                    10,
                    rgb(255, 255, 255),
                    16,
                    Corners::ALL,
                );
            }
            let tcol = if k == sel { rgb(255, 255, 255) } else { TEXT };
            let lh = c.lh(&f.ui_bold);
            c.draw_text_fit(
                &f.ui_bold,
                cell.0 + 10,
                cell.1 + 10,
                cell.2 - 20,
                &w.title,
                tcol,
                255,
            );
            if w.is_minimized() {
                c.draw_text(
                    &f.small,
                    cell.0 + 10,
                    cell.1 + 10 + lh + 2,
                    "minimised",
                    if k == sel { TEXT } else { TEXT_DIM },
                    255,
                );
            }
        }
    }

    pub(crate) fn draw_login_screen<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>) {
        let f = &self.fonts;
        let l = self.login_layout();
        let locked = self.mode() == Mode::Locked;
        let busy = self.login.pending.is_some();
        if let Some((cx, ty, dy)) = l.clock {
            let (big, small) = self.wall.big_text();
            c.text_centered(&f.display, cx, ty, &big, TEXT);
            c.text_centered(&f.ui, cx, dy, &small, TEXT_DIM);
        }
        let card = l.card;
        c.shadow_soft(card.0, card.1, card.2, card.3, 20, 10, 32, 150);
        c.rrect_aa(
            card.0,
            card.1,
            card.2,
            card.3,
            20,
            rgb(24, 26, 38),
            225,
            Corners::ALL,
        );
        c.rrect_stroke(
            card.0,
            card.1,
            card.2,
            card.3,
            20,
            1,
            rgb(255, 255, 255),
            40,
            Corners::ALL,
        );
        // avatar: a disc with the initial
        let (ax, ay, ar) = l.avatar;
        c.rrect_grad_aa(
            ax - ar,
            ay - ar,
            2 * ar,
            2 * ar,
            ar,
            ACCENT,
            ACCENT_DEEP,
            255,
            Corners::ALL,
        );
        let who = if locked {
            self.user().map(|u| u.name.as_str()).unwrap_or("")
        } else {
            self.login.name.as_str()
        };
        let initial: String = who
            .chars()
            .next()
            .map(|ch| ch.to_ascii_uppercase())
            .into_iter()
            .collect();
        if !initial.is_empty() {
            c.text_centered(
                &f.display,
                ax,
                ay - c.lh(&f.display) / 2,
                &initial,
                rgb(255, 255, 255),
            );
        }
        if locked {
            c.text_centered(
                &f.ui_bold,
                l.name.0 + l.name.2 / 2,
                l.name.1 + (l.name.3 - c.lh(&f.ui_bold)) / 2,
                who,
                TEXT,
            );
        } else {
            for (i, r) in &l.chips {
                let on = self.login.selected() == Some(*i);
                if on {
                    c.rrect_aa(r.0, r.1, r.2, r.3, r.3 / 2, ACCENT_DEEP, 255, Corners::ALL);
                } else {
                    c.rrect_aa(
                        r.0,
                        r.1,
                        r.2,
                        r.3,
                        r.3 / 2,
                        rgb(255, 255, 255),
                        22,
                        Corners::ALL,
                    );
                }
                c.text_centered(
                    &f.ui,
                    r.0 + r.2 / 2,
                    r.1 + (r.3 - c.lh(&f.ui)) / 2,
                    &self.login.users[*i],
                    if on { rgb(255, 255, 255) } else { TEXT },
                );
            }
            self.field(
                c,
                l.name,
                &self.login.name,
                "User name",
                false,
                self.login.focus == Field::Name && !busy,
            );
        }
        self.field(
            c,
            l.pass,
            "",
            "Password",
            true,
            (self.login.focus == Field::Password || locked) && !busy,
        );
        // the sign-in button
        let b = l.button;
        let setup = self.login.setup() && !locked;
        let label = match (busy, locked, setup) {
            (true, _, false) => "Signing in...",
            (true, _, true) => "Saving...",
            (false, true, _) => "Unlock",
            (false, false, true) => "Set password",
            (false, false, false) => "Sign in",
        };
        c.rrect_grad_aa(
            b.0,
            b.1,
            b.2,
            b.3,
            10,
            ACCENT,
            ACCENT_DEEP,
            if busy { 150 } else { 255 },
            Corners::ALL,
        );
        c.text_centered(
            &f.ui_bold,
            b.0 + b.2 / 2,
            b.1 + (b.3 - c.lh(&f.ui_bold)) / 2,
            label,
            rgb(255, 255, 255),
        );
        if locked {
            let r = l.logout;
            c.rrect_aa(r.0, r.1, r.2, r.3, 10, rgb(255, 255, 255), 20, Corners::ALL);
            c.text_centered(
                &f.ui,
                r.0 + r.2 / 2,
                r.1 + (r.3 - c.lh(&f.ui)) / 2,
                "Log out",
                TEXT,
            );
        }
        // the message
        let n = l.notice;
        let (text, col) = match self.login.notice {
            Some(notice) => (
                notice.text(self.now_ms),
                match notice {
                    crate::login::Notice::PasswordSet => TEXT,
                    n if n.is_lock() => WARN,
                    _ => ERROR,
                },
            ),
            None if locked => (String::from("Enter your password to unlock"), TEXT_FAINT),
            None if setup && self.login.confirming() => {
                (String::from("Type the password again"), TEXT_FAINT)
            }
            None if setup => (
                String::from("No password is set yet. Choose one for root"),
                TEXT_FAINT,
            ),
            None => (
                String::from("Choose an account and enter its password"),
                TEXT_FAINT,
            ),
        };
        self.centered_fit(c, &f.ui, n, &text, col);
        if !locked {
            for (r, label) in [(l.shutdown, "Shut down"), (l.restart, "Restart")] {
                c.shadow_soft(r.0, r.1, r.2, r.3, 12, 4, 12, 70);
                c.rrect_aa(r.0, r.1, r.2, r.3, 12, rgb(24, 26, 38), 220, Corners::ALL);
                c.rrect_stroke(
                    r.0,
                    r.1,
                    r.2,
                    r.3,
                    12,
                    1,
                    rgb(255, 255, 255),
                    40,
                    Corners::ALL,
                );
                c.text_centered(
                    &f.ui,
                    r.0 + r.2 / 2,
                    r.1 + (r.3 - c.lh(&f.ui)) / 2,
                    label,
                    TEXT,
                );
            }
        }
        c.text_row(
            &f.small,
            PAD,
            self.h - 28,
            20,
            &format!("Ferrite OS {}", self.version),
            TEXT_FAINT,
        );
    }

    fn centered_fit<S: AsRef<[u32]> + AsMut<[u32]>>(
        &self,
        c: &mut Gx<'_, S>,
        font: &Font<'_>,
        r: R,
        text: &str,
        col: u32,
    ) {
        let tw = self.tw(font, text);
        let y = r.1 + (r.3 - c.lh(font)) / 2;
        if tw <= r.2 {
            c.text_centered(font, r.0 + r.2 / 2, y, text, col);
        } else {
            c.draw_text_fit(font, r.0, y, r.2, text, col, 255);
        }
    }

    /// A text field; the password field shows dots for the characters typed.
    fn field<S: AsRef<[u32]> + AsMut<[u32]>>(
        &self,
        c: &mut Gx<'_, S>,
        r: R,
        text: &str,
        hint: &str,
        secret: bool,
        focused: bool,
    ) {
        let f = &self.fonts.ui;
        c.rrect_aa(r.0, r.1, r.2, r.3, 10, rgb(14, 15, 21), 255, Corners::ALL);
        if focused {
            c.rrect_stroke(r.0, r.1, r.2, r.3, 10, 2, ACCENT, 255, Corners::ALL);
        } else {
            c.rrect_stroke(
                r.0,
                r.1,
                r.2,
                r.3,
                10,
                1,
                rgb(255, 255, 255),
                40,
                Corners::ALL,
            );
        }
        let ty = r.1 + (r.3 - c.lh(f)) / 2;
        let mut end = r.0 + 14;
        if secret {
            let n = self.login.dots();
            if n == 0 {
                c.draw_text(f, r.0 + 14, ty, hint, TEXT_FAINT, 255);
            } else {
                let fit = ((r.2 - 28) / 12).max(1) as usize;
                let shown = n.min(fit);
                for i in 0..shown {
                    c.disc16(
                        f16(r.0 + 14 + 5 + i as i32 * 12),
                        f16(r.1 + r.3 / 2),
                        f16(4),
                        TEXT,
                        255,
                    );
                }
                end = r.0 + 14 + shown as i32 * 12;
            }
        } else if text.is_empty() {
            c.draw_text(f, r.0 + 14, ty, hint, TEXT_FAINT, 255);
        } else {
            // a long name stays inside its field, which is all a keystroke repaints
            let old = c.push_clip(r.0 + 2, r.1, r.2 - 4, r.3);
            end = c.draw_text(f, r.0 + 14, ty, text, TEXT, 255);
            c.restore_clip(old);
            end = end.min(r.0 + r.2 - 14);
        }
        if focused && self.caret_on {
            c.rect_a(end + 1, r.1 + 8, 1, r.3 - 16, TEXT, 200);
        }
    }
}
