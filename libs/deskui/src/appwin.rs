//! The contents of the application windows (Files, Editor, Calculator, Settings): layout, painting,
//! mouse and keyboard handling, and the plumbing that turns their file requests into numbered
//! requests the kernel sends to the session daemon and routes the replies back.
//!
//! The logic of each application is the host-tested `apps` crate; this module only draws it and maps
//! input onto it.
use crate::desk::{Desk, Key, Kind, Mods, Win};
use crate::gx::Gx;
use crate::theme::*;
use alloc::{format, string::String, vec::Vec};
use apps::calc::{Calculator, KEYPAD};
use apps::editor::Editor;
use apps::files::{Act, Files};
use apps::settings::{self, Settings};
use apps::xfer::EIO;
use deskproto::{FsRep, FsReq};
use gfx::{Corners, rgb};

type R = (i32, i32, i32, i32);

fn hit(r: R, x: i32, y: i32) -> bool {
    x >= r.0 && x < r.0 + r.2 && y >= r.1 && y < r.1 + r.3
}

/// The state of every application plus the file requests in flight.
pub(crate) struct AppState {
    pub calc: Calculator,
    pub editor: Editor,
    pub files: Files,
    pub settings: Settings,
    out: Vec<(u32, FsReq)>,
    inflight: Vec<(u32, Kind)>,
    next_id: u32,
}

fn untitled(home: &str) -> Editor {
    let mut e = Editor::untitled(&apps::files::join(home, "untitled.txt"));
    e.set_home(home);
    e
}

impl AppState {
    pub fn new(home: &str, settings: Settings) -> AppState {
        AppState {
            calc: Calculator::new(),
            editor: untitled(home),
            files: Files::new(home),
            settings,
            out: Vec::new(),
            inflight: Vec::new(),
            next_id: 1,
        }
    }

    fn queue(&mut self, k: Kind, r: FsReq) {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.inflight.push((id, k));
        self.out.push((id, r));
    }
}

// ---- layout ---------------------------------------------------------------------------------

const BTN_H: i32 = 28;
const GAP: i32 = 8;
const KEY_H: i32 = 44;
const DISPLAY_H: i32 = 56;
const FILE_ROW: i32 = 24;

fn content(w: &Win) -> (i32, i32) {
    (w.x, w.y + TITLE_H)
}

/// Size of a new window of an application kind, in logical pixels.
pub(crate) fn app_size(k: Kind) -> (i32, i32) {
    match k {
        Kind::Files => (560, 420),
        Kind::Editor => (640, 440),
        Kind::Calculator => (
            272,
            TITLE_H + PAD + DISPLAY_H + 12 + 5 * KEY_H + 4 * GAP + PAD,
        ),
        Kind::Settings => (440, 232),
        Kind::Terminal | Kind::Monitor | Kind::About | Kind::Client(_) => (0, 0),
    }
}

fn calc_layout(w: &Win) -> (R, Vec<(&'static str, R)>) {
    let (cx, cy) = content(w);
    let width = w.w - 2 * PAD;
    let display = (cx + PAD, cy + PAD, width, DISPLAY_H);
    let bw = (width - 3 * GAP) / 4;
    let y0 = cy + PAD + DISPLAY_H + 12;
    let mut keys = Vec::new();
    for (r, row) in KEYPAD.iter().enumerate() {
        for (c, label) in row.iter().enumerate() {
            keys.push((
                *label,
                (
                    cx + PAD + c as i32 * (bw + GAP),
                    y0 + r as i32 * (KEY_H + GAP),
                    bw,
                    KEY_H,
                ),
            ));
        }
    }
    (display, keys)
}

struct FilesLayout {
    buttons: [(&'static str, R); 4],
    path: R,
    list: R,
    rows: usize,
    status: R,
}

fn files_layout(w: &Win) -> FilesLayout {
    let (cx, cy) = content(w);
    let labels = ["Up", "New folder", "Delete", "Refresh"];
    let widths = [56, 104, 80, 80];
    let mut x = cx + PAD;
    let buttons = core::array::from_fn(|i| {
        let r = (x, cy + 8, widths[i], BTN_H);
        x += widths[i] + GAP;
        (labels[i], r)
    });
    let path = (cx + PAD, cy + 8 + BTN_H + 8, w.w - 2 * PAD, FILE_ROW);
    let list_y = path.1 + FILE_ROW + 4;
    let status_h = 28;
    let list_h = (w.y + w.h - status_h - list_y).max(FILE_ROW);
    FilesLayout {
        buttons,
        path,
        list: (cx + PAD, list_y, w.w - 2 * PAD, list_h),
        rows: (list_h / FILE_ROW).max(1) as usize,
        status: (cx, w.y + w.h - status_h, w.w, status_h),
    }
}

/// (x, y, columns, rows) of the editor's text area, and its status line.
fn editor_layout(w: &Win) -> (R, usize, usize, R) {
    let (cx, cy) = content(w);
    let status_h = 28;
    let cols = ((w.w - 2 * PAD) / 8).max(1) as usize;
    let rows = ((w.h - TITLE_H - 8 - status_h) / TERM_ROW).max(1) as usize;
    (
        (cx + PAD, cy + 8, cols as i32 * 8, rows as i32 * TERM_ROW),
        cols,
        rows,
        (cx, w.y + w.h - status_h, w.w, status_h),
    )
}

fn settings_rows(w: &Win) -> Vec<(settings::Switch, R)> {
    let (cx, cy) = content(w);
    settings::ALL
        .iter()
        .enumerate()
        .map(|(i, (s, _))| {
            (
                *s,
                (
                    cx + PAD,
                    cy + PAD + 4 * ROW + 16 + i as i32 * 36,
                    w.w - 2 * PAD,
                    32,
                ),
            )
        })
        .collect()
}

fn size_text(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{} KiB", n / 1024)
    } else {
        format!("{} MiB", n / (1024 * 1024))
    }
}

// ---- painting -------------------------------------------------------------------------------

fn button<S: AsRef<[u32]> + AsMut<[u32]>>(
    c: &mut Gx<'_, S>,
    f: &gfx::Font<'_>,
    r: R,
    label: &str,
    fill: u32,
    on: bool,
) {
    c.rrect_aa(
        r.0,
        r.1,
        r.2,
        r.3,
        8,
        fill,
        if on { 255 } else { 110 },
        Corners::ALL,
    );
    c.rrect_stroke(
        r.0,
        r.1,
        r.2,
        r.3,
        8,
        1,
        rgb(255, 255, 255),
        28,
        Corners::ALL,
    );
    let ty = r.1 + (r.3 - c.lh(f)) / 2;
    c.text_centered(
        f,
        r.0 + r.2 / 2,
        ty,
        label,
        if on { TEXT } else { TEXT_FAINT },
    );
}

impl Desk {
    pub(crate) fn draw_app<S: AsRef<[u32]> + AsMut<[u32]>>(
        &self,
        c: &mut Gx<'_, S>,
        w: &Win,
        focused: bool,
    ) {
        match w.kind {
            Kind::Calculator => self.draw_calc(c, w),
            Kind::Files => self.draw_files(c, w),
            Kind::Editor => self.draw_editor(c, w, focused),
            Kind::Settings => self.draw_settings(c, w),
            Kind::Terminal | Kind::Monitor | Kind::About | Kind::Client(_) => {}
        }
    }

    fn draw_calc<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>, w: &Win) {
        let f = &self.fonts;
        let a = &self.apps.calc;
        let (disp, keys) = calc_layout(w);
        c.rrect_aa(
            disp.0,
            disp.1,
            disp.2,
            disp.3,
            8,
            TERM_BG,
            255,
            Corners::ALL,
        );
        let (text, col) = match &a.shown {
            Some(Err(e)) => (e.message(), ERROR),
            _ => (a.expr.clone(), TEXT),
        };
        let tx = if text.is_empty() {
            String::from("0")
        } else {
            text
        };
        let col = if a.expr.is_empty() && a.shown.is_none() {
            TEXT_FAINT
        } else {
            col
        };
        c.text_right(&f.display, disp.0 + disp.2 - 12, disp.1, disp.3, &tx, col);
        for (label, r) in keys {
            let fill = match label {
                "=" => ACCENT_DEEP,
                "C" => rgb(150, 60, 60),
                "/" | "*" | "-" | "+" | "(" | ")" => TITLE_ON,
                _ => BODY_DIM,
            };
            button(c, &f.ui_bold, r, label, fill, true);
        }
    }

    fn draw_files<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>, w: &Win) {
        let f = &self.fonts;
        let fl = &self.apps.files;
        let l = files_layout(w);
        let idle = !fl.busy();
        for (label, r) in l.buttons {
            let usable = idle && (label != "Delete" || fl.selected().is_some());
            button(c, &f.small, r, label, TITLE_ON, usable);
        }
        c.rrect_aa(
            l.path.0,
            l.path.1,
            l.path.2,
            l.path.3,
            6,
            TERM_BG,
            255,
            Corners::ALL,
        );
        c.draw_text_fit(
            &f.ui,
            l.path.0 + 8,
            l.path.1 + 2,
            l.path.2 - 16,
            &fl.cwd,
            TEXT,
            255,
        );
        let old = c.push_clip(l.list.0, l.list.1, l.list.2, l.list.3);
        for (n, e) in fl.entries.iter().skip(fl.top).take(l.rows).enumerate() {
            let y = l.list.1 + n as i32 * FILE_ROW;
            if fl.sel == Some(fl.top + n) {
                c.rrect_aa(l.list.0, y, l.list.2, FILE_ROW, 6, ACCENT, 90, Corners::ALL);
            }
            if e.dir {
                c.rrect_aa(l.list.0 + 8, y + 7, 16, 11, 3, WARN, 255, Corners::ALL);
            } else {
                c.rrect_aa(
                    l.list.0 + 10,
                    y + 5,
                    12,
                    15,
                    2,
                    TEXT_FAINT,
                    255,
                    Corners::ALL,
                );
            }
            let right = l.list.0 + l.list.2 - 8;
            if !e.dir {
                c.text_right(&f.small, right, y, FILE_ROW, &size_text(e.size), TEXT_DIM);
            }
            c.draw_text_fit(
                &f.ui,
                l.list.0 + 34,
                y + 2,
                l.list.2 - 120,
                &e.name,
                TEXT,
                255,
            );
        }
        c.restore_clip(old);
        c.rect(l.status.0, l.status.1, l.status.2, 1, SEPARATOR);
        c.draw_text_fit(
            &f.small,
            l.status.0 + PAD,
            l.status.1 + 6,
            l.status.2 - 2 * PAD,
            &fl.status,
            TEXT_DIM,
            255,
        );
    }

    fn draw_editor<S: AsRef<[u32]> + AsMut<[u32]>>(
        &self,
        c: &mut Gx<'_, S>,
        w: &Win,
        focused: bool,
    ) {
        let f = &self.fonts;
        let e = &self.apps.editor;
        let (area, cols, rows, status) = editor_layout(w);
        let (top, left) = e.view(rows, cols);
        for (n, line) in e.lines().iter().skip(top).take(rows).enumerate() {
            let shown: String = line
                .chars()
                .skip(left)
                .take(cols)
                .map(|ch| if ch == '\t' { ' ' } else { ch })
                .collect();
            c.draw_text(
                &f.mono,
                area.0,
                area.1 + n as i32 * TERM_ROW + 1,
                &shown,
                TERM_FG,
                255,
            );
        }
        if e.row >= top && e.row < top + rows && e.col >= left && e.col <= left + cols {
            let x = area.0 + (e.col - left) as i32 * 8;
            let y = area.1 + (e.row - top) as i32 * TERM_ROW;
            c.rect_a(
                x,
                y + 2,
                2,
                TERM_ROW - 4,
                TERM_INPUT,
                if focused { 230 } else { 90 },
            );
        }
        c.rect(status.0, status.1, status.2, 1, SEPARATOR);
        let mark = if e.dirty { " *" } else { "" };
        let line = format!(
            "{}{mark}   {}   Ln {}, Col {}   Ctrl+S saves",
            e.path,
            e.status,
            e.row + 1,
            e.col + 1
        );
        c.draw_text_fit(
            &f.small,
            status.0 + PAD,
            status.1 + 6,
            status.2 - 2 * PAD,
            &line,
            TEXT_DIM,
            255,
        );
    }

    fn draw_settings<S: AsRef<[u32]> + AsMut<[u32]>>(&self, c: &mut Gx<'_, S>, w: &Win) {
        let f = &self.fonts;
        let (cx, cy) = content(w);
        let right = w.x + w.w - PAD;
        let user = match self.user() {
            Some(u) => format!("{} (uid {})", u.name, u.cred.uid()),
            None => String::from("nobody"),
        };
        let display = format!(
            "{}x{}{}",
            self.w * self.scale,
            self.h * self.scale,
            if self.scale > 1 { " @2x" } else { "" }
        );
        let rows = [
            ("Account", user),
            ("Display", display),
            ("Keyboard", String::from("US layout")),
            ("Version", String::from(self.version)),
        ];
        for (i, (k, v)) in rows.iter().enumerate() {
            let y = cy + PAD + i as i32 * ROW;
            c.text_row(&f.ui, cx + PAD, y, ROW, k, TEXT_DIM);
            c.text_right(&f.ui_bold, right, y, ROW, v, TEXT);
        }
        for (s, r) in settings_rows(w) {
            let label = settings::ALL
                .iter()
                .find(|(x, _)| *x == s)
                .map_or("", |(_, l)| *l);
            c.rrect_aa(r.0, r.1, r.2, r.3, 8, BODY_DIM, 255, Corners::ALL);
            c.text_row(&f.ui, r.0 + 12, r.1, r.3, label, TEXT);
            let on = self.apps.settings.get(s);
            let (tx, ty, tw, th) = (r.0 + r.2 - 52, r.1 + 6, 40, 20);
            c.rrect_aa(
                tx,
                ty,
                tw,
                th,
                10,
                if on { GOOD } else { BTN_OFF },
                255,
                Corners::ALL,
            );
            let kx = if on { tx + tw - th + 2 } else { tx + 2 };
            c.disc16(
                (kx + th / 2 - 2) * 16,
                (ty + th / 2) * 16,
                8 * 16,
                rgb(255, 255, 255),
                255,
            );
        }
        c.text_row(
            &f.small,
            cx + PAD,
            w.y + w.h - 28,
            24,
            "Settings last until the desktop restarts.",
            TEXT_FAINT,
        );
    }

    // ---- input ------------------------------------------------------------------------------

    /// A press inside the content of an application window (not on the title bar).
    pub(crate) fn app_click(&mut self, k: Kind, mx: i32, my: i32) {
        let Some(w) = self.wins.iter().rev().find(|w| w.kind == k).cloned() else {
            return;
        };
        match k {
            Kind::Calculator => {
                let (_, keys) = calc_layout(&w);
                if let Some((label, _)) = keys.into_iter().find(|(_, r)| hit(*r, mx, my)) {
                    self.apps.calc.press(label);
                }
            }
            Kind::Files => {
                let l = files_layout(&w);
                if let Some((label, _)) = l.buttons.iter().find(|(_, r)| hit(*r, mx, my)) {
                    let req = match *label {
                        "Up" => self.apps.files.go_up(),
                        "New folder" => self.apps.files.new_folder(),
                        "Delete" => self.apps.files.delete_selected(),
                        _ => self.apps.files.refresh(),
                    };
                    if let Some(r) = req {
                        self.apps.queue(Kind::Files, r);
                    }
                } else if hit(l.list, mx, my) {
                    let i = self.apps.files.top + ((my - l.list.1) / FILE_ROW) as usize;
                    if i < self.apps.files.entries.len() {
                        // a second press on the selected entry opens it
                        if self.apps.files.sel == Some(i) {
                            self.files_activate();
                        } else {
                            self.apps.files.select(i);
                        }
                    }
                }
            }
            Kind::Settings => {
                for (s, r) in settings_rows(&w) {
                    if hit(r, mx, my) {
                        self.apps.settings.toggle(s);
                    }
                }
            }
            Kind::Editor | Kind::Terminal | Kind::Monitor | Kind::About | Kind::Client(_) => {}
        }
        self.damage_kind(k);
    }

    fn files_activate(&mut self) {
        match self.apps.files.activate() {
            Act::Nothing => {}
            Act::Request(r) => self.apps.queue(Kind::Files, r),
            Act::Edit(path) => self.edit_file(&path),
        }
    }

    /// Opens `path` in the editor, unless that would drop unsaved changes.
    fn edit_file(&mut self, path: &str) {
        let ed = &mut self.apps.editor;
        if ed.dirty || ed.busy() {
            self.apps.files.status =
                "The Editor has unsaved changes: save them there first (Ctrl+S)".into();
            return;
        }
        let r = ed.open(path);
        self.apps.queue(Kind::Editor, r);
        self.open(Kind::Editor);
    }

    /// A key for the focused application window; true when it was used.
    pub(crate) fn app_key(&mut self, key: Key, m: Mods) -> bool {
        let Some(k) = self.top_kind() else {
            return false;
        };
        if let Kind::Client(window) = k {
            self.key_client(window, key, m);
            return true;
        }
        let used = match k {
            Kind::Calculator => match key {
                Key::Char(c) if !m.ctrl => self.apps.calc.type_char(c) || c == '=',
                Key::Enter => {
                    self.apps.calc.equals();
                    true
                }
                Key::Backspace => {
                    self.apps.calc.backspace();
                    true
                }
                Key::Escape => {
                    self.apps.calc.clear();
                    true
                }
                _ => false,
            },
            Kind::Files => self.files_key(key, m),
            Kind::Editor => self.editor_key(key, m),
            Kind::Settings => match key {
                Key::Enter | Key::Char(' ') => {
                    self.apps.settings.toggle(settings::Switch::BlinkingCursor);
                    true
                }
                _ => false,
            },
            Kind::Terminal | Kind::Monitor | Kind::About | Kind::Client(_) => false,
        };
        if used {
            // '=' typed as a key evaluates (the keypad has the same button)
            if k == Kind::Calculator && key == Key::Char('=') {
                self.apps.calc.equals();
            }
            self.damage_kind(k);
        }
        used
    }

    fn files_key(&mut self, key: Key, m: Mods) -> bool {
        let rows = self
            .wins
            .iter()
            .rev()
            .find(|w| w.kind == Kind::Files)
            .map_or(1, |w| files_layout(w).rows);
        let req = match key {
            Key::Up | Key::Down => {
                self.apps.files.select_next(key == Key::Down);
                self.apps.files.scroll_to_selection(rows);
                None
            }
            Key::Enter => {
                self.files_activate();
                None
            }
            Key::Backspace => self.apps.files.go_up(),
            Key::Delete => self.apps.files.delete_selected(),
            Key::Char('n') if m.ctrl => self.apps.files.new_folder(),
            Key::Char('r') if m.ctrl => self.apps.files.refresh(),
            _ => return false,
        };
        if let Some(r) = req {
            self.apps.queue(Kind::Files, r);
        }
        true
    }

    fn editor_key(&mut self, key: Key, m: Mods) -> bool {
        let (rows, cols) = self
            .wins
            .iter()
            .rev()
            .find(|w| w.kind == Kind::Editor)
            .map_or((1, 1), |w| {
                let (_, cols, rows, _) = editor_layout(w);
                (rows, cols)
            });
        let e = &mut self.apps.editor;
        match key {
            Key::Char('s') if m.ctrl => {
                if let Ok(r) = e.save() {
                    self.apps.queue(Kind::Editor, r);
                }
            }
            Key::Char(c) if !m.ctrl => {
                e.type_char(c);
            }
            Key::Enter => e.newline(),
            Key::Backspace => e.backspace(),
            Key::Delete => e.delete(),
            Key::Tab => e.tab(),
            Key::Left => e.left(),
            Key::Right => e.right(),
            Key::Up => e.up(),
            Key::Down => e.down(),
            Key::Home => e.home(),
            Key::End => e.end(),
            Key::PageUp => e.page(rows, false),
            Key::PageDown => e.page(rows, true),
            _ => return false,
        }
        self.apps.editor.scroll_to_cursor(rows, cols);
        true
    }

    // ---- files and sessions -----------------------------------------------------------------

    pub fn calculator(&self) -> &Calculator {
        &self.apps.calc
    }

    pub fn editor(&self) -> &Editor {
        &self.apps.editor
    }

    pub fn files(&self) -> &Files {
        &self.apps.files
    }

    pub fn settings(&self) -> &Settings {
        &self.apps.settings
    }

    /// The file requests the applications made since the last call, each with the number its
    /// reply must carry back to [`Desk::fs_reply`].
    pub fn take_fs_requests(&mut self) -> Vec<(u32, FsReq)> {
        core::mem::take(&mut self.apps.out)
    }

    /// Hands the file service's answer to the application that asked. A reply for a request nobody
    /// waits for (the session ended meanwhile) is dropped.
    pub fn fs_reply(&mut self, id: u32, rep: FsRep) {
        let Some(i) = self.apps.inflight.iter().position(|(n, _)| *n == id) else {
            return;
        };
        let (_, k) = self.apps.inflight.remove(i);
        let next = match k {
            Kind::Files => self.apps.files.reply(rep),
            Kind::Editor => self.apps.editor.reply(rep),
            _ => None,
        };
        if let Some(r) = next {
            self.apps.queue(k, r);
        }
        self.damage_kind(k);
    }

    /// Answers every request in flight with an error (the session daemon is gone).
    pub fn fs_abort(&mut self) {
        let ids: Vec<u32> = self.apps.inflight.iter().map(|(n, _)| *n).collect();
        self.apps.out.clear();
        for id in ids {
            self.fs_reply(id, FsRep::Err(EIO));
        }
    }

    /// A user signed in: the applications start fresh in their home directory.
    pub fn session_started(&mut self, home: &str) {
        let s = self.apps.settings;
        // request numbers go on counting, so a late answer to the old session matches nothing
        let next_id = self.apps.next_id;
        self.apps = AppState::new(home, s);
        self.apps.next_id = next_id;
        if let Some(mut editor) = self.take_kept_editor() {
            editor.set_home(home);
            self.apps.editor = editor;
            self.open(Kind::Editor);
        }
    }

    /// Called when the Files window opens: read the folder again.
    pub(crate) fn app_opened(&mut self, k: Kind) {
        if k == Kind::Files && !self.apps.files.busy() {
            if let Some(r) = self.apps.files.refresh() {
                self.apps.queue(Kind::Files, r);
            }
            self.damage_kind(k);
        }
    }

    /// Whether the cursor in the terminal blinks (a setting).
    pub(crate) fn blink_enabled(&self) -> bool {
        self.apps.settings.blinking_cursor
    }
}
