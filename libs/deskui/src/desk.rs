//! Window manager state: windows, focus, pointer, grabs, timers, popups, the session screens and
//! damage tracking.
use crate::clock::Wall;
use crate::gx::Gx;
use crate::layout::{R, UserItem, contains, grow, union};
use crate::login::{Asked, Field, Login, Notice, Pending, Secret};
use crate::paint::{monitor_bars, monitor_rows, monitor_strips};
use crate::term::TermBuf;
use crate::theme::*;
use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use audio::{AudioDevice, Mixer, NoDevice};
use authd::argon2::ZERO_BLOCK;
use authd::auth::Authenticator;
use gfx::{Fonts, Pointer};
use perm::Cred;
use power::PowerSupply;
use wm::proto::{BTN_LEFT, PointerKind};
use wm::server::WindowId;
use wm::{Rect, Region};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Terminal,
    Monitor,
    About,
    Files,
    Editor,
    Calculator,
    Settings,
    /// A window of a program, by the window server's number: the program draws the contents.
    Client(WindowId),
}

impl Kind {
    /// The title of a window of the desktop's own; a program names its windows itself.
    pub const fn title(self) -> &'static str {
        match self {
            Kind::Client(_) => "",
            Kind::Terminal => "Terminal",
            Kind::Monitor => "System Monitor",
            Kind::About => "About Ferrite",
            Kind::Files => "Files",
            Kind::Editor => "Text Editor",
            Kind::Calculator => "Calculator",
            Kind::Settings => "Settings",
        }
    }
}

/// The dock entries: label, the app it opens (`None` = not available yet).
pub const DOCK: [(&str, Option<Kind>); 7] = [
    ("Terminal", Some(Kind::Terminal)),
    ("Monitor", Some(Kind::Monitor)),
    ("About", Some(Kind::About)),
    ("Files", Some(Kind::Files)),
    ("Editor", Some(Kind::Editor)),
    ("Settings", Some(Kind::Settings)),
    ("Calculator", Some(Kind::Calculator)),
];

/// A program the dock starts, next to the desktop's own applications.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Launcher {
    /// The name the program is started by.
    pub app: String,
    /// What the dock calls it.
    pub label: String,
}

/// What a place in the dock stands for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum DockItem<'a> {
    Own(&'static str, Option<Kind>),
    App(&'a Launcher),
}

/// Something a program's window has to be told, in the order it happened. Positions are in the
/// window's own buffer pixels.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WinInput {
    Focus {
        window: WindowId,
        gained: bool,
    },
    Key {
        window: WindowId,
        key: Key,
        mods: Mods,
        pressed: bool,
    },
    Pointer {
        window: WindowId,
        kind: PointerKind,
        at: (i32, i32),
        buttons: u8,
    },
    /// The user pressed the close button.
    Close {
        window: WindowId,
    },
}

/// Most keys that count as held at once; a press beyond that is passed on without its release.
const MAX_HELD: usize = 16;

#[derive(Clone, Debug)]
pub struct Win {
    pub kind: Kind,
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub title: String,
    /// The program behind a [`Kind::Client`] window; empty for the desktop's own.
    pub app: String,
    pub pid: u32,
    restore: Option<(i32, i32, i32, i32)>, // set while maximised
    minimized: bool,
}

impl Win {
    pub fn is_maximized(&self) -> bool {
        self.restore.is_some()
    }
    /// Hidden in the dock: not painted, not clickable, never focused.
    pub fn is_minimized(&self) -> bool {
        self.minimized
    }
    fn contains(&self, px: i32, py: i32) -> bool {
        !self.minimized
            && px >= self.x
            && px < self.x + self.w
            && py >= self.y
            && py < self.y + self.h
    }
    /// The part a program draws, in logical pixels: everything inside the frame below the title.
    pub fn content(&self) -> R {
        (
            self.x + 1,
            self.y + TITLE_H,
            self.w - 2,
            self.h - TITLE_H - 1,
        )
    }
    /// Whether a point is on the grip that resizes the window.
    fn on_grip(&self, px: i32, py: i32) -> bool {
        px >= self.x + self.w - GRIP && py >= self.y + self.h - GRIP
    }
}

#[derive(Clone, Copy, Debug)]
enum Grab {
    None,
    Move(i32, i32),
    Size(i32, i32),
    /// The button went down in a program's window, which gets the pointer until it is up again.
    Client(WindowId),
}

/// What the screen shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    /// The login screen: nobody is signed in.
    Login,
    Desktop,
    /// The lock screen: a session exists but its windows are hidden until the user authenticates.
    Locked,
}

/// The popup open under the top bar.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Popup {
    None,
    /// Quick settings (network, power, clock, volume).
    Quick,
    /// The user menu (lock, log out, shut down, restart).
    User,
    /// Asks before this log out, shut down or restart throws away unsaved Editor text. Modal, and
    /// shown on the login and lock screens too.
    Confirm(UserItem),
}

/// Network state for the tray, from the kernel's network stack.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Net {
    /// No network interface exists.
    #[default]
    NoDevice,
    /// An interface exists but has no lease yet (or lost it).
    NoLease,
    Up {
        ip: [u8; 4],
    },
}

/// What the desktop tells its owner (the compositor) happened.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Event {
    /// Someone signed in: start their session.
    LoggedIn {
        name: String,
        cred: Cred,
    },
    /// A name and password to check (only after [`Desk::set_remote_auth`]); the answer goes to
    /// [`Desk::auth_result`]. `unlock` means the attempt is made on the lock screen: the session
    /// exists already.
    Authenticate {
        name: String,
        password: Secret,
        unlock: bool,
    },
    /// The system's first password was chosen (only after [`Desk::set_remote_auth`]); the answer
    /// goes to [`Desk::setup_result`].
    SetPassword {
        password: Secret,
    },
    /// The session ended (its Terminal must be dropped).
    LoggedOut,
    Locked,
    Unlocked,
    Shutdown,
    Restart,
    /// The user started the program of this name from the dock.
    Launch(String),
}

/// Who checks what is typed into the login and lock screens.
enum Checker {
    /// Nobody: there is no login screen.
    None,
    /// The desktop itself, against an account database it was given (tests, previews).
    Local(Box<Authenticator>),
    /// The desktop's owner: attempts go out as events and the answers come back.
    Remote,
}

/// The signed-in user.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SessionUser {
    pub name: String,
    pub cred: Cred,
}

/// A key as the desktop sees it (the kernel maps scancodes to these).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Key {
    Char(char),
    Enter,
    Backspace,
    Tab,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    Delete,
    PageUp,
    PageDown,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Mods {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
}

/// System numbers shown by the System Monitor and the tray; gathered by the kernel once a second.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub uptime_s: u64,
    pub frames_used: usize,
    pub frames_total: usize,
    pub heap_used_kib: usize,
    pub heap_total_kib: usize,
    pub tasks: usize,
    /// Frames the desktop has repainted (filled in by [`Desk::tick`]).
    pub redraws: u64,
    pub screen_w: u32,
    pub screen_h: u32,
    pub scale: u32,
    /// Seconds since 1970 from the real-time clock; 0 when there is none.
    pub unix_time: u64,
    pub net: Net,
}

/// `HH:MM:SS`.
pub fn fmt_uptime(secs: u64) -> String {
    format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

/// Kibibytes as "812 KiB" or "12.5 MiB" (one decimal, rounded down).
pub fn fmt_mib(kib: usize) -> String {
    if kib < 1024 {
        format!("{kib} KiB")
    } else {
        format!("{}.{} MiB", kib / 1024, (kib % 1024) * 10 / 1024)
    }
}

fn rc(x: i32, y: i32, w: i32, h: i32) -> Rect {
    Rect::new(x, y, w.max(0) as u32, h.max(0) as u32)
}

fn rr(r: R) -> Rect {
    rc(r.0, r.1, r.2, r.3)
}

fn inflate(r: (i32, i32, i32, i32), m: i32) -> Rect {
    rc(r.0 - m, r.1 - m, r.2 + 2 * m, r.3 + 2 * m)
}

type WSnap = (Kind, (i32, i32, i32, i32), bool);

/// What the login or lock screen's form shows; compared before and after an event to damage only
/// the parts that changed.
#[derive(PartialEq)]
struct FormLook {
    mode: Mode,
    name: String,
    dots: usize,
    focus: Field,
    notice: Option<Notice>,
    busy: bool,
    /// The first password was typed once and is wanted again.
    confirming: bool,
}

#[derive(PartialEq)]
struct Snap {
    wins: Vec<WSnap>,
    cursor: (i32, i32),
    hover: Option<usize>,
}

/// The Alt-Tab switcher: `sel` counts windows from the top of the stack (0 = the focused one).
struct Switcher {
    sel: usize,
}

pub struct Desk {
    pub w: i32,
    pub h: i32,
    pub scale: i32,
    pub(crate) wins: Vec<Win>, // last = top
    pub(crate) mx: i32,
    pub(crate) my: i32,
    grab: Grab,
    pub term: TermBuf,
    pub(crate) apps: crate::appwin::AppState,
    /// Editors that held unsaved text when their user's session ended by itself, by user name.
    /// Each goes back to that user at their next sign-in.
    kept: Vec<(String, apps::editor::Editor)>,
    pub(crate) fonts: Fonts,
    pub(crate) pointer: Pointer,
    pub(crate) version: &'static str,
    pub(crate) stats: Stats,
    pub(crate) caret_on: bool,
    pub(crate) clock_s: u64,
    pub(crate) wall: Wall,
    pub(crate) now_ms: u64,
    next_pid: u32,
    damage: Region,
    /// Frames repainted since boot.
    pub frames: u64,
    mode: Mode,
    pub(crate) popup: Popup,
    user: Option<SessionUser>,
    auth: Checker,
    pub(crate) login: Login,
    events: Vec<Event>,
    switcher: Option<Switcher>,
    mixer: Mixer<Box<dyn AudioDevice>>,
    supply: Box<dyn PowerSupply>,
    pub(crate) power: power::Status,
    launchers: Vec<Launcher>,
    /// What the programs' windows have not been told yet.
    win_input: Vec<WinInput>,
    /// The program's window that was told it has the focus, and the one the pointer is over with
    /// the last position it was told.
    client_focus: Option<WindowId>,
    client_hover: Option<(WindowId, (i32, i32))>,
    /// Keys a window was told are down.
    held: Vec<(WindowId, Key)>,
    /// How often the user pressed a key or the button: a program that was slow to start must not
    /// take the focus from someone who has gone on working.
    activity: u64,
    opened: i32,
}

impl Desk {
    /// The device-size fonts of a UI scale (1 or 2); any other scale is a programming error.
    fn fonts_for(scale: i32) -> Fonts {
        Fonts::for_scale(scale).unwrap_or_else(|| panic!("unsupported UI scale {scale} (1 or 2)"))
    }

    fn pointer_for(scale: i32) -> Pointer {
        Pointer::for_scale(scale).unwrap_or_else(|| panic!("unsupported UI scale {scale} (1 or 2)"))
    }

    /// A desktop of `w` x `h` logical pixels drawn on a canvas `scale` (1 or 2) times larger. It
    /// starts in desktop mode with no session; call [`Desk::set_authenticator`] and
    /// [`Desk::begin_login`] to start at the login screen.
    pub fn new(w: i32, h: i32, scale: i32, version: &'static str) -> Self {
        let supply: Box<dyn PowerSupply> = Box::new(power::QemuVirt);
        let mut d = Desk {
            w,
            h,
            scale,
            wins: Vec::new(),
            mx: w / 2,
            my: h / 2,
            grab: Grab::None,
            term: TermBuf::new(),
            apps: crate::appwin::AppState::new("/", apps::settings::Settings::default()),
            kept: Vec::new(),
            fonts: Self::fonts_for(scale),
            pointer: Self::pointer_for(scale),
            version,
            stats: Stats::default(),
            caret_on: true,
            clock_s: 0,
            wall: Wall::Uptime(0),
            now_ms: 0,
            next_pid: 100,
            damage: Region::new(rc(0, 0, w, h), 8),
            frames: 0,
            mode: Mode::Desktop,
            popup: Popup::None,
            user: None,
            auth: Checker::None,
            login: Login::new(Vec::new()),
            events: Vec::new(),
            switcher: None,
            mixer: Mixer::new(Box::new(NoDevice)),
            power: supply.status(),
            supply,
            launchers: Vec::new(),
            win_input: Vec::new(),
            client_focus: None,
            client_hover: None,
            held: Vec::new(),
            activity: 0,
            opened: 0,
        };
        d.stats.scale = scale as u32;
        d.stats.screen_w = (w * scale) as u32;
        d.stats.screen_h = (h * scale) as u32;
        d.open_default_windows();
        d.damage_all();
        d
    }

    fn open_default_windows(&mut self) {
        self.open(Kind::About);
        self.open(Kind::Monitor);
        self.open(Kind::Terminal);
    }

    pub fn fonts(&self) -> &Fonts {
        &self.fonts
    }

    // ---- session ---------------------------------------------------------------------------

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn user(&self) -> Option<&SessionUser> {
        self.user.as_ref()
    }

    pub fn popup(&self) -> Popup {
        self.popup
    }

    /// Installs the account database the login screen checks against. The accounts that can sign
    /// in (those with a password hash) become the buttons on the login screen.
    pub fn set_authenticator(&mut self, auth: Authenticator) {
        let users = auth
            .db()
            .users()
            .iter()
            .filter(|u| u.hash.is_some())
            .map(|u| u.name.clone())
            .collect();
        self.login = Login::new(users);
        self.auth = Checker::Local(Box::new(auth));
    }

    /// Leaves the checking of passwords to the desktop's owner: an attempt is reported as
    /// [`Event::Authenticate`] and waits for [`Desk::auth_result`]. No accounts are offered until
    /// [`Desk::set_accounts`] names them.
    pub fn set_remote_auth(&mut self) {
        self.login = Login::new(Vec::new());
        self.auth = Checker::Remote;
    }

    /// The accounts to offer on the login screen. With `setup`, no account has a password yet and
    /// the screen asks for one to be chosen ([`Event::SetPassword`]).
    pub fn set_accounts(&mut self, users: Vec<String>, setup: bool) {
        if !matches!(self.auth, Checker::Remote) {
            return;
        }
        self.login.set_accounts(users, setup);
        self.damage_all();
    }

    /// Takes the form out of service: no account is offered, nothing can be typed or submitted and
    /// `why` stays on the screen. Shutting down and restarting still work. A session that is open
    /// is ended (its unsaved Editor text is kept, as when its shell exits).
    pub fn close_login(&mut self, why: Notice) {
        if !matches!(self.auth, Checker::Remote) {
            return;
        }
        self.logout();
        self.login.closed = Some(why);
        self.login.set_accounts(Vec::new(), false);
        self.login.reset();
        self.login.name.clear();
        self.damage_all();
    }

    /// Puts a form that [Desk::close_login] took out of service back into service, for the accounts
    /// that are set next.
    pub fn reopen_login(&mut self) {
        if self.login.closed.take().is_some() {
            self.login.reset();
            self.damage_all();
        }
    }

    /// Replaces the audio device behind the volume control.
    pub fn set_audio(&mut self, dev: Box<dyn AudioDevice>) {
        self.mixer = Mixer::new(dev);
        self.damage_all();
    }

    /// Replaces the power-supply provider (read once a second).
    pub fn set_power_supply(&mut self, supply: Box<dyn PowerSupply>) {
        self.power = supply.status();
        self.supply = supply;
        self.damage_all();
    }

    pub fn volume_view(&self) -> audio::View {
        self.mixer.view()
    }

    pub fn power_status(&self) -> power::Status {
        self.power
    }

    /// What the bar's clock shows.
    pub fn wall(&self) -> Wall {
        self.wall
    }

    /// Shows the login screen. Refused when no account database was installed: a login screen that
    /// cannot check anything would be a door without a lock.
    pub fn begin_login(&mut self) -> Result<(), NoAccounts> {
        if matches!(self.auth, Checker::None) {
            return Err(NoAccounts);
        }
        self.user = None;
        self.mode = Mode::Login;
        self.popup = Popup::None;
        self.switcher = None;
        self.login.reset();
        self.wins.clear();
        self.damage_all();
        Ok(())
    }

    /// The accounts offered on the login screen.
    pub fn login_users(&self) -> &[String] {
        &self.login.users
    }

    /// The text in the login form's user name field.
    pub fn login_name(&self) -> &str {
        &self.login.name
    }

    /// How many characters the password field holds (never the characters themselves).
    pub fn login_password_len(&self) -> usize {
        self.login.password_len()
    }

    /// The message under the login form.
    pub fn login_notice(&self) -> Option<Notice> {
        self.login.notice
    }

    /// Whether a sign-in attempt is waiting to be checked or being checked.
    pub fn login_busy(&self) -> bool {
        self.login.pending.is_some()
    }

    /// Starts a session for `name` without asking for a password. For the scene renderer and tests
    /// only: the kernel signs users in through the login screen.
    pub fn adopt_session_unchecked(&mut self, name: &str, cred: Cred) {
        self.user = Some(SessionUser {
            name: name.into(),
            cred,
        });
        self.mode = Mode::Desktop;
        self.damage_all();
    }

    /// Takes the events that happened since the last call.
    pub fn take_events(&mut self) -> Vec<Event> {
        core::mem::take(&mut self.events)
    }

    /// Locks the screen (no-op unless a user is signed in).
    pub fn lock(&mut self) {
        if self.mode != Mode::Desktop || self.user.is_none() {
            return;
        }
        self.mode = Mode::Locked;
        self.popup = Popup::None;
        self.switcher = None;
        self.grab = Grab::None;
        self.login.reset();
        self.events.push(Event::Locked);
        self.damage_all();
    }

    /// Ends the session and shows the login screen. This is for a session that ends without the
    /// user having been asked (its shell exited): unsaved Editor text is kept for that user's next
    /// sign-in. Logging out from the menu or the lock screen asks first and then discards it.
    pub fn logout(&mut self) {
        if matches!(self.auth, Checker::None) {
            return;
        }
        let Some(u) = &self.user else {
            return;
        };
        if self.apps.editor.unsaved() {
            let name = u.name.clone();
            let mut editor =
                core::mem::replace(&mut self.apps.editor, apps::editor::Editor::new("/"));
            editor.interrupted();
            self.kept.retain(|(n, _)| *n != name);
            self.kept.push((name, editor));
        }
        self.end_session();
    }

    /// Gives the signed-in user back the Editor text their previous session left unsaved.
    pub(crate) fn take_kept_editor(&mut self) -> Option<apps::editor::Editor> {
        let name = &self.user.as_ref()?.name;
        let i = self.kept.iter().position(|(n, _)| n == name)?;
        Some(self.kept.remove(i).1)
    }

    /// Whether going ahead with `item` would throw away unsaved Editor text.
    fn loses_text(&self, item: UserItem) -> bool {
        match item {
            UserItem::Lock => false,
            UserItem::Logout => self.apps.editor.unsaved(),
            UserItem::Shutdown | UserItem::Restart => {
                self.apps.editor.unsaved() || !self.kept.is_empty()
            }
        }
    }

    /// Does what the user asked for, or first asks them when unsaved text would be lost.
    fn leave(&mut self, item: UserItem) {
        if self.loses_text(item) {
            self.set_popup(Popup::Confirm(item));
        } else {
            self.leave_now(item);
        }
    }

    fn leave_now(&mut self, item: UserItem) {
        match item {
            UserItem::Lock => self.lock(),
            UserItem::Logout => self.end_session(),
            UserItem::Shutdown => self.request_power(false),
            UserItem::Restart => self.request_power(true),
        }
    }

    /// A press while the question about unsaved text is up.
    fn click_confirm(&mut self, item: UserItem) {
        let (mx, my) = (self.mx, self.my);
        let l = self.confirm_layout();
        if contains(l.proceed, mx, my) {
            self.set_popup(Popup::None);
            self.leave_now(item);
        } else if contains(l.cancel, mx, my) || !contains(l.panel, mx, my) {
            self.set_popup(Popup::None);
        }
    }

    /// The question takes every key: Escape and Enter both answer "Cancel".
    fn key_confirm(&mut self, key: Key) {
        if matches!(key, Key::Escape | Key::Enter) {
            self.set_popup(Popup::None);
        }
    }

    fn end_session(&mut self) {
        if self.user.is_none() || matches!(self.auth, Checker::None) {
            return;
        }
        self.user = None;
        self.session_started("/"); // forget the signed-in user's applications
        self.events.push(Event::LoggedOut);
        // begin_login only fails without an authenticator, checked above
        let _ = self.begin_login();
    }

    fn request_power(&mut self, restart: bool) {
        self.events.push(if restart {
            Event::Restart
        } else {
            Event::Shutdown
        });
    }

    // ---- geometry ------------------------------------------------------------------------

    /// The area maximised windows fill.
    pub fn max_rect(&self) -> (i32, i32, i32, i32) {
        (
            0,
            TOP_BAR,
            self.w,
            (self.h - TOP_BAR - DOCK_AREA).max(MIN_WIN_H),
        )
    }

    /// Where a window of `kind` opens: side by side when the screen is wide enough, otherwise
    /// cascaded; always inside the screen and clear of the dock when it fits.
    pub fn slot(&self, kind: Kind) -> (i32, i32, i32, i32) {
        let f = &self.fonts;
        let (aw, ah) = crate::paint::about_size(f, self.scale);
        let (mw, mh) = crate::paint::monitor_size();
        let y0 = TOP_BAR + 24;
        let area_h = (self.h - DOCK_AREA - y0).max(MIN_WIN_H);
        let right_w = aw.max(mw);
        let wide = self.w >= 3 * 24 + right_w + 480;
        let (tw, th, tx) = if wide {
            ((self.w - 72 - right_w).min(760), area_h.min(560), 24)
        } else {
            ((self.w - 48).clamp(MIN_WIN_W, 760), area_h.min(440), 24)
        };
        let col_x = tx + tw + 24;
        let (x, y, w, h) = match kind {
            Kind::Terminal => (tx, y0, tw, th),
            Kind::Monitor if wide => (col_x, y0, mw, mh),
            Kind::About if wide => (col_x, y0 + mh + 24, aw, ah),
            Kind::Monitor => (self.w - mw - 24, y0 + 32, mw, mh),
            Kind::About => (24 + 32, y0 + 64, aw, ah),
            Kind::Files | Kind::Editor | Kind::Calculator | Kind::Settings => {
                // cascaded, each kind at its own offset so they do not hide each other
                let (w, h) = crate::appwin::app_size(kind);
                let n = match kind {
                    Kind::Files => 0,
                    Kind::Editor => 1,
                    Kind::Calculator => 2,
                    _ => 3,
                };
                (96 + 36 * n, y0 + 24 + 28 * n, w, h)
            }
            Kind::Client(_) => self.cascade((MIN_WIN_W, MIN_WIN_H)),
        };
        self.fit((x, y, w, h))
    }

    /// Where the next program's window of this size opens.
    fn cascade(&self, (w, h): (i32, i32)) -> R {
        let n = self.opened % 8;
        (72 + 32 * n, TOP_BAR + 32 + 28 * n, w, h)
    }

    /// Moves and shrinks a new window's frame so that it is on the screen and clear of the dock.
    fn fit(&self, (x, y, w, h): R) -> R {
        let w = w.min(self.w - 16).max(MIN_WIN_W.min(self.w - 16));
        let h = h
            .min(self.h - TOP_BAR - 24)
            .max(MIN_WIN_H.min(self.h - TOP_BAR - 24));
        let x = x.clamp(8, (self.w - w - 8).max(8));
        let y = y.clamp(TOP_BAR + 8, (self.h - h - DOCK_AREA).max(TOP_BAR + 8));
        (x, y, w, h)
    }

    /// Keeps a window inside the screen: size capped, title bar always reachable.
    fn clamp_win(&mut self, i: usize) {
        let (sw, sh) = (self.w, self.h);
        let win = &mut self.wins[i];
        win.w = win.w.min(sw - 16).max(MIN_WIN_W.min(sw - 16));
        win.h = win
            .h
            .min(sh - TOP_BAR - 24)
            .max(MIN_WIN_H.min(sh - TOP_BAR - 24));
        win.x = win.x.clamp(-(win.w - 90), sw - 90);
        win.y = win.y.clamp(TOP_BAR, (sh - 40).max(TOP_BAR));
    }

    fn fit_max(&mut self, i: usize) {
        let (x, y, w, h) = self.max_rect();
        let win = &mut self.wins[i];
        (win.x, win.y, win.w, win.h) = (x, y, w, h);
    }

    /// Frame rectangle of dock icon `i` (not lifted).
    pub fn dock_icon(&self, i: usize) -> (i32, i32, i32, i32) {
        let (px, py, ..) = self.dock_panel();
        (
            px + DOCK_PAD + i as i32 * (DOCK_ICON + DOCK_GAP),
            py + DOCK_PAD,
            DOCK_ICON,
            DOCK_ICON,
        )
    }

    /// The dock's background panel.
    pub fn dock_panel(&self) -> (i32, i32, i32, i32) {
        let n = self.dock_len() as i32;
        let w = n * DOCK_ICON + (n - 1) * DOCK_GAP + 2 * DOCK_PAD;
        ((self.w - w) / 2, self.h - DOCK_BOTTOM - DOCK_H, w, DOCK_H)
    }

    /// Places in the dock.
    pub fn dock_len(&self) -> usize {
        DOCK.len() + self.launchers.len()
    }

    pub(crate) fn dock_item(&self, i: usize) -> Option<DockItem<'_>> {
        match DOCK.get(i) {
            Some((name, kind)) => Some(DockItem::Own(name, *kind)),
            None => self.launchers.get(i - DOCK.len()).map(DockItem::App),
        }
    }

    /// The topmost window a place in the dock stands for; one that is not minimised comes first.
    pub(crate) fn dock_win(&self, item: DockItem<'_>) -> Option<&Win> {
        let of = |w: &&Win| match item {
            DockItem::Own(_, kind) => Some(w.kind) == kind,
            DockItem::App(l) => matches!(w.kind, Kind::Client(_)) && w.app == l.app,
        };
        let mut all = self.wins.iter().rev().filter(of);
        let first = all.clone().next();
        all.find(|w| !w.minimized).or(first)
    }

    /// The programs the dock offers after the desktop's own applications.
    pub fn set_launchers(&mut self, launchers: Vec<Launcher>) {
        self.launchers = launchers;
        self.damage_all();
    }

    pub(crate) fn dock_hit(&self, x: i32, y: i32) -> Option<usize> {
        (0..self.dock_len()).find(|&i| {
            let (ix, iy, iw, ih) = self.dock_icon(i);
            x >= ix && x < ix + iw && y >= iy - 4 && y < iy + ih
        })
    }

    /// Area redrawn when the dock hover or tooltip changes.
    ///
    /// The tooltip is centred on its icon and as wide as its label, so it can stick out past the
    /// dock panel on either side; the area is the panel's plus every icon's widest possible
    /// tooltip (with its shadow), never a fixed margin.
    fn dock_damage(&self) -> Rect {
        rr(self.dock_area())
    }

    /// Everything the dock paints: its panel and soft shadow (20 px sideways, 26 px down), the
    /// lifted icons and every tooltip. Painting is skipped when the clip misses this area.
    pub(crate) fn dock_area(&self) -> R {
        let (x, y, w, h) = self.dock_panel();
        let mut area = (x - 24, y - 56, w + 48, h + 88);
        for i in 0..self.dock_len() {
            let name = match self.dock_item(i) {
                Some(DockItem::Own(name, _)) => name,
                Some(DockItem::App(l)) => &l.label,
                None => continue,
            };
            let (ix, ..) = self.dock_icon(i);
            let label = format!("{name} (not available yet)");
            let tw = (self.fonts.small.measure(&label) + self.scale - 1) / self.scale + 20;
            let tx = (ix + 28 - tw / 2).clamp(4, (self.w - tw - 4).max(4));
            // the tooltip box plus its soft shadow (10 px blur) on every side
            let tip = (tx - 12, y - 56, tw + 24, 40);
            area = union(area, tip);
        }
        area
    }

    /// The Terminal's text area geometry: (origin x, origin y, columns, rows).
    pub fn term_grid(&self) -> (i32, i32, usize, usize) {
        match self.wins.iter().rev().find(|w| w.kind == Kind::Terminal) {
            Some(w) => Self::grid_of(w),
            None => (0, 0, 80, 24),
        }
    }

    pub(crate) fn grid_of(w: &Win) -> (i32, i32, usize, usize) {
        let cols = ((w.w - 2 * PAD) / 8).max(1) as usize;
        let rows = ((w.h - TITLE_H - 24) / TERM_ROW).max(1) as usize;
        (w.x + PAD, w.y + TITLE_H + 12, cols, rows)
    }

    /// Terminal width in character cells.
    pub fn term_cols(&self) -> usize {
        self.term_grid().2
    }

    pub fn windows(&self) -> &[Win] {
        &self.wins
    }

    fn top_idx(&self) -> Option<usize> {
        self.wins.iter().rposition(|w| !w.minimized)
    }

    /// The focused window's kind: the topmost window that is not minimised, and only while the
    /// desktop (not a login or lock screen) is showing.
    pub fn top_kind(&self) -> Option<Kind> {
        if self.mode != Mode::Desktop {
            return None;
        }
        self.top_idx().map(|i| self.wins[i].kind)
    }

    // ---- damage --------------------------------------------------------------------------

    pub fn damage_rect(&mut self, r: Rect) {
        self.damage.add(r);
    }

    pub fn damage_all(&mut self) {
        self.damage.add(rc(0, 0, self.w, self.h));
    }

    /// Marks a window and its shadow for repaint (for example after its content changed).
    pub fn damage_kind(&mut self, k: Kind) {
        if let Some(w) = self.wins.iter().find(|w| w.kind == k && !w.minimized) {
            let r = inflate((w.x, w.y, w.w, w.h), SHADOW_MARGIN);
            self.damage.add(r);
        }
    }

    /// True when something needs repainting.
    pub fn has_damage(&self) -> bool {
        !self.damage.is_empty()
    }

    fn popup_rect(&self) -> Option<R> {
        match self.popup {
            Popup::None => None,
            Popup::Quick => Some(self.quick_layout().panel),
            Popup::User => Some(self.menu_layout().panel),
            Popup::Confirm(_) => Some(self.confirm_layout().panel),
        }
    }

    /// Damage of a popup panel including its shadow.
    fn damage_popup_area(&mut self) {
        if let Some(r) = self.popup_rect() {
            self.damage.add(rr(grow(r, 40)));
        }
    }

    /// Opens (or closes, when open) the quick-settings popup.
    pub fn toggle_quick(&mut self) {
        let p = if self.popup == Popup::Quick {
            Popup::None
        } else {
            Popup::Quick
        };
        self.set_popup(p);
    }

    /// Opens (or closes, when open) the user menu; no-op without a signed-in user.
    pub fn toggle_user_menu(&mut self) {
        if self.user.is_none() || self.mode != Mode::Desktop {
            return;
        }
        let p = if self.popup == Popup::User {
            Popup::None
        } else {
            Popup::User
        };
        self.set_popup(p);
    }

    fn set_popup(&mut self, p: Popup) {
        if self.popup == p {
            return;
        }
        self.damage_popup_area();
        self.popup = p;
        self.damage_popup_area();
        let bar = rc(0, 0, self.w, TOP_BAR);
        self.damage.add(bar);
    }

    fn snap(&self) -> Snap {
        Snap {
            wins: self
                .wins
                .iter()
                .map(|w| (w.kind, (w.x, w.y, w.w, w.h), w.minimized))
                .collect(),
            cursor: (self.mx, self.my),
            hover: self.dock_hit(self.mx, self.my),
        }
    }

    /// Runs `f` and damages whatever it changed (windows, focus, pointer, dock hover).
    fn tracked<R2>(&mut self, f: impl FnOnce(&mut Self) -> R2) -> R2 {
        let before = self.snap();
        let r = f(self);
        let after = self.snap();
        if before == after {
            return r;
        }
        for (i, w) in before.wins.iter().enumerate() {
            if after.wins.get(i) != Some(w) {
                self.damage.add(inflate(w.1, SHADOW_MARGIN));
            }
        }
        for (i, w) in after.wins.iter().enumerate() {
            if before.wins.get(i) != Some(w) {
                self.damage.add(inflate(w.1, SHADOW_MARGIN));
            }
        }
        // focus moved: both the old and the new top window change their look, and so does the bar
        let top = |s: &Snap| s.wins.iter().rev().find(|w| !w.2).copied();
        let (bt, at) = (top(&before), top(&after));
        if bt.map(|w| w.0) != at.map(|w| w.0) {
            for t in [bt, at].into_iter().flatten() {
                self.damage.add(inflate(t.1, SHADOW_MARGIN));
            }
            self.damage.add(rc(0, 0, self.w, TOP_BAR));
        }
        if before.cursor != after.cursor {
            for (cx, cy) in [before.cursor, after.cursor] {
                let (x, y, w, h) = self.pointer.bounds(cx, cy);
                self.damage.add(rc(x, y, w, h));
            }
        }
        let minimised = |s: &Snap| s.wins.iter().filter(|w| w.2).count();
        if before.wins.len() != after.wins.len() || minimised(&before) != minimised(&after) {
            // a window opened, closed or was minimised: the dock's running-app dots change
            let r = self.dock_damage();
            self.damage.add(r);
        }
        if before.hover != after.hover {
            let r = self.dock_damage();
            self.damage.add(r);
        }
        r
    }

    // ---- input ---------------------------------------------------------------------------

    /// Moves the pointer to absolute logical coordinates (clamped to the screen).
    pub fn pointer_to(&mut self, x: i32, y: i32) {
        self.tracked(|d| {
            d.mx = x.clamp(0, d.w - 1);
            d.my = y.clamp(0, d.h - 1);
            d.apply_grab();
        });
        self.settle();
        if let Some((window, last)) = self.client_hover {
            let at = self.at_in(window).unwrap_or(last);
            if at != last {
                self.client_hover = Some((window, at));
                let buttons = match self.grab {
                    Grab::Client(_) => BTN_LEFT,
                    _ => 0,
                };
                self.win_input.push(WinInput::Pointer {
                    window,
                    kind: PointerKind::Move,
                    at,
                    buttons,
                });
            }
        }
    }

    /// Moves the pointer by a relative amount.
    pub fn pointer_by(&mut self, dx: i32, dy: i32) {
        let (x, y) = (self.mx.saturating_add(dx), self.my.saturating_add(dy));
        self.pointer_to(x, y)
    }

    pub fn pointer(&self) -> (i32, i32) {
        (self.mx, self.my)
    }

    /// Primary button pressed (`true`) or released.
    pub fn button(&mut self, down: bool) {
        self.settle();
        self.activity += u64::from(down);
        self.tracked(|d| {
            if !down {
                if let Grab::Client(window) = d.grab {
                    d.press_client(window, PointerKind::Up);
                }
                d.grab = Grab::None;
            } else {
                match d.mode {
                    Mode::Desktop => d.click(),
                    Mode::Login | Mode::Locked => d.click_login(),
                }
            }
        });
        self.settle();
    }

    // ---- windows of programs -------------------------------------------------------------

    /// The pointer's position in the contents of a program's window, in buffer pixels.
    fn at_in(&self, window: WindowId) -> Option<(i32, i32)> {
        let w = self.client(window)?;
        let (x, y, ..) = w.content();
        Some(((self.mx - x) * self.scale, (self.my - y) * self.scale))
    }

    fn client(&self, window: WindowId) -> Option<&Win> {
        self.wins.iter().find(|w| w.kind == Kind::Client(window))
    }

    fn client_mut(&mut self, window: WindowId) -> Option<&mut Win> {
        (self.wins.iter_mut()).find(|w| w.kind == Kind::Client(window))
    }

    fn press_client(&mut self, window: WindowId, kind: PointerKind) {
        // who gets the press must have heard of the focus and the pointer first
        self.settle();
        if let Some(at) = self.at_in(window) {
            self.client_hover = Some((window, at));
            self.win_input.push(WinInput::Pointer {
                window,
                kind,
                at,
                buttons: if kind == PointerKind::Down {
                    BTN_LEFT
                } else {
                    0
                },
            });
        }
    }

    /// The program's window the pointer belongs to: the one that holds it while the button is
    /// down, else the one whose contents are visible under it.
    fn hovered_client(&self) -> Option<WindowId> {
        if self.mode != Mode::Desktop {
            return None;
        }
        match self.grab {
            Grab::Client(window) => return self.client(window).map(|_| window),
            Grab::Move(..) | Grab::Size(..) => return None,
            Grab::None => {}
        }
        let (x, y) = (self.mx, self.my);
        if self.popup != Popup::None
            || self.switcher.is_some()
            || y < TOP_BAR
            || self.dock_hit(x, y).is_some()
        {
            return None;
        }
        let w = self.wins.iter().rev().find(|w| w.contains(x, y))?;
        match w.kind {
            Kind::Client(window) if contains(w.content(), x, y) && !w.on_grip(x, y) => Some(window),
            _ => None,
        }
    }

    /// Tells the programs' windows whether they have the focus and the pointer, when that changed.
    /// Called before and after everything the user does, so what a window is told is in order.
    fn settle(&mut self) {
        let focus = match self.top_kind() {
            Some(Kind::Client(window)) => Some(window),
            _ => None,
        };
        if focus != self.client_focus {
            if let Some(window) = self.client_focus {
                self.held.retain(|h| h.0 != window);
                self.win_input.push(WinInput::Focus {
                    window,
                    gained: false,
                });
            }
            if let Some(window) = focus {
                self.win_input.push(WinInput::Focus {
                    window,
                    gained: true,
                });
            }
            self.client_focus = focus;
        }
        let hover = self.hovered_client();
        if hover != self.client_hover.map(|h| h.0) {
            if let Some((window, at)) = self.client_hover.take() {
                self.win_input.push(WinInput::Pointer {
                    window,
                    kind: PointerKind::Leave,
                    at,
                    buttons: 0,
                });
            }
            if let Some(window) = hover
                && let Some(at) = self.at_in(window)
            {
                self.client_hover = Some((window, at));
                self.win_input.push(WinInput::Pointer {
                    window,
                    kind: PointerKind::Move,
                    at,
                    buttons: 0,
                });
            }
        }
    }

    /// Takes what the programs' windows are to be told since the last call.
    pub fn take_win_input(&mut self) -> Vec<WinInput> {
        self.settle();
        core::mem::take(&mut self.win_input)
    }

    /// Changes whenever the user presses a key or the button.
    pub fn activity(&self) -> u64 {
        self.activity
    }

    /// The smallest and the largest contents a window can have, in logical pixels.
    pub fn content_limits(&self) -> ((u32, u32), (u32, u32)) {
        let inner = |w: i32, h: i32| ((w - 2).max(1) as u32, (h - TITLE_H - 1).max(1) as u32);
        let (_, _, w, h) = self.fit((0, 0, i32::MAX, i32::MAX));
        (inner(MIN_WIN_W.min(w), MIN_WIN_H.min(h)), inner(w, h))
    }

    /// Opens a program's window with contents of `w` x `h` buffer pixels. Without `focus` it opens
    /// below the window the user is working in.
    pub fn open_client(
        &mut self,
        window: WindowId,
        app: &str,
        title: &str,
        (w, h): (u32, u32),
        focus: bool,
    ) {
        let logical = |v: u32| (v as i32).max(0).div_euclid(self.scale);
        let size = (logical(w) + 2, logical(h) + TITLE_H + 1);
        let (x, y, w, h) = self.fit(self.cascade(size));
        self.opened += 1;
        self.tracked(|d| {
            d.next_pid += 1;
            let win = Win {
                kind: Kind::Client(window),
                x,
                y,
                w,
                h,
                title: title.into(),
                app: app.into(),
                pid: d.next_pid,
                restore: None,
                minimized: false,
            };
            match d.top_idx() {
                Some(top) if !focus => d.wins.insert(top, win),
                _ => d.wins.push(win),
            }
        });
    }

    /// Takes a program's window off the desktop.
    pub fn close_client(&mut self, window: WindowId) {
        self.tracked(|d| {
            if let Some(i) = (d.wins.iter()).position(|w| w.kind == Kind::Client(window)) {
                if Some(i) == d.top_idx() {
                    d.grab = Grab::None; // it was about this window
                }
                d.wins.remove(i);
            }
        });
        self.held.retain(|h| h.0 != window);
        self.win_input.retain(|i| i.window() != window);
        if self.client_focus == Some(window) {
            self.client_focus = None;
        }
        if self.client_hover.is_some_and(|h| h.0 == window) {
            self.client_hover = None;
        }
    }

    pub fn title_client(&mut self, window: WindowId, title: &str) {
        let Some(w) = self.client_mut(window) else {
            return;
        };
        w.title = title.into();
        if !w.minimized {
            let bar = rc(w.x, w.y, w.w, TITLE_H);
            self.damage.add(bar);
        }
        self.damage.add(rc(0, 0, self.w, TOP_BAR));
        if self.switcher.is_some() {
            self.damage_switcher();
        }
    }

    /// A part of a window's contents changed; the rectangle is in buffer pixels.
    pub fn damage_client(&mut self, window: WindowId, r: Rect) {
        let s = self.scale as i64;
        let Some(w) = self.client(window).filter(|w| !w.minimized) else {
            return;
        };
        if self.mode != Mode::Desktop {
            return; // unlocking repaints everything
        }
        // outwards to whole logical pixels, and inside the contents
        let (cx, cy, cw, ch) = w.content();
        let x0 = (r.left().div_euclid(s)).clamp(0, cw as i64);
        let y0 = (r.top().div_euclid(s)).clamp(0, ch as i64);
        let x1 = (r.right() + s - 1).div_euclid(s).clamp(x0, cw as i64);
        let y1 = (r.bottom() + s - 1).div_euclid(s).clamp(y0, ch as i64);
        if x1 > x0 && y1 > y0 {
            let r = rc(
                cx + x0 as i32,
                cy + y0 as i32,
                (x1 - x0) as i32,
                (y1 - y0) as i32,
            );
            self.damage.add(r);
        }
    }

    /// The programs' windows and the size their contents have now, in buffer pixels.
    pub fn client_sizes(&self) -> impl Iterator<Item = (WindowId, u32, u32)> {
        self.wins.iter().filter_map(|w| {
            let Kind::Client(window) = w.kind else {
                return None;
            };
            let (_, _, cw, ch) = w.content();
            let dev = |v: i32| (v.max(1) * self.scale) as u32;
            Some((window, dev(cw), dev(ch)))
        })
    }

    /// The program's window that has the focus.
    pub fn focused_client(&self) -> Option<WindowId> {
        match self.top_kind() {
            Some(Kind::Client(window)) => Some(window),
            _ => None,
        }
    }

    /// A key press the focused window's program gets.
    pub(crate) fn key_client(&mut self, window: WindowId, key: Key, mods: Mods) {
        self.settle();
        self.win_input.push(WinInput::Key {
            window,
            key,
            mods,
            pressed: true,
        });
        if !self.held.contains(&(window, key)) && self.held.len() < MAX_HELD {
            self.held.push((window, key));
        }
    }

    /// The key that was pressed as `key` is up again. Only the window that got the press hears it.
    pub fn key_up(&mut self, key: Key, mods: Mods) {
        self.settle();
        let held = &mut self.held;
        while let Some(i) = held.iter().position(|h| h.1 == key) {
            let (window, _) = held.remove(i);
            self.win_input.push(WinInput::Key {
                window,
                key,
                mods,
                pressed: false,
            });
        }
    }

    fn apply_grab(&mut self) {
        let (mx, my) = (self.mx, self.my);
        let Some(last) = self.top_idx() else {
            return;
        };
        match self.grab {
            Grab::Move(dx, dy) => {
                let top = &mut self.wins[last];
                top.x = mx - dx;
                top.y = (my - dy).max(TOP_BAR);
            }
            Grab::Size(dx, dy) => {
                let top = &mut self.wins[last];
                top.w = (mx - top.x + dx).max(MIN_WIN_W);
                top.h = (my - top.y + dy).max(MIN_WIN_H);
                top.restore = None;
                self.clamp_win(last);
            }
            Grab::None | Grab::Client(_) => {}
        }
    }

    /// Centres of the close, minimise and maximise buttons of a window.
    pub fn close_button(w: &Win) -> (i32, i32) {
        (w.x + 20, w.y + TITLE_H / 2)
    }
    pub fn min_button(w: &Win) -> (i32, i32) {
        (w.x + 40, w.y + TITLE_H / 2)
    }
    pub fn max_button(w: &Win) -> (i32, i32) {
        (w.x + 60, w.y + TITLE_H / 2)
    }

    fn click(&mut self) {
        let (mx, my) = (self.mx, self.my);
        if self.click_popups(mx, my) {
            return;
        }
        if self.switcher.is_some() {
            self.cancel_switcher();
        }
        let bar = self.bar_layout();
        if my < TOP_BAR {
            if contains(bar.tray, mx, my) {
                self.toggle_quick();
            } else if bar.user.is_some_and(|u| contains(u, mx, my)) {
                self.toggle_user_menu();
            }
            return;
        }
        if let Some(item) = self.dock_hit(mx, my).and_then(|i| self.dock_item(i)) {
            let shown = self.dock_win(item).map(|w| w.kind);
            match (item, shown) {
                (_, Some(k)) | (DockItem::Own(_, Some(k)), None) => self.open(k),
                (DockItem::App(l), None) => {
                    let app = l.app.clone();
                    self.events.push(Event::Launch(app));
                }
                (DockItem::Own(_, None), None) => {}
            }
            return;
        }
        let Some(i) = self.wins.iter().rposition(|w| w.contains(mx, my)) else {
            return;
        };
        let win = self.wins.remove(i);
        let in_title = my < win.y + TITLE_H;
        let hit = |(cx, cy): (i32, i32)| (mx - cx).pow(2) + (my - cy).pow(2) <= 64;
        if in_title && hit(Self::close_button(&win)) {
            if let Kind::Client(window) = win.kind {
                // the program closes it, or asks about unsaved work in it
                self.wins.push(win);
                self.win_input.push(WinInput::Close { window });
            }
            return; // close: a window of the desktop's own is dropped
        }
        if in_title && hit(Self::min_button(&win)) {
            // minimise: to the bottom of the stack, hidden; the dock shows it and restores it
            let mut win = win;
            win.minimized = true;
            self.wins.insert(0, win);
            return;
        }
        let maximize = in_title && hit(Self::max_button(&win));
        let (wx, wy) = (win.x, win.y);
        self.wins.push(win);
        let top = self.wins.len() - 1;
        if maximize {
            self.toggle_max(top);
        } else if self.wins[top].on_grip(mx, my) {
            self.grab = Grab::Size(wx + self.wins[top].w - mx, wy + self.wins[top].h - my);
        } else if in_title {
            if self.wins[top].restore.is_some() {
                self.toggle_max(top);
            }
            let w = &self.wins[top];
            self.grab = Grab::Move(mx - w.x, my - w.y);
        } else {
            let kind = self.wins[top].kind;
            if let Kind::Client(window) = kind
                && contains(self.wins[top].content(), mx, my)
            {
                self.grab = Grab::Client(window);
                self.press_client(window, PointerKind::Down);
            } else {
                self.app_click(kind, mx, my);
            }
        }
    }

    /// Handles a press while a popup is open; returns true when the press was used (a press
    /// outside closes the popup and is used up too, except on the tray/user buttons that toggle).
    fn click_popups(&mut self, mx: i32, my: i32) -> bool {
        match self.popup {
            Popup::None => false,
            Popup::Confirm(item) => {
                self.click_confirm(item);
                true
            }
            Popup::Quick => {
                let q = self.quick_layout();
                if contains(q.panel, mx, my) {
                    self.click_quick(&q, mx, my);
                    return true;
                }
                let bar = self.bar_layout();
                if my < TOP_BAR
                    && (contains(bar.tray, mx, my) || bar.user.is_some_and(|u| contains(u, mx, my)))
                {
                    return false; // the toggles handle it
                }
                self.set_popup(Popup::None);
                true
            }
            Popup::User => {
                let m = self.menu_layout();
                if contains(m.panel, mx, my) {
                    if let Some((item, _)) = m.items.iter().find(|(_, r)| contains(*r, mx, my)) {
                        let item = *item;
                        self.set_popup(Popup::None);
                        self.leave(item);
                    }
                    return true;
                }
                let bar = self.bar_layout();
                if my < TOP_BAR
                    && (contains(bar.tray, mx, my) || bar.user.is_some_and(|u| contains(u, mx, my)))
                {
                    return false;
                }
                self.set_popup(Popup::None);
                true
            }
        }
    }

    fn click_quick(&mut self, q: &crate::layout::QuickLayout, mx: i32, my: i32) {
        if !self.mixer.device().present() {
            return; // the controls are disabled: there is no audio device
        }
        let changed = if contains(q.mute, mx, my) {
            self.mixer.toggle_mute().is_ok()
        } else if contains(q.slider, mx, my) {
            // the track spans the slider rectangle; the click position is the volume
            let v = ((mx - q.slider.0).clamp(0, q.slider.2) * audio::MAX_VOLUME as i32
                / q.slider.2.max(1)) as u8;
            self.mixer.set_volume(v).is_ok()
        } else {
            false
        };
        if changed {
            self.damage_popup_area();
            self.damage.add(rc(0, 0, self.w, TOP_BAR));
        }
    }

    fn form_look(&self) -> FormLook {
        FormLook {
            mode: self.mode,
            name: self.login.name.clone(),
            dots: self.login.dots(),
            focus: self.login.focus,
            notice: self.login.notice,
            busy: self.login.pending.is_some(),
            confirming: self.login.confirming(),
        }
    }

    /// Damages what the form shows differently now than it did at `before`.
    fn damage_form(&mut self, before: &FormLook) {
        let after = self.form_look();
        if after == *before {
            return;
        }
        if after.mode != before.mode {
            self.damage_all();
            return;
        }
        let l = self.login_layout();
        // the name picks the highlighted account and the avatar's initial, a running attempt
        // changes the button and the focus rings: both are the whole card
        if after.name != before.name || after.busy != before.busy {
            self.damage.add(rr(l.card));
        }
        if after.focus != before.focus {
            self.damage.add(rr(l.name));
            self.damage.add(rr(l.pass));
        }
        if after.dots != before.dots {
            self.damage.add(rr(l.pass));
        }
        if after.notice != before.notice || after.confirming != before.confirming {
            self.damage.add(rr(grow(l.notice, 4)));
        }
    }

    fn click_login(&mut self) {
        if let Popup::Confirm(item) = self.popup {
            self.click_confirm(item);
            return;
        }
        let (mx, my) = (self.mx, self.my);
        let l = self.login_layout();
        if self.login.pending.is_some() {
            return; // an attempt is being checked
        }
        let before = self.form_look();
        let locked = self.mode == Mode::Locked;
        if locked {
            if contains(l.pass, mx, my) {
                self.login.focus = Field::Password;
            } else if contains(l.button, mx, my) {
                self.login.logging_out = false;
                self.submit();
            } else if contains(l.logout, mx, my) {
                // ending somebody's session takes their password, like unlocking it
                if self.login.password_len() == 0 {
                    self.login.notice = Some(Notice::PasswordNeeded);
                } else {
                    self.login.logging_out = true;
                    self.submit();
                }
            }
        } else if self.login.closed.is_some() {
            if contains(l.shutdown, mx, my) {
                self.leave(UserItem::Shutdown);
            } else if contains(l.restart, mx, my) {
                self.leave(UserItem::Restart);
            }
        } else if let Some((i, _)) = l.chips.iter().find(|(_, r)| contains(*r, mx, my)) {
            self.login.select(*i);
        } else if contains(l.name, mx, my) {
            self.login.focus = Field::Name;
        } else if contains(l.pass, mx, my) {
            self.login.focus = Field::Password;
        } else if contains(l.button, mx, my) {
            self.submit();
        } else if contains(l.shutdown, mx, my) {
            self.leave(UserItem::Shutdown);
        } else if contains(l.restart, mx, my) {
            self.leave(UserItem::Restart);
        }
        self.damage_form(&before);
    }

    fn toggle_max(&mut self, i: usize) {
        if let Some((x, y, w, h)) = self.wins[i].restore.take() {
            let win = &mut self.wins[i];
            (win.x, win.y, win.w, win.h) = (x, y, w, h);
            self.clamp_win(i);
        } else {
            let win = &mut self.wins[i];
            win.restore = Some((win.x, win.y, win.w, win.h));
            self.fit_max(i);
        }
    }

    /// Opens an app window, or raises it if it is already open (restoring it when minimised).
    pub fn open(&mut self, k: Kind) {
        self.open_window(k);
        self.app_opened(k);
    }

    fn open_window(&mut self, k: Kind) {
        self.tracked(|d| {
            if let Some(i) = d.wins.iter().position(|w| w.kind == k) {
                let mut w = d.wins.remove(i);
                w.minimized = false;
                d.wins.push(w);
                return;
            }
            if let Kind::Client(_) = k {
                return; // only its program can open it
            }
            let (x, y, w, h) = d.slot(k);
            d.next_pid += 1;
            d.wins.push(Win {
                kind: k,
                x,
                y,
                w,
                h,
                title: k.title().into(),
                app: String::new(),
                pid: d.next_pid,
                restore: None,
                minimized: false,
            });
        })
    }

    /// Minimises the window of this kind to the dock (no-op when it is not open).
    pub fn minimize(&mut self, k: Kind) {
        self.tracked(|d| {
            if let Some(i) = d.wins.iter().position(|w| w.kind == k && !w.minimized) {
                let mut w = d.wins.remove(i);
                w.minimized = true;
                d.wins.insert(0, w);
                d.grab = Grab::None;
            }
        })
    }

    /// Closes every window with this process id (used by `kill`).
    pub fn close_pid(&mut self, pid: u32) {
        self.tracked(|d| d.wins.retain(|w| w.pid != pid))
    }

    // ---- keyboard ------------------------------------------------------------------------

    /// Handles a key press; returns true when the desktop used it (the login and lock screens use
    /// every key; on the desktop only Alt-Tab, the switcher and Escape for popups are used, the
    /// rest goes to the focused app).
    pub fn key(&mut self, key: Key, m: Mods) -> bool {
        self.activity += 1;
        match self.mode {
            Mode::Login | Mode::Locked => {
                self.key_login(key, m);
                true
            }
            Mode::Desktop => self.key_desktop(key, m),
        }
    }

    fn key_desktop(&mut self, key: Key, m: Mods) -> bool {
        if matches!(self.popup, Popup::Confirm(_)) {
            self.key_confirm(key);
            return true;
        }
        if key == Key::Tab && m.alt {
            self.alt_tab(m.shift);
            return true;
        }
        if self.switcher.is_some() {
            match key {
                Key::Escape => self.cancel_switcher(),
                Key::Enter => self.commit_switcher(),
                _ => {}
            }
            return true;
        }
        if key == Key::Escape && self.popup != Popup::None {
            self.set_popup(Popup::None);
            return true;
        }
        self.app_key(key, m)
    }

    /// Tells the desk the modifier keys changed: releasing Alt commits the switcher.
    pub fn mods_changed(&mut self, m: Mods) {
        if !m.alt && self.switcher.is_some() {
            self.commit_switcher();
        }
    }

    /// Whether the Alt-Tab switcher is open.
    pub fn switcher_open(&self) -> bool {
        self.switcher.is_some()
    }

    /// The window the switcher would pick now (index from the top of the stack).
    pub fn switcher_selection(&self) -> Option<usize> {
        self.switcher.as_ref().map(|s| s.sel)
    }

    fn alt_tab(&mut self, backwards: bool) {
        let n = self.wins.len();
        match (n, self.switcher.is_some()) {
            (0, _) => {}
            (1, false) => {
                // a single window: Alt-Tab restores it when minimised, nothing else to switch to
                if self.wins[0].minimized {
                    let k = self.wins[0].kind;
                    self.open(k);
                }
            }
            (_, false) => {
                self.set_popup(Popup::None);
                self.damage_switcher();
                self.switcher = Some(Switcher {
                    sel: if backwards { n - 1 } else { 1 },
                });
                self.damage_switcher();
            }
            (_, true) => {
                self.damage_switcher();
                if let Some(s) = &mut self.switcher {
                    s.sel = if backwards {
                        (s.sel + n - 1) % n
                    } else {
                        (s.sel + 1) % n
                    };
                }
                self.damage_switcher();
            }
        }
    }

    fn damage_switcher(&mut self) {
        let (panel, _) = self.switcher_layout();
        self.damage.add(rr(grow(panel, 40)));
    }

    fn cancel_switcher(&mut self) {
        if self.switcher.is_some() {
            self.damage_switcher();
            self.switcher = None;
        }
    }

    fn commit_switcher(&mut self) {
        let Some(s) = self.switcher.take() else {
            return;
        };
        self.damage_switcher();
        let n = self.wins.len();
        if let Some(i) = n.checked_sub(1 + s.sel) {
            let kind = self.wins[i].kind;
            self.open(kind);
        }
    }

    fn key_login(&mut self, key: Key, m: Mods) {
        if self.login.pending.is_some() {
            return; // an attempt is being checked
        }
        if matches!(self.popup, Popup::Confirm(_)) {
            self.key_confirm(key);
            return;
        }
        if self.login.closed.is_some() {
            return;
        }
        let before = self.form_look();
        let locked = self.mode == Mode::Locked;
        match key {
            Key::Char(c) if !m.ctrl && !m.alt => self.login.type_char(c),
            Key::Char(_) => {}
            Key::Backspace => self.login.backspace(),
            Key::Tab if !locked => self.login.toggle_focus(),
            Key::Tab => {}
            Key::Up | Key::Down if !locked => self.login.step_selection(key == Key::Down),
            Key::Up | Key::Down => {}
            Key::Left | Key::Right | Key::Home | Key::End | Key::Delete => {}
            Key::PageUp | Key::PageDown => {}
            Key::Escape => {
                self.login.wipe_password();
                self.login.notice = None;
            }
            Key::Enter => {
                if !locked && self.login.focus == Field::Name && !self.login.name.is_empty() {
                    self.login.focus = Field::Password;
                } else {
                    self.login.logging_out = false;
                    self.submit();
                }
            }
        }
        self.damage_form(&before);
    }

    /// Starts an attempt with the name and password typed so far. The hash is computed on a later
    /// [`Desk::tick`], after the "signing in" state was painted.
    fn submit(&mut self) {
        let name = if self.mode == Mode::Locked {
            self.user
                .as_ref()
                .map(|u| u.name.clone())
                .unwrap_or_default()
        } else {
            self.login.name.clone()
        };
        if name.is_empty() {
            self.login.notice = Some(Notice::EmptyName);
            return;
        }
        let password = if self.login.setup() && self.mode == Mode::Login {
            // the first password is typed twice before anything is asked
            match self.login.chosen() {
                Some(p) => p,
                None => return,
            }
        } else {
            self.login.take_password()
        };
        self.login.notice = None;
        self.login.pending = Some(Pending {
            name,
            password,
            painted: false,
        });
    }

    /// Runs the pending attempt once its busy state is on screen.
    fn run_pending(&mut self) {
        let ready = self.login.pending.as_ref().is_some_and(|p| p.painted);
        if !ready || self.login.awaiting.is_some() {
            return;
        }
        let setup = self.login.setup() && self.mode == Mode::Login;
        let before = self.form_look();
        let Some(p) = self.login.pending.as_mut() else {
            return;
        };
        let result = match &mut self.auth {
            Checker::None => Err(Notice::NoAccounts),
            Checker::Local(a) => {
                let mut scratch = vec![ZERO_BLOCK; a.scratch_blocks()];
                let r = a.authenticate(&p.name, &p.password, self.now_ms, &mut scratch);
                scratch.fill(ZERO_BLOCK);
                r.map_err(|e| Notice::from_auth(e, self.now_ms))
            }
            Checker::Remote => {
                // the form stays busy until the answer arrives
                let password = Secret::new(core::mem::take(&mut p.password));
                let (asked, event) = if setup {
                    (Asked::Setup, Event::SetPassword { password })
                } else {
                    let event = Event::Authenticate {
                        name: p.name.clone(),
                        password,
                        unlock: self.mode == Mode::Locked,
                    };
                    (Asked::SignIn, event)
                };
                self.login.awaiting = Some(asked);
                self.events.push(event);
                return;
            }
        };
        let Some(mut p) = self.login.pending.take() else {
            return;
        };
        p.password.fill(0);
        self.finish_attempt(p.name, result);
        self.damage_form(&before);
    }

    /// The answer to [`Event::Authenticate`]: the account's credential, or why not. Ignored when no
    /// attempt is waiting for one (the screen was reset meanwhile); returns whether it was taken.
    pub fn auth_result(&mut self, result: Result<Cred, Notice>) -> bool {
        if self.login.awaiting != Some(Asked::SignIn) {
            return false;
        }
        let before = self.form_look();
        self.login.awaiting = None;
        let Some(p) = self.login.pending.take() else {
            return false;
        };
        self.finish_attempt(p.name, result);
        self.damage_form(&before);
        true
    }

    /// The answer to [`Event::SetPassword`]. On success the screen becomes the ordinary login.
    pub fn setup_result(&mut self, result: Result<(), Notice>) -> bool {
        if self.login.awaiting != Some(Asked::Setup) {
            return false;
        }
        self.login.awaiting = None;
        self.login.pending = None;
        match result {
            Ok(()) => {
                self.login
                    .set_accounts(vec![authd::firstboot::ACCOUNT.into()], false);
                self.login.notice = Some(Notice::PasswordSet);
            }
            Err(n) => self.login.notice = Some(n),
        }
        self.damage_all();
        true
    }

    fn finish_attempt(&mut self, name: String, result: Result<Cred, Notice>) {
        match result {
            Err(n) => self.login.notice = Some(n),
            Ok(cred) if self.mode == Mode::Locked => {
                if self.user.as_ref().is_some_and(|u| u.cred == cred) {
                    if self.login.logging_out {
                        self.login.reset();
                        self.leave(UserItem::Logout);
                    } else {
                        self.mode = Mode::Desktop;
                        self.login.reset();
                        self.events.push(Event::Unlocked);
                    }
                } else {
                    // the password of a different account: not an unlock
                    self.login.notice = Some(Notice::Denied);
                }
            }
            Ok(cred) => {
                self.user = Some(SessionUser {
                    name: name.clone(),
                    cred,
                });
                self.mode = Mode::Desktop;
                self.login.reset();
                self.wins.clear();
                self.open_default_windows();
                self.events.push(Event::LoggedIn { name, cred });
            }
        }
    }

    /// Re-flows the desktop after the screen size changed.
    pub fn resize(&mut self, w: i32, h: i32, scale: i32) {
        (self.w, self.h, self.scale) = (w, h, scale);
        self.fonts = Self::fonts_for(scale);
        self.pointer = Self::pointer_for(scale);
        self.stats.scale = scale as u32;
        self.stats.screen_w = (w * scale) as u32;
        self.stats.screen_h = (h * scale) as u32;
        self.mx = self.mx.clamp(0, w - 1);
        self.my = self.my.clamp(0, h - 1);
        for i in 0..self.wins.len() {
            if self.wins[i].restore.is_some() {
                self.fit_max(i);
            } else {
                self.clamp_win(i);
            }
        }
        self.damage = Region::new(rc(0, 0, w, h), 8);
        self.damage_all();
    }

    // ---- time ----------------------------------------------------------------------------

    /// Advances the clock, caret blink and monitor numbers; damages only what changed. `gather` is
    /// called at most once per second to read the system statistics. Also runs a sign-in attempt
    /// whose busy state has been painted.
    pub fn tick(&mut self, now_ms: u64, gather: impl FnOnce() -> Stats) {
        self.now_ms = now_ms;
        self.run_pending();
        let on = !self.blink_enabled() || (now_ms / 500).is_multiple_of(2);
        if on != self.caret_on {
            self.caret_on = on;
            match self.mode {
                Mode::Desktop => {
                    if self.top_kind() == Some(Kind::Terminal) {
                        let r = self.caret_rect();
                        self.damage.add(r);
                    }
                }
                Mode::Login | Mode::Locked => {
                    let l = self.login_layout();
                    let f = if self.login.focus == Field::Name && self.mode == Mode::Login {
                        l.name
                    } else {
                        l.pass
                    };
                    self.damage.add(rr(f));
                }
            }
        }
        let s = now_ms / 1000;
        if s != self.clock_s || self.frames == 0 {
            self.clock_s = s;
            let mut st = gather();
            st.scale = self.scale as u32;
            st.screen_w = (self.w * self.scale) as u32;
            st.screen_h = (self.h * self.scale) as u32;
            // "Frames drawn" is refreshed only together with another number: repainting it is
            // itself a frame, so on its own it would keep the Monitor repainting forever
            let shown = |s: &Stats| (monitor_rows(s), monitor_bars(s));
            let old = shown(&self.stats);
            st.redraws = self.stats.redraws;
            if shown(&st) != old {
                st.redraws = self.frames;
            }
            let new = shown(&st);
            let net_changed = st.net != self.stats.net;
            self.stats = st;
            let wall = Wall::pick(self.stats.unix_time, self.stats.uptime_s);
            let power = self.supply.status();
            let power_changed = power != self.power;
            let bar_changed =
                net_changed || power_changed || wall.bar_text() != self.wall.bar_text();
            let big_clock_changed = wall.big_text() != self.wall.big_text();
            let source_changed = wall.source_label() != self.wall.source_label();
            // the bar's right side (clock, tray) is laid out from the wall clock and the power
            // state: damage both the old and the new layout, then update
            let old_bar = self.bar_layout().right;
            self.wall = wall;
            self.power = power;
            if self.mode == Mode::Desktop {
                if bar_changed {
                    let new_bar = self.bar_layout().right;
                    self.damage.add(rr(union(old_bar, new_bar)));
                }
                if self.popup == Popup::Quick && (net_changed || power_changed || source_changed) {
                    self.damage_popup_area();
                }
                let monitor = self
                    .wins
                    .iter()
                    .find(|w| w.kind == Kind::Monitor && !w.minimized);
                if let Some(strips) = monitor.map(monitor_strips) {
                    let rows = old.0.iter().zip(&new.0).map(|(a, b)| a != b);
                    let bars = old.1.iter().zip(&new.1).map(|(a, b)| a != b);
                    for (strip, changed) in strips.into_iter().zip(rows.chain(bars)) {
                        if changed {
                            self.damage.add(rr(strip));
                        }
                    }
                }
            } else {
                let l = self.login_layout();
                if let Some((cx, ty, dy)) = l.clock
                    && big_clock_changed
                {
                    self.damage.add(rc(cx - 160, ty - 4, 320, dy - ty + 40));
                }
                if self.login.notice.is_some_and(|n| n.is_lock()) {
                    self.damage.add(rr(l.notice));
                }
            }
        }
    }

    /// Rectangle of the terminal's caret cell (and the rest of the input line).
    pub fn caret_rect(&self) -> Rect {
        match self.wins.iter().rev().find(|w| w.kind == Kind::Terminal) {
            Some(w) => {
                let (ox, oy, _, rows) = Self::grid_of(w);
                let row = self.term.lines.len().min(rows.saturating_sub(1));
                rc(ox, oy + row as i32 * TERM_ROW, w.w - 2 * PAD, TERM_ROW)
            }
            None => rc(0, 0, 0, 0),
        }
    }

    /// Statistics as last gathered.
    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    // ---- rendering -----------------------------------------------------------------------

    /// Repaints the damaged region into `c` (which must be `w * scale` x `h * scale` device
    /// pixels) and returns the rectangles that changed in device pixels, for the caller to present.
    /// Empty when nothing was damaged.
    pub fn render<S: AsRef<[u32]> + AsMut<[u32]>>(&mut self, c: &mut gfx::Canvas<S>) -> Vec<Rect> {
        self.render_with(c, &NoPixels)
    }

    /// [`Desk::render`] with the contents of the programs' windows.
    pub fn render_with<S: AsRef<[u32]> + AsMut<[u32]>>(
        &mut self,
        c: &mut gfx::Canvas<S>,
        px: &impl Pixels,
    ) -> Vec<Rect> {
        let rects = self.damage.take();
        if rects.is_empty() {
            return rects;
        }
        let s = self.scale;
        assert!(
            c.w == self.w * s && c.h == self.h * s,
            "canvas {}x{} is not the {}x{} desktop at scale {s}",
            c.w,
            c.h,
            self.w,
            self.h
        );
        {
            let mut g = Gx::new(c, s);
            for r in &rects {
                g.set_clip(r.x, r.y, r.w as i32, r.h as i32);
                self.paint(&mut g, px);
            }
            g.reset_clip();
        }
        self.frames += 1;
        if let Some(p) = &mut self.login.pending {
            p.painted = true; // the busy state is on screen: the next tick may do the slow work
        }
        rects
            .into_iter()
            .map(|r| Rect::new(r.x * s, r.y * s, r.w * s as u32, r.h * s as u32))
            .collect()
    }

    /// Repaints the whole screen (no damage bookkeeping): the reference the partial repaints are
    /// tested against.
    pub fn render_full<S: AsRef<[u32]> + AsMut<[u32]>>(&mut self, c: &mut gfx::Canvas<S>) {
        self.render_full_with(c, &NoPixels)
    }

    /// [`Desk::render_full`] with the contents of the programs' windows.
    pub fn render_full_with<S: AsRef<[u32]> + AsMut<[u32]>>(
        &mut self,
        c: &mut gfx::Canvas<S>,
        px: &impl Pixels,
    ) {
        self.damage.clear();
        let mut g = Gx::new(c, self.scale);
        g.reset_clip();
        self.paint(&mut g, px);
        self.frames += 1;
    }

    pub(crate) fn switcher_state(&self) -> Option<usize> {
        self.switcher.as_ref().map(|s| s.sel)
    }

    pub(crate) fn volume(&self) -> audio::View {
        self.mixer.view()
    }
}

impl WinInput {
    pub fn window(&self) -> WindowId {
        match *self {
            WinInput::Focus { window, .. }
            | WinInput::Key { window, .. }
            | WinInput::Pointer { window, .. }
            | WinInput::Close { window } => window,
        }
    }
}

/// Where the contents of the programs' windows come from while the desktop paints.
pub trait Pixels {
    /// The size of what `window` shows, in buffer pixels. It need not be the window's size: what is
    /// larger is cut off, and what is missing shows the window's background.
    fn size(&self, window: WindowId) -> Option<(u32, u32)>;
    /// Copies the pixels of row `y` from column `x` on into `out`. False when there are none; `out` is
    /// then unchanged.
    fn row(&self, window: WindowId, x: u32, y: u32, out: &mut [u32]) -> bool;
}

/// No program has a window.
pub struct NoPixels;

impl Pixels for NoPixels {
    fn size(&self, _: WindowId) -> Option<(u32, u32)> {
        None
    }
    fn row(&self, _: WindowId, _: u32, _: u32, _: &mut [u32]) -> bool {
        false
    }
}

/// [`Desk::begin_login`] without an account database.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NoAccounts;
