//! The desktop and the window server put together: what programs do to their windows reaches the
//! [`Desk`], and what the user does with those windows reaches the programs.
//!
//! The owner (the kernel's desktop today) starts and stops processes and moves messages; this only
//! decides. Nothing here waits, so a program can neither hold up the desktop nor another program.
use crate::desk::{Desk, Key, Mode, Pixels, WinInput};
use alloc::string::String;
use alloc::vec::Vec;
use wm::Rect;
use wm::proto::{KeyCode, MOD_ALT, MOD_CTRL, MOD_SHIFT};
use wm::server::{
    Action, Attachment, ClientId, Gone, Screen, Server, Shown, Sink, Surface, WindowId,
};

/// What the owner has to do.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Order {
    /// Start the program `app` as client `client`.
    Start { client: ClientId, app: String },
    /// The client is not served any more (its windows are gone): end its process, whatever is
    /// left of it.
    Stop {
        client: ClientId,
        app: String,
        why: Gone,
    },
    /// A program's window appeared.
    Opened { app: String },
    /// Too many programs are running to start another.
    Full { app: String },
}

/// A program that was started and what is remembered of its start.
struct Started {
    client: ClientId,
    /// [`Desk::activity`] when the user last asked for it.
    activity: u64,
    /// It has shown a window.
    shown: bool,
}

pub struct Host<S, O> {
    server: Server<S, O>,
    next: ClientId,
    started: Vec<Started>,
    /// Whose window is whose.
    windows: Vec<(WindowId, ClientId)>,
    orders: Vec<Order>,
    /// What changed in each window since the last repaint.
    damage: Vec<(WindowId, Rect)>,
    /// Programs' changes are painted from this time on.
    paint_at: u64,
    now: u64,
}

fn screen_of(desk: &Desk) -> Screen {
    let (min, max) = desk.content_limits();
    Screen {
        w: desk.w.max(1) as u32,
        h: desk.h.max(1) as u32,
        scale: desk.scale as u8, // 1 or 2
        min,
        max,
    }
}

/// The protocol's name for a key; `None` for a character that is not one.
pub fn key_code(key: Key) -> Option<KeyCode> {
    Some(match key {
        Key::Char(c) if c.is_control() => return None,
        Key::Char(c) => KeyCode::Char(c),
        Key::Enter => KeyCode::Enter,
        Key::Backspace => KeyCode::Backspace,
        Key::Tab => KeyCode::Tab,
        Key::Escape => KeyCode::Escape,
        Key::Up => KeyCode::Up,
        Key::Down => KeyCode::Down,
        Key::Left => KeyCode::Left,
        Key::Right => KeyCode::Right,
        Key::Home => KeyCode::Home,
        Key::End => KeyCode::End,
        Key::Delete => KeyCode::Delete,
        Key::PageUp => KeyCode::PageUp,
        Key::PageDown => KeyCode::PageDown,
    })
}

impl<S: Surface, O: Sink> Host<S, O> {
    pub fn new(desk: &Desk) -> Self {
        Host {
            server: Server::new(screen_of(desk)),
            next: 1,
            started: Vec::new(),
            windows: Vec::new(),
            orders: Vec::new(),
            damage: Vec::new(),
            paint_at: 0,
            now: 0,
        }
    }

    /// The user asks for the program `app`. It is started unless it is on its way already.
    pub fn launch(&mut self, desk: &Desk, app: &str) {
        let coming = |s: &&mut Started| {
            !s.shown && (self.server.names()).any(|(id, name)| id == s.client && name == app)
        };
        if let Some(s) = self.started.iter_mut().find(coming) {
            s.activity = desk.activity();
            return;
        }
        let client = self.next;
        if !self.server.add_client(client, app, self.now) {
            self.orders.push(Order::Full { app: app.into() });
            return;
        }
        self.next += 1;
        self.started.push(Started {
            client,
            activity: desk.activity(),
            shown: false,
        });
        self.orders.push(Order::Start {
            client,
            app: app.into(),
        });
    }

    /// One message a client sent, with the number on the capability it came through.
    pub fn message(&mut self, from: ClientId, msg: &[u8], with: Attachment<S, O>) {
        self.server.message(from, msg, with);
    }

    /// The process of `client` has ended (or was never started).
    pub fn exited(&mut self, client: ClientId) {
        self.server.end(client, Gone::Ended);
    }

    /// The session is over: no program of it is served any longer.
    pub fn end_all(&mut self, desk: &mut Desk) {
        let all: Vec<ClientId> = self.server.names().map(|(id, _)| id).collect();
        for client in all {
            self.server.end(client, Gone::Ended);
        }
        self.apply(desk);
    }

    /// Asks the program to close its window, as the close button does.
    pub fn ask_to_close(&mut self, window: WindowId) {
        self.server.request_close(window);
    }

    pub fn clients(&self) -> usize {
        self.server.clients()
    }

    /// Call regularly, after the messages of clients were handed in: passes on what the user did,
    /// shows what the programs did, and says what the owner has to do. `now` is in milliseconds.
    pub fn pump(&mut self, desk: &mut Desk, now: u64) -> Vec<Order> {
        self.now = now;
        self.server.set_screen(screen_of(desk));
        self.apply(desk);
        for input in desk.take_win_input() {
            self.pass_on(input);
        }
        for (window, w, h) in desk.client_sizes() {
            self.server.configure(window, w, h, desk.scale as u8);
        }
        self.server.tick(now);
        self.apply(desk);
        if now >= self.paint_at {
            for (window, rect) in self.damage.drain(..) {
                desk.damage_client(window, rect);
            }
        }
        core::mem::take(&mut self.orders)
    }

    /// The last repaint took `cost` milliseconds: programs may cause the next one only after as
    /// long a pause, so that one that redraws without end leaves half of the time to the rest.
    pub fn painted(&mut self, now: u64, cost: u64) {
        self.paint_at = now.saturating_add(cost);
    }

    fn pass_on(&mut self, input: WinInput) {
        let s = &mut self.server;
        match input {
            WinInput::Focus { window, gained } => s.focus(window, gained),
            WinInput::Key {
                window,
                key,
                mods,
                pressed,
            } => {
                let bit = |on: bool, bit: u8| if on { bit } else { 0 };
                let mods =
                    bit(mods.shift, MOD_SHIFT) | bit(mods.ctrl, MOD_CTRL) | bit(mods.alt, MOD_ALT);
                if let Some(key) = key_code(key) {
                    s.key(window, key, mods, pressed);
                }
            }
            WinInput::Pointer {
                window,
                kind,
                at,
                buttons,
            } => s.pointer(window, kind, at, buttons),
            WinInput::Close { window } => s.request_close(window),
        }
    }

    fn apply(&mut self, desk: &mut Desk) {
        for action in self.server.take_actions() {
            match action {
                Action::Open {
                    client,
                    window,
                    title,
                    w,
                    h,
                } => {
                    let app = (self.server.names())
                        .find(|(id, _)| *id == client)
                        .map_or(String::new(), |(_, name)| name.into());
                    let focus = self.may_focus(desk, client);
                    desk.open_client(window, &app, &title, (w, h), focus);
                    self.windows.push((window, client));
                    self.orders.push(Order::Opened { app });
                }
                Action::Title { window, title } => desk.title_client(window, &title),
                Action::Damage { window, rect } => {
                    match self.damage.iter_mut().find(|(w, _)| *w == window) {
                        // both lie inside a buffer, so their bounding box exists
                        Some((_, all)) => *all = all.bounding(&rect).unwrap_or(*all),
                        None => self.damage.push((window, rect)),
                    }
                }
                Action::Close { window } => {
                    desk.close_client(window);
                    self.windows.retain(|(w, _)| *w != window);
                    self.damage.retain(|(w, _)| *w != window);
                }
                Action::Gone { client, name, why } => {
                    self.started.retain(|s| s.client != client);
                    self.orders.push(Order::Stop {
                        client,
                        app: name,
                        why,
                    });
                }
            }
        }
    }

    /// Whether a new window of `client` may take the focus: the first one of a program the user has
    /// just started, or one more of the program the user is working in.
    fn may_focus(&mut self, desk: &Desk, client: ClientId) -> bool {
        let Some(s) = self.started.iter_mut().find(|s| s.client == client) else {
            return false;
        };
        let first = !core::mem::replace(&mut s.shown, true);
        if desk.mode() != Mode::Desktop {
            return false;
        }
        let working_in =
            (desk.focused_client()).is_some_and(|w| self.windows.contains(&(w, client)));
        working_in || first && s.activity == desk.activity()
    }

    fn shown(&self, window: WindowId) -> Option<Shown<'_, S>> {
        self.server.shown(window)
    }
}

impl<S: Surface, O: Sink> Pixels for Host<S, O> {
    fn size(&self, window: WindowId) -> Option<(u32, u32)> {
        self.shown(window).map(|b| (b.w, b.h))
    }
    fn row(&self, window: WindowId, x: u32, y: u32, out: &mut [u32]) -> bool {
        self.shown(window).is_some_and(|b| b.row(x, y, out))
    }
}
