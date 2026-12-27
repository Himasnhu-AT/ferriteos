//! The window server's state: which client owns which window, the buffers behind them, and what still
//! has to be said to whom.
//!
//! It knows nothing of the screen. Where a window is, what lies on top and which one has the focus is
//! the desktop's business: the server reports what clients did as [`Action`]s, and the desktop tells it
//! which input and which sizes to pass on. It knows nothing of the kernel either: shared memory is a
//! [`Surface`] and a client's pipe a [`Sink`], so all of it runs in host tests and under the fuzzer.
//!
//! Clients are hostile until proven otherwise. A client is known by the number the launcher gave it,
//! never by anything it says; it can name only its own windows; everything it can make the server
//! store is counted; and nothing it does or stops doing makes the server wait. A client that breaks
//! the protocol, floods the server, stops reading or stops answering is dropped with all its windows
//! ([`Gone`]), and the others do not notice.

use crate::Rect;
use crate::proto::{
    self, Event, KeyCode, MAX_MSG, PointerKind, Reply, Request, Role, SLOTS, ServerMsg, WireError,
    WmError,
};
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

/// Who a client is: allotted once for every program started, never reused.
pub type ClientId = u64;
/// Window numbers are never reused either.
pub type WindowId = u32;

/// Longest side of a buffer, and the longest row.
pub const MAX_DIM: u32 = 8192;
/// Most pixels in a buffer: a full 3840 x 2160 screen.
pub const MAX_PIXELS: u64 = 3840 * 2160;
pub const MAX_CLIENTS: usize = 32;
/// Windows of all clients together.
pub const MAX_WINDOWS: usize = 64;
pub const MAX_PER_CLIENT: usize = 8;
/// Key and pointer events waiting for a client. Later ones are lost, and counted for it.
pub const MAX_INPUT: usize = 64;
/// Replies waiting for a client: one that asks this often without reading is dropped.
pub const MAX_REPLIES: usize = 64;
/// Other events waiting for a client (they cannot be left out, so a client this far behind is dropped).
pub const MAX_STATE: usize = 256;
/// Requests a client may make at once, and how many more it earns each millisecond.
pub const BURST: u32 = 512;
pub const RATE_PER_MS: u64 = 2;
/// How long a client may take to answer `CloseRequested`.
pub const CLOSE_MS: u64 = 5_000;
/// How long a client may live on with its pipe closed. A program that ends closes it too, and that
/// its process is gone is heard of a little later.
pub const HANGUP_MS: u64 = 2_000;
/// How long a client may run without a window on the desktop, from its start or its last window on.
pub const IDLE_MS: u64 = 20_000;

/// Shared memory a client handed over. The client can write to it at any time, so it is only ever
/// copied out of, one row at a time.
pub trait Surface {
    /// Its size in 4 KiB pages.
    fn pages(&self) -> usize;
    /// Copies the pixels from number `first` on into `out`; false (and nothing copied) when that
    /// reaches past the end.
    fn read(&self, first: usize, out: &mut [u32]) -> bool;
}

/// The other end of the pipe is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Broken;

/// The pipe to a client.
pub trait Sink {
    /// Writes what fits without waiting and says how much that was.
    fn write(&mut self, data: &[u8]) -> Result<usize, Broken>;
    /// Whether the other end is closed, without writing.
    fn closed(&self) -> bool;
}

/// What came with a message.
pub enum Attachment<S, O> {
    None,
    Surface(S),
    Sink(O),
    /// Some other object, which nothing in the protocol asks for.
    Other,
}

/// Why a client is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gone {
    /// A message that cannot be decoded.
    Wire(WireError),
    /// A request before `Hello`, `Hello` without a pipe, or an object nothing asked for.
    Protocol,
    /// More requests than [`BURST`] and [`RATE_PER_MS`] allow.
    Flood,
    /// It does not read its pipe.
    NotReading,
    /// It closed its pipe.
    PipeClosed,
    /// It did not answer `CloseRequested`.
    NotAnswering,
    /// It had no window for [`IDLE_MS`].
    NoWindow,
    /// The desktop ended it: its process exited or the session is over.
    Ended,
}

impl core::fmt::Display for Gone {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Gone::Wire(_) => "it sent a message that cannot be decoded",
            Gone::Protocol => "it broke the window protocol",
            Gone::Flood => "it sent too many requests",
            Gone::NotReading => "it does not read its events",
            Gone::PipeClosed => "it closed its event pipe",
            Gone::NotAnswering => "it did not answer a request to close",
            Gone::NoWindow => "it has no window",
            Gone::Ended => "it ended",
        })
    }
}

/// What the desktop has to do because of a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// A window has its first contents: show it. The size is in buffer pixels.
    Open {
        client: ClientId,
        window: WindowId,
        title: String,
        w: u32,
        h: u32,
    },
    Title {
        window: WindowId,
        title: String,
    },
    /// This part of the window's contents changed (buffer pixels).
    Damage {
        window: WindowId,
        rect: Rect,
    },
    Close {
        window: WindowId,
    },
    /// The client is dropped; `Close` for each of its windows came before. Its process must end.
    Gone {
        client: ClientId,
        name: String,
        why: Gone,
    },
}

/// The screen as clients need to know it. The limits are for a window's contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Screen {
    /// Logical pixels.
    pub w: u32,
    pub h: u32,
    pub scale: u8,
    pub min: (u32, u32),
    pub max: (u32, u32),
}

struct Buffer<S> {
    surface: S,
    w: u32,
    h: u32,
    stride: u32,
}

struct Window<S> {
    id: WindowId,
    title: String,
    /// The size the client was last told, in buffer pixels, and the scale.
    size: (u32, u32, u8),
    slots: [Option<Buffer<S>>; SLOTS as usize],
    shown: Option<u8>,
    /// Set while `CloseRequested` is unanswered.
    close_by: Option<u64>,
}

struct Client<S, O> {
    id: ClientId,
    name: String,
    sink: Option<O>,
    welcomed: bool,
    windows: Vec<Window<S>>,
    queue: VecDeque<ServerMsg>,
    /// Key and pointer events lost since the last `Dropped`.
    dropped: u32,
    /// A message on its way: the framed bytes, how many are written, how many there are.
    part: ([u8; MAX_MSG + 1], usize, usize),
    tokens: u32,
    /// Since when no window has been on the desktop.
    idle_since: Option<u64>,
    /// Since when its pipe is closed.
    hung_up: Option<u64>,
}

/// The visible contents of a window.
pub struct Shown<'a, S> {
    pub surface: &'a S,
    pub w: u32,
    pub h: u32,
    pub stride: u32,
}

impl<S: Surface> Shown<'_, S> {
    /// Copies pixels of row `y` from column `x` on into `out`; false when that is not all inside.
    pub fn row(&self, x: u32, y: u32, out: &mut [u32]) -> bool {
        let inside = y < self.h && x as u64 + out.len() as u64 <= self.w as u64;
        inside
            && self
                .surface
                .read(y as usize * self.stride as usize + x as usize, out)
    }
}

pub struct Server<S, O> {
    screen: Screen,
    clients: Vec<Client<S, O>>,
    next_window: WindowId,
    actions: Vec<Action>,
    now: u64,
}

fn is_input(m: &ServerMsg) -> bool {
    matches!(
        m,
        ServerMsg::Event(Event::Key { .. } | Event::Pointer { .. })
    )
}

fn is_reply(m: &ServerMsg) -> bool {
    matches!(m, ServerMsg::Reply { .. })
}

impl<S: Surface, O: Sink> Client<S, O> {
    fn window(&mut self, id: WindowId) -> Result<&mut Window<S>, WmError> {
        self.windows
            .iter_mut()
            .find(|w| w.id == id)
            .ok_or(WmError::NoSuchWindow)
    }

    fn input(&mut self, ev: Event) {
        // only the latest position of a moving pointer matters, whatever came between
        if let Event::Pointer {
            id,
            kind: PointerKind::Move,
            buttons,
            ..
        } = ev
            && let Some(i) = self.queue.iter().rposition(is_input)
            && let ServerMsg::Event(Event::Pointer {
                id: last_id,
                kind: PointerKind::Move,
                buttons: last_buttons,
                ..
            }) = self.queue[i]
            && (last_id, last_buttons) == (id, buttons)
        {
            self.queue.remove(i);
        }
        let waiting = self.queue.iter().filter(|m| is_input(m)).count();
        // while a loss has not been reported, what follows it is lost too: a key release without
        // its press would only confuse
        if self.dropped > 0 || waiting >= MAX_INPUT {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        self.queue.push_back(ServerMsg::Event(ev));
    }

    fn state(&mut self, ev: Event) {
        if let Event::Configure { id, .. } = ev {
            // a size that was not read yet is out of date
            self.queue.retain(
                |m| !matches!(m, ServerMsg::Event(Event::Configure { id: old, .. }) if *old == id),
            );
        }
        self.queue.push_back(ServerMsg::Event(ev));
    }

    fn overdue(&self) -> bool {
        let replies = self.queue.iter().filter(|m| is_reply(m)).count();
        let input = self.queue.iter().filter(|m| is_input(m)).count();
        replies > MAX_REPLIES || self.queue.len() - replies - input > MAX_STATE
    }

    /// Writes as much of the queue as the pipe takes. Nothing waits for a pipe that is closed:
    /// [`Server::tick`] ends its client.
    fn flush(&mut self) {
        let Some(sink) = &mut self.sink else {
            return;
        };
        loop {
            let (buf, at, len) = &mut self.part;
            if at < len {
                match sink.write(&buf[*at..*len]) {
                    Err(Broken) => {
                        (*at, *len) = (0, 0);
                        self.queue.clear();
                        self.dropped = 0;
                        return;
                    }
                    Ok(0) => break,
                    Ok(n) => *at = (*at + n).min(*len),
                }
                continue;
            }
            let Some(m) = self.queue.pop_front() else {
                break;
            };
            // only a key that is no key can fail here, and the desktop has none
            (*at, *len) = (0, proto::frame(&m, buf).unwrap_or(0));
        }
        if self.dropped > 0 && self.queue.iter().filter(|m| is_input(m)).count() < MAX_INPUT {
            let count = core::mem::take(&mut self.dropped);
            self.queue
                .push_back(ServerMsg::Event(Event::Dropped { count }));
        }
    }
}

/// The pages a buffer needs, or `BadSize`.
pub fn buffer_pages(w: u32, h: u32, stride: u32) -> Result<usize, WmError> {
    let sides = 1..=MAX_DIM;
    if !sides.contains(&w) || !sides.contains(&h) || !(w..=MAX_DIM).contains(&stride) {
        return Err(WmError::BadSize);
    }
    let px = stride as u64 * h as u64;
    if px > MAX_PIXELS {
        return Err(WmError::BadSize);
    }
    Ok((px * 4).div_ceil(4096) as usize)
}

impl<S: Surface, O: Sink> Server<S, O> {
    pub fn new(screen: Screen) -> Self {
        Server {
            screen,
            clients: Vec::new(),
            next_window: 1,
            actions: Vec::new(),
            now: 0,
        }
    }

    /// The screen changed. New windows are measured against it; the desktop tells the size of each
    /// existing window with [`Server::configure`].
    pub fn set_screen(&mut self, screen: Screen) {
        self.screen = screen;
    }

    pub fn screen(&self) -> Screen {
        self.screen
    }

    /// Expects messages from `id`, a program the desktop is about to start. False when there are
    /// [`MAX_CLIENTS`] already or the number is taken.
    pub fn add_client(&mut self, id: ClientId, name: &str, now: u64) -> bool {
        if self.clients.len() >= MAX_CLIENTS || self.clients.iter().any(|c| c.id == id) {
            return false;
        }
        self.clients.push(Client {
            id,
            name: name.into(),
            sink: None,
            welcomed: false,
            windows: Vec::new(),
            queue: VecDeque::new(),
            dropped: 0,
            part: ([0; MAX_MSG + 1], 0, 0),
            tokens: BURST,
            idle_since: Some(now),
            hung_up: None,
        });
        true
    }

    pub fn clients(&self) -> usize {
        self.clients.len()
    }

    /// The names clients were started under, with their numbers.
    pub fn names(&self) -> impl Iterator<Item = (ClientId, &str)> {
        self.clients.iter().map(|c| (c.id, c.name.as_str()))
    }

    /// Drops a client and its windows.
    pub fn end(&mut self, id: ClientId, why: Gone) {
        let Some(i) = self.clients.iter().position(|c| c.id == id) else {
            return;
        };
        let c = self.clients.remove(i);
        for w in c.windows.iter().filter(|w| w.shown.is_some()) {
            self.actions.push(Action::Close { window: w.id });
        }
        self.actions.push(Action::Gone {
            client: id,
            name: c.name,
            why,
        });
    }

    /// What clients did since the last call, in order.
    pub fn take_actions(&mut self) -> Vec<Action> {
        core::mem::take(&mut self.actions)
    }

    /// One message with the number its capability carries. Unknown senders are ignored.
    pub fn message(&mut self, from: ClientId, msg: &[u8], with: Attachment<S, O>) {
        let Some(i) = self.clients.iter().position(|c| c.id == from) else {
            return;
        };
        if let Err(why) = self.request(i, msg, with) {
            self.end(from, why);
        }
    }

    fn request(&mut self, i: usize, msg: &[u8], with: Attachment<S, O>) -> Result<(), Gone> {
        let c = &mut self.clients[i];
        c.tokens = c.tokens.checked_sub(1).ok_or(Gone::Flood)?;
        let (serial, req) = Request::decode(msg).map_err(Gone::Wire)?;
        let result = match (req, with) {
            (Request::Hello { version }, Attachment::Sink(o)) => {
                if c.welcomed {
                    Err(WmError::BadState)
                } else {
                    c.sink = Some(o);
                    if version == proto::VERSION {
                        c.welcomed = true;
                        Ok(self.welcome())
                    } else {
                        Err(WmError::BadVersion)
                    }
                }
            }
            (Request::Hello { .. }, _) => return Err(Gone::Protocol),
            _ if !c.welcomed => return Err(Gone::Protocol),
            (
                Request::Attach {
                    id,
                    slot,
                    w,
                    h,
                    stride,
                },
                with,
            ) => {
                let surface = match with {
                    Attachment::Surface(s) => Some(s),
                    Attachment::None => None,
                    Attachment::Sink(_) | Attachment::Other => return Err(Gone::Protocol),
                };
                self.attach(i, id, slot, (w, h, stride), surface)
            }
            (req, Attachment::None) => self.plain(i, req),
            (_, _) => return Err(Gone::Protocol),
        };
        let reply = result.unwrap_or_else(Reply::Err);
        let c = &mut self.clients[i];
        c.queue.push_back(ServerMsg::Reply { serial, reply });
        if c.overdue() {
            // perhaps it only just made room
            c.flush();
            if c.overdue() {
                return Err(Gone::NotReading);
            }
        }
        Ok(())
    }

    fn welcome(&self) -> Reply {
        let s = self.screen;
        Reply::Welcome {
            version: proto::VERSION,
            scale: s.scale,
            screen_w: s.w * s.scale as u32,
            screen_h: s.h * s.scale as u32,
            features: 0,
        }
    }

    fn plain(&mut self, i: usize, req: Request<'_>) -> Result<Reply, WmError> {
        match req {
            Request::Create {
                role,
                parent,
                x,
                y,
                w,
                h,
                title,
            } => {
                if role != Role::Toplevel || (parent, x, y) != (0, 0, 0) {
                    return Err(WmError::Unsupported);
                }
                self.create(i, w, h, title)
            }
            Request::Commit {
                id,
                slot,
                x,
                y,
                w,
                h,
            } => self.commit(i, id, slot, (x, y, w, h)),
            Request::SetTitle { id, title } => {
                let win = self.clients[i].window(id)?;
                win.title = title.into();
                if win.shown.is_some() {
                    self.actions.push(Action::Title {
                        window: id,
                        title: title.into(),
                    });
                }
                Ok(Reply::Ok)
            }
            Request::KeepOpen { id } => {
                self.clients[i].window(id)?.close_by = None;
                Ok(Reply::Ok)
            }
            Request::Close { id } => {
                let c = &mut self.clients[i];
                let shown = c.window(id)?.shown.is_some();
                c.windows.retain(|w| w.id != id);
                if shown {
                    self.actions.push(Action::Close { window: id });
                    if c.windows.iter().all(|w| w.shown.is_none()) {
                        c.idle_since = Some(self.now);
                    }
                }
                Ok(Reply::Ok)
            }
            Request::Detach { id, slot } => {
                let win = self.clients[i].window(id)?;
                if win.shown == Some(slot) {
                    return Err(WmError::SlotBusy);
                }
                let buffer = win.slots.get_mut(slot as usize).and_then(Option::take);
                buffer.map(|_| Reply::Ok).ok_or(WmError::BadSlot)
            }
            // handled by the caller, which has what is attached
            Request::Hello { .. } | Request::Attach { .. } => Err(WmError::BadState),
        }
    }

    fn create(&mut self, i: usize, w: u32, h: u32, title: &str) -> Result<Reply, WmError> {
        let sides = 1..=MAX_DIM;
        if !sides.contains(&w) || !sides.contains(&h) {
            return Err(WmError::BadSize);
        }
        let all: usize = self.clients.iter().map(|c| c.windows.len()).sum();
        if all >= MAX_WINDOWS || self.clients[i].windows.len() >= MAX_PER_CLIENT {
            return Err(WmError::TooManyWindows);
        }
        let id = self.next_window;
        self.next_window = id.checked_add(1).ok_or(WmError::TooManyWindows)?;
        let s = self.screen;
        let scale = s.scale as u32;
        let w = w.min(s.max.0).max(s.min.0) * scale;
        let h = h.min(s.max.1).max(s.min.1) * scale;
        self.clients[i].windows.push(Window {
            id,
            title: title.into(),
            size: (w, h, s.scale),
            slots: [const { None }; SLOTS as usize],
            shown: None,
            close_by: None,
        });
        Ok(Reply::Created {
            id,
            w,
            h,
            scale: s.scale,
        })
    }

    fn attach(
        &mut self,
        i: usize,
        id: WindowId,
        slot: u8,
        (w, h, stride): (u32, u32, u32),
        surface: Option<S>,
    ) -> Result<Reply, WmError> {
        let win = self.clients[i].window(id)?;
        if slot >= SLOTS {
            return Err(WmError::BadSlot);
        }
        if win.shown == Some(slot) {
            return Err(WmError::SlotBusy);
        }
        let pages = buffer_pages(w, h, stride)?;
        let surface = surface.ok_or(WmError::BadBuffer)?;
        if surface.pages() != pages {
            return Err(WmError::BadBuffer);
        }
        win.slots[slot as usize] = Some(Buffer {
            surface,
            w,
            h,
            stride,
        });
        Ok(Reply::Ok)
    }

    fn commit(
        &mut self,
        i: usize,
        id: WindowId,
        slot: u8,
        (x, y, w, h): (u32, u32, u32, u32),
    ) -> Result<Reply, WmError> {
        let c = &mut self.clients[i];
        let client = c.id;
        let win = c.window(id)?;
        let size = |s: u8| {
            let b = win.slots.get(s as usize)?.as_ref()?;
            Some((b.w, b.h))
        };
        let (bw, bh) = size(slot).ok_or(WmError::BadSlot)?;
        if x as u64 + w as u64 > bw as u64 || y as u64 + h as u64 > bh as u64 {
            return Err(WmError::BadRect);
        }
        let before = win.shown.replace(slot);
        let Some(old) = before else {
            let (w, h, _) = win.size;
            self.actions.push(Action::Open {
                client,
                window: id,
                title: win.title.clone(),
                w,
                h,
            });
            c.idle_since = None;
            return Ok(Reply::Ok);
        };
        let old_size = size(old).unwrap_or((0, 0));
        // between buffers of two sizes more changes than the client can know
        let rect = if old_size == (bw, bh) {
            Rect::new(x as i32, y as i32, w, h) // inside a buffer of at most MAX_DIM
        } else {
            Rect::new(0, 0, bw.max(old_size.0), bh.max(old_size.1))
        };
        if rect.w > 0 && rect.h > 0 {
            self.actions.push(Action::Damage { window: id, rect });
        }
        if old != slot {
            c.state(Event::Release { id, slot: old });
        }
        Ok(Reply::Ok)
    }

    fn owner(&mut self, window: WindowId) -> Option<&mut Client<S, O>> {
        self.clients
            .iter_mut()
            .find(|c| c.windows.iter().any(|w| w.id == window))
    }

    /// What `window` shows now.
    pub fn shown(&self, window: WindowId) -> Option<Shown<'_, S>> {
        let w = self
            .clients
            .iter()
            .flat_map(|c| &c.windows)
            .find(|w| w.id == window)?;
        let b = w.slots.get(w.shown? as usize)?.as_ref()?;
        Some(Shown {
            surface: &b.surface,
            w: b.w,
            h: b.h,
            stride: b.stride,
        })
    }

    // ---- from the desktop ------------------------------------------------------------------

    pub fn key(&mut self, window: WindowId, key: KeyCode, mods: u8, pressed: bool) {
        if let Some(c) = self.owner(window) {
            c.input(Event::Key {
                id: window,
                key,
                mods,
                pressed,
            });
        }
    }

    pub fn pointer(
        &mut self,
        window: WindowId,
        kind: PointerKind,
        (x, y): (i32, i32),
        buttons: u8,
    ) {
        if let Some(c) = self.owner(window) {
            c.input(Event::Pointer {
                id: window,
                kind,
                x,
                y,
                buttons,
            });
        }
    }

    pub fn focus(&mut self, window: WindowId, gained: bool) {
        if let Some(c) = self.owner(window) {
            c.state(Event::Focus { id: window, gained });
        }
    }

    /// The contents of `window` are now `w` x `h` buffer pixels. The client hears of it only when
    /// that is news.
    pub fn configure(&mut self, window: WindowId, w: u32, h: u32, scale: u8) {
        let Some(c) = self.owner(window) else {
            return;
        };
        if let Ok(win) = c.window(window)
            && win.size != (w, h, scale)
        {
            win.size = (w, h, scale);
            c.state(Event::Configure {
                id: window,
                w,
                h,
                scale,
            });
        }
    }

    /// The user wants `window` closed.
    pub fn request_close(&mut self, window: WindowId) {
        let by = self.now + CLOSE_MS;
        let Some(c) = self.owner(window) else {
            return;
        };
        if let Ok(win) = c.window(window)
            && win.close_by.is_none()
        {
            win.close_by = Some(by);
            c.state(Event::CloseRequested { id: window });
        }
    }

    /// Writes what is waiting to the pipes and drops the clients that ran out of time. `now` is in
    /// milliseconds and never goes back.
    pub fn tick(&mut self, now: u64) {
        let earned = now.saturating_sub(self.now).saturating_mul(RATE_PER_MS);
        self.now = self.now.max(now);
        let mut gone = Vec::new();
        for c in &mut self.clients {
            c.tokens = (c.tokens as u64).saturating_add(earned).min(BURST as u64) as u32;
            let late = |by: Option<u64>| by.is_some_and(|t| now >= t);
            c.flush();
            let closed = c.sink.as_ref().is_some_and(Sink::closed);
            c.hung_up = closed.then(|| c.hung_up.unwrap_or(now));
            let why = if late(c.hung_up.map(|t| t.saturating_add(HANGUP_MS))) {
                Gone::PipeClosed
            } else if c.overdue() {
                Gone::NotReading
            } else if c.windows.iter().any(|w| late(w.close_by)) {
                Gone::NotAnswering
            } else if late(c.idle_since.map(|t| t.saturating_add(IDLE_MS))) {
                Gone::NoWindow
            } else {
                continue;
            };
            gone.push((c.id, why));
        }
        for (id, why) in gone {
            self.end(id, why);
        }
    }
}
