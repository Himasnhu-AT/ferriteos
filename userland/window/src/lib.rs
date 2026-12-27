//! Windows for user programs: the client's side of the protocol in `libs/wm`.
//!
//! A program the desktop started has one capability, to the window server, as handle 0.
//! [`App::connect`] says hello, [`App::open`] makes a window, [`App::wait`] returns what the user
//! does, and [`App::draw`] gives a canvas to draw the contents on and shows the result. Each window
//! has two buffers in shared memory: one is on the screen while the other is drawn into.
//!
//! The library allocates, so the program needs a global allocator.
#![no_std]

extern crate alloc;

use alloc::{collections::VecDeque, vec::Vec};
use gfx::Canvas;
use userland::*;
pub use wm::Rect;
pub use wm::proto::{BTN_LEFT, Event, KeyCode, MOD_ALT, MOD_CTRL, MOD_SHIFT, PointerKind};
use wm::proto::{Frames, MAX_MSG, Reply, Request, Role, SLOTS, ServerMsg, VERSION, WmError};

/// The handle a program finds its window server capability at.
pub const SERVER: u64 = 0;
/// The server takes requests at every turn of the desktop's loop; one that takes this long is gone.
const SERVER_MS: u64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The server refused a request.
    Refused(WmError),
    /// The server ended the connection, or never answered.
    Gone,
    /// It said something that is not in the protocol.
    Protocol,
    /// A system call failed.
    Sys(i64),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Refused(e) => write!(f, "the window server refused: {e}"),
            Error::Gone => f.write_str("the window server is gone"),
            Error::Protocol => f.write_str("the window server broke the protocol"),
            Error::Sys(e) => write!(f, "system call error {e}"),
        }
    }
}

fn sys(r: i64) -> Result<u64, Error> {
    u64::try_from(r).map_err(|_| Error::Sys(r))
}

/// Shared memory the size of a window's contents, mapped here.
struct Buffer {
    cap: u64,
    at: u64,
    w: u32,
    h: u32,
}

impl Buffer {
    fn bytes(w: u32, h: u32) -> u64 {
        u64::from(w) * u64::from(h) * 4
    }

    fn new(w: u32, h: u32) -> Result<Buffer, Error> {
        let len = Self::bytes(w, h);
        let cap = sys(shm_create(len.div_ceil(PAGE_SIZE)))?;
        let at = mmap(0, len, PROT_READ | PROT_WRITE | MAP_SHARED, cap, 0);
        if at < 0 {
            cap_close(cap);
            return Err(Error::Sys(at));
        }
        Ok(Buffer {
            cap,
            at: at as u64,
            w,
            h,
        })
    }

    fn px(&mut self) -> &mut [u32] {
        // SAFETY: `at` is a page-aligned mapping of at least w * h * 4 bytes that new() made and only
        // drop() removes, so it lives as long as self, and this is the only place that makes a
        // reference to it. The server maps the object nowhere: it copies out of the frames.
        unsafe {
            core::slice::from_raw_parts_mut(self.at as *mut u32, self.w as usize * self.h as usize)
        }
    }
}

impl Drop for Buffer {
    fn drop(&mut self) {
        munmap(self.at, Self::bytes(self.w, self.h));
        cap_close(self.cap);
    }
}

struct Win {
    id: u32,
    size: (u32, u32),
    scale: u8,
    slots: [Option<Buffer>; SLOTS as usize],
    /// The slot on the screen.
    front: Option<usize>,
    /// The other slot was on the screen and the server has not let go of it yet.
    held: bool,
    /// What the slot that is not on the screen lacks of the picture.
    stale: Rect,
}

/// What [`App::draw`] hands to the program.
pub struct Frame<'a> {
    /// The contents, in buffer pixels (`scale` to a logical one).
    pub canvas: Canvas<&'a mut [u32]>,
    pub scale: i32,
    /// The canvas is blank and all of it has to be drawn. Otherwise it holds the last picture.
    pub blank: bool,
}

/// The connection to the window server and the program's windows.
pub struct App {
    pipe: u64,
    frames: Frames,
    serial: u32,
    events: VecDeque<Event>,
    windows: Vec<Win>,
    scale: u8,
}

impl App {
    /// Connects through the capability the desktop gave the program.
    pub fn connect() -> Result<App, Error> {
        let (read, write) = pipe().map_err(Error::Sys)?;
        let mut app = App {
            pipe: read,
            frames: Frames::new(),
            serial: 0,
            events: VecDeque::new(),
            windows: Vec::new(),
            scale: 1,
        };
        let sent = app.send(&Request::Hello { version: VERSION }, write);
        // ours must go, or the end of the server's would not be noticed
        cap_close(write);
        match app.reply(sent?)? {
            Reply::Welcome { scale, .. } => app.scale = scale,
            _ => return Err(Error::Protocol),
        }
        Ok(app)
    }

    /// Buffer pixels to a logical pixel, as of the connection.
    pub fn scale(&self) -> i32 {
        i32::from(self.scale)
    }

    fn send(&mut self, r: &Request, with: u64) -> Result<u32, Error> {
        self.serial = self.serial.wrapping_add(1);
        let mut m = [0u8; MAX_MSG];
        let n = r.encode(self.serial, &mut m).map_err(|_| Error::Protocol)?;
        match send_timeout(SERVER, &m[..n], with, SERVER_MS) {
            0 => Ok(self.serial),
            EPIPE | ETIMEDOUT => Err(Error::Gone),
            e => Err(Error::Sys(e)),
        }
    }

    /// Reads one message; `None` when nothing came within `ms`.
    fn read(&mut self, ms: u64) -> Result<Option<ServerMsg>, Error> {
        let until = uptime_ms().saturating_add(ms);
        loop {
            if let Some(m) = self.frames.next_msg() {
                return m.map(Some).map_err(|_| Error::Protocol);
            }
            let left = if ms == FOREVER {
                FOREVER
            } else {
                until.saturating_sub(uptime_ms())
            };
            match stream_read(self.pipe, self.frames.room(), left) {
                0 => return Err(Error::Gone),
                ETIMEDOUT => return Ok(None),
                n if n > 0 => self.frames.filled(n as usize),
                e => return Err(Error::Sys(e)),
            }
        }
    }

    /// Waits for the answer to request `serial`, putting events aside.
    fn reply(&mut self, serial: u32) -> Result<Reply, Error> {
        loop {
            match self.read(SERVER_MS)?.ok_or(Error::Gone)? {
                ServerMsg::Event(e) => self.note(e),
                ServerMsg::Reply {
                    reply: Reply::Err(e),
                    ..
                } => return Err(Error::Refused(e)),
                ServerMsg::Reply { serial: s, reply } if s == serial => return Ok(reply),
                ServerMsg::Reply { .. } => {} // of a commit, which nobody waited for
            }
        }
    }

    fn ask(&mut self, r: &Request, with: u64) -> Result<Reply, Error> {
        let serial = self.send(r, with)?;
        self.reply(serial)
    }

    /// Keeps the library's own books on an event and queues it for the program.
    fn note(&mut self, e: Event) {
        match e {
            Event::Configure { id, w, h, scale } => {
                if let Some(win) = self.windows.iter_mut().find(|w| w.id == id) {
                    (win.size, win.scale) = ((w, h), scale);
                }
            }
            Event::Release { id, .. } => {
                if let Some(win) = self.windows.iter_mut().find(|w| w.id == id) {
                    win.held = false;
                }
            }
            _ => {}
        }
        self.events.push_back(e);
    }

    /// The next thing that happened, or `None` after `ms` milliseconds ([`FOREVER`] waits for it).
    /// After [`Event::Configure`] and [`Event::Release`] the program should draw what it could not
    /// draw before.
    pub fn wait(&mut self, ms: u64) -> Result<Option<Event>, Error> {
        loop {
            if let Some(e) = self.events.pop_front() {
                return Ok(Some(e));
            }
            match self.read(ms)? {
                None => return Ok(None),
                Some(ServerMsg::Event(e)) => self.note(e),
                Some(ServerMsg::Reply {
                    reply: Reply::Err(e),
                    ..
                }) => return Err(Error::Refused(e)),
                Some(ServerMsg::Reply { .. }) => {}
            }
        }
    }

    /// Returns an event to the front of the queue: the next [`App::wait`] gives it again.
    pub fn put_back(&mut self, e: Event) {
        self.events.push_front(e);
    }

    /// Makes a window with contents of about `w` x `h` logical pixels and returns its number. It
    /// appears when it is first drawn.
    pub fn open(&mut self, title: &str, w: u32, h: u32) -> Result<u32, Error> {
        let create = Request::Create {
            role: Role::Toplevel,
            parent: 0,
            x: 0,
            y: 0,
            w,
            h,
            title,
        };
        let Reply::Created { id, w, h, scale } = self.ask(&create, NO_CAP)? else {
            return Err(Error::Protocol);
        };
        self.windows.push(Win {
            id,
            size: (w, h),
            scale,
            slots: [const { None }; SLOTS as usize],
            front: None,
            held: false,
            stale: Rect::new(0, 0, 0, 0),
        });
        Ok(id)
    }

    /// The size of the contents in buffer pixels, and how many of those make a logical pixel.
    pub fn size(&self, id: u32) -> Option<(u32, u32, i32)> {
        let w = self.windows.iter().find(|w| w.id == id)?;
        Some((w.size.0, w.size.1, i32::from(w.scale)))
    }

    pub fn set_title(&mut self, id: u32, title: &str) -> Result<(), Error> {
        self.ask(&Request::SetTitle { id, title }, NO_CAP)
            .map(|_| ())
    }

    /// Answers [`Event::CloseRequested`] with "not yet".
    pub fn keep_open(&mut self, id: u32) -> Result<(), Error> {
        self.ask(&Request::KeepOpen { id }, NO_CAP).map(|_| ())
    }

    pub fn close(&mut self, id: u32) -> Result<(), Error> {
        self.ask(&Request::Close { id }, NO_CAP)?;
        self.windows.retain(|w| w.id != id);
        Ok(())
    }

    /// Draws into window `id`: `paint` draws and returns the rectangle it changed (all of it counts
    /// when the frame was blank). False, and `paint` is not called, while the server still holds the
    /// spare buffer: try again after the next event.
    pub fn draw(&mut self, id: u32, paint: impl FnOnce(&mut Frame) -> Rect) -> Result<bool, Error> {
        let i = (self.windows.iter().position(|w| w.id == id))
            .ok_or(Error::Refused(WmError::NoSuchWindow))?;
        let win = &mut self.windows[i];
        if win.held {
            return Ok(false);
        }
        let (w, h) = win.size;
        let slot = win.front.map_or(0, |f| 1 - f);
        let fits = |b: &Option<Buffer>| b.as_ref().is_some_and(|b| (b.w, b.h) == (w, h));
        if !fits(&win.slots[slot]) {
            if win.slots[slot].take().is_some() {
                // first, so that the old and the new one never count against the quota together
                let slot = slot as u8;
                self.ask(&Request::Detach { id, slot }, NO_CAP)?;
            }
            let b = Buffer::new(w, h)?;
            let (cap, stride) = (b.cap, w);
            let win = &mut self.windows[i];
            win.slots[slot] = Some(b);
            win.stale = Rect::new(0, 0, w, h);
            let attach = Request::Attach {
                id,
                slot: slot as u8,
                w,
                h,
                stride,
            };
            if let Err(e) = self.ask(&attach, cap) {
                self.windows[i].slots[slot] = None;
                return Err(e);
            }
        }
        let win = &mut self.windows[i];
        let (a, b) = win.slots.split_at_mut(1);
        let (back, front) = if slot == 0 {
            (&mut a[0], &mut b[0])
        } else {
            (&mut b[0], &mut a[0])
        };
        let back = back.as_mut().ok_or(Error::Protocol)?;
        let blank = match front.as_mut().filter(|f| (f.w, f.h) == (w, h)) {
            Some(f) => {
                copy(f.px(), back.px(), w, win.stale);
                false
            }
            None => true,
        };
        if blank {
            back.px().fill(0);
        }
        let all = Rect::new(0, 0, w, h);
        let canvas = Canvas::from_buffer(back.px(), w as i32, h as i32, w as usize)
            .map_err(|_| Error::Protocol)?;
        let mut frame = Frame {
            canvas,
            scale: i32::from(win.scale),
            blank,
        };
        let changed = paint(&mut frame);
        let changed = if blank {
            all
        } else {
            changed.intersect(&all).unwrap_or(Rect::new(0, 0, 0, 0))
        };
        win.held = win.front.is_some();
        win.front = Some(slot);
        win.stale = changed;
        let commit = Request::Commit {
            id,
            slot: slot as u8,
            x: changed.x as u32, // inside the buffer, so not negative
            y: changed.y as u32,
            w: changed.w,
            h: changed.h,
        };
        // a refusal is reported by the next call that reads
        self.send(&commit, NO_CAP)?;
        Ok(true)
    }
}

/// Copies `r`, which lies inside, from one picture `w` pixels wide to another.
fn copy(from: &[u32], to: &mut [u32], w: u32, r: Rect) {
    for y in r.y as usize..r.y as usize + r.h as usize {
        let at = y * w as usize + r.x as usize;
        let row = at..at + r.w as usize;
        to[row.clone()].copy_from_slice(&from[row]);
    }
}
