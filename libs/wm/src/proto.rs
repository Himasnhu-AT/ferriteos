//! The window protocol, version 1: how a program opens windows on the desktop.
//!
//! **Client to server.** A program that may open windows starts with a send capability to the window
//! server's endpoint. One IPC message is one [`Request`], with at most one capability attached: the
//! write end of a pipe in `Hello`, a shared-memory object in `Attach`. The capability's badge is the
//! client's identity; nothing in a message says who sent it.
//!
//! **Server to client.** [`ServerMsg`]s travel on the pipe from `Hello`, in order, each one framed by
//! a length byte ([`frame`], [`Frames`]). Every request gets exactly one [`Reply`] carrying its serial
//! number; an [`Event`] comes unasked.
//!
//! **Pixels.** A client draws into shared memory it made itself, 32 bits a pixel (`0x00RRGGBB`, the top
//! byte is ignored). A window has [`SLOTS`] buffer slots: `Attach` puts a buffer into a slot that is
//! not on the screen, `Commit` shows a slot, and `Release` says that a slot is no longer shown. The
//! server reads a buffer whenever it repaints and never writes to it. Sizes in `Create` are logical
//! pixels; everything else (`Created`, `Configure`, `Attach`, `Commit`, pointer positions) is in
//! buffer pixels, which are `scale` times finer.
//!
//! Every decoder is strict: unknown opcodes, truncated or trailing bytes, over-long, non-UTF-8 or
//! control-character titles, invalid key codes and out-of-domain values are errors, never panics or
//! silent repairs. Integers are little-endian.

/// The protocol version this crate speaks.
pub const VERSION: u16 = 1;
/// Longest encoded message, either way (without the length byte of the pipe's framing).
pub const MAX_MSG: usize = 128;
/// Longest window title in bytes.
pub const MAX_TITLE: usize = 48;
/// Buffer slots of a window.
pub const SLOTS: u8 = 2;

pub const MOD_SHIFT: u8 = 1;
pub const MOD_CTRL: u8 = 2;
pub const MOD_ALT: u8 = 4;
const MOD_ALL: u8 = 7;
/// Pointer button bits (left, right, middle).
pub const BTN_LEFT: u8 = 1;
pub const BTN_ALL: u8 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    BadOp,
    Truncated,
    Trailing,
    TooLong,
    /// Title is not UTF-8 or contains a control character.
    BadString,
    BadKey,
    /// A boolean byte other than 0 or 1, or a modifier/button mask with unknown bits.
    BadFlag,
    /// An enumeration byte with no meaning.
    BadValue,
    NoSpace,
}

/// Why the server refused a request. The client stays connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WmError {
    /// The client has no window with this number (another client's window looks the same).
    NoSuchWindow = 1,
    /// The server does not speak the version in `Hello`.
    BadVersion = 2,
    BadSize = 3,
    /// Damage rectangle not inside the buffer.
    BadRect = 4,
    TooManyWindows = 5,
    /// `Attach` without a shared-memory object, or with one of another size than the buffer needs.
    BadBuffer = 6,
    /// No such slot, or `Commit` of a slot without a buffer.
    BadSlot = 7,
    /// `Attach` to the slot that is on the screen.
    SlotBusy = 8,
    /// The request is known but this server does not offer it (see the feature bits in `Welcome`).
    Unsupported = 9,
    /// `Hello` twice.
    BadState = 10,
}

impl WmError {
    pub fn from_u8(v: u8) -> Result<Self, WireError> {
        Ok(match v {
            1 => WmError::NoSuchWindow,
            2 => WmError::BadVersion,
            3 => WmError::BadSize,
            4 => WmError::BadRect,
            5 => WmError::TooManyWindows,
            6 => WmError::BadBuffer,
            7 => WmError::BadSlot,
            8 => WmError::SlotBusy,
            9 => WmError::Unsupported,
            10 => WmError::BadState,
            _ => return Err(WireError::BadValue),
        })
    }
}

impl core::fmt::Display for WmError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            WmError::NoSuchWindow => "no such window",
            WmError::BadVersion => "protocol version not supported",
            WmError::BadSize => "size out of range",
            WmError::BadRect => "rectangle outside the buffer",
            WmError::TooManyWindows => "too many windows",
            WmError::BadBuffer => "no shared memory of the right size attached",
            WmError::BadSlot => "no buffer in this slot",
            WmError::SlotBusy => "the slot is on the screen",
            WmError::Unsupported => "not supported by this server",
            WmError::BadState => "already connected",
        })
    }
}

/// A keyboard key: a printable Unicode scalar or one of the named keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCode {
    /// Printable character (never a control character).
    Char(char),
    Backspace,
    Delete,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    Tab,
    Enter,
    Escape,
    PageUp,
    PageDown,
}

const SPECIAL_BASE: u32 = 0x11_0000;

impl KeyCode {
    pub fn to_u32(self) -> Result<u32, WireError> {
        Ok(match self {
            KeyCode::Char(c) if c.is_control() => return Err(WireError::BadKey),
            KeyCode::Char(c) => c as u32,
            KeyCode::Backspace => SPECIAL_BASE,
            KeyCode::Delete => SPECIAL_BASE + 1,
            KeyCode::Left => SPECIAL_BASE + 2,
            KeyCode::Right => SPECIAL_BASE + 3,
            KeyCode::Up => SPECIAL_BASE + 4,
            KeyCode::Down => SPECIAL_BASE + 5,
            KeyCode::Home => SPECIAL_BASE + 6,
            KeyCode::End => SPECIAL_BASE + 7,
            KeyCode::Tab => SPECIAL_BASE + 8,
            KeyCode::Enter => SPECIAL_BASE + 9,
            KeyCode::Escape => SPECIAL_BASE + 10,
            KeyCode::PageUp => SPECIAL_BASE + 11,
            KeyCode::PageDown => SPECIAL_BASE + 12,
        })
    }

    pub fn from_u32(v: u32) -> Result<Self, WireError> {
        Ok(match v {
            SPECIAL_BASE => KeyCode::Backspace,
            0x11_0001 => KeyCode::Delete,
            0x11_0002 => KeyCode::Left,
            0x11_0003 => KeyCode::Right,
            0x11_0004 => KeyCode::Up,
            0x11_0005 => KeyCode::Down,
            0x11_0006 => KeyCode::Home,
            0x11_0007 => KeyCode::End,
            0x11_0008 => KeyCode::Tab,
            0x11_0009 => KeyCode::Enter,
            0x11_000a => KeyCode::Escape,
            0x11_000b => KeyCode::PageUp,
            0x11_000c => KeyCode::PageDown,
            _ => match char::from_u32(v) {
                Some(c) if !c.is_control() => KeyCode::Char(c),
                _ => return Err(WireError::BadKey),
            },
        })
    }
}

/// What a pointer event is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointerKind {
    Move = 0,
    Down = 1,
    Up = 2,
    /// The pointer left the window; the position is the last one inside it.
    Leave = 3,
}

/// What a window is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// An ordinary window with a title bar. `parent`, `x` and `y` are 0.
    Toplevel = 0,
    /// A menu or popup at (`x`, `y`) in its parent. Offered when `Welcome` has [`FEATURE_POPUP`].
    Popup = 1,
}

/// Feature bit in `Welcome`: `Create` accepts [`Role::Popup`].
pub const FEATURE_POPUP: u32 = 1;

/// Client to server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request<'a> {
    /// The first message, with the write end of a pipe for everything the server has to say.
    Hello {
        version: u16,
    },
    /// A new window whose contents are `w` x `h` logical pixels. The server answers `Created` with
    /// the size it really gives. The window appears with its first `Commit`.
    Create {
        role: Role,
        parent: u32,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        title: &'a str,
    },
    /// Puts the attached shared-memory object into a slot as a buffer of `w` x `h` pixels, `stride`
    /// pixels from one row to the next. The object must have exactly the pages this needs.
    Attach {
        id: u32,
        slot: u8,
        w: u32,
        h: u32,
        stride: u32,
    },
    /// Takes the buffer out of a slot that is not on the screen. The server has let go of the object
    /// when it answers, so its memory no longer counts against the client.
    Detach {
        id: u32,
        slot: u8,
    },
    /// Shows `slot`; the rectangle is what changed since the last commit of the window.
    Commit {
        id: u32,
        slot: u8,
        x: u32,
        y: u32,
        w: u32,
        h: u32,
    },
    SetTitle {
        id: u32,
        title: &'a str,
    },
    /// Answers `CloseRequested` with "not yet" (the program is asking about unsaved work).
    KeepOpen {
        id: u32,
    },
    Close {
        id: u32,
    },
}

/// Server to client, in answer to a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    Ok,
    Err(WmError),
    /// Answers `Hello`. The screen size is in buffer pixels.
    Welcome {
        version: u16,
        scale: u8,
        screen_w: u32,
        screen_h: u32,
        features: u32,
    },
    /// Answers `Create`: the window's number and the size of its contents in buffer pixels.
    Created {
        id: u32,
        w: u32,
        h: u32,
        scale: u8,
    },
}

/// Server to client, unasked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Key {
        id: u32,
        key: KeyCode,
        mods: u8,
        pressed: bool,
    },
    /// Positions can lie outside the window while a button is held.
    Pointer {
        id: u32,
        kind: PointerKind,
        x: i32,
        y: i32,
        buttons: u8,
    },
    /// Losing the focus also means that every key and button counts as released.
    Focus { id: u32, gained: bool },
    /// The contents now have this size. The window keeps showing the old buffer, cut off or with an
    /// empty margin, until the client commits one that fits.
    Configure { id: u32, w: u32, h: u32, scale: u8 },
    /// The user wants the window closed: answer with `Close` or `KeepOpen`. A client that answers
    /// neither within a few seconds is ended.
    CloseRequested { id: u32 },
    /// The slot is no longer on the screen and may be drawn into or replaced.
    Release { id: u32, slot: u8 },
    /// This many key and pointer events were lost here because the client did not read them in time.
    /// Every key and button counts as released.
    Dropped { count: u32 },
}

/// Anything that arrives on a client's pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerMsg {
    Reply { serial: u32, reply: Reply },
    Event(Event),
}

struct W<'b> {
    b: &'b mut [u8],
    n: usize,
}

impl W<'_> {
    fn put(&mut self, d: &[u8]) -> Result<(), WireError> {
        let end = self.n.checked_add(d.len()).ok_or(WireError::NoSpace)?;
        self.b
            .get_mut(self.n..end)
            .ok_or(WireError::NoSpace)?
            .copy_from_slice(d);
        self.n = end;
        Ok(())
    }
    fn u8(&mut self, v: u8) -> Result<(), WireError> {
        self.put(&[v])
    }
    fn u16(&mut self, v: u16) -> Result<(), WireError> {
        self.put(&v.to_le_bytes())
    }
    fn u32(&mut self, v: u32) -> Result<(), WireError> {
        self.put(&v.to_le_bytes())
    }
    fn i32(&mut self, v: i32) -> Result<(), WireError> {
        self.put(&v.to_le_bytes())
    }
    fn title(&mut self, t: &str) -> Result<(), WireError> {
        check_title(t)?;
        self.u8(t.len() as u8)?; // <= MAX_TITLE < 256 after check_title
        self.put(t.as_bytes())
    }
}

struct Rd<'a> {
    b: &'a [u8],
    n: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let end = self.n.checked_add(len).ok_or(WireError::Truncated)?;
        let s = self.b.get(self.n..end).ok_or(WireError::Truncated)?;
        self.n = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, WireError> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32, WireError> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn i32(&mut self) -> Result<i32, WireError> {
        Ok(self.u32()? as i32)
    }
    fn bool(&mut self) -> Result<bool, WireError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(WireError::BadFlag),
        }
    }
    fn title(&mut self) -> Result<&'a str, WireError> {
        let len = self.u8()? as usize;
        if len > MAX_TITLE {
            return Err(WireError::TooLong);
        }
        let s = core::str::from_utf8(self.take(len)?).map_err(|_| WireError::BadString)?;
        check_title(s)?;
        Ok(s)
    }
    fn finish(&self) -> Result<(), WireError> {
        if self.n == self.b.len() {
            Ok(())
        } else {
            Err(WireError::Trailing)
        }
    }
}

/// Whether `t` may be a window title: at most [`MAX_TITLE`] bytes and no control characters.
pub fn check_title(t: &str) -> Result<(), WireError> {
    if t.len() > MAX_TITLE {
        return Err(WireError::TooLong);
    }
    if t.chars().any(char::is_control) {
        return Err(WireError::BadString);
    }
    Ok(())
}

fn check_mask(v: u8, all: u8) -> Result<u8, WireError> {
    if v & !all != 0 {
        Err(WireError::BadFlag)
    } else {
        Ok(v)
    }
}

impl<'a> Request<'a> {
    /// Encodes the request with the serial number its reply will carry.
    pub fn encode(&self, serial: u32, out: &mut [u8]) -> Result<usize, WireError> {
        let mut w = W { b: out, n: 0 };
        w.u8(match self {
            Request::Hello { .. } => 1,
            Request::Create { .. } => 2,
            Request::Attach { .. } => 3,
            Request::Commit { .. } => 4,
            Request::SetTitle { .. } => 5,
            Request::KeepOpen { .. } => 6,
            Request::Close { .. } => 7,
            Request::Detach { .. } => 8,
        })?;
        w.u32(serial)?;
        match *self {
            Request::Hello { version } => w.u16(version)?,
            Request::Create {
                role,
                parent,
                x,
                y,
                w: cw,
                h,
                title,
            } => {
                w.u8(role as u8)?;
                w.u32(parent)?;
                w.i32(x)?;
                w.i32(y)?;
                w.u32(cw)?;
                w.u32(h)?;
                w.title(title)?;
            }
            Request::Attach {
                id,
                slot,
                w: bw,
                h,
                stride,
            } => {
                w.u32(id)?;
                w.u8(slot)?;
                for v in [bw, h, stride] {
                    w.u32(v)?;
                }
            }
            Request::Commit {
                id,
                slot,
                x,
                y,
                w: dw,
                h,
            } => {
                w.u32(id)?;
                w.u8(slot)?;
                for v in [x, y, dw, h] {
                    w.u32(v)?;
                }
            }
            Request::SetTitle { id, title } => {
                w.u32(id)?;
                w.title(title)?;
            }
            Request::KeepOpen { id } | Request::Close { id } => w.u32(id)?,
            Request::Detach { id, slot } => {
                w.u32(id)?;
                w.u8(slot)?;
            }
        }
        Ok(w.n)
    }

    /// Decodes a message into its serial number and request.
    pub fn decode(b: &'a [u8]) -> Result<(u32, Self), WireError> {
        let mut r = Rd { b, n: 0 };
        let op = r.u8()?;
        if !(1..=8).contains(&op) {
            return Err(WireError::BadOp);
        }
        let serial = r.u32()?;
        let m = match op {
            1 => Request::Hello { version: r.u16()? },
            2 => Request::Create {
                role: match r.u8()? {
                    0 => Role::Toplevel,
                    1 => Role::Popup,
                    _ => return Err(WireError::BadValue),
                },
                parent: r.u32()?,
                x: r.i32()?,
                y: r.i32()?,
                w: r.u32()?,
                h: r.u32()?,
                title: r.title()?,
            },
            3 => Request::Attach {
                id: r.u32()?,
                slot: r.u8()?,
                w: r.u32()?,
                h: r.u32()?,
                stride: r.u32()?,
            },
            4 => Request::Commit {
                id: r.u32()?,
                slot: r.u8()?,
                x: r.u32()?,
                y: r.u32()?,
                w: r.u32()?,
                h: r.u32()?,
            },
            5 => Request::SetTitle {
                id: r.u32()?,
                title: r.title()?,
            },
            6 => Request::KeepOpen { id: r.u32()? },
            7 => Request::Close { id: r.u32()? },
            _ => Request::Detach {
                id: r.u32()?,
                slot: r.u8()?,
            },
        };
        r.finish()?;
        Ok((serial, m))
    }
}

impl ServerMsg {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let mut w = W { b: out, n: 0 };
        match *self {
            ServerMsg::Reply { serial, reply } => {
                w.u8(match reply {
                    Reply::Ok => 0x80,
                    Reply::Err(_) => 0x81,
                    Reply::Welcome { .. } => 0x82,
                    Reply::Created { .. } => 0x83,
                })?;
                w.u32(serial)?;
                match reply {
                    Reply::Ok => {}
                    Reply::Err(e) => w.u8(e as u8)?,
                    Reply::Welcome {
                        version,
                        scale,
                        screen_w,
                        screen_h,
                        features,
                    } => {
                        w.u16(version)?;
                        w.u8(scale)?;
                        for v in [screen_w, screen_h, features] {
                            w.u32(v)?;
                        }
                    }
                    Reply::Created {
                        id,
                        w: cw,
                        h,
                        scale,
                    } => {
                        for v in [id, cw, h] {
                            w.u32(v)?;
                        }
                        w.u8(scale)?;
                    }
                }
            }
            ServerMsg::Event(e) => match e {
                Event::Key {
                    id,
                    key,
                    mods,
                    pressed,
                } => {
                    check_mask(mods, MOD_ALL)?;
                    w.u8(0x90)?;
                    w.u32(id)?;
                    w.u32(key.to_u32()?)?;
                    w.u8(mods)?;
                    w.u8(pressed as u8)?;
                }
                Event::Pointer {
                    id,
                    kind,
                    x,
                    y,
                    buttons,
                } => {
                    check_mask(buttons, BTN_ALL)?;
                    w.u8(0x91)?;
                    w.u32(id)?;
                    w.u8(kind as u8)?;
                    w.i32(x)?;
                    w.i32(y)?;
                    w.u8(buttons)?;
                }
                Event::Focus { id, gained } => {
                    w.u8(0x92)?;
                    w.u32(id)?;
                    w.u8(gained as u8)?;
                }
                Event::Configure {
                    id,
                    w: cw,
                    h,
                    scale,
                } => {
                    w.u8(0x93)?;
                    for v in [id, cw, h] {
                        w.u32(v)?;
                    }
                    w.u8(scale)?;
                }
                Event::CloseRequested { id } => {
                    w.u8(0x94)?;
                    w.u32(id)?;
                }
                Event::Release { id, slot } => {
                    w.u8(0x95)?;
                    w.u32(id)?;
                    w.u8(slot)?;
                }
                Event::Dropped { count } => {
                    w.u8(0x96)?;
                    w.u32(count)?;
                }
            },
        }
        Ok(w.n)
    }

    pub fn decode(b: &[u8]) -> Result<Self, WireError> {
        let mut r = Rd { b, n: 0 };
        let op = r.u8()?;
        let m = match op {
            0x80..=0x83 => {
                let serial = r.u32()?;
                let reply = match op {
                    0x80 => Reply::Ok,
                    0x81 => Reply::Err(WmError::from_u8(r.u8()?)?),
                    0x82 => Reply::Welcome {
                        version: r.u16()?,
                        scale: r.u8()?,
                        screen_w: r.u32()?,
                        screen_h: r.u32()?,
                        features: r.u32()?,
                    },
                    _ => Reply::Created {
                        id: r.u32()?,
                        w: r.u32()?,
                        h: r.u32()?,
                        scale: r.u8()?,
                    },
                };
                ServerMsg::Reply { serial, reply }
            }
            0x90 => ServerMsg::Event(Event::Key {
                id: r.u32()?,
                key: KeyCode::from_u32(r.u32()?)?,
                mods: check_mask(r.u8()?, MOD_ALL)?,
                pressed: r.bool()?,
            }),
            0x91 => ServerMsg::Event(Event::Pointer {
                id: r.u32()?,
                kind: match r.u8()? {
                    0 => PointerKind::Move,
                    1 => PointerKind::Down,
                    2 => PointerKind::Up,
                    3 => PointerKind::Leave,
                    _ => return Err(WireError::BadValue),
                },
                x: r.i32()?,
                y: r.i32()?,
                buttons: check_mask(r.u8()?, BTN_ALL)?,
            }),
            0x92 => ServerMsg::Event(Event::Focus {
                id: r.u32()?,
                gained: r.bool()?,
            }),
            0x93 => ServerMsg::Event(Event::Configure {
                id: r.u32()?,
                w: r.u32()?,
                h: r.u32()?,
                scale: r.u8()?,
            }),
            0x94 => ServerMsg::Event(Event::CloseRequested { id: r.u32()? }),
            0x95 => ServerMsg::Event(Event::Release {
                id: r.u32()?,
                slot: r.u8()?,
            }),
            0x96 => ServerMsg::Event(Event::Dropped { count: r.u32()? }),
            _ => return Err(WireError::BadOp),
        };
        r.finish()?;
        Ok(m)
    }
}

/// Encodes `m` with its length byte into `out`, ready for the pipe; returns the bytes used.
pub fn frame(m: &ServerMsg, out: &mut [u8; MAX_MSG + 1]) -> Result<usize, WireError> {
    let n = m.encode(&mut out[1..])?;
    out[0] = n as u8; // at most MAX_MSG
    Ok(n + 1)
}

/// Cuts the bytes read from the pipe back into messages. A fixed buffer: `room` says how much may be
/// pushed, and after every `next` has returned `None` that is at least one whole message.
pub struct Frames {
    buf: [u8; 2 * (MAX_MSG + 1)],
    len: usize,
}

impl Default for Frames {
    fn default() -> Self {
        Self::new()
    }
}

impl Frames {
    pub const fn new() -> Self {
        Frames {
            buf: [0; 2 * (MAX_MSG + 1)],
            len: 0,
        }
    }

    /// The free part of the buffer: read into it, then call [`Frames::filled`].
    pub fn room(&mut self) -> &mut [u8] {
        &mut self.buf[self.len..]
    }

    /// `n` bytes were written into [`Frames::room`].
    pub fn filled(&mut self, n: usize) {
        self.len = (self.len + n).min(self.buf.len());
    }

    /// The next whole message; `None` when more bytes are needed.
    pub fn next_msg(&mut self) -> Option<Result<ServerMsg, WireError>> {
        if self.len == 0 {
            return None;
        }
        let n = self.buf[0] as usize;
        if n == 0 || n > MAX_MSG {
            return Some(Err(WireError::TooLong));
        }
        if self.len < n + 1 {
            return None;
        }
        let m = ServerMsg::decode(&self.buf[1..=n]);
        self.buf.copy_within(n + 1..self.len, 0);
        self.len -= n + 1;
        Some(m)
    }
}
