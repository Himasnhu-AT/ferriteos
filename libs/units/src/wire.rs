//! What the shell's `svc` and the service manager say to each other. A request carries the endpoint to
//! answer on as its capability; the badge of the one it came through says whose session asks. Decoding is
//! strict, and text is printable ASCII: it ends up on root's terminal.
use crate::valid_name;

pub const MAX_MSG: usize = 256;
/// Longest text in a reply.
pub const MAX_WHY: usize = 160;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Request<'a> {
    /// The `index`th unit, counted over all of them. Answered with [Reply::Unit] or [Reply::NoSuchUnit].
    Unit {
        index: u32,
    },
    Start {
        name: &'a str,
    },
    Stop {
        name: &'a str,
    },
    Restart {
        name: &'a str,
    },
    /// Looks at the directory of units again. Units that are gone from it are stopped.
    Reload,
}

/// What a unit is doing, in one word for a table.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Shown {
    Stopped = 0,
    /// It is to run and waits for something, which the text names.
    Waiting = 1,
    Starting = 2,
    Running = 3,
    Stopping = 4,
    /// It failed and is started again soon.
    Pausing = 5,
    Finished = 6,
    /// It is not started again by itself.
    Failed = 7,
    /// Its file cannot be used.
    Bad = 8,
    /// It is a part of the system.
    System = 9,
}

const SHOWN: [(Shown, &str); 10] = [
    (Shown::Stopped, "stopped"),
    (Shown::Waiting, "waiting"),
    (Shown::Starting, "starting"),
    (Shown::Running, "running"),
    (Shown::Stopping, "stopping"),
    (Shown::Pausing, "pausing"),
    (Shown::Finished, "finished"),
    (Shown::Failed, "failed"),
    (Shown::Bad, "bad file"),
    (Shown::System, "system"),
];

impl Shown {
    pub fn word(self) -> &'static str {
        SHOWN[self as usize].1
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reply<'a> {
    /// It will be done; [Request::Unit] tells how it goes.
    Done,
    NoSuchUnit,
    /// It will not be done, and why.
    Refused {
        why: &'a str,
    },
    Unit {
        name: &'a str,
        shown: Shown,
        /// More about that; may be empty.
        why: &'a str,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WireError {
    BadOp,
    Truncated,
    Trailing,
    TooLong,
    /// A name no unit can have, or text that is not printable ASCII.
    BadText,
    NoSpace,
}

/// What the process of a unit tells the service manager, over a capability that is this run's alone. It
/// brings no capability and gets no answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Told<'a> {
    /// It does its work from now on (`ready = told`).
    Ready,
    /// Its program could not be run.
    NotRun { why: &'a str },
}

const TOLD_READY: u8 = 1;
const TOLD_NOT_RUN: u8 = 2;

impl<'a> Told<'a> {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let mut o = Out { b: out, n: 0 };
        match *self {
            Told::Ready => o.put(&[TOLD_READY])?,
            Told::NotRun { why } => {
                o.put(&[TOLD_NOT_RUN])?;
                o.text(why)?;
            }
        }
        Ok(o.n)
    }

    pub fn decode(b: &'a [u8]) -> Result<Told<'a>, WireError> {
        let mut i = In { b };
        let r = match i.u8()? {
            TOLD_READY => Told::Ready,
            TOLD_NOT_RUN => Told::NotRun { why: i.text()? },
            _ => return Err(WireError::BadOp),
        };
        i.end(r)
    }
}

const OP_UNIT: u8 = 1;
const OP_START: u8 = 2;
const OP_STOP: u8 = 3;
const OP_RESTART: u8 = 4;
const OP_RELOAD: u8 = 5;

const RE_DONE: u8 = 1;
const RE_NO_SUCH: u8 = 2;
const RE_REFUSED: u8 = 3;
const RE_UNIT: u8 = 4;

struct Out<'a> {
    b: &'a mut [u8],
    n: usize,
}

impl Out<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        let end = self.n + bytes.len();
        self.b
            .get_mut(self.n..end)
            .ok_or(WireError::NoSpace)?
            .copy_from_slice(bytes);
        self.n = end;
        Ok(())
    }
    fn text(&mut self, s: &str) -> Result<(), WireError> {
        check_text(s)?;
        self.put(&[s.len() as u8])?;
        self.put(s.as_bytes())
    }
    fn name(&mut self, s: &str) -> Result<(), WireError> {
        check_name(s)?;
        self.text(s)
    }
}

fn check_text(s: &str) -> Result<(), WireError> {
    if s.len() > MAX_WHY {
        return Err(WireError::TooLong);
    }
    if !s.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return Err(WireError::BadText);
    }
    Ok(())
}

fn check_name(s: &str) -> Result<(), WireError> {
    valid_name(s).then_some(()).ok_or(WireError::BadText)
}

struct In<'a> {
    b: &'a [u8],
}

impl<'a> In<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let (head, rest) = self.b.split_at_checked(n).ok_or(WireError::Truncated)?;
        self.b = rest;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }
    fn text(&mut self) -> Result<&'a str, WireError> {
        let n = self.u8()? as usize;
        let s = core::str::from_utf8(self.take(n)?).map_err(|_| WireError::BadText)?;
        check_text(s)?;
        Ok(s)
    }
    fn name(&mut self) -> Result<&'a str, WireError> {
        let s = self.text()?;
        check_name(s)?;
        Ok(s)
    }
    fn end<T>(self, v: T) -> Result<T, WireError> {
        if self.b.is_empty() {
            Ok(v)
        } else {
            Err(WireError::Trailing)
        }
    }
}

impl<'a> Request<'a> {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let mut o = Out { b: out, n: 0 };
        match *self {
            Request::Unit { index } => {
                o.put(&[OP_UNIT])?;
                o.put(&index.to_le_bytes())?;
            }
            Request::Start { name } | Request::Stop { name } | Request::Restart { name } => {
                o.put(&[match self {
                    Request::Start { .. } => OP_START,
                    Request::Stop { .. } => OP_STOP,
                    _ => OP_RESTART,
                }])?;
                o.name(name)?;
            }
            Request::Reload => o.put(&[OP_RELOAD])?,
        }
        Ok(o.n)
    }

    pub fn decode(b: &'a [u8]) -> Result<Request<'a>, WireError> {
        let mut i = In { b };
        let r = match i.u8()? {
            OP_UNIT => {
                let mut n = [0; 4];
                n.copy_from_slice(i.take(4)?);
                Request::Unit {
                    index: u32::from_le_bytes(n),
                }
            }
            OP_START => Request::Start { name: i.name()? },
            OP_STOP => Request::Stop { name: i.name()? },
            OP_RESTART => Request::Restart { name: i.name()? },
            OP_RELOAD => Request::Reload,
            _ => return Err(WireError::BadOp),
        };
        i.end(r)
    }
}

impl<'a> Reply<'a> {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let mut o = Out { b: out, n: 0 };
        match *self {
            Reply::Done => o.put(&[RE_DONE])?,
            Reply::NoSuchUnit => o.put(&[RE_NO_SUCH])?,
            Reply::Refused { why } => {
                o.put(&[RE_REFUSED])?;
                o.text(why)?;
            }
            Reply::Unit { name, shown, why } => {
                o.put(&[RE_UNIT, shown as u8])?;
                o.name(name)?;
                o.text(why)?;
            }
        }
        Ok(o.n)
    }

    pub fn decode(b: &'a [u8]) -> Result<Reply<'a>, WireError> {
        let mut i = In { b };
        let r = match i.u8()? {
            RE_DONE => Reply::Done,
            RE_NO_SUCH => Reply::NoSuchUnit,
            RE_REFUSED => Reply::Refused { why: i.text()? },
            RE_UNIT => {
                let n = usize::from(i.u8()?);
                Reply::Unit {
                    shown: SHOWN.get(n).ok_or(WireError::BadOp)?.0,
                    name: i.name()?,
                    why: i.text()?,
                }
            }
            _ => return Err(WireError::BadOp),
        };
        i.end(r)
    }
}
