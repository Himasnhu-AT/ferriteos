//! The byte-stream protocol between the desktop in the kernel and the EL0 session daemon `deskd`.
//!
//! One pipe carries [`ToDeskd`] messages, the other [`FromDeskd`] messages. Every message is a frame:
//! one type byte, a 16-bit little-endian payload length, the payload. A frame is never longer than
//! [`MAX_PAYLOAD`] bytes; an unknown type, an over-long frame or a payload that does not decode
//! exactly is an error, never skipped. [`Framer`] reassembles frames from arbitrary read sizes.
//!
//! The same channel carries the terminal's bytes (what the shell reads and prints) and the file
//! requests of the desktop's file manager and text editor, so both see the file service as the
//! signed-in user.
//!
//! Sessions have an identity: every message about one names it, and the desktop acts only on the
//! messages of the session it started last (see [session::Gate]).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;
use alloc::{string::String, vec::Vec};

pub mod files;
pub mod session;
pub mod supervise;

/// Longest payload of one frame: a request that names two paths, and its numbers.
pub const MAX_PAYLOAD: usize = 2 * MAX_PATH + 64;
/// Bytes before the payload: type and length.
pub const HEADER: usize = 3;
/// Most bytes one file read or write request moves.
pub const MAX_DATA: usize = 800;
/// Longest path a request may name (the file service's limit).
pub const MAX_PATH: usize = fsproto::wire::MAX_PATH;
/// Most terminal bytes one message carries.
const MAX_CHUNK: usize = 996;
/// Longest user name and password a sign-in request carries (the login service's limits).
pub const MAX_NAME: usize = 32;
pub const MAX_PASSWORD: usize = 128;
/// Most accounts the daemon names for the login screen.
pub const MAX_USERS: usize = 16;
/// Longest name of a program the desktop starts.
pub const MAX_APP: usize = 32;

/// Whether `s` may name a program to start: lower-case letters, digits and `-`, a letter first.
pub fn valid_app(s: &str) -> bool {
    s.len() <= MAX_APP
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Why bytes are not a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoError {
    UnknownType(u8),
    TooLong(usize),
    /// The payload ended early, had bytes left over, or held invalid text.
    Malformed,
}

/// Which file a name stood for when it was loaded or saved.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ident {
    /// The file service's id for the file, which no later file gets (inode numbers are used again).
    pub ino: u64,
    /// The owner: a file that has changed hands is not the file that was opened.
    pub uid: u32,
}

/// What a file request asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsReq {
    Stat {
        path: String,
    },
    /// The `index`-th entry of a directory.
    Entry {
        path: String,
        index: u32,
    },
    Read {
        path: String,
        offset: u64,
        len: u32,
    },
    /// Writes at `offset`; `truncate` first creates or empties the file.
    Write {
        path: String,
        offset: u64,
        truncate: bool,
        data: Vec<u8>,
    },
    Mkdir {
        path: String,
    },
    /// Removes a file or an empty directory.
    Remove {
        path: String,
    },
    /// Creates an empty file only its owner can read, refusing (EEXIST) if the name is taken.
    Create {
        path: String,
    },
    /// Makes the finished temporary file created as `from` what `to` names, in one step, and answers with
    /// [FsRep::Saved]. With `over`, the document was loaded from or saved as that file: the file
    /// takes the contents and keeps its owner, group and mode, and nothing happens (ESTALE) if
    /// `to` names another file by now. Without `over` anything at `to` is EEXIST. A file that the
    /// commit makes is readable by others unless `private`.
    Commit {
        from: String,
        to: String,
        over: Option<Ident>,
        private: bool,
    },
    /// Reads a document to edit, answered with [FsRep::Loaded]. A load starts at offset 0, which
    /// opens the file; the chunks after it come from that same open file, whatever the path names
    /// by then. It ends with the first chunk shorter than `len`.
    Load {
        path: String,
        offset: u64,
        len: u32,
    },
    /// Writes to the temporary file that was created as `path`, answered with [FsRep::Wrote];
    /// ENOENT if there is no such file any more. Nothing else is ever written by it.
    Stage {
        path: String,
        offset: u64,
        data: Vec<u8>,
    },
    /// Gives up the save whose temporary file was created as `path`, and removes that file if it
    /// is still there. Nothing else is ever removed by it.
    Abort {
        path: String,
    },
}

/// What the file service answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsRep {
    /// A negative file-service error number.
    Err(i32),
    Stat {
        size: u64,
        dir: bool,
        mode: u16,
    },
    /// A directory entry, or `None` past the last one.
    Entry(Option<String>),
    Data(Vec<u8>),
    /// How many bytes a write took.
    Wrote(u32),
    Done,
    /// A chunk of a document, and the file it was read from.
    Loaded {
        file: Ident,
        data: Vec<u8>,
    },
    /// A commit happened; this is the file the document is now.
    Saved(Ident),
}

/// Kernel to daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToDeskd {
    /// Starts the shell of the session that the sign-in request `session` was granted. A session
    /// that is still open is ended first.
    Start {
        session: u32,
    },
    /// Keystrokes for the shell.
    Input(Vec<u8>),
    /// Ends the session: the shell and the user's file-service identity go away.
    Stop,
    Fs {
        id: u32,
        req: FsReq,
    },
    /// Checks a name and password with the login service; answered with [FromDeskd::Auth]. When the
    /// answer is [AuthReply::Granted] the daemon holds the sign-in for a `Start { session: id }`,
    /// unless `unlock` asked for the check alone.
    Auth {
        id: u32,
        unlock: bool,
        name: String,
        password: Vec<u8>,
    },
    /// Sets the system's first password; answered with [FromDeskd::Setup].
    Setup {
        id: u32,
        password: Vec<u8>,
    },
    /// Starts the program `app` in the open session, with a capability to the window server that
    /// carries `client`. Its end, or that it could not be started, is told with
    /// [FromDeskd::AppEnded].
    Open {
        client: u64,
        app: String,
    },
    /// Ends the program started as `client` and everything it started. One that has ended already
    /// is no error.
    EndApp {
        client: u64,
    },
}

/// What a sign-in request came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthReply {
    Granted {
        uid: u32,
        gid: u32,
        home: String,
    },
    /// Wrong name or password (the two are not told apart).
    Denied,
    /// Too many recent failures: retry after this many milliseconds.
    Locked {
        retry_after_ms: u64,
    },
    /// Too many names are locked to take another attempt now.
    Busy,
    /// The login service could not be asked, or could not finish.
    Failed,
}

/// What a request to set the first password came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupReply {
    Done,
    /// Some account has a password already.
    AlreadySet,
    TooShort,
    /// The machine has no random number source to salt a hash with.
    NoEntropy,
    Failed,
}

/// Daemon to kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FromDeskd {
    /// The file service and the login service are up and the system files are installed. Without
    /// `persistent` the files are in memory and gone after a restart.
    Ready {
        persistent: bool,
    },
    /// Who can sign in: the accounts with a password, or nobody yet and a first password to set.
    Accounts {
        setup: bool,
        users: Vec<String>,
    },
    Auth {
        id: u32,
        reply: AuthReply,
    },
    Setup {
        id: u32,
        reply: SetupReply,
    },
    /// The shell of the session is running.
    Started {
        session: u32,
    },
    /// What the session's shell printed.
    Output {
        session: u32,
        data: Vec<u8>,
    },
    /// The session's shell ended (with its exit status); the session is closed.
    Exited {
        session: u32,
        code: i64,
    },
    /// A request of the session could not be carried out.
    Fail {
        session: u32,
        why: String,
    },
    Fs {
        id: u32,
        rep: FsRep,
    },
    /// The program started as `client` has ended (with its exit status), or could not be started
    /// (a negative error number).
    AppEnded {
        client: u64,
        code: i64,
    },
    /// The machine has a disk and the file service cannot use it. The daemon starts nothing in its
    /// place (the accounts are on that disk) and ends.
    NoDisk,
}

struct W(Vec<u8>);

impl W {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn i32(&mut self, v: i32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u16(b.len() as u16);
        self.0.extend_from_slice(b);
    }
    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
    fn ident(&mut self, id: Ident) {
        self.u64(id.ino);
        self.u32(id.uid);
    }
}

struct R<'a>(&'a [u8]);

impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        if self.0.len() < n {
            return Err(ProtoError::Malformed);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, ProtoError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, ProtoError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("2")))
    }
    fn u32(&mut self) -> Result<u32, ProtoError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn i32(&mut self) -> Result<i32, ProtoError> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn u64(&mut self) -> Result<u64, ProtoError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().expect("8")))
    }
    fn i64(&mut self) -> Result<i64, ProtoError> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().expect("8")))
    }
    fn bytes(&mut self) -> Result<Vec<u8>, ProtoError> {
        let n = self.u16()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    fn str(&mut self) -> Result<String, ProtoError> {
        String::from_utf8(self.bytes()?).map_err(|_| ProtoError::Malformed)
    }
    fn ident(&mut self) -> Result<Ident, ProtoError> {
        Ok(Ident {
            ino: self.u64()?,
            uid: self.u32()?,
        })
    }
    fn path(&mut self) -> Result<String, ProtoError> {
        let s = self.str()?;
        if s.len() > MAX_PATH {
            return Err(ProtoError::Malformed);
        }
        Ok(s)
    }
    fn finish(self) -> Result<(), ProtoError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(ProtoError::Malformed)
        }
    }
}

fn frame(ty: u8, w: W) -> Result<Vec<u8>, ProtoError> {
    if w.0.len() > MAX_PAYLOAD {
        return Err(ProtoError::TooLong(w.0.len()));
    }
    let mut out = Vec::with_capacity(HEADER + w.0.len());
    out.push(ty);
    out.extend_from_slice(&(w.0.len() as u16).to_le_bytes());
    out.extend_from_slice(&w.0);
    Ok(out)
}

impl FsReq {
    fn put(&self, w: &mut W) {
        match self {
            FsReq::Stat { path } => {
                w.u8(1);
                w.str(path);
            }
            FsReq::Entry { path, index } => {
                w.u8(2);
                w.str(path);
                w.u32(*index);
            }
            FsReq::Read { path, offset, len } => {
                w.u8(3);
                w.str(path);
                w.u64(*offset);
                w.u32(*len);
            }
            FsReq::Write {
                path,
                offset,
                truncate,
                data,
            } => {
                w.u8(4);
                w.str(path);
                w.u64(*offset);
                w.u8(*truncate as u8);
                w.bytes(data);
            }
            FsReq::Mkdir { path } => {
                w.u8(5);
                w.str(path);
            }
            FsReq::Remove { path } => {
                w.u8(6);
                w.str(path);
            }
            FsReq::Create { path } => {
                w.u8(7);
                w.str(path);
            }
            FsReq::Commit {
                from,
                to,
                over,
                private,
            } => {
                w.u8(8);
                w.str(from);
                w.str(to);
                w.u8(over.is_some() as u8);
                if let Some(id) = over {
                    w.ident(*id);
                }
                w.u8(*private as u8);
            }
            FsReq::Load { path, offset, len } => {
                w.u8(9);
                w.str(path);
                w.u64(*offset);
                w.u32(*len);
            }
            FsReq::Stage { path, offset, data } => {
                w.u8(10);
                w.str(path);
                w.u64(*offset);
                w.bytes(data);
            }
            FsReq::Abort { path } => {
                w.u8(11);
                w.str(path);
            }
        }
    }

    fn get(r: &mut R) -> Result<FsReq, ProtoError> {
        Ok(match r.u8()? {
            1 => FsReq::Stat { path: r.path()? },
            2 => FsReq::Entry {
                path: r.path()?,
                index: r.u32()?,
            },
            3 => {
                let (path, offset, len) = (r.path()?, r.u64()?, r.u32()?);
                if len as usize > MAX_DATA {
                    return Err(ProtoError::Malformed);
                }
                FsReq::Read { path, offset, len }
            }
            4 => {
                let (path, offset) = (r.path()?, r.u64()?);
                let truncate = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(ProtoError::Malformed),
                };
                let data = r.bytes()?;
                if data.len() > MAX_DATA {
                    return Err(ProtoError::Malformed);
                }
                FsReq::Write {
                    path,
                    offset,
                    truncate,
                    data,
                }
            }
            5 => FsReq::Mkdir { path: r.path()? },
            6 => FsReq::Remove { path: r.path()? },
            7 => FsReq::Create { path: r.path()? },
            8 => FsReq::Commit {
                from: r.path()?,
                to: r.path()?,
                over: match r.u8()? {
                    0 => None,
                    1 => Some(r.ident()?),
                    _ => return Err(ProtoError::Malformed),
                },
                private: match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(ProtoError::Malformed),
                },
            },
            9 => {
                let (path, offset, len) = (r.path()?, r.u64()?, r.u32()?);
                if len as usize > MAX_DATA {
                    return Err(ProtoError::Malformed);
                }
                FsReq::Load { path, offset, len }
            }
            10 => {
                let (path, offset, data) = (r.path()?, r.u64()?, r.bytes()?);
                if data.len() > MAX_DATA {
                    return Err(ProtoError::Malformed);
                }
                FsReq::Stage { path, offset, data }
            }
            11 => FsReq::Abort { path: r.path()? },
            _ => return Err(ProtoError::Malformed),
        })
    }
}

impl FsRep {
    fn put(&self, w: &mut W) {
        match self {
            FsRep::Err(e) => {
                w.u8(1);
                w.i32(*e);
            }
            FsRep::Stat { size, dir, mode } => {
                w.u8(2);
                w.u64(*size);
                w.u8(*dir as u8);
                w.u16(*mode);
            }
            FsRep::Entry(None) => {
                w.u8(3);
                w.u8(0);
            }
            FsRep::Entry(Some(n)) => {
                w.u8(3);
                w.u8(1);
                w.str(n);
            }
            FsRep::Data(d) => {
                w.u8(4);
                w.bytes(d);
            }
            FsRep::Wrote(n) => {
                w.u8(5);
                w.u32(*n);
            }
            FsRep::Done => w.u8(6),
            FsRep::Loaded { file, data } => {
                w.u8(7);
                w.ident(*file);
                w.bytes(data);
            }
            FsRep::Saved(file) => {
                w.u8(8);
                w.ident(*file);
            }
        }
    }

    fn get(r: &mut R) -> Result<FsRep, ProtoError> {
        Ok(match r.u8()? {
            1 => FsRep::Err(r.i32()?),
            2 => {
                let size = r.u64()?;
                let dir = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(ProtoError::Malformed),
                };
                FsRep::Stat {
                    size,
                    dir,
                    mode: r.u16()?,
                }
            }
            3 => match r.u8()? {
                0 => FsRep::Entry(None),
                1 => FsRep::Entry(Some(r.str()?)),
                _ => return Err(ProtoError::Malformed),
            },
            4 => {
                let d = r.bytes()?;
                if d.len() > MAX_DATA {
                    return Err(ProtoError::Malformed);
                }
                FsRep::Data(d)
            }
            5 => FsRep::Wrote(r.u32()?),
            6 => FsRep::Done,
            7 => {
                let (file, data) = (r.ident()?, r.bytes()?);
                if data.len() > MAX_DATA {
                    return Err(ProtoError::Malformed);
                }
                FsRep::Loaded { file, data }
            }
            8 => FsRep::Saved(r.ident()?),
            _ => return Err(ProtoError::Malformed),
        })
    }
}

/// A message that can travel in a frame.
pub trait Message: Sized {
    fn encode(&self) -> Result<Vec<u8>, ProtoError>;
    fn decode(ty: u8, payload: &[u8]) -> Result<Self, ProtoError>;
}

impl Message for ToDeskd {
    fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut w = W(Vec::new());
        let ty = match self {
            ToDeskd::Start { session } => {
                w.u32(*session);
                1
            }
            ToDeskd::Input(b) => {
                w.0.extend_from_slice(b);
                2
            }
            ToDeskd::Stop => 3,
            ToDeskd::Fs { id, req } => {
                w.u32(*id);
                req.put(&mut w);
                4
            }
            ToDeskd::Auth {
                id,
                unlock,
                name,
                password,
            } => {
                if name.len() > MAX_NAME || password.len() > MAX_PASSWORD {
                    return Err(ProtoError::Malformed);
                }
                w.u32(*id);
                w.u8(u8::from(*unlock));
                w.str(name);
                w.bytes(password);
                5
            }
            ToDeskd::Setup { id, password } => {
                if password.len() > MAX_PASSWORD {
                    return Err(ProtoError::Malformed);
                }
                w.u32(*id);
                w.bytes(password);
                6
            }
            ToDeskd::Open { client, app } => {
                if !valid_app(app) {
                    return Err(ProtoError::Malformed);
                }
                w.u64(*client);
                w.str(app);
                7
            }
            ToDeskd::EndApp { client } => {
                w.u64(*client);
                8
            }
        };
        frame(ty, w)
    }

    fn decode(ty: u8, payload: &[u8]) -> Result<Self, ProtoError> {
        let mut r = R(payload);
        let m = match ty {
            1 => ToDeskd::Start { session: r.u32()? },
            2 => {
                let b = r.0.to_vec();
                r.0 = &[];
                ToDeskd::Input(b)
            }
            3 => ToDeskd::Stop,
            4 => ToDeskd::Fs {
                id: r.u32()?,
                req: FsReq::get(&mut r)?,
            },
            5 => {
                let id = r.u32()?;
                let unlock = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(ProtoError::Malformed),
                };
                let name = r.str()?;
                let password = r.bytes()?;
                if name.len() > MAX_NAME || password.len() > MAX_PASSWORD {
                    return Err(ProtoError::Malformed);
                }
                ToDeskd::Auth {
                    id,
                    unlock,
                    name,
                    password,
                }
            }
            6 => {
                let id = r.u32()?;
                let password = r.bytes()?;
                if password.len() > MAX_PASSWORD {
                    return Err(ProtoError::Malformed);
                }
                ToDeskd::Setup { id, password }
            }
            7 => {
                let (client, app) = (r.u64()?, r.str()?);
                if !valid_app(&app) {
                    return Err(ProtoError::Malformed);
                }
                ToDeskd::Open { client, app }
            }
            8 => ToDeskd::EndApp { client: r.u64()? },
            t => return Err(ProtoError::UnknownType(t)),
        };
        r.finish()?;
        Ok(m)
    }
}

impl Message for FromDeskd {
    fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut w = W(Vec::new());
        let ty = match self {
            FromDeskd::Ready { persistent } => {
                w.u8(u8::from(*persistent));
                1
            }
            FromDeskd::Accounts { setup, users } => {
                if users.len() > MAX_USERS || users.iter().any(|u| u.len() > MAX_NAME) {
                    return Err(ProtoError::Malformed);
                }
                w.u8(u8::from(*setup));
                w.u8(users.len() as u8);
                for u in users {
                    w.str(u);
                }
                7
            }
            FromDeskd::Auth { id, reply } => {
                w.u32(*id);
                match reply {
                    AuthReply::Granted { uid, gid, home } => {
                        w.u8(0);
                        w.u32(*uid);
                        w.u32(*gid);
                        w.str(home);
                    }
                    AuthReply::Denied => w.u8(1),
                    AuthReply::Locked { retry_after_ms } => {
                        w.u8(2);
                        w.u64(*retry_after_ms);
                    }
                    AuthReply::Busy => w.u8(3),
                    AuthReply::Failed => w.u8(4),
                }
                8
            }
            FromDeskd::Setup { id, reply } => {
                w.u32(*id);
                w.u8(match reply {
                    SetupReply::Done => 0,
                    SetupReply::AlreadySet => 1,
                    SetupReply::TooShort => 2,
                    SetupReply::NoEntropy => 3,
                    SetupReply::Failed => 4,
                });
                9
            }
            FromDeskd::Started { session } => {
                w.u32(*session);
                2
            }
            FromDeskd::Output { session, data } => {
                w.u32(*session);
                w.0.extend_from_slice(data);
                3
            }
            FromDeskd::Exited { session, code } => {
                w.u32(*session);
                w.i64(*code);
                4
            }
            FromDeskd::Fail { session, why } => {
                w.u32(*session);
                w.str(why);
                5
            }
            FromDeskd::Fs { id, rep } => {
                w.u32(*id);
                rep.put(&mut w);
                6
            }
            FromDeskd::NoDisk => 10,
            FromDeskd::AppEnded { client, code } => {
                w.u64(*client);
                w.i64(*code);
                11
            }
        };
        frame(ty, w)
    }

    fn decode(ty: u8, payload: &[u8]) -> Result<Self, ProtoError> {
        let mut r = R(payload);
        let m = match ty {
            10 => FromDeskd::NoDisk,
            11 => FromDeskd::AppEnded {
                client: r.u64()?,
                code: r.i64()?,
            },
            1 => FromDeskd::Ready {
                persistent: match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(ProtoError::Malformed),
                },
            },
            7 => {
                let setup = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(ProtoError::Malformed),
                };
                let n = r.u8()? as usize;
                if n > MAX_USERS {
                    return Err(ProtoError::Malformed);
                }
                let mut users = Vec::new();
                for _ in 0..n {
                    let u = r.str()?;
                    if u.len() > MAX_NAME {
                        return Err(ProtoError::Malformed);
                    }
                    users.push(u);
                }
                FromDeskd::Accounts { setup, users }
            }
            8 => FromDeskd::Auth {
                id: r.u32()?,
                reply: match r.u8()? {
                    0 => AuthReply::Granted {
                        uid: r.u32()?,
                        gid: r.u32()?,
                        home: r.path()?,
                    },
                    1 => AuthReply::Denied,
                    2 => AuthReply::Locked {
                        retry_after_ms: r.u64()?,
                    },
                    3 => AuthReply::Busy,
                    4 => AuthReply::Failed,
                    _ => return Err(ProtoError::Malformed),
                },
            },
            9 => FromDeskd::Setup {
                id: r.u32()?,
                reply: match r.u8()? {
                    0 => SetupReply::Done,
                    1 => SetupReply::AlreadySet,
                    2 => SetupReply::TooShort,
                    3 => SetupReply::NoEntropy,
                    4 => SetupReply::Failed,
                    _ => return Err(ProtoError::Malformed),
                },
            },
            2 => FromDeskd::Started { session: r.u32()? },
            3 => {
                let session = r.u32()?;
                let data = r.0.to_vec();
                r.0 = &[];
                FromDeskd::Output { session, data }
            }
            4 => FromDeskd::Exited {
                session: r.u32()?,
                code: r.i64()?,
            },
            5 => FromDeskd::Fail {
                session: r.u32()?,
                why: r.str()?,
            },
            6 => FromDeskd::Fs {
                id: r.u32()?,
                rep: FsRep::get(&mut r)?,
            },
            t => return Err(ProtoError::UnknownType(t)),
        };
        r.finish()?;
        Ok(m)
    }
}

/// Reassembles frames from a byte stream read in pieces of any size.
#[derive(Debug, Default)]
pub struct Framer {
    buf: Vec<u8>,
}

impl Framer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Bytes held that do not make a whole frame yet.
    pub fn pending(&self) -> usize {
        self.buf.len()
    }

    /// The next whole message, `None` when more bytes are needed. After an error the stream is
    /// out of step and cannot be used any more: the caller must stop the session.
    pub fn pop<M: Message>(&mut self) -> Result<Option<M>, ProtoError> {
        if self.buf.len() < HEADER {
            return Ok(None);
        }
        let len = u16::from_le_bytes([self.buf[1], self.buf[2]]) as usize;
        if len > MAX_PAYLOAD {
            return Err(ProtoError::TooLong(len));
        }
        if self.buf.len() < HEADER + len {
            return Ok(None);
        }
        let ty = self.buf[0];
        let m = M::decode(ty, &self.buf[HEADER..HEADER + len])?;
        self.buf.drain(..HEADER + len);
        Ok(Some(m))
    }
}

/// Splits shell output or keystrokes into messages that fit a frame (next to a session identity).
pub fn chunks(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    data.chunks(MAX_CHUNK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{string::ToString, vec};

    #[test]
    fn the_longest_file_name_fits_a_listing_reply() {
        let m = FromDeskd::Fs {
            id: 1,
            rep: FsRep::Entry(Some("n".repeat(fsproto::wire::MAX_NAME))),
        };
        let mut f = Framer::new();
        f.push(&m.encode().unwrap());
        assert_eq!(f.pop::<FromDeskd>(), Ok(Some(m)));
    }

    fn to_all() -> Vec<ToDeskd> {
        let p = || "/home/alice/a.txt".to_string();
        vec![
            ToDeskd::Start { session: 3 },
            ToDeskd::Auth {
                id: 4,
                unlock: false,
                name: "alice".into(),
                password: b"pass word".to_vec(),
            },
            ToDeskd::Auth {
                id: 5,
                unlock: true,
                name: "u".repeat(MAX_NAME),
                password: vec![0xff; MAX_PASSWORD],
            },
            ToDeskd::Setup {
                id: 6,
                password: b"correct horse".to_vec(),
            },
            ToDeskd::Input(b"ls\n".to_vec()),
            ToDeskd::Stop,
            ToDeskd::Fs {
                id: 7,
                req: FsReq::Stat { path: p() },
            },
            ToDeskd::Fs {
                id: 8,
                req: FsReq::Entry {
                    path: "/".into(),
                    index: 3,
                },
            },
            ToDeskd::Fs {
                id: 9,
                req: FsReq::Read {
                    path: p(),
                    offset: 1 << 40,
                    len: 800,
                },
            },
            ToDeskd::Fs {
                id: 10,
                req: FsReq::Write {
                    path: p(),
                    offset: 5,
                    truncate: true,
                    data: vec![1; 800],
                },
            },
            ToDeskd::Fs {
                id: 11,
                req: FsReq::Mkdir { path: p() },
            },
            ToDeskd::Fs {
                id: 12,
                req: FsReq::Remove { path: p() },
            },
            ToDeskd::Fs {
                id: 13,
                req: FsReq::Create { path: p() },
            },
            ToDeskd::Fs {
                id: 14,
                req: FsReq::Commit {
                    from: "/home/alice/.save~00".into(),
                    to: p(),
                    over: Some(Ident {
                        ino: u64::MAX,
                        uid: 1000,
                    }),
                    private: true,
                },
            },
            ToDeskd::Fs {
                id: 15,
                req: FsReq::Commit {
                    from: "/".repeat(MAX_PATH),
                    to: "/".repeat(MAX_PATH),
                    over: None,
                    private: false,
                },
            },
            ToDeskd::Fs {
                id: 16,
                req: FsReq::Load {
                    path: p(),
                    offset: 1 << 40,
                    len: 800,
                },
            },
            ToDeskd::Fs {
                id: 17,
                req: FsReq::Stage {
                    path: p(),
                    offset: 1 << 40,
                    data: vec![1; 800],
                },
            },
            ToDeskd::Fs {
                id: 18,
                req: FsReq::Abort { path: p() },
            },
            ToDeskd::Open {
                client: u64::MAX,
                app: "a-program-with-digits-0123456789".into(),
            },
            ToDeskd::EndApp { client: 3 },
        ]
    }

    fn from_all() -> Vec<FromDeskd> {
        vec![
            FromDeskd::Ready { persistent: true },
            FromDeskd::Ready { persistent: false },
            FromDeskd::NoDisk,
            FromDeskd::Accounts {
                setup: true,
                users: vec![],
            },
            FromDeskd::Accounts {
                setup: false,
                users: vec!["alice".into(), "root".into()],
            },
            FromDeskd::Auth {
                id: 1,
                reply: AuthReply::Granted {
                    uid: 1000,
                    gid: 100,
                    home: "/home/alice".into(),
                },
            },
            FromDeskd::Auth {
                id: 2,
                reply: AuthReply::Denied,
            },
            FromDeskd::Auth {
                id: 3,
                reply: AuthReply::Locked {
                    retry_after_ms: 3000,
                },
            },
            FromDeskd::Auth {
                id: 4,
                reply: AuthReply::Busy,
            },
            FromDeskd::Auth {
                id: 5,
                reply: AuthReply::Failed,
            },
            FromDeskd::Setup {
                id: 6,
                reply: SetupReply::Done,
            },
            FromDeskd::Setup {
                id: 7,
                reply: SetupReply::NoEntropy,
            },
            FromDeskd::Started { session: 7 },
            FromDeskd::Output {
                session: 7,
                data: b"hi \xe6\x97\xa5".to_vec(),
            },
            FromDeskd::Exited {
                session: u32::MAX,
                code: -3,
            },
            FromDeskd::Fail {
                session: 0,
                why: "no".into(),
            },
            FromDeskd::Fs {
                id: 1,
                rep: FsRep::Err(-2),
            },
            FromDeskd::Fs {
                id: 2,
                rep: FsRep::Stat {
                    size: 99,
                    dir: true,
                    mode: 0o755,
                },
            },
            FromDeskd::Fs {
                id: 3,
                rep: FsRep::Entry(None),
            },
            FromDeskd::Fs {
                id: 4,
                rep: FsRep::Entry(Some("x".into())),
            },
            FromDeskd::Fs {
                id: 5,
                rep: FsRep::Data(vec![9; 800]),
            },
            FromDeskd::Fs {
                id: 6,
                rep: FsRep::Wrote(800),
            },
            FromDeskd::Fs {
                id: 7,
                rep: FsRep::Done,
            },
            FromDeskd::Fs {
                id: 8,
                rep: FsRep::Loaded {
                    file: Ident {
                        ino: u64::MAX,
                        uid: 1000,
                    },
                    data: vec![9; MAX_DATA],
                },
            },
            FromDeskd::Fs {
                id: 9,
                rep: FsRep::Saved(Ident {
                    ino: 7,
                    uid: u32::MAX,
                }),
            },
            FromDeskd::AppEnded {
                client: u64::MAX,
                code: -13,
            },
        ]
    }

    #[test]
    fn every_message_round_trips_through_any_read_size() {
        for step in [1, 2, 3, 7, 64, 5000] {
            let mut f = Framer::new();
            let mut got = Vec::new();
            let all = to_all();
            let bytes: Vec<u8> = all.iter().flat_map(|m| m.encode().unwrap()).collect();
            for piece in bytes.chunks(step) {
                f.push(piece);
                while let Some(m) = f.pop::<ToDeskd>().unwrap() {
                    got.push(m);
                }
            }
            assert_eq!(got, all, "step {step}");
            assert_eq!(f.pending(), 0);
        }
        let mut f = Framer::new();
        let all = from_all();
        for m in &all {
            f.push(&m.encode().unwrap());
        }
        for m in &all {
            assert_eq!(f.pop::<FromDeskd>().unwrap().as_ref(), Some(m));
        }
        assert_eq!(f.pop::<FromDeskd>().unwrap(), None);
    }

    #[test]
    fn a_partial_frame_waits() {
        let mut f = Framer::new();
        let b = ToDeskd::Input(b"abc".to_vec()).encode().unwrap();
        f.push(&b[..b.len() - 1]);
        assert_eq!(f.pop::<ToDeskd>(), Ok(None));
        f.push(&b[b.len() - 1..]);
        assert_eq!(
            f.pop::<ToDeskd>(),
            Ok(Some(ToDeskd::Input(b"abc".to_vec())))
        );
    }

    #[test]
    fn bad_frames_are_errors() {
        let mut f = Framer::new();
        f.push(&[99, 0, 0]);
        assert_eq!(f.pop::<ToDeskd>(), Err(ProtoError::UnknownType(99)));
        let mut f = Framer::new();
        f.push(&[2, 0xff, 0xff]);
        assert!(matches!(f.pop::<ToDeskd>(), Err(ProtoError::TooLong(_))));
        // trailing byte after a Stop
        let mut f = Framer::new();
        f.push(&[3, 1, 0, 0]);
        assert_eq!(f.pop::<ToDeskd>(), Err(ProtoError::Malformed));
        // a truncated Start
        let mut f = Framer::new();
        f.push(&[1, 2, 0, 1, 0]);
        assert_eq!(f.pop::<ToDeskd>(), Err(ProtoError::Malformed));
        // a bad flag in a sign-in request
        let mut f = Framer::new();
        f.push(&[5, 9, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0]);
        assert_eq!(f.pop::<ToDeskd>(), Err(ProtoError::Malformed));
        // a bad bool in a write request
        let mut m = ToDeskd::Fs {
            id: 1,
            req: FsReq::Write {
                path: "/a".into(),
                offset: 0,
                truncate: false,
                data: vec![],
            },
        }
        .encode()
        .unwrap();
        let i = m.len() - 3; // the truncate byte sits before the two length bytes
        m[i] = 2;
        let mut f = Framer::new();
        f.push(&m);
        assert_eq!(f.pop::<ToDeskd>(), Err(ProtoError::Malformed));
    }

    #[test]
    fn a_program_name_is_a_name_and_nothing_else() {
        for ok in ["sketch", "a", "app-2"] {
            assert!(valid_app(ok), "{ok}");
        }
        let long = "a".repeat(MAX_APP + 1);
        for bad in [
            "", "-a", "2a", "A", "a b", "../sh", "a/b", "a\0", "\u{e9}", &long,
        ] {
            assert!(!valid_app(bad), "{bad:?}");
            let app = String::from(bad);
            assert!(ToDeskd::Open { client: 1, app }.encode().is_err());
            // and one that comes in all the same is refused
            let mut m = alloc::vec![7, (10 + bad.len()) as u8, 0];
            m.extend(1u64.to_le_bytes());
            m.extend((bad.len() as u16).to_le_bytes());
            m.extend(bad.as_bytes());
            let mut f = Framer::new();
            f.push(&m);
            assert_eq!(f.pop::<ToDeskd>(), Err(ProtoError::Malformed), "{bad:?}");
        }
    }

    #[test]
    fn limits_are_enforced_on_both_sides() {
        assert!(
            ToDeskd::Fs {
                id: 0,
                req: FsReq::Write {
                    path: "/a".into(),
                    offset: 0,
                    truncate: false,
                    data: vec![0; MAX_PAYLOAD]
                }
            }
            .encode()
            .is_err()
        );
        let long = "a".repeat(MAX_PATH + 1);
        let m = ToDeskd::Fs {
            id: 0,
            req: FsReq::Stat { path: long },
        }
        .encode()
        .unwrap();
        let mut f = Framer::new();
        f.push(&m);
        assert_eq!(f.pop::<ToDeskd>(), Err(ProtoError::Malformed));
        assert!(
            ToDeskd::Auth {
                id: 0,
                unlock: false,
                name: "a".into(),
                password: vec![0; MAX_PASSWORD + 1],
            }
            .encode()
            .is_err()
        );
        assert!(
            FromDeskd::Accounts {
                setup: false,
                users: vec!["u".into(); MAX_USERS + 1],
            }
            .encode()
            .is_err()
        );
        let big = FromDeskd::Fs {
            id: 0,
            rep: FsRep::Data(vec![0; MAX_DATA + 1]),
        }
        .encode()
        .unwrap();
        let mut f = Framer::new();
        f.push(&big);
        assert_eq!(f.pop::<FromDeskd>(), Err(ProtoError::Malformed));
        assert!(chunks(&[0; 2500]).all(|c| {
            let data = c.to_vec();
            FromDeskd::Output { session: 1, data }
                .encode()
                .unwrap()
                .len()
                <= HEADER + MAX_PAYLOAD
        }));
        assert_eq!(chunks(&[0; 2500]).count(), 3);
    }
}
