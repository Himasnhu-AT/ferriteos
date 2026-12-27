//! The standard streams of a utility process and the entry point the utility programs call.
use crate::cmds::{self, Cx};
use crate::{Res, Sys, errmsg};
use alloc::{format, string::String};
use fsproto::wire::{O_APPEND, O_CREATE, O_READ, O_TRUNC, O_WRITE};
use utilspec::{ErrOut, In, Out, Stage};

/// The streams a process was given as capabilities (or, in tests, as buffers).
pub trait Streams {
    /// Reads standard input; 0 means end of input.
    fn read_in(&mut self, buf: &mut [u8]) -> Res<usize>;
    /// Writes all of `data` to standard output or fails (EPIPE: nobody reads it any more).
    fn write_out(&mut self, data: &[u8]) -> Res<()>;
    /// Writes to standard error. A failure cannot be reported anywhere else, so it is dropped.
    fn write_err(&mut self, data: &[u8]);
}

enum Input<F> {
    Stream,
    Null,
    /// `end` is the size the file had when it was opened; nothing past it is read, so output
    /// appended to the same file is not read back.
    File {
        f: F,
        off: u64,
        end: u64,
    },
}

enum Output<F> {
    Stream,
    File { f: F, off: u64 },
}

enum Errput<F> {
    Stream,
    File {
        f: F,
        off: u64,
    },
    /// Follows standard output (`2>&1`).
    ToOut,
}

/// Standard input, output and error of one utility run: the streams, or files the utility opened
/// itself.
pub struct Stdio<'a, S: Sys> {
    streams: &'a mut dyn Streams,
    input: Input<S::File>,
    output: Output<S::File>,
    errput: Errput<S::File>,
}

impl<'a, S: Sys> Stdio<'a, S> {
    /// Opens the redirect files of `stage`; on failure the message to print.
    fn open(
        sys: &mut S,
        streams: &'a mut dyn Streams,
        stage: &Stage,
        who: &str,
    ) -> Result<Stdio<'a, S>, String> {
        let input = match &stage.stdin {
            In::Cap => Input::Stream,
            In::Null => Input::Null,
            In::File(p) => {
                let f = sys
                    .open(p, O_READ)
                    .map_err(|e| format!("{who}: {p}: {}", errmsg(e)))?;
                match sys.stat(p) {
                    Ok(st) => Input::File {
                        f,
                        off: 0,
                        end: st.size,
                    },
                    Err(e) => {
                        let _ = sys.close(f);
                        return Err(format!("{who}: {p}: {}", errmsg(e)));
                    }
                }
            }
        };
        let output = match &stage.stdout {
            Out::Cap => Output::Stream,
            Out::File { path, append } => match open_out(sys, path, *append) {
                Ok(f) => Output::File { f, off: 0 },
                Err(e) => {
                    if let Input::File { f, .. } = input {
                        let _ = sys.close(f);
                    }
                    return Err(format!("{who}: {path}: {}", errmsg(e)));
                }
            },
        };
        let errput = match &stage.stderr {
            ErrOut::Cap => Errput::Stream,
            ErrOut::ToOut => Errput::ToOut,
            ErrOut::File { path, append } => match open_out(sys, path, *append) {
                Ok(f) => Errput::File { f, off: 0 },
                Err(e) => {
                    if let Input::File { f, .. } = input {
                        let _ = sys.close(f);
                    }
                    if let Output::File { f, .. } = output {
                        let _ = sys.close(f);
                    }
                    return Err(format!("{who}: {path}: {}", errmsg(e)));
                }
            },
        };
        Ok(Stdio {
            streams,
            input,
            output,
            errput,
        })
    }

    pub(crate) fn read_in(&mut self, sys: &mut S, buf: &mut [u8]) -> Res<usize> {
        match &mut self.input {
            Input::Stream => self.streams.read_in(buf),
            Input::Null => Ok(0),
            Input::File { f, off, end } => {
                let want = usize::try_from(*end - *off).map_or(buf.len(), |l| l.min(buf.len()));
                if want == 0 {
                    return Ok(0);
                }
                let n = sys.read(f, *off, &mut buf[..want])?;
                *off += n as u64;
                Ok(n)
            }
        }
    }

    pub(crate) fn write_out(&mut self, sys: &mut S, data: &[u8]) -> Res<()> {
        match &mut self.output {
            Output::Stream => self.streams.write_out(data),
            Output::File { f, off } => {
                let n = sys.write(f, *off, data)?;
                if n != data.len() {
                    return Err(fsproto::wire::EPROTO);
                }
                *off += n as u64;
                Ok(())
            }
        }
    }

    /// Writes to standard error. A failure cannot be reported anywhere else, so it is dropped.
    pub(crate) fn write_err(&mut self, sys: &mut S, text: &str) {
        match &mut self.errput {
            Errput::Stream => self.streams.write_err(text.as_bytes()),
            Errput::File { f, off } => {
                if let Ok(n) = sys.write(f, *off, text.as_bytes()) {
                    *off += n as u64;
                }
            }
            Errput::ToOut => {
                let _ = self.write_out(sys, text.as_bytes());
            }
        }
    }

    /// Closes the files; the first error wins.
    pub(crate) fn close(&mut self, sys: &mut S) -> Res<()> {
        let mut res = Ok(());
        let input = core::mem::replace(&mut self.input, Input::Null);
        if let Input::File { f, .. } = input {
            res = sys.close(f);
        }
        let output = core::mem::replace(&mut self.output, Output::Stream);
        if let Output::File { f, .. } = output {
            let r = sys.close(f);
            if res.is_ok() {
                res = r;
            }
        }
        let errput = core::mem::replace(&mut self.errput, Errput::Stream);
        if let Errput::File { f, .. } = errput {
            let r = sys.close(f);
            if res.is_ok() {
                res = r;
            }
        }
        res
    }
}

fn open_out<S: Sys>(sys: &mut S, path: &str, append: bool) -> Res<S::File> {
    let flags = O_WRITE | O_CREATE | if append { O_APPEND } else { O_TRUNC };
    sys.open(path, flags)
}

/// Runs the utility with id `ID` (see [`cmds::id_of`]) with its standard streams and returns its
/// exit status: 0 success, 1 failure, 2 misuse. A failed write to standard output (a broken pipe, a
/// full disk) is reported once on standard error and makes the status 1.
pub fn run_util_id<S: Sys, const ID: usize>(
    sys: &mut S,
    streams: &mut dyn Streams,
    stage: &Stage,
    name: &str,
    args: &[String],
) -> i32 {
    let name = stage.stands_for.as_deref().unwrap_or(name);
    let io = match Stdio::open(sys, &mut *streams, stage, name) {
        Ok(io) => io,
        Err(msg) => {
            streams.write_err(format!("{msg}\n").as_bytes());
            return 1;
        }
    };
    let mut cx = Cx::new(sys, &stage.cwd, io);
    let status = cmds::dispatch::<S, ID>(&mut cx, args);
    cx.finish(name, status)
}

macro_rules! by_name {
    ($name:expr, $($id:literal)*) => {
        match cmds::id_of($name) {
            $(Some($id) => Some(run_util_id::<S, $id> as RunFn<S>),)*
            _ => None,
        }
    };
}

type RunFn<S> = fn(&mut S, &mut dyn Streams, &Stage, &str, &[String]) -> i32;

/// Runs the utility called `name` (127 if there is none). Programs that know their utility at
/// build time use [`run_util_id`] instead, which links only that utility.
pub fn run_util<S: Sys>(
    sys: &mut S,
    streams: &mut dyn Streams,
    stage: &Stage,
    name: &str,
    args: &[String],
) -> i32 {
    let run = by_name!(name, 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25);
    match run {
        Some(f) => f(sys, streams, stage, name, args),
        None => {
            streams.write_err(format!("{name}: not a utility\n").as_bytes());
            127
        }
    }
}
