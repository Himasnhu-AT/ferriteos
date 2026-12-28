//! Ferrite user-mode shell logic: parsing (via [fsh::parse::parse_strict]), expansion, wildcards,
//! pipelines of real processes, job control, and the utilities, which are separate programs.
//!
//! The shell and the utility programs both run against small traits, so the same code runs in the
//! EL0 programs (over the file service and the kernel) and in host tests:
//! - [Sys]: what a utility needs (files, process list, kill, time);
//! - [Procs]: what the shell needs on top (start a utility, pipes, wait);
//! - [Streams]: the standard streams a utility was given.
//!
//! Honest limits, all enforced with explicit errors rather than approximations:
//! - A pipeline starts one process per stage; the stages run at the same time and the bytes stream
//!   through kernel pipes with backpressure. The status of a pipeline is the status of its last stage.
//! - `<`, `>` and `>>` name files that the utility opens itself through a session of its own; the
//!   shell opens them once first, so a redirect that cannot work stops the command before it starts.
//! - The expansions are `$?`, `$!`, `$NAME`, `${NAME}` and `$(COMMANDS)`; what they give is never split
//!   into words nor matched against files. An unset variable is an error, and so are backquotes,
//!   `$((..))` and `${NAME:-..}`.
//! - `$(COMMANDS)` is what the commands print, without the newlines at its end. They run in this shell
//!   as the word is expanded, so before the command that holds them is checked; the directory,
//!   variables and `exit` they change are their own. At most [SUBST_MAX] bytes of UTF-8 without a
//!   zero byte, or the command does not run. `run`, `bg` and `&` are refused in there: such a program
//!   prints to the console, not to the shell.
//! - The words of a command are bounded as they are expanded: by what a program can be started with
//!   (the limits of [spawnargs]), and by [WORDS_MAX] bytes for all that is held at a time. A pipeline
//!   has at most [STAGES_MAX] commands. A line, together with the lines that run it, has at most
//!   [parse::TOKENS_MAX] words and operators.
//! - Wildcards (`* ? [..]`) are expanded by the shell: sorted, never matching names that start with a
//!   dot unless the pattern does, and a pattern that matches nothing is an error, not a literal word.
//!   Quote a word to use it literally.
//! - `cmd &` runs a pipeline in the background (its input is empty, its output goes to the console);
//!   `jobs`, `wait [PID]` and `$!` manage it. On a terminal ^Z stops the job in the foreground, and `fg`
//!   and `bg` continue it; the rest of the line does not run. What runs in a `$(...)` goes on at once:
//!   the shell is in the middle of a line then and could not be told to continue it.
//! - A built-in with a redirect or in a pipeline runs before the processes of the pipeline start, and
//!   an `echo` takes its place that prints what it printed (about [SUBST_MAX] bytes at most, less the
//!   header of the stage). In a pipeline it changes nothing in the shell, as in other shells:
//!   `cd / | cat` stays where it is. It cannot run in the background, and in a script that is run this
//!   way `fg`, `bg` and `&` are refused as in a `$(...)`.
//! - The built-ins that change the shell itself are `cd exit wait jobs fg bg help id sh run`; everything
//!   else is a program from [utilspec::UTILITIES] or an error. `run NAME [ARG...]` starts any other
//!   program of the kernel's built-in set, and
//!   `run PATH [ARG...]` (a name with a `/`) starts an executable file.
//! - Reading command lines from the console is the job of the `sh` program (line editing is in the
//!   `lineedit` crate); this crate runs one line at a time, so scripts (`sh FILE`) and the
//!   interactive shell behave the same.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

mod builtins;
mod cmds;
pub mod complete;
pub use cmds::id_of;
pub mod glob;
pub mod history;
pub mod path;
mod stdio;

pub use stdio::{Streams, run_util, run_util_id};

use alloc::{
    format,
    rc::Rc,
    string::{String, ToString},
    vec,
    vec::Vec,
};
use fsh::parse::{self, Conn, Item, Pipeline, Redir, Seg, SegKind, SimpleCmd, Word};
use fsproto::wire::*;
use psinfo::PsEntry;
use utilspec::{ErrOut, In, Out, Stage};

/// Negative errno, as in [fsproto::wire].
pub type E = i32;
pub type Res<T> = Result<T, E>;

pub const ESRCH: E = -3;
/// A signal came while the shell waited.
pub const EINTR: E = -4;
pub const E2BIG: E = -7;
pub const ECHILD: E = -10;
pub const EAGAIN: E = -11;
pub const ENOMEM: E = -12;
pub const EFAULT: E = -14;
pub const EPIPE: E = -32;
pub const ERANGE: E = -34;
/// The terminal cannot be lent to one more shell or job inside the others.
pub const EUSERS: E = -87;
pub const ETIMEDOUT: E = -110;
/// A utility that needs the file service was started without a session.
pub const ENOSESSION: E = -107;

/// Text for an error code (the file service's codes plus the kernel's process errors).
pub fn errmsg(e: E) -> &'static str {
    match e {
        ESRCH => "no such process",
        EINTR => "interrupted",
        E2BIG => "argument list too long",
        ECHILD => "no child processes",
        EAGAIN => "too many processes",
        ENOMEM => "out of memory",
        EFAULT => "bad address",
        EPIPE => "broken pipe",
        ERANGE => "buffer too small",
        EUSERS => "too many shells inside each other",
        ETIMEDOUT => "timed out",
        ENOSESSION => "no file-service session",
        -27 => "line too long",
        _ => status_msg(e),
    }
}

/// What a utility needs from the system. The EL0 implementation talks to the file service and the
/// kernel; tests implement it over an in-process server.
pub trait Sys {
    type File;
    fn open(&mut self, path: &str, flags: u32) -> Res<Self::File>;
    /// Reads at an offset; 0 bytes means end of file.
    fn read(&mut self, f: &Self::File, off: u64, buf: &mut [u8]) -> Res<usize>;
    /// Writes all of data or fails.
    fn write(&mut self, f: &Self::File, off: u64, data: &[u8]) -> Res<usize>;
    /// Makes `data` the whole contents of the file, in one step: a failure or a power cut leaves the
    /// old contents. At most [BUF_SIZE] bytes.
    fn rewrite(&mut self, f: &Self::File, data: &[u8]) -> Res<()>;
    fn close(&mut self, f: Self::File) -> Res<()>;
    fn stat(&mut self, path: &str) -> Res<StatInfo>;
    /// Sets the modification time of an existing file to now.
    fn touch(&mut self, path: &str) -> Res<()>;
    /// Like stat, but of the name itself when it is a symbolic link.
    fn lstat(&mut self, path: &str) -> Res<StatInfo>;
    /// Makes a symbolic link at `path` naming `target`.
    fn symlink(&mut self, target: &str, path: &str) -> Res<()>;
    /// Gives the file `from` the second name `to`.
    fn link(&mut self, from: &str, to: &str) -> Res<()>;
    /// What the symbolic link `path` names (EINVAL if it is not one).
    fn readlink(&mut self, path: &str) -> Res<String>;
    /// The index-th entry name of a directory (without . and ..), None past the end.
    fn read_dir(&mut self, path: &str, index: u32) -> Res<Option<String>>;
    fn mkdir(&mut self, path: &str) -> Res<()>;
    fn unlink(&mut self, path: &str) -> Res<()>;
    fn rmdir(&mut self, path: &str) -> Res<()>;
    fn rename(&mut self, from: &str, to: &str) -> Res<()>;
    /// Gives the existing file `to` the contents of the file `from` and removes `from`, in one step.
    fn replace_from(&mut self, from: &str, to: &str) -> Res<()>;
    /// Sets the permission bits (0..=0o777).
    fn chmod(&mut self, path: &str, mode: u16) -> Res<()>;
    /// The (uid, gid) owning a file.
    fn owner(&mut self, path: &str) -> Res<(u32, u32)>;
    fn chown(&mut self, path: &str, uid: u32, gid: u32) -> Res<()>;
    /// Size and activity of the disk behind the files (None when they are in memory only), and
    /// whether it is read-only. ENOSYS where nobody can say.
    fn statfs(&mut self) -> Res<Option<(fsproto::wire::FsStat, bool)>> {
        Err(fsproto::wire::ENOSYS)
    }
    /// Kills a process the shell that started the caller started.
    fn kill(&mut self, pid: u64) -> Res<()>;
    fn ps(&mut self) -> Res<Vec<PsEntry>>;
    fn uptime_ms(&mut self) -> u64;
    /// Seconds since the Unix epoch (UTC) from the real-time clock; 0 when the machine has none.
    fn unix_time(&mut self) -> u64;
    fn sleep_ms(&mut self, ms: u64) -> Res<()>;
}

/// A program that `run` starts.
pub enum Program {
    /// One of the kernel's built-in set.
    Named(String),
    /// The bytes of an executable file.
    File(Vec<u8>),
}

/// What one of the standard streams of a program is.
pub enum Stream<'a, T> {
    Terminal,
    /// The end of the input at once.
    Nothing,
    Pipe(&'a T),
}

impl<T> Clone for Stream<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Stream<'_, T> {}

/// The standard streams of a program.
pub struct Stdio<'a, Rd, Wr> {
    pub stdin: Stream<'a, Rd>,
    pub stdout: Stream<'a, Wr>,
    pub stderr: Stream<'a, Wr>,
}

/// What the shell needs on top of [Sys]: processes, pipes and the console.
pub trait Procs: Sys {
    /// Read end of a pipe.
    type Rd;
    /// Write end of a pipe.
    type Wr;
    /// Writes to the console (the shell's own messages and built-ins).
    fn console(&mut self, bytes: &[u8]);
    /// The (uid, gid) the file service says this shell acts as.
    fn whoami(&mut self) -> Res<(u32, u32)>;
    /// Starts a program with these arguments (already checked against the limits of [spawnargs]) and
    /// streams; returns its pid. For a file `args[0]` is its absolute path, and the program receives the
    /// arguments after it.
    fn start_program(
        &mut self,
        program: Program,
        args: &[String],
        io: Stdio<Self::Rd, Self::Wr>,
    ) -> Res<u64>;
    /// The processes started from now on, up to [Procs::job_started], are one job: what is typed at the
    /// terminal, ^C included, is for them if it is in the `foreground`.
    fn new_job(&mut self, foreground: bool);
    fn job_started(&mut self);
    /// The job in the foreground has ended, or it was stopped (^Z): the terminal is the shell's again.
    fn job_done(&mut self, group: u64, stopped: bool);
    /// Continues the job `group` after a stop, or gives one that runs in the background the terminal. A job
    /// is known by the process of it that was started first; `pids` are those that have not ended, also when
    /// they have left its group.
    fn resume(&mut self, group: u64, pids: &[u64], foreground: bool) -> Res<()>;
    /// Was ^C typed while no job was in the foreground, since the last time this was asked?
    fn interrupted(&mut self) -> bool;
    /// Waits until something has happened to a child, and says to which. ECHILD when there is none;
    /// EINTR if ^C was typed. A shell without a terminal is told of ends only.
    fn wait_any(&mut self) -> Res<(u64, Change)>;
    /// Like [Procs::wait_any] but never blocks: None if there is nothing to tell (or no child).
    fn try_wait_any(&mut self) -> Res<Option<(u64, Change)>>;
    fn pipe(&mut self) -> Res<(Self::Rd, Self::Wr)>;
    /// Reads from a pipe, waiting until there is something in it; 0 bytes means that it is empty and
    /// that nobody holds its write end any more. ETIMEDOUT now and then while there is nothing, so that the
    /// shell can look whether the job has been stopped.
    fn read_pipe(&mut self, r: &Self::Rd, buf: &mut [u8]) -> Res<usize>;
    fn close_rd(&mut self, r: Self::Rd);
    fn close_wr(&mut self, w: Self::Wr);
    /// Starts the utility `name` as a process of its own with `stage` (see [utilspec]) and `args`.
    /// Standard input is `stdin` when the stage says `in:cap` (None: the console); standard output
    /// is `stdout` when the stage says `out:cap` (None: the console). The caller closes its own
    /// copies of the pipe ends afterwards. Returns the pid.
    fn start_util(
        &mut self,
        name: &str,
        stage: &Stage,
        args: &[String],
        stdin: Option<&Self::Rd>,
        stdout: Option<&Self::Wr>,
    ) -> Res<u64>;
}

/// Size of one copy/read chunk.
pub(crate) const CHUNK: usize = 4096;
/// Size of the buffer for moving whole files (cp, cksum): one request to the file service.
pub(crate) const BULK: usize = fsproto::wire::BUF_SIZE;
/// Largest script file `sh FILE` reads.
pub(crate) const SCRIPT_MAX: usize = 64 * 1024;
/// Most bytes a `$(...)` can print: what the arguments of a command can hold.
pub const SUBST_MAX: usize = spawnargs::MAX_BYTES;
/// The status of a command that ^C ended. The commands after it do not run.
pub const INTERRUPTED: i32 = 130;
/// The status of a command that ^Z stopped. The commands after it do not run either.
pub const SUSPENDED: i32 = 148;

/// What happened to a child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// It ended, with this status.
    Ended(i64),
    Stopped,
    Continued,
}

/// The processes of a pipeline.
pub(crate) struct Job {
    /// The process of the last command: its status is that of the job, and its pid what the user calls it.
    pub(crate) pid: u64,
    pub(crate) label: String,
    /// All of them, in the order in which they were started.
    pids: Vec<u64>,
}
/// Most commands in one pipeline.
pub const STAGES_MAX: usize = 32;
/// Most bytes of expanded words the shell holds at a time: those of one pipeline and, while a
/// `$(...)` or a script in it runs, of the pipelines in there. The shell's heap has to hold them.
pub const WORDS_MAX: usize = 4 * spawnargs::MAX_BYTES;

/// An expanded word.
#[derive(Default)]
struct Expanded {
    text: String,
    /// For each character of the text, whether it can be part of a wildcard: it was not quoted.
    active: Vec<bool>,
}

impl Expanded {
    fn push(&mut self, c: char, active: bool) {
        self.text.push(c);
        self.active.push(active);
    }

    fn push_quoted(&mut self, text: &str) {
        self.text.push_str(text);
        self.active.extend(text.chars().map(|_| false));
    }

    /// The pattern to match files against, if there is a wildcard in the word.
    fn pattern(&self) -> Option<Vec<(char, bool)>> {
        let chars = || self.text.chars().zip(self.active.iter().copied());
        chars()
            .any(glob::is_wildcard)
            .then(|| chars().collect::<Vec<_>>())
    }
}

/// An expanded command: its words and its redirects (operator, target).
struct StageCmd {
    args: Vec<String>,
    redirs: Vec<(Redir, String)>,
}

/// A redirect whose target cannot change any more, whatever a built-in does to the directory.
struct Target {
    redir: Redir,
    /// What was typed, for messages.
    shown: String,
    path: String,
}

/// A command of a pipeline, ready to start.
struct Plan {
    /// The command's name in messages. The program is `echo` when it is a built-in.
    name: String,
    args: Vec<String>,
    targets: Vec<Target>,
    stage: Stage,
}

impl Plan {
    /// Does the shell do it itself? It starts the program of a `run`.
    fn is_builtin(&self) -> bool {
        builtins::is_builtin(&self.name) && !self.is_run()
    }

    fn is_run(&self) -> bool {
        self.name == "run"
    }

    /// What the user calls it.
    fn label(&self) -> &str {
        if self.is_run() {
            &self.args[0]
        } else {
            &self.name
        }
    }
}

/// Shell state that persists across lines.
pub struct Shell {
    pub cwd: String,
    /// Exit status of the last pipeline (`$?`).
    pub status: i32,
    /// Pid of the last background job (`$!`).
    pub last_bg: Option<u64>,
    /// Set by `exit`.
    pub exit: Option<i32>,
    /// ^C was typed: nothing more of the line runs, nor of the script it runs.
    stop: bool,
    /// Deepest nesting of `sh FILE`.
    pub max_depth: u32,
    /// Shell variables (`NAME=value`, `$NAME`): never exported to programs, which have no environment.
    /// The values are shared with the copy that a `$(...)` works on.
    pub(crate) vars: Vec<(String, Rc<str>)>,
    pub(crate) children: Vec<u64>,
    reaped: Vec<(u64, i64)>,
    /// The jobs that run, and those in the background that were not yet announced as done. The one that was
    /// started or stopped last is the last.
    pub(crate) jobs: Vec<Job>,
    /// Children that are stopped.
    halted: Vec<u64>,
    /// The user was told lately that there are stopped jobs: 2 until the next line, 1 while that runs.
    warned: u8,
    pub(crate) depth: u32,
    /// What the commands of the `$(...)` being expanded have printed so far, or why that cannot be
    /// used. None: output goes to the console.
    capture: Option<Result<Vec<u8>, String>>,
    /// How many `$(...)` are being expanded, each inside the one before.
    substitutions: usize,
    /// Status of the last `$(...)`: that of an assignment with one in it.
    substituted: Option<i32>,
    /// Bytes of expanded words that are in memory (see [WORDS_MAX]).
    held: usize,
    /// How many tokens a line may still have, while the lines that run it are held (a script, the
    /// line that started it).
    tokens_left: usize,
}

impl Default for Shell {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn status_of(code: i64) -> i32 {
    i32::try_from(code).unwrap_or(i32::MAX)
}

impl Shell {
    pub fn new() -> Shell {
        Shell {
            cwd: String::from("/"),
            status: 0,
            last_bg: None,
            exit: None,
            stop: false,
            max_depth: 4,
            vars: Vec::new(),
            children: Vec::new(),
            reaped: Vec::new(),
            jobs: Vec::new(),
            halted: Vec::new(),
            warned: 0,
            depth: 0,
            capture: None,
            substitutions: 0,
            substituted: None,
            held: 0,
            tokens_left: parse::TOKENS_MAX,
        }
    }

    /// Prints the output of a built-in.
    pub(crate) fn say<P: Procs>(&mut self, sys: &mut P, text: &str) {
        if self.capture.is_some() {
            self.captured(text.as_bytes());
        } else {
            sys.console(text.as_bytes());
        }
    }

    /// Adds to the output that is being captured.
    fn captured(&mut self, bytes: &[u8]) {
        match &mut self.capture {
            Some(Ok(out)) if out.len() + bytes.len() <= SUBST_MAX => out.extend_from_slice(bytes),
            Some(Ok(_)) => self.capture_failed(format!("is longer than {SUBST_MAX} bytes")),
            Some(Err(_)) | None => {}
        }
    }

    /// The output that is being captured is of no use: the other commands of a `$(...)` do not run.
    /// `why` continues "the output of ...".
    fn capture_failed(&mut self, why: String) {
        self.capture = Some(Err(why));
        self.exit = Some(1);
    }

    /// Takes everything a pipeline prints into `r`.
    fn capture_pipe<P: Procs>(&mut self, sys: &mut P, r: &P::Rd) {
        let mut buf = vec![0u8; CHUNK];
        while let Some(Ok(_)) = self.capture {
            match sys.read_pipe(r, &mut buf) {
                Ok(0) => return,
                Ok(n) => self.captured(&buf[..n]),
                // nobody could continue it: the shell is in the middle of a line
                Err(ETIMEDOUT) => {
                    self.reap_finished(sys);
                    let stopped = self.jobs.last().filter(|j| self.is_stopped(j));
                    if let Some(pid) = stopped.map(|j| j.pid) {
                        self.go_on(sys, pid, true);
                    }
                }
                Err(e) => {
                    self.capture_failed(format!("cannot be read: {}", errmsg(e)));
                }
            }
        }
    }

    /// Runs the commands of a `$(...)` and returns what they printed, without the newlines at its end.
    fn substitute<P: Procs>(&mut self, sys: &mut P, commands: &[Item]) -> Result<String, String> {
        const DEPTH: usize = parse::SUBST_DEPTH_MAX;
        // a script that one of them runs can have more of them
        if self.substitutions == DEPTH {
            return Err(format!("$(...) is nested more than {DEPTH} deep"));
        }
        self.substitutions += 1;
        let (inner, out) = self.capturing(true, |sh| sh.run_items(sys, commands));
        self.substitutions -= 1;
        self.substituted = Some(if commands.is_empty() { 0 } else { inner });
        let mut out = out.map_err(|why| format!("the output of $(...) {why}"))?;
        out.truncate(out.trim_end_matches('\n').len());
        Ok(out)
    }

    /// Runs `f`, which returns a status, and takes what it prints: the text, or what is wrong with it
    /// (see [Shell::capture_failed]). With `apart`, a change of the directory or of a variable and an
    /// `exit` have no effect outside `f`.
    fn capturing(
        &mut self,
        apart: bool,
        f: impl FnOnce(&mut Shell) -> i32,
    ) -> (i32, Result<String, String>) {
        let saved = apart.then(|| (self.cwd.clone(), self.vars.clone()));
        let (status, exit) = (self.status, self.exit.take());
        let outer = self.capture.replace(Ok(Vec::new()));
        let inner = f(self);
        let out = core::mem::replace(&mut self.capture, outer).unwrap_or(Ok(Vec::new()));
        self.status = status;
        if let Some((cwd, vars)) = saved {
            (self.cwd, self.vars, self.exit) = (cwd, vars, exit);
        } else if out.is_err() {
            self.exit = exit;
        }
        let out = out.and_then(|bytes| match String::from_utf8(bytes) {
            Ok(text) if text.contains('\0') => Err("has a zero byte in it".into()),
            Ok(text) => Ok(text),
            Err(_) => Err("is not valid UTF-8".into()),
        });
        (inner, out)
    }

    /// The value of a variable.
    pub fn var(&self, name: &str) -> Option<&str> {
        self.vars.iter().find(|(n, _)| n == name).map(|(_, v)| &**v)
    }

    /// The value of a variable, for an expansion.
    fn value(&self, name: &str) -> Result<String, String> {
        match self.var(name) {
            Some(v) => Ok(String::from(v)),
            None => Err(format!("${name}: variable is not set")),
        }
    }

    /// Sets a variable. Names are `[A-Za-z_][A-Za-z0-9_]*` of at most [VAR_NAME_MAX] characters,
    /// values at most [VAR_VALUE_MAX] bytes, and there are at most [VARS_MAX] variables; anything
    /// else is an error, never truncated.
    pub fn set_var(&mut self, name: &str, value: &str) -> Result<(), String> {
        if !valid_var_name(name) {
            return Err(format!("'{name}' is not a valid variable name"));
        }
        if value.len() > VAR_VALUE_MAX {
            return Err(format!(
                "the value of {name} is longer than {VAR_VALUE_MAX} bytes"
            ));
        }
        if let Some(i) = self.vars.iter().position(|(n, _)| n == name) {
            self.vars[i].1 = Rc::from(value);
        } else if self.vars.len() >= VARS_MAX {
            return Err(format!("too many variables (at most {VARS_MAX})"));
        } else {
            self.vars.push((String::from(name), Rc::from(value)));
        }
        Ok(())
    }

    /// Children started and not yet waited for.
    pub fn live_children(&self) -> usize {
        self.children.len()
    }

    pub(crate) fn err<P: Procs>(sys: &mut P, who: &str, msg: &str) {
        sys.console(format!("{who}: {msg}\n").as_bytes());
    }

    /// Collects the children that have exited without waiting for the others (so their sessions
    /// are released and their status stays available to `wait`).
    pub fn reap_finished<P: Procs>(&mut self, sys: &mut P) {
        while let Ok(Some((p, change))) = sys.try_wait_any() {
            self.changed(p, change);
        }
    }

    fn changed(&mut self, pid: u64, change: Change) {
        self.halted.retain(|h| *h != pid);
        match change {
            Change::Ended(code) => {
                self.children.retain(|c| *c != pid);
                self.reaped.push((pid, code));
            }
            Change::Stopped => self.halted.push(pid),
            Change::Continued => {}
        }
        // the job that was stopped last is the last one
        if let Some(i) = self.jobs.iter().position(|j| j.pids.contains(&pid))
            && self.is_stopped(&self.jobs[i])
        {
            let job = self.jobs.remove(i);
            self.jobs.push(job);
        }
    }

    /// Of the processes of the job that are left, does none run?
    pub(crate) fn is_stopped(&self, job: &Job) -> bool {
        let mut left = job.pids.iter().filter(|p| self.children.contains(p));
        left.clone().next().is_some() && left.all(|p| self.halted.contains(p))
    }

    pub(crate) fn is_running(&self, job: &Job) -> bool {
        job.pids.iter().any(|p| self.children.contains(p)) && !self.is_stopped(job)
    }

    /// May the shell end now? Asks once when there are stopped jobs, which would end with it.
    pub fn may_leave<P: Procs>(&mut self, sys: &mut P) -> bool {
        self.reap_finished(sys);
        if self.warned > 0 || !self.jobs.iter().any(|j| self.is_stopped(j)) {
            return true;
        }
        self.warned = 2;
        Self::err(
            sys,
            "sh",
            "there are stopped jobs (fg continues one, a second exit ends them)",
        );
        false
    }

    /// Runs a script: one command line per line; stops at `exit`. Returns the status of the last
    /// command (or the exit code).
    pub fn run_script<P: Procs>(&mut self, sys: &mut P, name: &str, text: &str) -> i32 {
        let mut status = self.status;
        for (n, line) in text.lines().enumerate() {
            status = self.run_line_at(sys, Some((name, n + 1)), line);
            if self.exit.is_some() || self.stop {
                break;
            }
        }
        status
    }

    /// Runs one command line and returns its status (also stored in `self.status`). A ^C that was typed
    /// since the last [Procs::interrupted] is for this line: nothing of it runs.
    pub fn run_line<P: Procs>(&mut self, sys: &mut P, line: &str) -> i32 {
        self.warned = self.warned.saturating_sub(1);
        self.stop = sys.interrupted();
        if self.stop {
            self.warned = 0;
            self.status = INTERRUPTED;
            return INTERRUPTED;
        }
        let status = self.run_line_at(sys, None, line);
        // what was said before this line is no answer to a ^D after it
        if self.warned == 1 {
            self.warned = 0;
        }
        status
    }

    fn run_line_at<P: Procs>(&mut self, sys: &mut P, at: Option<(&str, usize)>, line: &str) -> i32 {
        self.reap_finished(sys);
        let before = self.tokens_left;
        let items = match parse::parse_strict_within(line, &mut self.tokens_left) {
            Ok(i) => i,
            Err(e) => {
                self.tokens_left = before;
                let loc = at.map(|(f, n)| format!("{f}:{n}: ")).unwrap_or_default();
                Self::err(sys, "sh", &format!("{loc}syntax error: {e}"));
                self.status = 2;
                return 2;
            }
        };
        let status = self.run_items(sys, &items);
        self.tokens_left = before;
        status
    }

    fn run_items<P: Procs>(&mut self, sys: &mut P, items: &[Item]) -> i32 {
        for (i, item) in items.iter().enumerate() {
            let run = match i.checked_sub(1).map(|p| items[p].conn) {
                None | Some(Conn::Semi) | Some(Conn::Bg) => true,
                Some(Conn::And) => self.status == 0,
                Some(Conn::Or) => self.status != 0,
            };
            if run {
                self.status = self.run_pipeline(sys, &item.pipe, item.conn == Conn::Bg);
                if sys.interrupted() {
                    self.stop = true;
                    self.status = INTERRUPTED;
                }
                if self.exit.is_some() || self.stop {
                    break;
                }
            }
        }
        self.status
    }

    /// Counts `n` more bytes of expanded words, before they are kept.
    fn hold(&mut self, n: usize) -> Result<(), String> {
        if n > WORDS_MAX - self.held {
            return Err(format!(
                "the words of the command line are longer than {WORDS_MAX} bytes"
            ));
        }
        self.held += n;
        Ok(())
    }

    /// Expands one word: the `$` expansions, which can run commands, and quotes.
    fn expand<P: Procs>(&mut self, sys: &mut P, segs: &[Seg]) -> Result<Expanded, String> {
        self.expand_after(sys, "", segs)
    }

    /// Expands the unquoted text `head` and what follows it in the same word.
    fn expand_after<P: Procs>(
        &mut self,
        sys: &mut P,
        head: &str,
        segs: &[Seg],
    ) -> Result<Expanded, String> {
        let mut out = Expanded::default();
        self.expand_text(head, true, &mut out)?;
        for seg in segs {
            let literal = match seg.kind {
                SegKind::Single => Some(seg.text.clone()),
                SegKind::Param => Some(self.value(&seg.text)?),
                SegKind::Subst => Some(self.substitute(sys, &seg.commands)?),
                SegKind::Plain | SegKind::Double => None,
            };
            if let Some(text) = literal {
                self.hold(text.len())?;
                out.push_quoted(&text);
                continue;
            }
            self.expand_text(&seg.text, seg.kind == SegKind::Plain, &mut out)?;
        }
        Ok(out)
    }

    /// Expands `$NAME`, `$?` and `$!` in the text of one segment.
    fn expand_text(&mut self, text: &str, plain: bool, out: &mut Expanded) -> Result<(), String> {
        self.hold(text.len())?;
        let mut it = text.chars().peekable();
        while let Some(c) = it.next() {
            match c {
                '$' => match it.peek().copied() {
                    Some('?') => {
                        it.next();
                        out.push_quoted(&self.status.to_string());
                    }
                    Some('!') => {
                        it.next();
                        match self.last_bg {
                            Some(p) => out.push_quoted(&p.to_string()),
                            None => {
                                return Err("$!: no background job has been started".into());
                            }
                        }
                    }
                    Some(n) if n.is_ascii_alphabetic() || n == '_' => {
                        let mut name = String::new();
                        while let Some(&n) = it.peek() {
                            if !(n.is_ascii_alphanumeric() || n == '_') {
                                break;
                            }
                            name.push(n);
                            it.next();
                        }
                        let value = self.value(&name)?;
                        self.hold(value.len())?;
                        out.push_quoted(&value);
                    }
                    other => {
                        let what: String = other.into_iter().collect();
                        return Err(format!(
                            "unsupported expansion '${what}' (only $?, $!, $NAME, ${{NAME}} and $(COMMANDS) exist; quote a literal $ with single quotes)"
                        ));
                    }
                },
                '*' | '?' | '[' if plain => out.push(c, true),
                '(' | ')' if plain => {
                    return Err(format!(
                        "'{c}' is not supported (quote it to use it literally)"
                    ));
                }
                '`' => {
                    return Err("command substitution with backticks is not supported".into());
                }
                // unquoted characters stay "active" so a character class can see its `]`, `-` and `!`
                c => out.push(c, plain),
            }
        }
        Ok(())
    }

    fn expand_cmd<P: Procs>(&mut self, sys: &mut P, c: &SimpleCmd) -> Result<StageCmd, String> {
        let mut args: Vec<String> = Vec::new();
        for (i, w) in c.words.iter().enumerate() {
            let e = self.expand(sys, &w.0)?;
            if let Some(pattern) = e.pattern() {
                if i == 0 {
                    return Err("a wildcard in a command name is not supported".into());
                }
                let found = glob::expand(sys, &self.cwd, &pattern).map_err(|g| g.text(&e.text))?;
                self.hold(found.iter().map(String::len).sum())?;
                args.extend(found);
            } else {
                args.push(e.text);
            }
            // now, and not when the command starts: the next word can bring as much again
            check_words(&args).map_err(|why| format!("{}: {why}", args[0]))?;
        }
        let mut redirs = Vec::new();
        for (r, w) in &c.redirs {
            if *r == Redir::ErrToOut {
                // `2>&1` names no file
                redirs.push((*r, String::new()));
                continue;
            }
            let w = w.as_ref().ok_or("missing redirection target")?;
            let e = self.expand(sys, &w.0)?;
            if e.pattern().is_some() {
                return Err(
                    "a wildcard in a redirection target is not supported (quote it to use it literally)"
                        .into(),
                );
            }
            if e.text.is_empty() {
                return Err("empty redirection target".into());
            }
            redirs.push((*r, e.text));
        }
        if args.is_empty() {
            return Err("a redirection needs a command".into());
        }
        if args[0].is_empty() {
            return Err("empty command name".into());
        }
        Ok(StageCmd { args, redirs })
    }

    /// `NAME=value` as a command of its own: sets a variable. The value is expanded like any word
    /// but never matched against files (an unquoted `*` stays a `*`). The status is that of the last
    /// `$(...)` in the value, if there is one.
    fn assign<P: Procs>(&mut self, sys: &mut P, p: &Pipeline, bg: bool) -> Option<i32> {
        let mut found = None;
        for c in &p.cmds {
            if let Some((name, head, rest)) = c.words.first().and_then(assignment) {
                found = Some((c, name, head, rest));
            }
        }
        let (c, name, head, rest) = found?;
        if p.cmds.len() != 1 || c.words.len() != 1 || !c.redirs.is_empty() || bg {
            Self::err(
                sys,
                "sh",
                &format!(
                    "{name}=: a variable assignment must be a command of its own (no arguments, redirects, pipes or &)"
                ),
            );
            return Some(2);
        }
        self.substituted = None;
        let result = self
            .expand_after(sys, head, rest)
            .and_then(|e| self.set_var(name, &e.text));
        match result {
            Ok(()) => Some(self.substituted.unwrap_or(0)),
            Err(why) => {
                Self::err(sys, "sh", &why);
                Some(2)
            }
        }
    }

    fn run_pipeline<P: Procs>(&mut self, sys: &mut P, p: &Pipeline, bg: bool) -> i32 {
        let held = self.held;
        let status = self.expand_and_run(sys, p, bg);
        self.held = held;
        status
    }

    fn expand_and_run<P: Procs>(&mut self, sys: &mut P, p: &Pipeline, bg: bool) -> i32 {
        if p.cmds.len() > STAGES_MAX {
            let why = format!("a pipeline of more than {STAGES_MAX} commands");
            Self::err(sys, "sh", &why);
            return 2;
        }
        if let Some(status) = self.assign(sys, p, bg) {
            return status;
        }
        // expand everything first: a bad word stops the whole pipeline before anything runs but the
        // commands of a `$(...)` in front of it
        let mut stages = Vec::new();
        for c in &p.cmds {
            match self.expand_cmd(sys, c) {
                Ok(s) => stages.push(s),
                Err(e) => {
                    Self::err(sys, "sh", &e);
                    return 2;
                }
            }
        }
        if self.stop {
            return INTERRUPTED; // in a `$(...)`, where nothing can be suspended
        }
        let name = stages[0].args[0].as_str();
        if self.capture.is_some() && (bg || builtins::needs_terminal(name)) {
            let what = if bg { "&" } else { name };
            Self::err(
                sys,
                "sh",
                &format!(
                    "'{what}' is not supported inside $(...), nor in a script whose output goes to a pipe or a file"
                ),
            );
            return 2;
        }
        let alone = stages.len() == 1;
        for (i, s) in stages.iter().enumerate() {
            let name = s.args[0].as_str();
            if builtins::is_builtin(name) {
                if let Some(why) = refusal(s, i, alone, bg) {
                    Self::err(sys, "sh", &format!("built-in '{name}' {why}"));
                    return 2;
                }
            } else if !utilspec::is_utility(name) {
                Self::err(
                    sys,
                    name,
                    "command not found (programs are started with 'run NAME')",
                );
                return 127;
            }
        }
        let bg = if stages[0].args[0] == "bg" && builtins::starts_program(&stages[0].args[1..]) {
            if let Err(why) = builtins::check_run("bg", &stages[0].args[1..]) {
                Self::err(sys, "bg", &why);
                return 2;
            }
            stages[0].args[0] = "run".into();
            true
        } else {
            bg
        };
        if alone
            && let s = &stages[0]
            && s.redirs.is_empty()
            && s.args[0] != "run"
            && builtins::is_builtin(&s.args[0])
        {
            return builtins::run(self, sys, &s.args[0], &s.args[1..]);
        }
        // every command is planned, and every file it names opened once, before the first built-in runs:
        // it can change the directory and take long
        let mut plans = Vec::new();
        for (i, s) in stages.into_iter().enumerate() {
            match self.plan(s, i == 0 && bg) {
                Ok(plan) => plans.push(plan),
                Err((status, who, why)) => {
                    Self::err(sys, &who, &why);
                    return status;
                }
            }
        }
        for plan in &plans {
            if let Err(msg) = prepare_redirects(sys, &plan.targets) {
                Self::err(sys, "sh", &msg);
                return 1;
            }
        }
        let mut last = 0;
        for plan in &mut plans {
            last = 0;
            if plan.is_builtin() {
                match self.run_builtin_stage(sys, plan, alone) {
                    Ok(status) => last = status,
                    Err(status) => return status,
                }
            }
        }
        match self.run_stages(sys, plans, bg) {
            0 if !bg => last,
            status => status,
        }
    }

    /// Runs a built-in that is part of a pipeline or has redirects, before any process of the pipeline
    /// starts, and makes the stage an `echo` that prints what the built-in did. In a pipeline the
    /// built-in changes nothing in this shell. Returns its status; Err if the pipeline cannot go on.
    fn run_builtin_stage<P: Procs>(
        &mut self,
        sys: &mut P,
        plan: &mut Plan,
        alone: bool,
    ) -> Result<i32, i32> {
        let name = plan.name.clone();
        let args = core::mem::take(&mut plan.args);
        let (status, out) = self.capturing(!alone, |sh| builtins::run(sh, sys, &name, &args));
        let text = out.and_then(|text| match self.hold(text.len()) {
            Ok(()) => Ok(text),
            Err(_) => Err(format!(
                "is more than the shell can hold with the rest of the line ({WORDS_MAX} bytes)"
            )),
        });
        let text = text.map_err(|why| {
            Self::err(sys, "sh", &format!("the output of {name} {why}"));
            2
        })?;
        plan.args = vec!["-n".into(), text];
        if let Err(why) = check_args(&plan.stage, &plan.args) {
            Self::err(sys, &name, &why);
            return Err(2);
        }
        Ok(status)
    }

    /// Plans a stage: where its files are, and its header. One that cannot be described stops the whole
    /// pipeline: the status, who says it, and why. `no_input`: it must not compete for the console.
    fn plan(&self, mut s: StageCmd, no_input: bool) -> Result<Plan, (i32, String, String)> {
        // moved, not copied: together they can be long
        let args = s.args.split_off(1);
        let name = s.args.swap_remove(0);
        let mut targets = Vec::new();
        for (redir, shown) in s.redirs {
            let path = match redir {
                Redir::ErrToOut => String::new(),
                _ => path::resolve(&self.cwd, &shown)
                    .map_err(|e| (1, "sh".into(), format!("{shown}: {}", errmsg(e))))?,
            };
            targets.push(Target { redir, shown, path });
        }
        let last = |wanted: &[Redir]| targets.iter().rev().find(|t| wanted.contains(&t.redir));
        let input = last(&[Redir::In]).map(|t| t.path.clone());
        let output =
            last(&[Redir::Out, Redir::Append]).map(|t| (t.path.clone(), t.redir == Redir::Append));
        let stderr = plan_stderr(&targets, output.as_ref().map(|o| o.0.as_str()))
            .map_err(|why| (2, "sh".into(), why))?;
        let builtin = builtins::is_builtin(&name);
        if name == "run" {
            builtins::check_run(&name, &args).map_err(|why| (2, name.clone(), why))?;
        }
        let fs = (!builtin && utilspec::needs_fs(&name, &args))
            || input.is_some()
            || output.is_some()
            || matches!(stderr, ErrOut::File { .. });
        let stage = Stage {
            stands_for: builtin.then(|| name.clone()),
            cwd: self.cwd.clone(),
            fs,
            stdin: match input {
                Some(p) => In::File(p),
                None if no_input => In::Null,
                None => In::Cap,
            },
            stdout: match output {
                Some((path, append)) => Out::File { path, append },
                None => Out::Cap,
            },
            stderr,
        };
        // a built-in's arguments are not those of the `echo`
        if !builtin {
            check_args(&stage, &args).map_err(|why| (2, name.clone(), why))?;
        }
        Ok(Plan {
            name,
            args,
            targets,
            stage,
        })
    }

    fn run_stages<P: Procs>(&mut self, sys: &mut P, plans: Vec<Plan>, bg: bool) -> i32 {
        sys.new_job(!bg);
        // the programs of the pipeline, and what copies between files and those that `run` starts
        let mut pids = Vec::new();
        let mut last = None;
        let started = self.start_stages(sys, &plans, &mut pids, &mut last);
        sys.job_started();
        self.children.extend(&pids);
        let (Some(pid), Some(plan)) = (last.or(pids.first().copied()), plans.last()) else {
            return started.err().unwrap_or(0);
        };
        let label = String::from(plan.label());
        self.jobs.push(Job { pid, label, pids });
        match started {
            Err(status) => {
                let pids = self.jobs.last().map(|j| j.pids.clone());
                for pid in pids.unwrap_or_default() {
                    let _ = sys.kill(pid);
                }
                self.finish(sys, pid, bg);
                status
            }
            Ok(_) if bg => {
                self.last_bg = Some(pid);
                let text = format!("[{pid}] {}\n", plan.label());
                self.say(sys, &text);
                0
            }
            Ok(output) => {
                if let Some(r) = output {
                    // before waiting for the pipeline: it cannot end while the pipe is full
                    self.capture_pipe(sys, &r);
                    sys.close_rd(r);
                }
                self.finish(sys, pid, false)
            }
        }
    }

    /// Waits until the job that is called `pid` has ended, and forgets it, or until it is stopped. Returns
    /// its status. Unless it is a job in the background (`bg`), the terminal is the shell's again then.
    pub(crate) fn finish<P: Procs>(&mut self, sys: &mut P, pid: u64, bg: bool) -> i32 {
        while let Some(i) = self.jobs.iter().position(|j| j.pid == pid) {
            let job = &self.jobs[i];
            let group = job.pids[0];
            if !job.pids.iter().any(|p| self.children.contains(p)) {
                let codes = self.reaped.iter().filter(|r| job.pids.contains(&r.0));
                let interrupted = codes.clone().any(|r| status_of(r.1) == INTERRUPTED);
                let mut own = codes.clone().filter(|r| r.0 == pid);
                let status = own.next().map_or(1, |r| status_of(r.1));
                let status = if interrupted { INTERRUPTED } else { status };
                self.stop |= interrupted;
                self.forget(i);
                if !bg {
                    sys.job_done(group, false);
                }
                return status;
            }
            if self.is_stopped(job) {
                if self.capture.is_some() {
                    if self.go_on(sys, pid, true) {
                        continue;
                    }
                    let _ = sys.kill(group); // not to wait for ever
                }
                sys.job_done(group, true);
                sys.console(format!("\n[{pid}] stopped {}\n", job.label).as_bytes());
                self.stop = true;
                return SUSPENDED;
            }
            match sys.wait_any() {
                Ok((p, change)) => self.changed(p, change),
                Err(EINTR) => {} // the job is told of a ^C, and not the shell
                Err(e) => {
                    Self::err(sys, "sh", &format!("waiting for {pid}: {}", errmsg(e)));
                    self.forget(i);
                    if !bg {
                        sys.job_done(group, false);
                    }
                    return 1;
                }
            }
        }
        1
    }

    /// Drops the job in place `i` and the statuses of its processes.
    fn forget(&mut self, i: usize) {
        let job = self.jobs.remove(i);
        self.reaped.retain(|r| !job.pids.contains(&r.0));
    }

    /// Continues the job that is called `pid`. False, with a message, if that is not possible.
    pub(crate) fn go_on<P: Procs>(&mut self, sys: &mut P, pid: u64, foreground: bool) -> bool {
        let Some(job) = self.jobs.iter().find(|j| j.pid == pid) else {
            return false;
        };
        let left = job.pids.iter().filter(|p| self.children.contains(p));
        let left: Vec<u64> = left.copied().collect();
        match sys.resume(job.pids[0], &left, foreground) {
            // ESRCH: all of it has ended since. What happens to it from now on is told again
            Ok(()) | Err(ESRCH) => {
                self.halted.retain(|h| !job.pids.contains(h));
                true
            }
            Err(e) => {
                let why = format!("cannot continue {pid}: {}", errmsg(e));
                Self::err(sys, "sh", &why);
                false
            }
        }
    }

    /// Starts the commands of a pipeline. Ok: the pipe that the last one prints to, if its output is
    /// captured; Err: the status, after a message. What was started is in `pids` in both cases, and the
    /// program of the last command that was started in `last_pid`.
    fn start_stages<P: Procs>(
        &mut self,
        sys: &mut P,
        plans: &[Plan],
        pids: &mut Vec<u64>,
        last_pid: &mut Option<u64>,
    ) -> Result<Option<P::Rd>, i32> {
        let mut prev: Option<P::Rd> = None;
        for (i, plan) in plans.iter().enumerate() {
            let name = plan.name.as_str();
            // the output of the last stage goes to the console, or to the shell for a `$(...)`
            let last = i + 1 == plans.len();
            let (nrd, nwr) = if last && (self.capture.is_none() || plan.stage.stdout != Out::Cap) {
                (None, None)
            } else {
                match sys.pipe() {
                    Ok((r, w)) => (Some(r), Some(w)),
                    Err(e) => {
                        Self::err(
                            sys,
                            "sh",
                            &format!("{name}: cannot create a pipe: {}", errmsg(e)),
                        );
                        if let Some(r) = prev {
                            sys.close_rd(r);
                        }
                        return Err(1);
                    }
                }
            };
            // a stage whose input or output is redirected to a file does not use the pipe on that side
            let stdin = prev.as_ref().filter(|_| plan.stage.stdin == In::Cap);
            let stdout = nwr.as_ref().filter(|_| plan.stage.stdout == Out::Cap);
            let started = if plan.is_run() {
                self.start_run(sys, plan, stdin, stdout, pids)
                    .map_err(|why| (2, "run", why))
            } else {
                let program = if plan.is_builtin() { "echo" } else { name };
                sys.start_util(program, &plan.stage, &plan.args, stdin, stdout)
                    .inspect(|pid| pids.push(*pid))
                    .map_err(|e| (1, "sh", format!("{name}: cannot start: {}", errmsg(e))))
            };
            // the shell's copies of the pipe ends go now, started or not: that is what lets a reader
            // see end of file and a writer see a broken pipe
            if let Some(r) = prev.take() {
                sys.close_rd(r);
            }
            if let Some(w) = nwr {
                sys.close_wr(w);
            }
            match started {
                Ok(pid) => *last_pid = Some(pid),
                Err((status, who, why)) => {
                    Self::err(sys, who, &why);
                    if let Some(r) = nrd {
                        sys.close_rd(r);
                    }
                    return Err(status);
                }
            }
            prev = nrd;
        }
        Ok(prev)
    }

    /// Starts the program of a `run`. It gets streams and no files: for each of them that is a file a
    /// `cat` reads or writes it. Returns the pid of the program, or what is wrong with it. All that was
    /// started is added to `pids`.
    fn start_run<P: Procs>(
        &self,
        sys: &mut P,
        plan: &Plan,
        stdin: Option<&P::Rd>,
        stdout: Option<&P::Wr>,
        pids: &mut Vec<u64>,
    ) -> Result<u64, String> {
        let (program, args) = builtins::load(self, sys, &plan.args)?;
        let stage = &plan.stage;
        let files = [
            matches!(stage.stdin, In::File(_)),
            matches!(stage.stdout, Out::File { .. }),
            matches!(stage.stderr, ErrOut::File { .. }),
        ];
        let mut pipes = [None, None, None];
        let mut made = Ok(());
        for (place, _) in pipes.iter_mut().zip(files).filter(|(_, file)| *file) {
            match sys.pipe() {
                Ok(ends) => *place = Some(ends),
                Err(e) => made = Err(format!("cannot create a pipe: {}", errmsg(e))),
            }
        }
        let started = made.and_then(|()| {
            let cat = |sys: &mut P,
                       pids: &mut Vec<u64>,
                       stage: Stage,
                       from: Option<&P::Rd>,
                       to: Option<&P::Wr>| {
                sys.start_util("cat", &stage, &[], from, to)
                    .map(|pid| pids.push(pid))
                    .map_err(|e| format!("cat: cannot start: {}", errmsg(e)))
            };
            let copy = |stdin, stdout| Stage {
                stands_for: None,
                cwd: stage.cwd.clone(),
                fs: true,
                stdin,
                stdout,
                stderr: ErrOut::Cap,
            };
            let mut io = Stdio {
                stdin: match stage.stdin {
                    In::Null => Stream::Nothing,
                    _ => stdin.map_or(Stream::Terminal, Stream::Pipe),
                },
                stdout: stdout.map_or(Stream::Terminal, Stream::Pipe),
                stderr: Stream::Terminal,
            };
            if let Some((r, w)) = &pipes[0] {
                cat(
                    sys,
                    pids,
                    copy(stage.stdin.clone(), Out::Cap),
                    None,
                    Some(w),
                )?;
                io.stdin = Stream::Pipe(r);
            }
            if let Some((_, w)) = &pipes[1] {
                io.stdout = Stream::Pipe(w);
            }
            match &pipes[2] {
                Some((_, w)) => io.stderr = Stream::Pipe(w),
                None if stage.stderr == ErrOut::ToOut => io.stderr = io.stdout,
                None => {}
            }
            let pid = sys.start_program(program, &args, io).map_err(|e| {
                let why = match e {
                    ENOENT => "no such program",
                    EINVAL => "not a program this system can run",
                    e => errmsg(e),
                };
                format!("{}: {why}", plan.args[0])
            })?;
            pids.push(pid);
            let outputs = [
                (&pipes[1], Some(stage.stdout.clone())),
                (
                    &pipes[2],
                    match stage.stderr.clone() {
                        ErrOut::File { path, append } => Some(Out::File { path, append }),
                        _ => None,
                    },
                ),
            ];
            for (pipe, file) in outputs {
                if let (Some((r, _)), Some(file)) = (pipe, file) {
                    cat(sys, pids, copy(In::Cap, file), Some(r), None)?;
                }
            }
            Ok(pid)
        });
        for (r, w) in pipes.into_iter().flatten() {
            sys.close_rd(r);
            sys.close_wr(w);
        }
        started
    }

    /// The status of a child that has exited and was collected but not yet waited for.
    pub(crate) fn reaped_status(&self, pid: u64) -> Option<i64> {
        self.reaped.iter().find(|r| r.0 == pid).map(|r| r.1)
    }

    /// Waits until the child `pid` has exited, and returns its status; None if it is stopped, since the
    /// shell alone can continue it. ESRCH if it is not a child of this shell.
    pub(crate) fn wait_for<P: Procs>(&mut self, sys: &mut P, pid: u64) -> Res<Option<i64>> {
        self.reap_finished(sys);
        loop {
            // its last command can have ended while others of it are stopped
            if self.jobs.iter().any(|j| j.pid == pid && self.is_stopped(j)) {
                return Ok(None);
            }
            if let Some(i) = self.reaped.iter().position(|r| r.0 == pid) {
                let code = self.reaped[i].1;
                match self.jobs.iter().position(|j| j.pid == pid) {
                    // the others of its pipeline can still run: they are the shell's children until they end
                    Some(j) => self.forget(j),
                    None => {
                        self.reaped.remove(i);
                    }
                }
                return Ok(Some(code));
            }
            if !self.children.contains(&pid) {
                return Err(ESRCH);
            }
            if self.halted.contains(&pid) {
                return Ok(None);
            }
            let (p, change) = sys.wait_any()?;
            self.changed(p, change);
        }
    }

    /// Waits until every child has ended or is stopped.
    pub(crate) fn wait_for_all<P: Procs>(&mut self, sys: &mut P) -> Res<()> {
        self.reap_finished(sys);
        while self.children.iter().any(|c| !self.halted.contains(c)) {
            let (p, change) = sys.wait_any()?;
            self.changed(p, change);
        }
        Ok(())
    }
}

/// Opens every file a command redirects to once (outputs are created or truncated as the shell always
/// did, even when a later redirect replaces them), so a redirect that cannot work stops the pipeline
/// before anything runs.
fn prepare_redirects<P: Procs>(sys: &mut P, targets: &[Target]) -> Result<(), String> {
    for t in targets {
        let flags = match t.redir {
            Redir::ErrToOut => continue,
            Redir::In => O_READ,
            Redir::Append | Redir::ErrAppend => O_WRITE | O_CREATE | O_APPEND,
            Redir::Out | Redir::ErrOut => O_WRITE | O_CREATE | O_TRUNC,
        };
        sys.open(&t.path, flags)
            .and_then(|f| sys.close(f))
            .map_err(|e| format!("{}: {}", t.shown, errmsg(e)))?;
    }
    Ok(())
}

/// Why the built-in `s`, the `i`-th stage of its pipeline, cannot run there, if it cannot.
fn refusal(s: &StageCmd, i: usize, alone: bool, bg: bool) -> Option<&'static str> {
    let has = |list: &[Redir]| s.redirs.iter().any(|(r, _)| list.contains(r));
    let apart = !alone || !s.redirs.is_empty();
    match s.args[0].as_str() {
        "run" => None,
        _ if bg => Some("cannot run in the background"),
        _ if has(&[Redir::ErrOut, Redir::ErrAppend, Redir::ErrToOut]) => {
            Some("cannot have its error messages redirected")
        }
        "bg" if apart => Some("cannot be redirected or part of a pipeline (write 'run NAME &')"),
        name if apart && builtins::needs_terminal(name) => {
            Some("cannot be redirected or part of a pipeline")
        }
        "sh" if i > 0 || has(&[Redir::In]) => Some("cannot read a script's input from elsewhere"),
        _ => None,
    }
}

/// Longest variable name, longest value, and most variables.
pub const VAR_NAME_MAX: usize = 32;
pub const VAR_VALUE_MAX: usize = fsproto::wire::MAX_PATH; // a variable can hold any path
pub const VARS_MAX: usize = 64;

fn valid_var_name(s: &str) -> bool {
    let mut it = s.chars();
    matches!(it.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && it.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && s.len() <= VAR_NAME_MAX
}

/// `NAME=value` (the name unquoted): the name, the unquoted text that the value begins with, and the
/// rest of the value. Nothing is copied: the commands of a `$(...)` in it can be as long as the line, and
/// a copy would be held at every level while they run.
fn assignment(w: &Word) -> Option<(&str, &str, &[Seg])> {
    let (name, head) = w.plain_text()?.split_once('=')?;
    valid_var_name(name).then(|| (name, head, &w.0[1..]))
}

/// Where standard error goes, from the redirects in the order written (the last one about standard
/// error wins). Two things that would silently misbehave are errors instead: `2>&1` written before
/// the `>` it should follow (it would mean "the old standard output", which is not supported), and
/// standard output and standard error written to the same file by two separate opens (their
/// offsets would overwrite each other; `>file 2>&1` shares one).
fn plan_stderr(targets: &[Target], output: Option<&str>) -> Result<ErrOut, String> {
    let mut err = ErrOut::Cap;
    let mut to_out_at = None;
    let mut last_out = None;
    for (i, t) in targets.iter().enumerate() {
        match t.redir {
            Redir::ErrOut | Redir::ErrAppend => {
                err = ErrOut::File {
                    path: t.path.clone(),
                    append: t.redir == Redir::ErrAppend,
                };
            }
            Redir::ErrToOut => {
                err = ErrOut::ToOut;
                to_out_at = Some(i);
            }
            Redir::Out | Redir::Append => last_out = Some(i),
            Redir::In => {}
        }
    }
    if let (ErrOut::ToOut, Some(at), Some(out)) = (&err, to_out_at, last_out)
        && at < out
    {
        return Err("'2>&1' must come after the '>' redirect it should follow".into());
    }
    if let (ErrOut::File { path, .. }, Some(out)) = (&err, output)
        && path == out
    {
        return Err(format!(
            "standard output and standard error both go to {path} (write '> {path} 2>&1' to share it)"
        ));
    }
    Ok(err)
}

fn too_many(max: usize) -> String {
    format!("too many arguments (at most {max})")
}

fn too_long() -> String {
    format!(
        "arguments too long (at most about {} bytes in all, counting the working directory and redirect names)",
        spawnargs::MAX_BYTES
    )
}

/// Refuses the first words of a command, its name included, when they are already more than it can
/// be given. What passes can still be too much with the header of the stage (see [check_args]).
fn check_words(words: &[String]) -> Result<(), String> {
    let (own, max) = match words[0].as_str() {
        // the name of the program is not one of its arguments
        "run" | "bg" => (2, spawnargs::MAX_ARGS),
        // `unset` can name every variable
        name if builtins::is_builtin(name) => (1, VARS_MAX),
        _ => (1, spawnargs::MAX_ARGS - utilspec::HEADER_ARGS),
    };
    let args = words.get(own..).unwrap_or_default();
    if args.len() > max {
        return Err(too_many(max));
    }
    if args.iter().map(|a| a.len() + 1).sum::<usize>() > spawnargs::MAX_BYTES {
        return Err(too_long());
    }
    Ok(())
}

/// Checks that the header and arguments of a stage fit one spawn call.
fn check_args(stage: &Stage, args: &[String]) -> Result<(), String> {
    let all = stage.encode(args);
    let refs: Vec<&str> = all.iter().map(String::as_str).collect();
    let mut blob = vec![0u8; spawnargs::MAX_BYTES];
    match spawnargs::encode(&refs, &mut blob) {
        Ok(_) => Ok(()),
        Err(spawnargs::ArgsError::TooMany) => {
            Err(too_many(spawnargs::MAX_ARGS - utilspec::HEADER_ARGS))
        }
        Err(_) => Err(too_long()),
    }
}

/// Reads a whole file, failing if it is longer than max bytes.
pub(crate) fn read_all<S: Sys>(sys: &mut S, path: &str, max: usize) -> Result<Vec<u8>, ReadErr> {
    let f = sys.open(path, O_READ).map_err(ReadErr::Errno)?;
    let mut data = Vec::new();
    let mut buf = vec![0u8; CHUNK];
    let res = loop {
        match sys.read(&f, data.len() as u64, &mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if data.len() + n > max {
                    break Err(ReadErr::TooBig);
                }
                data.extend_from_slice(&buf[..n]);
            }
            Err(e) => break Err(ReadErr::Errno(e)),
        }
    };
    let closed = sys.close(f);
    res?;
    closed.map_err(ReadErr::Errno)?;
    Ok(data)
}

pub(crate) enum ReadErr {
    Errno(E),
    TooBig,
    NotUtf8,
}

impl ReadErr {
    pub(crate) fn text(&self, max: usize) -> String {
        match self {
            ReadErr::Errno(e) => errmsg(*e).into(),
            ReadErr::TooBig => format!("larger than the {max}-byte limit"),
            ReadErr::NotUtf8 => "not valid UTF-8".into(),
        }
    }
}
