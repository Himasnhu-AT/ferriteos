//! The Ferrite shell, running in EL0 over the file service.
//!
//! All logic (parsing, pipes, redirects, utilities) is in the host-tested [ush] crate; this program
//! only adapts it to the system calls: files go through [userland::fs], processes through
//! spawn/wait/kill/ps, output through the console write call.
//!
//! The file-service capability is handle 0 (see sh-demo and login). Without arguments the shell runs
//! one script, the file [SCRIPT], and prints on the console. `sh -t HOME` is the interactive shell of a
//! session, whose terminal is handle 1: it reads command lines (line editing is in the host-tested
//! `lineedit` crate), starts in HOME, and leaves on `exit`, on ^D or when the terminal is gone. The
//! programs it starts get the terminal as their standard streams; nothing touches the serial console.
//! Handle 2 is the session's way to the login service (see [accounts]). Any other arguments are a usage error.
//!
//! The shell edits the line itself, so while it waits for one the terminal passes every key on. While a
//! command runs, the terminal has the settings it had at the start, whatever an earlier program set. Each
//! pipeline is a process group of its own: ^C ends the one in the foreground and not the shell, nor what
//! runs in the background. ^Z does nothing yet.
#![no_std]
#![no_main]

extern crate alloc;

mod accounts;

use accounts::Keyboard;
use alloc::{string::String, vec::Vec};
use core::cell::RefCell;
use lineedit::{Completer, Done, IoError, LineReader, Matches, Reject};
use linked_list_allocator::LockedHeap;
use psinfo::{PsEntry, RECORD_SIZE};
use userland::console::PipeConsole;
use userland::fs::{File, Fs};
use userland::tty::Termios;
use userland::*;
use ush::history::{History, News};
use ush::{
    E, EFAULT, INTERRUPTED as ST_INTERRUPTED, Procs, Program, Res, Shell, Stdio, Stream, Sys,
};
use utilspec::{In, Out, Stage};

/// Path of the script the shell runs.
const SCRIPT: &str = "/test.sh";
const HEAP_SIZE: usize = 2 * 1024 * 1024;
/// Console writes are cut into pieces of this size so one huge write cannot hold the console.
const CONSOLE_CHUNK: usize = 1024;
/// Most processes `ps` can show.
const PS_MAX: usize = 64;

/// Allocations this big come from mapped memory (mmap, returned by munmap) and not from the 2 MiB
/// heap, which is what lets `run` read a program of several MiB into memory.
const BIG_ALLOC: usize = 256 * 1024;

struct ShellAlloc {
    small: LockedHeap,
}

fn mapped(layout: &core::alloc::Layout) -> bool {
    layout.size() >= BIG_ALLOC && layout.align() <= PAGE_SIZE as usize
}

// SAFETY: small allocations are the heap's; big ones are whole fresh mappings, page-aligned (so
// aligned for any layout that passes `mapped`) and unmapped only here, with the length they were
// mapped with, which is computed the same way from the layout.
unsafe impl core::alloc::GlobalAlloc for ShellAlloc {
    // SAFETY: the contract of GlobalAlloc::alloc, kept as described on the impl.
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        if mapped(&layout) {
            let len = (layout.size() as u64).next_multiple_of(PAGE_SIZE);
            let at = mmap_anon(len, PROT_READ | PROT_WRITE);
            if at > 0 {
                at as *mut u8
            } else {
                core::ptr::null_mut()
            }
        } else {
            // SAFETY: same contract as ours.
            unsafe { self.small.alloc(layout) }
        }
    }
    // SAFETY: the contract of GlobalAlloc::dealloc, kept as described on the impl.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        if mapped(&layout) {
            munmap(
                ptr as u64,
                (layout.size() as u64).next_multiple_of(PAGE_SIZE),
            );
        } else {
            // SAFETY: same contract as ours; ptr came from the heap.
            unsafe { self.small.dealloc(ptr, layout) }
        }
    }
}

#[global_allocator]
static ALLOC: ShellAlloc = ShellAlloc {
    small: LockedHeap::empty(),
};

#[unsafe(link_section = ".bss.heap")]
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

/// Handle of the terminal of an interactive shell.
const TERM: u64 = 1;

/// Handle of the stream the shell prints to in terminal mode (`NO_CAP` on the serial console).
static TERM_OUT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(NO_CAP);

/// Prints a message where the shell's output goes: the terminal stream, or the serial console.
fn say(s: &str) {
    match TERM_OUT.load(core::sync::atomic::Ordering::Relaxed) {
        NO_CAP => print(s),
        h => {
            // the terminal went away: nothing is left to tell
            let _ = stream_write_all(h, s.as_bytes());
        }
    }
}

/// ^C was typed, and the shell itself was in the foreground.
static INTERRUPTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

extern "C" fn on_interrupt(_: u64, _: u64) {
    INTERRUPTED.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// The terminal of an interactive shell, and which of its jobs has it.
struct Terminal {
    /// What a command finds, and what the shell needs to read a line.
    for_commands: Termios,
    for_editing: Termios,
    /// While a built-in works on the answer to a hidden question: as for commands, but nothing is shown.
    for_answers: Termios,
    /// The shell's own group.
    group: i64,
    /// The job that is being started: is it for the foreground, and its group once there is one.
    starting: Option<(bool, Option<i64>)>,
    /// The group in the foreground, if it is not the shell's.
    lent_to: Option<i64>,
}

impl Terminal {
    /// Makes [TERM] the terminal of this shell's session. Err: the call's error.
    fn take() -> Result<Terminal, i64> {
        for (sig, handler) in [
            (SIGINT, on_interrupt as extern "C" fn(u64, u64) as usize),
            (SIGQUIT, SIG_IGN),
            // the shell changes the terminal when a job has it, and is never stopped itself
            (SIGTSTP, SIG_IGN),
            (SIGTTIN, SIG_IGN),
            (SIGTTOU, SIG_IGN),
        ] {
            let r = sigaction(sig, handler, 0);
            if r < 0 {
                return Err(r);
            }
        }
        let r = tty::take_session(TERM);
        if r < 0 {
            return Err(r);
        }
        let mut for_commands = tty::settings(TERM)?;
        // the shell cannot continue a stopped job yet, so no key stops one
        for_commands.keys[tty::cc::VSUSP] = 0;
        let mut for_answers = for_commands;
        for_answers.local &= !(tty::lflag::ECHO | tty::lflag::ECHONL);
        Ok(Terminal {
            for_commands,
            for_answers,
            for_editing: for_commands.for_line_editor(),
            group: getpgid(0),
            starting: None,
            lent_to: None,
        })
    }

    /// The terminal can be gone at any time: the next read says so.
    fn set(&self, settings: &Termios) {
        let _ = tty::set(TERM, settings, tty::When::Now);
    }

    /// Gives the terminal to `group`. One of its processes may have been stopped because it used the
    /// terminal before it had it.
    fn lend(&mut self, group: i64) -> i64 {
        let r = tty::set_foreground(TERM, group);
        if r == 0 {
            self.lent_to = Some(group);
            kill_group(group, SIGCONT);
            // typed after the job had started and before it had the terminal
            if INTERRUPTED.swap(false, core::sync::atomic::Ordering::Relaxed) {
                kill_group(group, SIGINT);
            }
        }
        r
    }

    fn take_back(&mut self) {
        if self.lent_to.take().is_some() {
            let _ = tty::set_foreground(TERM, self.group);
        }
    }
}

struct UserSys<'a> {
    fs: &'a Fs,
    /// Capabilities for the console, handed to the utilities as their standard streams. `con_in` is
    /// `NO_CAP` in a shell that was not given console input: its utilities read nothing.
    con_in: u64,
    con_out: u64,
    /// Delegated file-service sessions of running utilities: (pid, badge), revoked when the pid is collected.
    sessions: Vec<(u64, u64)>,
    /// None in a shell that runs a script: all it starts stays in its own group.
    term: Option<Terminal>,
    /// What reads the lines of an interactive shell, for questions of the built-ins.
    keyboard: Option<&'a RefCell<Keyboard>>,
}

fn code(e: userland::fs::FsError) -> E {
    e.0
}

fn status(r: i64) -> Res<u64> {
    if r < 0 { Err(r as E) } else { Ok(r as u64) }
}

impl<'a> UserSys<'a> {
    fn new(fs: &'a Fs, term: Option<Terminal>) -> UserSys<'a> {
        let (i, o) = match term {
            Some(_) => (TERM as i64, TERM as i64),
            // a shell that runs a script may hold no console input
            None => (console_cap(false), console_cap(true)),
        };
        if o < 0 {
            print("sh: cannot get the console capabilities\n");
            exit(11)
        }
        UserSys {
            fs,
            con_in: if i < 0 { NO_CAP } else { i as u64 },
            con_out: o as u64,
            sessions: Vec::new(),
            term,
            keyboard: None,
        }
    }

    /// Starts a process with `start`, which returns its pid or an error, in the group of the job that it
    /// belongs to.
    fn start(&mut self, start: impl FnOnce() -> i64) -> Res<u64> {
        let Some(t) = &mut self.term else {
            return status(start());
        };
        let (foreground, group) = t.starting.unwrap_or((false, None));
        let place = spawn_into(group.unwrap_or(GROUP_NEW));
        if place < 0 {
            return Err(place as E);
        }
        let pid = start();
        if pid >= 0 && group.is_none() {
            let r = if foreground { t.lend(pid) } else { 0 };
            if r != 0 {
                // it would wait for the terminal, and the shell for it
                say("sh: the terminal cannot be given to the job\n");
                kill(pid);
                while wait_for(pid, 0, FOREVER) == Err(errno::EINTR) {}
                return Err(r as E);
            }
            t.starting = Some((foreground, Some(pid)));
        }
        status(pid)
    }

    /// Ends the file-service session delegated to the utility with this pid, if it had one.
    fn release(&mut self, pid: u64) {
        if let Some(i) = self.sessions.iter().position(|s| s.0 == pid) {
            let (_, badge) = self.sessions.remove(i);
            if let Err(e) = self.fs.revoke(badge) {
                let msg = alloc::format!(
                    "sh: cannot release the session of {pid}: {}\n",
                    ush::errmsg(e.0)
                );
                say(&msg);
            }
        }
    }
}

impl<'a> Sys for UserSys<'a> {
    type File = File<'a>;
    fn open(&mut self, path: &str, flags: u32) -> Res<File<'a>> {
        self.fs.open(path, flags).map_err(code)
    }
    fn read(&mut self, f: &File<'a>, off: u64, buf: &mut [u8]) -> Res<usize> {
        f.read(off, buf).map_err(code)
    }
    fn write(&mut self, f: &File<'a>, off: u64, data: &[u8]) -> Res<usize> {
        f.write(off, data).map_err(code)
    }
    fn rewrite(&mut self, f: &File<'a>, data: &[u8]) -> Res<()> {
        f.replace(data).map_err(code)
    }
    fn close(&mut self, f: File<'a>) -> Res<()> {
        f.close().map_err(code)
    }
    fn stat(&mut self, path: &str) -> Res<fsproto::wire::StatInfo> {
        self.fs.stat(path).map_err(code)
    }
    fn touch(&mut self, path: &str) -> Res<()> {
        self.fs.touch(path).map_err(code)
    }
    fn lstat(&mut self, path: &str) -> Res<fsproto::wire::StatInfo> {
        self.fs.lstat(path).map_err(code)
    }
    fn symlink(&mut self, target: &str, path: &str) -> Res<()> {
        self.fs.symlink(target, path).map_err(code)
    }
    fn link(&mut self, from: &str, to: &str) -> Res<()> {
        self.fs.link(from, to).map_err(code)
    }
    fn readlink(&mut self, path: &str) -> Res<String> {
        let t = self.fs.readlink(path).map_err(code)?;
        Ok(String::from(t.as_str()))
    }
    fn read_dir(&mut self, path: &str, index: u32) -> Res<Option<String>> {
        Ok(self
            .fs
            .read_dir(path, index)
            .map_err(code)?
            .map(|n| String::from(n.as_str())))
    }
    fn mkdir(&mut self, path: &str) -> Res<()> {
        self.fs.mkdir(path).map_err(code)
    }
    fn unlink(&mut self, path: &str) -> Res<()> {
        self.fs.unlink(path).map_err(code)
    }
    fn rmdir(&mut self, path: &str) -> Res<()> {
        self.fs.rmdir(path).map_err(code)
    }
    fn rename(&mut self, from: &str, to: &str) -> Res<()> {
        self.fs.rename(from, to).map_err(code)
    }
    fn replace_from(&mut self, from: &str, to: &str) -> Res<()> {
        self.fs.replace_from(from, to).map_err(code)
    }
    fn chmod(&mut self, path: &str, mode: u16) -> Res<()> {
        self.fs.chmod(path, mode).map_err(code)
    }
    fn owner(&mut self, path: &str) -> Res<(u32, u32)> {
        self.fs.owner(path).map_err(code)
    }
    fn chown(&mut self, path: &str, uid: u32, gid: u32) -> Res<()> {
        self.fs.chown(path, Some(uid), Some(gid)).map_err(code)
    }
    fn kill(&mut self, pid: u64) -> Res<()> {
        status(userland::kill(i64::try_from(pid).map_err(|_| EFAULT)?)).map(|_| ())
    }
    fn ps(&mut self) -> Res<Vec<PsEntry>> {
        let mut buf = alloc::vec![0u8; PS_MAX * RECORD_SIZE];
        let n = status(userland::ps(&mut buf))? as usize;
        let mut out = Vec::new();
        for rec in buf.chunks_exact(RECORD_SIZE).take(n) {
            // a record the kernel should never produce is an error, not something to skip
            out.push(PsEntry::decode(rec).map_err(|_| fsproto::wire::EPROTO)?);
        }
        Ok(out)
    }
    fn uptime_ms(&mut self) -> u64 {
        uptime_ms()
    }
    fn unix_time(&mut self) -> u64 {
        clock_secs()
    }
    fn sleep_ms(&mut self, ms: u64) -> Res<()> {
        status(syscall(SYS_SLEEP, ms, 0, 0)).map(|_| ())
    }
}

impl<'a> Procs for UserSys<'a> {
    type Rd = u64;
    type Wr = u64;
    fn console(&mut self, bytes: &[u8]) {
        for c in bytes.chunks(CONSOLE_CHUNK) {
            match TERM_OUT.load(core::sync::atomic::Ordering::Relaxed) {
                NO_CAP => {
                    write(1, c);
                }
                h => {
                    // a closed terminal is not an error of the command that printed
                    let _ = stream_write_all(h, c);
                }
            }
        }
    }
    fn whoami(&mut self) -> Res<(u32, u32)> {
        self.fs.whoami().map_err(code)
    }
    fn hidden_line(&mut self, prompt: &str) -> Res<Option<String>> {
        let (Some(t), Some(k)) = (&self.term, self.keyboard) else {
            return Err(fsproto::wire::ENOSYS);
        };
        // the terminal has the settings for commands, and would show the line
        let quiet = tty::set(TERM, &t.for_editing, tty::When::Now);
        if quiet < 0 {
            return Err(quiet as E);
        }
        // a ^C before this was a signal, from here on it is a key that the editor reads
        let line = if INTERRUPTED.load(core::sync::atomic::Ordering::Relaxed) {
            Ok(None)
        } else {
            k.borrow_mut().hidden_line(prompt)
        };
        t.set(&t.for_answers);
        if line == Err(ush::EINTR) {
            INTERRUPTED.store(true, core::sync::atomic::Ordering::Relaxed);
            return Ok(None);
        }
        line
    }
    fn asked(&mut self, worked: bool) {
        let (Some(t), Some(k)) = (&self.term, self.keyboard) else {
            return;
        };
        if !worked {
            k.borrow_mut().rd.discard();
            let _ = tty::flush(TERM, 0); // the terminal can be gone: the next read says so
        }
        t.set(&t.for_commands);
    }
    fn change_account(&mut self, req: &authproto::Request) -> Res<(authproto::Status, u64)> {
        // only the shell of a session has a way to the login service, and only that has a terminal
        match self.term {
            Some(_) => accounts::change(req),
            None => Err(fsproto::wire::ENOSYS),
        }
    }
    fn start_program(
        &mut self,
        program: Program,
        args: &[String],
        io: Stdio<u64, u64>,
    ) -> Res<u64> {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let (con_in, con_out) = (self.con_in, self.con_out);
        let stdin = match io.stdin {
            Stream::Pipe(h) => Some(*h),
            // a shell without console input has none to pass on
            Stream::Terminal if con_in != NO_CAP => Some(con_in),
            Stream::Terminal | Stream::Nothing => None,
        };
        let out = |s| match s {
            Stream::Pipe(h) => *h,
            Stream::Terminal | Stream::Nothing => con_out,
        };
        let (stdout, stderr) = (out(io.stdout), out(io.stderr));
        self.start(|| {
            stdio::start_with(stdin, stdout, stderr, |caps| match program {
                Program::Named(name) => spawn_caps(&name, &refs, caps),
                Program::File(mut image) => spawn_image_caps(&mut image, &refs, caps),
            })
        })
    }
    fn new_job(&mut self, foreground: bool) {
        if let Some(t) = &mut self.term {
            t.starting = Some((foreground, None));
        }
    }
    fn job_started(&mut self) {
        if let Some(t) = &mut self.term {
            t.starting = None;
        }
    }
    fn job_done(&mut self) {
        if let Some(t) = &mut self.term {
            t.take_back();
        }
    }
    fn interrupted(&mut self) -> bool {
        INTERRUPTED.swap(false, core::sync::atomic::Ordering::Relaxed)
    }
    fn wait_any(&mut self) -> Res<(u64, i64)> {
        loop {
            let (pid, event) = wait_for(0, WUNTRACED, FOREVER).map_err(|e| e as E)?;
            match event {
                ChildEvent::Ended(code) => {
                    self.release(pid as u64);
                    return Ok((pid as u64, code));
                }
                // A job in the foreground goes on, the shell could not continue it later. One in the
                // background stays stopped.
                event => {
                    let group = getpgid(pid);
                    if self.term.as_ref().is_some_and(|t| t.lent_to == Some(group)) {
                        // It used the terminal just before it was given to it (see Terminal::lend), or
                        // has lost it since: a shell that it started was killed, say. Without the
                        // terminal it would only be stopped again.
                        if matches!(event, ChildEvent::Stopped(SIGTTIN | SIGTTOU))
                            && tty::foreground(TERM) != group
                        {
                            let _ = tty::set_foreground(TERM, group);
                        }
                        kill_group(group, SIGCONT);
                    }
                }
            }
        }
    }
    fn try_wait_any(&mut self) -> Res<Option<(u64, i64)>> {
        let (pid, code) = wait_timeout(0);
        match pid {
            ETIMEDOUT | ECHILD => Ok(None),
            p if p < 0 => Err(p as E),
            p => {
                self.release(p as u64);
                Ok(Some((p as u64, code)))
            }
        }
    }
    fn pipe(&mut self) -> Res<(u64, u64)> {
        userland::pipe().map_err(|e| e as E)
    }
    fn read_pipe(&mut self, r: &u64, buf: &mut [u8]) -> Res<usize> {
        status(stream_read(*r, buf, FOREVER)).map(|n| n as usize)
    }
    fn close_rd(&mut self, r: u64) {
        cap_close(r);
    }
    fn close_wr(&mut self, w: u64) {
        cap_close(w);
    }
    fn start_util(
        &mut self,
        name: &str,
        stage: &Stage,
        args: &[String],
        stdin: Option<&u64>,
        stdout: Option<&u64>,
    ) -> Res<u64> {
        // capabilities in the order the utility expects: [session] [stdin] [stdout] stderr
        let mut caps: Vec<(u64, u64)> = Vec::new();
        let mut delegated = None;
        if stage.fs {
            let (cap, badge) = self.fs.delegate().map_err(code)?;
            caps.push((cap, R_SEND));
            delegated = Some((cap, badge));
        }
        let mut stage = stage.clone();
        if stage.stdin == In::Cap {
            match stdin.copied().unwrap_or(self.con_in) {
                // no pipe and no console input to read: standard input is empty
                NO_CAP => stage.stdin = In::Null,
                h => caps.push((h, R_RECV)),
            }
        }
        if stage.stdout == Out::Cap {
            caps.push((stdout.copied().unwrap_or(self.con_out), R_SEND));
        }
        caps.push((self.con_out, R_SEND));
        let all = stage.encode(args);
        let refs: Vec<&str> = all.iter().map(String::as_str).collect();
        let pid = self.start(|| spawn_caps(name, &refs, &caps));
        if let Some((cap, badge)) = delegated {
            cap_close(cap); // the child has its own copy now
            match pid {
                Ok(pid) => self.sessions.push((pid, badge)),
                Err(_) => {
                    let _ = self.fs.revoke(badge);
                }
            }
        }
        pid
    }
}

/// Longest command line the console editor accepts.
const MAX_LINE: usize = 1000;

enum Mode {
    Script,
    Terminal { home: String },
}

fn parse_args(ptr: usize, len: usize) -> Option<Mode> {
    let a = args(ptr, len).ok()?;
    let mut it = a.iter();
    match (it.next(), it.next(), it.next()) {
        (None, ..) => Some(Mode::Script),
        (Some("-t"), Some(home), None) if home.starts_with('/') => Some(Mode::Terminal {
            home: String::from(home),
        }),
        _ => None,
    }
}

/// Tab completion: command names, and file names relative to the shell's working directory.
struct ShellCompleter<'a, 'b> {
    sys: &'b mut UserSys<'a>,
    cwd: &'b str,
}

impl Completer for ShellCompleter<'_, '_> {
    fn complete(&mut self, before: &str, word: &str, out: &mut Matches) -> Result<(), ()> {
        // a directory that cannot be read, more names than fit, or a name too long for the list:
        // the editor rings the bell and changes nothing
        let names = ush::complete::candidates(self.sys, self.cwd, before, word);
        for name in names.map_err(|_| ())? {
            out.push(&name).map_err(|_| ())?;
        }
        Ok(())
    }
}

/// How long the end of a session may be held up by lines that are not in the history file yet.
const LAST_TRY_MS: u64 = 300;

/// Does what the history asks for: lines of earlier sessions go to the line editor, messages to the user.
fn history_news(news: News, rd: &mut LineReader) {
    if let Some(what) = news.say {
        say(&alloc::format!("sh: {what}\n"));
    }
    let unusable = rd.add_older(news.older.iter().map(String::as_str));
    if unusable > 0 {
        say(&alloc::format!(
            "sh: {unusable} line(s) of {} cannot be used\n",
            ush::history::FILE
        ));
    }
}

/// Ends the session. Whoever signs out does not wait for the file service, but it gets one more chance to
/// take the lines that are not in the history file yet.
fn leave(sys: &mut UserSys, history: Option<History>, status: u64) -> ! {
    if let Some(mut h) = history {
        sys.fs.hurry(LAST_TRY_MS);
        if let Some(what) = h.finish(sys).say {
            say(&alloc::format!("sh: {what}\n"));
        }
    }
    exit(status)
}

fn interactive(fs: &Fs, home: &str) -> ! {
    let term = match Terminal::take() {
        Ok(t) => t,
        Err(e) => {
            say(&alloc::format!("sh: cannot take the terminal ({e})\n"));
            exit(11)
        }
    };
    let io = RefCell::new(Keyboard {
        con: PipeConsole::new(TERM, TERM),
        rd: LineReader::with_history(MAX_LINE),
    });
    let mut sys = UserSys::new(fs, Some(term));
    sys.keyboard = Some(&io);
    let mut shell = Shell::new();
    // start in the home directory; if it cannot be entered say so and stay in /
    let quoted = alloc::format!("cd '{home}'");
    let mut entered = ST_INTERRUPTED;
    while entered == ST_INTERRUPTED {
        // a ^C that was typed already is for no command yet
        entered = shell.run_line(&mut sys, &quoted);
    }
    if entered != 0 {
        say("sh: cannot enter the home directory; staying in /\n");
    }
    if let Err(why) = shell.set_var("HOME", home) {
        say(&alloc::format!("sh: HOME is not set: {why}\n"));
    }
    let uid = match fs.whoami() {
        Ok((uid, _)) => uid,
        Err(_) => {
            say("sh: cannot ask the file service who this is\n");
            exit(1)
        }
    };
    let prompt = if uid == 0 { "# " } else { "$ " };
    // "/" is what a shell without a home directory is given
    let mut history = match home {
        "/" => None,
        _ => Some(History::new(home, uid)),
    };
    if let Some(h) = &mut history {
        let news = h.start(&mut sys);
        history_news(news, &mut io.borrow_mut().rd);
    }
    loop {
        if let Some(t) = &sys.term {
            t.set(&t.for_editing);
        }
        say(prompt);
        let mut completer = ShellCompleter {
            sys: &mut sys,
            cwd: &shell.cwd,
        };
        let (done, line) = {
            let Keyboard { con, rd } = &mut *io.borrow_mut();
            let done = rd.read_line_with(con, true, FOREVER, prompt.as_bytes(), &mut completer);
            (done, String::from(rd.line()))
        };
        match done {
            Ok(Done::Line) => {
                // From here on ^C ends what the line does. While the history waits for the disk too: the line
                // is kept, and not run.
                sys.interrupted();
                if let Some(t) = &sys.term {
                    t.set(&t.for_commands);
                }
                if let Some(h) = &mut history {
                    let news = h.add(&mut sys, &line);
                    history_news(news, &mut io.borrow_mut().rd);
                }
                shell.run_line(&mut sys, &line);
                if let Some(code) = shell.exit {
                    leave(&mut sys, history, code as u64)
                }
            }
            Ok(Done::Interrupted) => {}
            Ok(Done::Eof) => {
                say("exit\n");
                leave(&mut sys, history, shell.status as u64)
            }
            Ok(Done::Rejected(r)) => say(match r {
                Reject::TooLong => "sh: line too long (at most 1000 characters); not run\n",
                Reject::NotAscii => "sh: line has a non-ASCII character; not run\n",
                Reject::Control => "sh: line has a control character; not run\n",
            }),
            // the terminal closed its end: the session is over
            Err(IoError::Other(0)) => leave(&mut sys, history, shell.status as u64),
            Err(IoError::Lost) => {} // nothing is lost between a terminal and its session
            Err(IoError::Timeout) => {} // cannot happen with FOREVER; the prompt is shown again
            Err(IoError::Other(e)) => {
                say(&alloc::format!("sh: console read failed ({e})\n"));
                leave(&mut sys, history, 1)
            }
        }
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    // SAFETY: HEAP is a private static handed to the allocator exactly once, before any allocation.
    unsafe {
        ALLOC
            .small
            .lock()
            .init((&raw mut HEAP).cast::<u8>(), HEAP_SIZE)
    };
    let Some(mode) = parse_args(ptr, len) else {
        print("usage: sh [-t HOME]\n");
        exit(2)
    };
    // from here on every message goes where the shell's output goes
    if let Mode::Terminal { .. } = mode {
        TERM_OUT.store(TERM, core::sync::atomic::Ordering::Relaxed);
        set_error_stream(TERM);
    }
    let fs = match Fs::connect(0) {
        Ok(f) => f,
        Err(e) => {
            say(&alloc::format!(
                "sh: cannot connect to the file service: {}\n",
                ush::errmsg(e.0)
            ));
            exit(10)
        }
    };
    if let Mode::Terminal { home } = &mode {
        interactive(&fs, home);
    }
    let mut sys = UserSys::new(&fs, None);
    let mut shell = Shell::new();
    let line = alloc::format!("sh {SCRIPT}");
    let st = shell.run_line(&mut sys, &line);
    let st = shell.exit.unwrap_or(st);
    print(&alloc::format!("sh: script finished with status {st}\n"));
    exit(st as u64)
}
