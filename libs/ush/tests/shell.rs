//! Host tests of the shell and utilities against the real file-service state machine. The
//! utilities run in-process (one after another) behind the same `run_util` entry the EL0 programs use.
use fsproto::wire::*;
use fsserver::Server;
use psinfo::PsEntry;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::{Rc, Weak},
};
use ush::history::{History, News};
use ush::{
    ECHILD, EINTR, ENOMEM, ESRCH, ETIMEDOUT, INTERRUPTED, Procs, Program, Res, Shell, Stdio,
    Stream, Streams, Sys,
};
use utilspec::{In, Stage};
const EACCES_: i32 = -13;

/// Counts what each thread has on the heap; a test runs in a thread of its own.
struct Counting;
thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn count(n: isize) {
    LIVE.set(LIVE.get() + n);
    PEAK.set(PEAK.get().max(LIVE.get()));
}

// SAFETY: every call goes to the system allocator unchanged; the counters need no memory and no
// destructor.
unsafe impl GlobalAlloc for Counting {
    // SAFETY: the contract is the system allocator's, which the call is passed on to.
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        count(l.size() as isize);
        // SAFETY: the caller's layout, passed on.
        unsafe { System.alloc(l) }
    }
    // SAFETY: as for `alloc`.
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        count(-(l.size() as isize));
        // SAFETY: `p` came from `alloc` above with this layout.
        unsafe { System.dealloc(p, l) }
    }
}
#[global_allocator]
static ALLOC: Counting = Counting;

type Buf = Rc<RefCell<Vec<u8>>>;

/// How much a kernel pipe holds.
const PIPE: usize = 4096;

struct TestSys {
    server: Server,
    buf: Vec<u8>,
    slot: usize,
    console: Buf,
    next_pid: u64,
    alive: Vec<(u64, String)>,
    exited: VecDeque<(u64, i64)>,
    slept: Vec<u64>,
    /// what the real-time clock reads (0 = the machine has none)
    clock: u64,
    /// read errors injected after this many successful reads (None = never)
    fail_write_after: Option<usize>,
    fail_read_after: Option<usize>,
    /// what whoami reports (None = the call fails)
    ident: Option<(u32, u32)>,
    /// every spawn: program and arguments
    spawned: Vec<(String, Vec<String>)>,
    /// every start of a program file: its bytes and arguments
    images: Vec<(Vec<u8>, Vec<String>)>,
    /// every utility start: name, arguments, stage header
    started: Vec<(String, Vec<String>, Stage)>,
    /// utilities that cannot be started (start_util fails with this error)
    refuse: Option<(String, i32)>,
    /// what is typed at the hidden prompts
    typed: VecDeque<Res<Option<String>>>,
    /// what the login service answers, and what it was asked
    login: Option<(authproto::Status, u64)>,
    /// what it answers before that, one after the other
    answers: VecDeque<(authproto::Status, u64)>,
    asked: Vec<String>,
    /// ^C is typed while the login service works on a request that begins with this
    interrupt_request: Option<&'static str>,
    /// for each built-in that may ask hidden questions, whether it did its work
    asked_and_worked: Vec<bool>,
    /// processes that printed more than a pipe holds, and the pipe: they end when it has been read
    blocked: Vec<(u64, Weak<RefCell<Vec<u8>>>)>,
    /// error of the next read from a pipe
    fail_read_pipe: Option<i32>,
    /// the job that is being started: is it in the foreground, and its processes
    starting: Option<(bool, Vec<u64>)>,
    /// every job that was started, likewise
    jobs: Vec<(bool, Vec<u64>)>,
    /// a job in the foreground has the terminal
    terminal_lent: bool,
    /// ^C was typed at the shell itself
    typed_interrupt: bool,
    /// it is typed when the shell waits next
    interrupt_when_waiting: bool,
    /// requests to the file service so far
    requests: usize,
    /// the requests with these numbers come to nothing for whoever makes them, with this error; the
    /// service has carried them out all the same, or not
    lose: Option<(std::ops::Range<usize>, bool, i32)>,
    uptime: u64,
}

impl TestSys {
    fn new() -> TestSys {
        TestSys::with_capacity(1 << 20)
    }
    fn with_capacity(capacity: usize) -> TestSys {
        let mut server = Server::new(capacity);
        let slot = server.open_session(1, perm::Cred::ROOT).unwrap();
        TestSys {
            server,
            buf: vec![0; BUF_SIZE],
            slot,
            console: Rc::new(RefCell::new(Vec::new())),
            next_pid: 501,
            alive: Vec::new(),
            exited: Default::default(),
            slept: Vec::new(),
            clock: 1_700_000_000,
            fail_write_after: None,
            fail_read_after: None,
            ident: Some((1000, 100)),
            spawned: Vec::new(),
            images: Vec::new(),
            started: Vec::new(),
            refuse: None,
            typed: Default::default(),
            login: None,
            answers: Default::default(),
            asked: Vec::new(),
            interrupt_request: None,
            asked_and_worked: Vec::new(),
            blocked: Vec::new(),
            fail_read_pipe: None,
            starting: None,
            jobs: Vec::new(),
            terminal_lent: false,
            typed_interrupt: false,
            interrupt_when_waiting: false,
            requests: 0,
            lose: None,
            uptime: 1234,
        }
    }

    /// The pid of a process that the shell starts, which it only does as part of a job.
    fn new_process(&mut self) -> u64 {
        let pid = self.next_pid;
        self.next_pid += 1;
        self.starting.as_mut().expect("a job").1.push(pid);
        pid
    }

    fn call(&mut self, req: Request<'_>) -> Res<Reply> {
        self.requests += 1;
        let lost = match &self.lose {
            Some((which, done, e)) if which.contains(&(self.requests - 1)) => Some((*done, *e)),
            _ => None,
        };
        if let Some((false, e)) = lost {
            return Err(e);
        }
        let r = self.server.handle(self.slot, req, &mut self.buf);
        if let Some((_, e)) = lost {
            return Err(e);
        }
        if r.status < 0 { Err(r.status) } else { Ok(r) }
    }

    /// The string a reply answers with, wherever it is.
    fn string(&self, r: &Reply) -> String {
        match r.buffered() {
            Some(n) => String::from_utf8(self.buf[..n].to_vec()).unwrap(),
            None => r.name().to_string(),
        }
    }
}

/// The standard streams of one in-process utility run.
struct Mem {
    input: Vec<u8>,
    pos: usize,
    out: Option<Buf>, // None: the console
    console: Buf,
}

impl Streams for Mem {
    fn read_in(&mut self, buf: &mut [u8]) -> Res<usize> {
        let n = buf.len().min(self.input.len() - self.pos);
        buf[..n].copy_from_slice(&self.input[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
    fn write_out(&mut self, data: &[u8]) -> Res<()> {
        match &self.out {
            Some(p) => p.borrow_mut().extend_from_slice(data),
            None => self.console.borrow_mut().extend_from_slice(data),
        }
        Ok(())
    }
    fn write_err(&mut self, data: &[u8]) {
        self.console.borrow_mut().extend_from_slice(data);
    }
}

impl Sys for TestSys {
    type File = u32;
    fn open(&mut self, path: &str, flags: u32) -> Res<u32> {
        Ok(self.call(Request::Open { flags, path })?.a as u32)
    }
    fn read(&mut self, f: &u32, off: u64, out: &mut [u8]) -> Res<usize> {
        if let Some(n) = &mut self.fail_read_after {
            if *n == 0 {
                return Err(EPROTO);
            }
            *n -= 1;
        }
        let mut done = 0;
        while done < out.len() {
            let want = (out.len() - done).min(BUF_SIZE);
            let r = self.call(Request::Read {
                handle: *f,
                offset: off + done as u64,
                len: want as u32,
            })?;
            let n = r.a as usize;
            out[done..done + n].copy_from_slice(&self.buf[..n]);
            done += n;
            if n < want {
                break;
            }
        }
        Ok(done)
    }
    fn write(&mut self, f: &u32, off: u64, data: &[u8]) -> Res<usize> {
        if let Some(n) = &mut self.fail_write_after {
            if *n == 0 {
                return Err(ENOSPC);
            }
            *n -= 1;
        }
        let mut done = 0;
        while done < data.len() {
            let n = (data.len() - done).min(BUF_SIZE);
            self.buf[..n].copy_from_slice(&data[done..done + n]);
            self.call(Request::Write {
                handle: *f,
                offset: off + done as u64,
                len: n as u32,
            })?;
            done += n;
        }
        Ok(done)
    }
    fn rewrite(&mut self, f: &u32, data: &[u8]) -> Res<()> {
        self.buf[..data.len()].copy_from_slice(data);
        let len = data.len() as u32;
        self.call(Request::Replace { handle: *f, len }).map(|_| ())
    }
    fn close(&mut self, f: u32) -> Res<()> {
        self.call(Request::Close { handle: f }).map(|_| ())
    }
    fn stat(&mut self, path: &str) -> Res<StatInfo> {
        Ok(StatInfo::from_reply(&self.call(Request::Stat { path })?))
    }
    fn touch(&mut self, path: &str) -> Res<()> {
        self.call(Request::Touch { path }).map(|_| ())
    }
    fn lstat(&mut self, path: &str) -> Res<StatInfo> {
        Ok(StatInfo::from_reply(&self.call(Request::Lstat { path })?))
    }
    fn symlink(&mut self, target: &str, path: &str) -> Res<()> {
        self.call(Request::Symlink { target, path }).map(|_| ())
    }
    fn link(&mut self, from: &str, to: &str) -> Res<()> {
        self.call(Request::Link { from, to }).map(|_| ())
    }
    fn readlink(&mut self, path: &str) -> Res<String> {
        let r = self.call(Request::Readlink { path })?;
        Ok(self.string(&r))
    }
    fn read_dir(&mut self, path: &str, index: u32) -> Res<Option<String>> {
        let r = self.call(Request::ReadDir { path, index })?;
        Ok(if r.status == END {
            None
        } else {
            Some(self.string(&r))
        })
    }
    fn mkdir(&mut self, path: &str) -> Res<()> {
        self.call(Request::Mkdir { path }).map(|_| ())
    }
    fn unlink(&mut self, path: &str) -> Res<()> {
        self.call(Request::Unlink { path }).map(|_| ())
    }
    fn rmdir(&mut self, path: &str) -> Res<()> {
        self.call(Request::Rmdir { path }).map(|_| ())
    }
    fn rename(&mut self, from: &str, to: &str) -> Res<()> {
        self.call(Request::Rename { from, to }).map(|_| ())
    }
    fn replace_from(&mut self, from: &str, to: &str) -> Res<()> {
        self.call(Request::ReplaceFrom { from, to }).map(|_| ())
    }
    fn chmod(&mut self, path: &str, mode: u16) -> Res<()> {
        self.call(Request::Chmod { path, mode }).map(|_| ())
    }
    fn owner(&mut self, path: &str) -> Res<(u32, u32)> {
        let r = self.call(Request::Owner { path })?;
        Ok((r.a as u32, r.b as u32))
    }
    fn chown(&mut self, path: &str, uid: u32, gid: u32) -> Res<()> {
        self.call(Request::Chown { path, uid, gid }).map(|_| ())
    }
    fn kill(&mut self, pid: u64) -> Res<()> {
        let i = self.alive.iter().position(|a| a.0 == pid).ok_or(ESRCH)?;
        self.alive.remove(i);
        self.exited.push_back((pid, 137));
        Ok(())
    }
    fn ps(&mut self) -> Res<Vec<PsEntry>> {
        let mut v = vec![PsEntry::new(500, psinfo::STATE_RUNNING, 9, "sh")];
        for (p, n) in &self.alive {
            v.push(PsEntry::new(*p, psinfo::STATE_READY, 1, n));
        }
        Ok(v)
    }
    fn uptime_ms(&mut self) -> u64 {
        self.uptime
    }
    fn unix_time(&mut self) -> u64 {
        self.clock
    }
    fn sleep_ms(&mut self, ms: u64) -> Res<()> {
        self.slept.push(ms);
        Ok(())
    }
}

impl Procs for TestSys {
    type Rd = Buf;
    type Wr = Buf;
    fn console(&mut self, bytes: &[u8]) {
        self.console.borrow_mut().extend_from_slice(bytes);
    }
    fn whoami(&mut self) -> Res<(u32, u32)> {
        self.ident.ok_or(EACCES_)
    }
    fn hidden_line(&mut self, prompt: &str) -> Res<Option<String>> {
        if self.typed_interrupt {
            return Ok(None);
        }
        self.console(prompt.as_bytes());
        self.console(b"\n");
        let line = self.typed.pop_front().expect("nothing more was typed");
        if line == Err(EINTR) {
            self.typed_interrupt = true;
            return Ok(None);
        }
        line
    }
    fn asked(&mut self, worked: bool) {
        self.asked_and_worked.push(worked);
    }
    fn change_account(&mut self, req: &authproto::Request) -> Res<(authproto::Status, u64)> {
        self.asked.push(format!("{req:?}"));
        let asked = self.asked.last().unwrap();
        if self.interrupt_request.is_some_and(|r| asked.starts_with(r)) {
            self.typed_interrupt = true;
        }
        self.answers.pop_front().or(self.login).ok_or(ENOSYS)
    }
    fn start_program(
        &mut self,
        program: Program,
        args: &[String],
        io: Stdio<Buf, Buf>,
    ) -> Res<u64> {
        let name = match program {
            // what the kernel does with bytes that are not an executable
            Program::File(image) if !image.starts_with(b"\x7fELF") => return Err(EINVAL),
            Program::File(image) => {
                self.images.push((image, args.to_vec()));
                let pid = self.new_process();
                self.exited.push_back((pid, 7));
                return Ok(pid);
            }
            Program::Named(name) => name,
        };
        self.spawned.push((name.clone(), args.to_vec()));
        let to = |s: Stream<Buf>| match s {
            Stream::Pipe(p) => p.clone(),
            Stream::Terminal => self.console.clone(),
            Stream::Nothing => panic!("output goes nowhere"),
        };
        let (out, err) = (to(io.stdout), to(io.stderr));
        let code = match name.as_str() {
            "hello" => 0,
            "fail" => 3,
            "spin" => {
                let pid = self.new_process();
                self.alive.push((pid, name));
                return Ok(pid);
            }
            "interrupted" => 130,
            // says what its input is, in capitals, and how it is called on the other stream
            "shout" => {
                let input = match io.stdin {
                    Stream::Pipe(p) => std::mem::take(&mut *p.borrow_mut()),
                    Stream::Terminal => b"terminal".to_vec(),
                    Stream::Nothing => b"nothing".to_vec(),
                };
                out.borrow_mut().extend(input.to_ascii_uppercase());
                err.borrow_mut()
                    .extend(format!("shout{args:?}\n").as_bytes());
                4
            }
            _ => return Err(ENOENT),
        };
        let pid = self.new_process();
        self.exited.push_back((pid, code));
        Ok(pid)
    }
    fn new_job(&mut self, foreground: bool) {
        assert!(self.starting.is_none() && !self.terminal_lent);
        self.starting = Some((foreground, Vec::new()));
        self.terminal_lent = foreground;
    }
    fn job_started(&mut self) {
        self.jobs.push(self.starting.take().expect("a job"));
    }
    fn job_done(&mut self) {
        assert!(self.starting.is_none() && self.terminal_lent);
        self.terminal_lent = false;
    }
    fn interrupted(&mut self) -> bool {
        std::mem::take(&mut self.typed_interrupt)
    }
    fn wait_any(&mut self) -> Res<(u64, i64)> {
        if std::mem::take(&mut self.interrupt_when_waiting) {
            self.typed_interrupt = true;
            return Err(EINTR);
        }
        let (pid, code) = self.exited.pop_front().ok_or(ECHILD)?;
        let full = |(p, pipe): &(u64, Weak<RefCell<Vec<u8>>>)| {
            *p == pid && pipe.upgrade().is_some_and(|b| b.borrow().len() > PIPE)
        };
        assert!(
            !self.blocked.iter().any(full),
            "deadlock: {pid} waits for the shell to read its output, the shell for {pid}"
        );
        Ok((pid, code))
    }
    fn try_wait_any(&mut self) -> Res<Option<(u64, i64)>> {
        Ok(self.exited.pop_front())
    }
    fn pipe(&mut self) -> Res<(Buf, Buf)> {
        let p: Buf = Rc::new(RefCell::new(Vec::new()));
        Ok((p.clone(), p))
    }
    fn read_pipe(&mut self, r: &Buf, buf: &mut [u8]) -> Res<usize> {
        if let Some(e) = self.fail_read_pipe.take() {
            return Err(e);
        }
        let mut data = r.borrow_mut();
        // the process that writes is done (see start_util), so only the shell can still hold the end
        assert!(
            !data.is_empty() || Rc::strong_count(r) == 1,
            "deadlock: the shell reads a pipe that it can write to itself"
        );
        let n = buf.len().min(data.len()).min(PIPE);
        buf[..n].copy_from_slice(&data[..n]);
        data.drain(..n);
        Ok(n)
    }
    fn close_rd(&mut self, _: Buf) {}
    fn close_wr(&mut self, _: Buf) {}
    fn start_util(
        &mut self,
        name: &str,
        stage: &Stage,
        args: &[String],
        stdin: Option<&Buf>,
        stdout: Option<&Buf>,
    ) -> Res<u64> {
        if let Some((n, e)) = &self.refuse
            && n == name
        {
            return Err(*e);
        }
        let pid = self.new_process();
        self.started
            .push((name.to_string(), args.to_vec(), stage.clone()));
        // the stage header decides what the process gets, exactly as in the real system
        let input = match (&stage.stdin, stdin) {
            (In::Cap, Some(p)) => std::mem::take(&mut *p.borrow_mut()),
            _ => Vec::new(),
        };
        let mut streams = Mem {
            input,
            pos: 0,
            out: stdout.cloned(),
            console: self.console.clone(),
        };
        let st = ush::run_util(self, &mut streams, stage, name, args);
        if let Some(p) = stdout {
            self.blocked.push((pid, Rc::downgrade(p)));
        }
        self.exited.push_back((pid, i64::from(st)));
        Ok(pid)
    }
}

struct T {
    sys: TestSys,
    sh: Shell,
}

impl T {
    /// Creates nested directories whose path is exactly `len` bytes, and returns that path.
    fn dir_of_len(&mut self, len: usize) -> String {
        let mut p = String::new();
        loop {
            let left = len - p.len();
            let name = if left > 250 { 200 } else { left - 1 };
            p += "/";
            p += &"a".repeat(name);
            self.sys.mkdir(&p).unwrap();
            if p.len() == len {
                return p;
            }
        }
    }
    fn new() -> T {
        T {
            sys: TestSys::new(),
            sh: Shell::new(),
        }
    }
    /// Runs a line; returns (status, console output since the last call).
    fn run(&mut self, line: &str) -> (i32, String) {
        self.sys.console.borrow_mut().clear();
        let s = self.sh.run_line(&mut self.sys, line);
        assert!(!self.sys.terminal_lent, "{line}: the shell has no terminal");
        let out = String::from_utf8(self.sys.console.borrow().clone()).unwrap();
        (s, out)
    }
    fn out(&mut self, line: &str) -> String {
        let (s, o) = self.run(line);
        assert_eq!(s, 0, "{line}: {o}");
        o
    }
    fn fails(&mut self, line: &str, status: i32, needle: &str) {
        let (s, o) = self.run(line);
        assert_eq!(s, status, "{line}: {o}");
        assert!(o.contains(needle), "{line}: expected {needle:?} in {o:?}");
    }
    fn file(&mut self, path: &str) -> Vec<u8> {
        let f = self.sys.open(path, O_READ).unwrap();
        let mut v = vec![0u8; 400_000];
        let n = self.sys.read(&f, 0, &mut v).unwrap();
        self.sys.close(f).unwrap();
        v.truncate(n);
        v
    }
    fn put(&mut self, path: &str, data: &[u8]) {
        let f = self.sys.open(path, O_WRITE | O_CREATE | O_TRUNC).unwrap();
        self.sys.write(&f, 0, data).unwrap();
        self.sys.close(f).unwrap();
    }
}

/// The shell has a heap of 2 MiB. Every level of a nested `$(...)` runs while the ones around it wait, so
/// none may hold a copy of the commands inside it.
#[test]
fn nested_assignments_do_not_copy_the_line() {
    let line = format!(
        "{}: {}{}{}\n",
        "x=$(".repeat(7),
        "$(a) ".repeat(730),
        "b".repeat(55_000),
        ")".repeat(7)
    );
    assert!(line.len() < 64 << 10);
    let mut t = T::new();
    t.put("/deep.sh", line.as_bytes());
    let before = LIVE.get();
    PEAK.set(before);
    let (_, o) = t.run("sh /deep.sh");
    let peak = PEAK.get() - before;
    assert!(o.contains("a: command not found"), "{o:.200}");
    assert!(peak < 1536 << 10, "{peak} bytes");
}

#[test]
fn echo_cat_redirects() {
    let mut t = T::new();
    assert_eq!(t.out("echo hello  world"), "hello world\n");
    assert_eq!(t.out("echo -n a b"), "a b");
    assert_eq!(t.out("echo"), "\n");
    t.out("echo one > /f");
    assert_eq!(t.file("/f"), b"one\n");
    t.out("echo two >> /f");
    assert_eq!(t.file("/f"), b"one\ntwo\n");
    t.out("echo three > /f"); // truncates
    assert_eq!(t.file("/f"), b"three\n");
    assert_eq!(t.out("cat /f"), "three\n");
    assert_eq!(t.out("cat < /f"), "three\n");
    assert_eq!(t.out("cat /f /f"), "three\nthree\n");
    // an empty file
    t.out("echo -n > /empty");
    assert_eq!(t.file("/empty"), b"");
    assert_eq!(t.out("cat /empty"), "");
    assert_eq!(t.out("wc /empty"), "0 0 0 /empty\n");
    // output redirect of a failing command still creates the file (POSIX)
    t.fails(
        "cat /missing > /made",
        1,
        "cat: /missing: no such file or directory",
    );
    assert_eq!(t.file("/made"), b"");
    // >> creates a missing file
    t.out("echo x >> /new");
    assert_eq!(t.file("/new"), b"x\n");
    // the last of several redirects wins but every file is created
    t.out("echo y > /a1 > /a2");
    assert_eq!((t.file("/a1"), t.file("/a2")), (vec![], b"y\n".to_vec()));
}

#[test]
fn quoting_and_status_expansion() {
    let mut t = T::new();
    assert_eq!(t.out("echo 'a  b' \"c  d\" e\\ f"), "a  b c  d e f\n");
    assert_eq!(t.out("echo 'it''s' \"q\\\"q\""), "its q\"q\n");
    t.run("false");
    assert_eq!(t.out("echo $?"), "1\n");
    assert_eq!(t.out("echo $?"), "0\n");
    assert_eq!(t.out("echo \"st=$?\""), "st=0\n");
    assert_eq!(t.out("echo '$?' \"\\$?\""), "$? $?\n");
    // a literal backslash before an expansion is not an escape of the dollar sign
    assert_eq!(t.out("echo \"\\\\$?\""), "\\0\n");
    t.fails("echo $HOME", 2, "$HOME: variable is not set");
    t.fails("echo $", 2, "unsupported expansion '$'");
    t.fails("echo $1", 2, "unsupported expansion '$1'");
    t.fails("echo ${HOME}", 2, "$HOME: variable is not set");
    t.fails("echo $!", 2, "no background job");
    t.fails("echo $(date", 2, "syntax error");
    // wildcards: a pattern that matches nothing is an error, never a literal
    t.fails("echo *", 2, "*: no match");
    t.fails("echo a?b", 2, "a?b: no match");
    t.fails("echo [a]", 2, "[a]: no match");
    t.fails("echo [a", 2, "'[' without a closing ']'");
    t.fails("echo (x)", 2, "'(' is not supported");
    t.fails("echo \u{60}x\u{60}", 2, "backticks");
    assert_eq!(t.out("echo '*' \"?\" '(' \"[\""), "* ? ( [\n");
    // a bad word stops the whole pipeline before anything runs
    t.fails("echo made > /nope1 | echo $HOME", 2, "variable is not set");
    assert!(t.sys.stat("/nope1").is_err());
}

#[test]
fn standard_error_redirects() {
    let mut t = T::new();
    let msg = "cat: /missing: no such file or directory\n";
    // 2> truncates and sends only errors to the file; the console stays quiet
    t.out("echo old > /e");
    let (s, o) = t.run("cat /missing 2> /e");
    assert_eq!((s, o.as_str()), (1, ""));
    assert_eq!(t.file("/e"), msg.as_bytes());
    // 2>> appends
    let (_, o) = t.run("cat /missing 2>> /e");
    assert_eq!(o, "");
    assert_eq!(t.file("/e"), format!("{msg}{msg}").as_bytes());
    // regular output still goes to stdout when only errors are redirected
    t.out("echo fine > /f");
    let (s, o) = t.run("cat /f /missing 2> /e");
    assert_eq!((s, o.as_str()), (1, "fine\n"));
    assert_eq!(t.file("/e"), msg.as_bytes());
    // > file 2>&1 shares one file, in order
    let (_, o) = t.run("cat /f /missing > /both 2>&1");
    assert_eq!(o, "");
    assert_eq!(t.file("/both"), format!("fine\n{msg}").as_bytes());
    // 2>&1 into a pipe: the next stage reads the error text
    assert_eq!(t.out("cat /missing 2>&1 | wc -l"), "1\n");
    // without 2>&1 the error goes to the console and the pipe stays empty
    let (_, o) = t.run("cat /missing | wc -l");
    assert_eq!(o, format!("{msg}0\n"));
    // 2>&1 with nothing redirected keeps going to the console
    let (_, o) = t.run("cat /missing 2>&1");
    assert_eq!(o, msg);
    // the last statement about standard error wins
    let (_, o) = t.run("cat /missing 2> /e 2>&1");
    assert_eq!(o, msg);
    // errors the shell itself finds (a bad redirect target) still stop the command
    t.fails("cat /f 2> /nodir/x", 1, "/nodir/x");
    // standard error redirects work for a pipeline stage independently
    t.out("echo data | cat /missing - 2> /e2 | wc -c");
    assert_eq!(t.file("/e2"), msg.as_bytes());
    // the header the utility gets says so
    t.out("cat /f 2>&1");
    assert_eq!(
        t.sys.started.last().unwrap().2.stderr,
        utilspec::ErrOut::ToOut
    );
}

#[test]
fn ambiguous_standard_error_redirects_are_refused() {
    let mut t = T::new();
    // 2>&1 before the > it should follow would mean "the old standard output"
    t.fails("cat /f 2>&1 > /o", 2, "must come after");
    assert!(t.sys.stat("/o").is_err(), "nothing was created");
    // two separate opens of one file would overwrite each other
    t.fails("cat /f > /o 2> /o", 2, "both go to /o");
    t.fails("cat /f >> /o 2>> /o", 2, "both go to /o");
    assert!(t.sys.stat("/o").is_err());
    // a built-in reports its errors on the console only
    t.fails("cd / 2> /o", 2, "cannot have its error messages redirected");
    assert!(t.sys.stat("/o").is_err());
    t.fails("cat 2>&1 >&2", 2, "'>&2'");
}

#[test]
fn file_name_completion() {
    let mut t = T::new();
    t.out("mkdir /d /d/sub /d/.hid; touch /d/apple /d/avocado /d/banana /d/.dot '/d/a b' /d/sub/inner");
    let mut c = |cwd: &str, w: &str| ush::complete::files(&mut t.sys, cwd, w).unwrap();
    assert_eq!(c("/", "d/a"), ["d/apple", "d/avocado"]);
    assert_eq!(c("/d", "a"), ["apple", "avocado"]);
    assert_eq!(c("/d", "ap"), ["apple"]);
    assert_eq!(c("/", "/d/b"), ["/d/banana"]);
    // directories end in a slash; everything in a directory with an empty prefix, sorted
    assert_eq!(c("/", "d"), ["d/"]);
    assert_eq!(c("/", "d/"), ["d/apple", "d/avocado", "d/banana", "d/sub/"]);
    assert_eq!(c("/", "d/sub/"), ["d/sub/inner"]);
    // hidden names only when asked for; names that need quoting are never offered
    assert_eq!(c("/d", "."), [".dot", ".hid/"]);
    assert_eq!(c("/d", ""), ["apple", "avocado", "banana", "sub/"]);
    // nothing matches, or the directory is missing, or the word is not a plain one
    assert!(c("/d", "zzz").is_empty());
    assert!(c("/d", "a'").is_empty());
    assert!(c("/d", "a$").is_empty());
    assert!(ush::complete::files(&mut t.sys, "/", "d/sub/inner/x").is_err());
    assert!(ush::complete::files(&mut t.sys, "/", "nodir/a").is_err());
}

const FILE: &str = "/home/.sh_history";

/// A shell that begins without trouble, and the lines it finds.
fn session(t: &mut T, home: &str, uid: u32) -> (History, Vec<String>) {
    let mut h = History::new(home, uid);
    let news = h.start(&mut t.sys);
    assert_eq!(news.say, None);
    (h, news.older)
}

fn quiet(news: News) {
    assert_eq!(news, News::default());
}

fn said(news: News) -> String {
    news.say.expect("the user is told")
}

/// A history that has ended does nothing more, and says nothing.
fn over(t: &mut T, mut h: History) {
    let asked = t.sys.requests;
    quiet(h.add(&mut t.sys, "lost"));
    quiet(h.finish(&mut t.sys));
    assert_eq!(t.sys.requests, asked);
}

#[test]
fn history_is_kept_across_sessions() {
    use ush::history::{MAX, RECALL, TAIL};
    let mut t = T::new();
    t.out("mkdir /home");
    let open = |t: &mut T| session(t, "/home", 0);
    // none yet: it is made, for its owner only
    let (mut h, lines) = open(&mut t);
    assert!(lines.is_empty());
    assert_eq!(t.sys.stat(FILE).unwrap().mode, 0o600);
    // each line is there as soon as it is added, a repeated one once
    for line in ["ls", "echo a", "echo a", "", "ls"] {
        quiet(h.add(&mut t.sys, line));
    }
    assert_eq!(t.file(FILE), b"ls\necho a\nls\n");
    // a later session adds to it, and so does one at the same time
    let (mut h2, lines) = open(&mut t);
    assert_eq!(lines, ["ls", "echo a", "ls"]);
    quiet(h2.add(&mut t.sys, "ls"));
    quiet(h2.add(&mut t.sys, "pwd"));
    quiet(h.add(&mut t.sys, "id"));
    assert_eq!(open(&mut t).1, ["ls", "echo a", "ls", "pwd", "id"]);
    // removed under a running shell: it goes on with a new file, as private as the first
    t.out("rm /home/.sh_history");
    quiet(h.add(&mut t.sys, "df"));
    assert_eq!(t.file(FILE), b"df\n");
    assert_eq!(t.sys.stat(FILE).unwrap().mode, 0o600);
    // a line that begins with a space stays out of it
    quiet(h.add(&mut t.sys, " wget --pin 0123"));
    assert_eq!(t.file(FILE), b"df\n");
    // others may not read it, whatever it was before
    t.sys.chmod(FILE, 0o644).unwrap();
    quiet(h.add(&mut t.sys, "ps"));
    assert_eq!(t.sys.stat(FILE).unwrap().mode, 0o600);
    t.sys.chmod(FILE, 0o644).unwrap();
    open(&mut t);
    assert_eq!(t.sys.stat(FILE).unwrap().mode, 0o600);
    // a last line without a newline does not swallow the next, and bytes that are not text do no harm
    t.put(FILE, b"one\n\n\xff\ntwo");
    let (mut h, lines) = open(&mut t);
    assert_eq!(lines, ["one", "\u{fffd}", "two"]);
    quiet(h.add(&mut t.sys, "three"));
    assert_eq!(t.file(FILE), b"one\n\n\xff\ntwo\nthree\n");

    // of a long file the end is read, in whole lines; a very long one is cut down to that
    for (size, cut) in [
        (TAIL, false),
        (TAIL + 1, false),
        (MAX, false),
        (MAX + 1, true),
    ] {
        let mut text = "\n".repeat(size as usize % 16);
        for i in 0..size / 16 {
            text += &format!("line {i:010}\n");
        }
        assert_eq!(text.len() as u64, size);
        t.put(FILE, text.as_bytes());
        let (_, lines) = open(&mut t);
        assert_eq!(lines.last().unwrap(), text.lines().last().unwrap());
        assert!(
            lines.iter().all(|l| l.len() == 15),
            "{size}: {:?}",
            lines[0]
        );
        // where the part that is read starts, a line is dropped: it can be the end of one
        let read = if size == TAIL { size } else { TAIL - 16 };
        assert_eq!(lines.len(), RECALL, "{size}");
        let left = t.file(FILE).len() as u64;
        assert_eq!(left, if cut { read } else { size }, "{size}");
        assert_eq!(open(&mut t).1.last(), lines.last());
    }
    // one without the end of a line in the part that is read has nothing to offer, but the next line
    // stands by itself and is there the next time
    for (size, cut) in [(TAIL + 1, false), (MAX - 1, false), (MAX + 1, true)] {
        let text = "z".repeat(size as usize);
        t.put(FILE, text.as_bytes());
        let (mut h, lines) = open(&mut t);
        assert!(lines.is_empty(), "{size}");
        quiet(h.add(&mut t.sys, "after"));
        let want = if cut {
            "after\n".into()
        } else {
            text + "\nafter\n"
        };
        assert!(t.file(FILE) == want.as_bytes(), "{size}");
        assert_eq!(open(&mut t).1, ["after"], "{size}");
    }
    // also while a shell runs
    let (mut h, _) = open(&mut t);
    t.put(FILE, "0123456\n".repeat(MAX as usize / 8 + 1).as_bytes());
    quiet(h.add(&mut t.sys, "newest"));
    let left = t.file(FILE);
    assert!(left.len() as u64 <= TAIL && left.ends_with(b"\n0123456\nnewest\n"));
    assert_eq!(t.out("ls -a /home"), ".sh_history\n");

    // a write that is refused leaves the file as it was, and the line goes in with a later one
    t.put(FILE, b"kept\n");
    let (mut h, _) = open(&mut t);
    t.sys.fail_write_after = Some(0);
    assert!(said(h.add(&mut t.sys, "late")).contains("no space"));
    assert_eq!(t.file(FILE), b"kept\n");
    t.sys.fail_write_after = None;
    quiet(h.add(&mut t.sys, "late"));
    assert_eq!(t.file(FILE), b"kept\nlate\n");
    // what stays wrong ends the history: it is said once, and no other line is written
    let ends = |t: &mut T, home: &str, uid: u32, why: &str| {
        let mut h = History::new(home, uid);
        let what = said(h.start(&mut t.sys));
        assert!(what.ends_with("; the history is not kept"), "{what}");
        assert!(what.contains(why), "{what}");
        over(t, h);
    };
    ends(&mut t, "/none", 0, "no such file");
    t.out("mkdir /other /other/.sh_history");
    ends(&mut t, "/other", 0, "is a directory");
    // a link is not followed, neither at the start nor later, whether it leads somewhere or not
    t.out("mkdir /linked; echo mine > /victim");
    for to in ["/victim", "/nowhere"] {
        t.sys.symlink(to, "/linked/.sh_history").unwrap();
        ends(&mut t, "/linked", 0, "symbolic links");
        t.out("rm /linked/.sh_history");
        let (mut h, _) = session(&mut t, "/linked", 0);
        t.out("rm /linked/.sh_history");
        t.sys.symlink(to, "/linked/.sh_history").unwrap();
        assert!(said(h.add(&mut t.sys, "lost")).ends_with("; the history is not kept"));
        t.out("rm /linked/.sh_history");
        over(&mut t, h);
        assert!(t.sys.lstat("/linked/.sh_history").is_err());
    }
    assert_eq!(t.file("/victim"), b"mine\n");
    assert!(t.sys.stat("/nowhere").is_err());
    // nor is a file that has a second name, or that belongs to somebody else
    t.out("ln /victim /linked/.sh_history");
    ends(&mut t, "/linked", 0, "not permitted");
    t.out("rm /linked/.sh_history");
    let (mut h, _) = session(&mut t, "/linked", 0);
    quiet(h.add(&mut t.sys, "kept"));
    t.out("ln /linked/.sh_history /second");
    assert!(said(h.add(&mut t.sys, "lost")).contains("not permitted"));
    t.out("rm /second");
    let (mut h, _) = session(&mut t, "/linked", 0);
    t.chown("/linked/.sh_history", 1000, 100);
    assert!(said(h.add(&mut t.sys, "lost")).contains("not permitted"));
    ends(&mut t, "/linked", 0, "not permitted");
    session(&mut t, "/linked", 1000);
    assert_eq!(t.file("/linked/.sh_history"), b"kept\n");
    assert_eq!(t.sys.stat("/victim").unwrap().mode, 0o644);
    assert_eq!(t.file("/victim"), b"mine\n");
}

/// Every request of a line that is added comes to nothing once, whether the service carried it out or not:
/// that line and the ones around it are in the file once each and in order, and the user hears of it once.
#[test]
fn a_line_of_the_history_survives_a_lost_answer_and_is_written_once() {
    use ush::history::MAX;
    let long = "0123456\n".repeat(MAX as usize / 8 + 1);
    for before in ["", "old\n", "no end", &long] {
        for done in [false, true] {
            for e in [ETIMEDOUT, EINTR, EAGAIN, ENOMEM, EIO, EBADF] {
                for at in 0.. {
                    let what = format!("{} bytes, {done}, {e}, {at}", before.len());
                    let mut t = T::new();
                    t.out("mkdir /home");
                    t.put(FILE, before.as_bytes());
                    t.sys.chmod(FILE, 0o644).unwrap();
                    let mut h = History::new("/home", 0);
                    t.sys.requests = 0;
                    t.sys.lose = Some((at..at + 1, done, e));
                    let mut told = 0;
                    let mut older = None;
                    let mut heard = |n: News| {
                        told += usize::from(n.say.is_some());
                        if !n.older.is_empty() {
                            assert_eq!(older.replace(n.older), None, "{what}: read twice");
                        }
                    };
                    heard(h.start(&mut t.sys));
                    for line in ["ls", "echo a", "ls"] {
                        heard(h.add(&mut t.sys, line));
                    }
                    let missed = t.sys.requests <= at;
                    heard(h.finish(&mut t.sys));
                    t.sys.lose = None;
                    assert_eq!(told, usize::from(!missed), "{what}");
                    assert_eq!(older.is_some(), !before.is_empty(), "{what}");
                    let file = t.file(FILE);
                    let end = if before == "no end" { "\n" } else { "" };
                    let typed = format!("{end}ls\necho a\nls\n");
                    assert!(file.ends_with(typed.as_bytes()), "{what}");
                    let kept = &file[..file.len() - typed.len()];
                    assert!(before.as_bytes().ends_with(kept), "{what}");
                    assert!(
                        before.len() as u64 > MAX || kept.len() == before.len(),
                        "{what}"
                    );
                    if missed {
                        assert!(at > 10);
                        break;
                    }
                }
            }
        }
    }
}

/// The service carried the write out and did not say so, and the same lines are elsewhere in the file.
#[test]
fn a_written_line_is_told_from_the_same_line_typed_before_or_elsewhere() {
    let start = |lines: &str, done: bool| {
        let mut t = T::new();
        t.out("mkdir /home");
        t.put(FILE, lines.as_bytes());
        let (mut h, _) = session(&mut t, "/home", 0);
        // the write itself is the fourth request: lstat, owner, open, write
        t.sys.requests = 0;
        t.sys.lose = Some((3..4, done, ETIMEDOUT));
        said(h.add(&mut t.sys, "make"));
        (t, h)
    };
    // typed before: the old one does not count as the new one
    let (mut t, mut h) = start("make\nls\n", false);
    quiet(h.add(&mut t.sys, "pwd"));
    assert_eq!(t.file(FILE), b"make\nls\nmake\npwd\n");
    // another shell of the same user wrote after it: it is not at the end, and is there all the same
    for (done, want) in [
        (true, "ls\nmake\nother\npwd\n"),
        (false, "ls\nother\nmake\npwd\n"),
    ] {
        let (mut t, mut h) = start("ls\n", done);
        let (mut h2, _) = session(&mut t, "/home", 0);
        quiet(h2.add(&mut t.sys, "other"));
        quiet(h.add(&mut t.sys, "pwd"));
        assert_eq!(t.file(FILE), want.as_bytes());
    }
    // the end of a longer line is not it
    let (mut t, mut h) = start("ls\n", false);
    let (mut h2, _) = session(&mut t, "/home", 0);
    quiet(h2.add(&mut t.sys, "echo make"));
    quiet(h.add(&mut t.sys, "pwd"));
    assert_eq!(t.file(FILE), b"ls\necho make\nmake\npwd\n");
    // cut down or removed meanwhile
    for (now, want) in [("make\n", "make\npwd\n"), ("", "make\npwd\n")] {
        let (mut t, mut h) = start("some\nlonger\nlines\n", true);
        t.put(FILE, now.as_bytes());
        quiet(h.add(&mut t.sys, "pwd"));
        assert_eq!(t.file(FILE), want.as_bytes());
    }
}

/// The file service does not answer for a while: also at the start of the session, and to its end.
#[test]
fn a_history_waits_for_a_file_service_that_is_away() {
    use ush::history::{PAUSE_MS, RECALL};
    let away = Some((0..usize::MAX, false, ETIMEDOUT));
    let begin = || {
        let mut t = T::new();
        t.out("mkdir /home");
        t.put(FILE, b"old\n");
        t.sys.lose = away.clone();
        let mut h = History::new("/home", 0);
        assert!(said(h.start(&mut t.sys)).ends_with("; what you type is kept and written later"));
        (t, h)
    };
    // typed before the file could be read: what is read is older than that
    let (mut t, mut h) = begin();
    t.sys.lose = None;
    let news = h.add(&mut t.sys, "new");
    assert_eq!((news.older, news.say), (vec!["old".to_string()], None));
    assert_eq!(t.file(FILE), b"old\nnew\n");
    // the line that was the last one of the session before, again
    let (mut t, mut h) = begin();
    t.sys.lose = None;
    h.add(&mut t.sys, "old");
    assert_eq!(t.file(FILE), b"old\n");

    // after two failures in a row nobody waits for the service at every line
    let (mut t, mut h) = begin();
    quiet(h.add(&mut t.sys, "l0"));
    let asked = t.sys.requests;
    t.sys.uptime += PAUSE_MS - 1;
    quiet(h.add(&mut t.sys, "l1"));
    assert_eq!(t.sys.requests, asked);
    t.sys.uptime += 1;
    quiet(h.add(&mut t.sys, "l2"));
    assert_eq!(t.sys.requests, asked + 1);
    // the newest lines are kept, and how many were not is said
    for i in 3..RECALL + 5 {
        quiet(h.add(&mut t.sys, &format!("l{i}")));
    }
    t.sys.lose = None;
    assert!(said(h.finish(&mut t.sys)).contains(" 5 line(s) may be missing"));
    let want: String = (5..RECALL + 5).map(|i| format!("l{i}\n")).collect();
    assert_eq!(t.file(FILE), format!("old\n{want}").as_bytes());

    // to the end: one attempt, and the user is told
    let (mut t, mut h) = begin();
    quiet(h.add(&mut t.sys, "l0"));
    quiet(h.add(&mut t.sys, "l1"));
    let asked = t.sys.requests;
    assert!(said(h.finish(&mut t.sys)).contains(" 2 line(s) may be missing"));
    assert_eq!(t.sys.requests, asked + 1);
    assert_eq!(
        {
            t.sys.lose = None;
            t.file(FILE)
        },
        b"old\n"
    );
    // with nothing to write there is nothing to say, nor to wait for
    let (mut t, mut h) = begin();
    let asked = t.sys.requests;
    quiet(h.finish(&mut t.sys));
    assert_eq!(t.sys.requests, asked);
}

#[test]
fn command_name_completion() {
    let mut t = T::new();
    t.out("mkdir /d; touch /d/hello /d/upper");
    let mut c = |before: &str, word: &str| {
        ush::complete::candidates(&mut t.sys, "/d", before, word).unwrap()
    };
    // programs and built-ins, sorted, wherever a command starts
    for before in [
        "",
        "  ",
        "ls;",
        "ls ; ",
        "ls | ",
        "ls && ",
        "sleep 1 & ",
        "a || ",
        "echo $(",
    ] {
        assert_eq!(c(before, "upt"), ["uptime"], "{before:?}");
        assert_eq!(c(before, "he"), ["head", "help"], "{before:?}");
        assert!(c(before, "hello").is_empty(), "{before:?}");
    }
    // files everywhere else
    for before in [
        "cat ", "cat a ", "ls > ", "ls >", "cat < ", "ls 2>", "ls 2>& ",
    ] {
        assert_eq!(c(before, "up"), ["upper"], "{before:?}");
        assert_eq!(c(before, "he"), ["hello"], "{before:?}");
    }
    // a word with a slash is a path, also in front
    assert_eq!(c("", "/d/u"), ["/d/upper"]);
    // the names are those that run, and the editor can hold all of them at once
    let all = c("", "");
    let known = utilspec::UTILITIES.len();
    assert!(all.len() > known && all.is_sorted());
    assert!(all.len() <= 64 && all.contains(&"cd".into()) && all.contains(&"cat".into()));
    for name in all {
        let (_, o) = t.run(&format!("{name} /none /none | cat"));
        assert!(!o.contains("command not found"), "{name}: {o}");
    }
}

#[test]
fn variables() {
    let mut t = T::new();
    assert_eq!(t.out("X=hello; echo $X"), "hello\n");
    assert_eq!(t.out("echo \"$X, world\" '$X'"), "hello, world $X\n");
    // quoting and escaping decide what the value is; expansions are never split into words
    t.out("Y=\"a   b\"");
    assert_eq!(t.out("echo $Y"), "a   b\n");
    assert_eq!(t.sys.started.last().unwrap().1, ["a   b"]);
    t.out("echo $Y $Y");
    assert_eq!(t.sys.started.last().unwrap().1, ["a   b", "a   b"]);
    // a value can use another variable and the status; the name ends at the first other character
    assert_eq!(t.out("Z=$X-$?; echo $Z"), "hello-0\n");
    assert_eq!(t.out("echo $X.txt $X/y"), "hello.txt hello/y\n");
    assert_eq!(t.out("N1=one; N_2=two; echo $N1$N_2"), "onetwo\n");
    // reassigning, empty values, set and unset
    t.out("X=new");
    assert_eq!(t.out("echo $X"), "new\n");
    t.out("E=");
    assert_eq!(t.out("echo \"[$E]\""), "[]\n");
    assert_eq!(
        t.out("set"),
        "X=new\nY=a   b\nZ=hello-0\nN1=one\nN_2=two\nE=\n"
    );
    t.out("unset E X");
    t.fails("echo $X", 2, "$X: variable is not set");
    t.fails("unset X", 1, "X: variable is not set");
    t.fails("unset", 2, "usage");
    t.fails("set a", 2, "takes no arguments");
    // a variable can name a file for a redirect or an operand
    t.out("F=/vf; echo content > $F");
    assert_eq!(t.file("/vf"), b"content\n");
    assert_eq!(t.out("cat $F"), "content\n");
    // an unquoted wildcard in a value is stored as typed, never matched against files
    t.out("W=*");
    assert_eq!(t.out("echo $W"), "*\n");
    // escaping the dollar sign
    assert_eq!(t.out("echo \\$Y"), "$Y\n");
    assert_eq!(t.out("echo \"\\$Y\""), "$Y\n");
}

#[test]
fn braces_around_a_name() {
    let mut t = T::new();
    t.out("X=one; X_y=two");
    assert_eq!(
        t.out("echo ${X}_y $X_y a${X}b${X_y}"),
        "one_y two aonebtwo\n"
    );
    assert_eq!(t.out("echo \"<${X}>\" '${X}' \\${X}"), "<one> ${X} ${X}\n");
    assert_eq!(t.out("Z=${X}${X}; echo ${Z}"), "oneone\n");
    // like $NAME: one word whatever is in it, never matched against files
    t.out("W='a  *'; echo ${W}");
    assert_eq!(t.sys.started.last().unwrap().1, ["a  *"]);
    t.fails("echo ${X:-other}", 2, "only ${NAME} is supported");
}

#[test]
fn command_substitution() {
    let mut t = T::new();
    assert_eq!(t.out("echo \"today: $(uptime)\""), "today: up 1234 ms\n");
    assert_eq!(t.out("echo $(echo a)$(echo b) c"), "ab c\n");
    assert_eq!(t.out("echo '$(uptime)' \\$X"), "$(uptime) $X\n");
    // the newlines at the end go, the others stay, and the whole is one word that matches no files
    t.put("/f", b"one  two\n\n * \n\n\n");
    t.out("echo $(cat /f)");
    assert_eq!(t.sys.started.last().unwrap().1, ["one  two\n\n * "]);
    t.out("echo $(true) $()");
    assert_eq!(t.sys.started.last().unwrap().1, ["", ""]);
    // pipelines, connectors, redirects, quotes and substitutions in it
    let inner = "cat /f | grep -c one; false || echo ')' && cat < /f | tail -n 1";
    assert_eq!(t.out(&format!("echo \"$({inner})\"")), "1\n)\n");
    assert_eq!(t.out("echo $(echo \"$(echo $(echo deep))\")"), "deep\n");
    t.out("echo $(echo saved > /g)end");
    assert_eq!(t.file("/g"), b"saved\n");
    // built-ins and scripts print into it too, in order
    t.put("/s.sh", b"echo from\nid\necho a script\n");
    assert_eq!(
        t.out("echo \"$(sh /s.sh; id)\""),
        "from\nuid=1000 gid=100\na script\nuid=1000 gid=100\n"
    );
    // it can be a command, an operand, a file to redirect to, a value
    assert_eq!(t.out("$(echo echo) x"), "x\n");
    assert_eq!(t.out("cat $(echo /g)"), "saved\n");
    t.out("echo y > $(echo /h)");
    assert_eq!(t.file("/h"), b"y\n");
    assert_eq!(t.out("V=$(cat /g); echo ${V}"), "saved\n");
}

#[test]
fn command_substitution_takes_more_than_a_pipe_holds() {
    let mut t = T::new();
    let text = "x".repeat(3 * PIPE);
    t.put("/big", text.as_bytes());
    assert_eq!(t.out("echo $(cat /big)"), format!("{text}\n"));
    assert_eq!(
        t.out("echo $(cat /big | cat; echo end)"),
        format!("{text}end\n")
    );
    // the limit is exact
    let max = ush::SUBST_MAX;
    t.put("/max", "y".repeat(max).as_bytes());
    t.fails("echo $(cat /max)", 2, "arguments too long");
    assert_eq!(
        t.run("X=$(cat /max)").1,
        "sh: the value of X is longer than 4096 bytes\n"
    );
    t.put("/over", "y".repeat(max + 1).as_bytes());
    // the rest of the commands and the command that wanted the output do not run
    for line in [
        "echo $(cat /over; echo no > /no)",
        "echo $(cat /max; id; echo no > /no)",
    ] {
        t.fails(line, 2, "the output of $(...) is longer than 24576 bytes");
    }
    assert!(t.sys.stat("/no").is_err());
    assert_eq!(t.sh.live_children(), 0);
    assert_eq!(t.out("echo fine"), "fine\n");
}

#[test]
fn a_line_that_expands_to_too_much_stops_while_it_is_expanded() {
    let mut t = T::new();
    t.put("/f", "z".repeat(24_000).as_bytes());
    // as many as fit into a line: 2.2 MiB, more than the heap of the shell
    let all = "$(cat /f)".repeat(95);
    let too_long = "echo: arguments too long (at most about 24576 bytes";
    for (line, runs, why) in [
        (format!("echo {}", all.replace(")$", ") $")), 2, too_long),
        (format!("echo {all}"), 5, "longer than 98304 bytes"),
        (format!("echo a > {all}"), 5, "longer than 98304 bytes"),
        (format!("X={all}"), 5, "longer than 98304 bytes"),
        // each command would do, but not all of them
        (
            ["echo $(cat /f)"; 20].join("|"),
            5,
            "longer than 98304 bytes",
        ),
        // nor does it help to nest them
        (
            "echo $(cat /f)$(".repeat(6) + "echo $(cat /f)" + &")".repeat(6),
            5,
            "longer than 98304 bytes",
        ),
    ] {
        t.sys.started.clear();
        let (_, o) = t.run(&line);
        assert!(o.contains(why), "{line}: {o:.300}");
        let cats = t.sys.started.iter().filter(|s| s.0 == "cat").count();
        assert_eq!(cats, runs, "{line}");
    }
    // a value in a variable counts as well
    t.out(&format!("V={}", "v".repeat(ush::VAR_VALUE_MAX)));
    t.fails(&format!("echo {}", "$V".repeat(300)), 2, "98304 bytes");
    // the count of the words, also when a wildcard brings them
    t.out("mkdir /many");
    for i in 0..30 {
        t.put(&format!("/many/{i}"), b"");
    }
    let max = "too many arguments (at most 26)";
    t.fails("echo /many/* $(echo no > /no)", 2, max);
    t.fails(&format!("echo {}", "a ".repeat(27)), 2, max);
    t.out(&format!("echo {}", "a ".repeat(26)));
    assert!(t.sys.stat("/no").is_err());
    // nothing stays counted
    for _ in 0..20 {
        t.out("echo $(cat /f) > /g; X=$(echo b)");
    }
    assert_eq!(t.file("/g").len(), 24_001);
}

#[test]
fn a_pipeline_has_at_most_32_commands() {
    let mut t = T::new();
    let line = |n: usize| "echo $(echo a >> /f)".to_string() + &"|cat".repeat(n - 1);
    t.out(&line(32));
    assert_eq!(t.file("/f"), b"a\n");
    let started = t.sys.started.len();
    t.fails(&line(33), 2, "a pipeline of more than 32 commands");
    // it is refused before any of its words is expanded
    assert_eq!(t.file("/f"), b"a\n");
    assert_eq!(t.sys.started.len(), started);
}

#[test]
fn wildcards_that_match_too_much() {
    let mut t = T::new();
    let dir = t.dir_of_len(3_800);
    for i in 0..30 {
        t.put(&format!("{dir}/{i}"), b"");
    }
    t.fails(&format!("echo {dir}/*"), 2, "longer than 98304 bytes");
    assert_eq!(t.out(&format!("cd {dir}; echo ?")), "0 1 2 3 4 5 6 7 8 9\n");
}

#[test]
fn command_substitution_status() {
    let mut t = T::new();
    // an assignment has the status of its last substitution, any other command its own
    assert_eq!(t.run("X=$(false)"), (1, String::new()));
    assert_eq!(t.run("X=$(false)$(true)").0, 0);
    assert_eq!(t.run("X=$(exit 7)").0, 7);
    assert_eq!(t.run("false; X=$()").0, 0);
    assert_eq!(t.run("X=$(Y=$(false); true)").0, 0);
    assert_eq!(t.run("X=$(false); X=plain").0, 0);
    assert_eq!(t.out("echo $(false)"), "\n");
    // $? in the command is that of the command before, and so it is at the start of the substitution
    assert_eq!(
        t.run("false; echo $(true)$? $(echo $?; true; echo $?)").1,
        "1 1\n0\n"
    );
    // what goes wrong inside is reported on the console and is not part of the output
    let (s, o) = t.run("X=$(cat /missing; nosuch)");
    assert_eq!(s, 127);
    assert!(o.contains("cat: /missing: no such file"), "{o}");
    assert!(o.contains("nosuch: command not found"), "{o}");
    assert_eq!(t.out("echo \"[$X]\""), "[]\n");
}

#[test]
fn command_substitution_changes_nothing_outside() {
    let mut t = T::new();
    t.out("mkdir /d; X=out");
    assert_eq!(
        t.out("echo $(cd /d; X=in; Y=new; pwd; echo $X$Y)"),
        "/d\ninnew\n"
    );
    assert_eq!(t.out("pwd; echo $X"), "/\nout\n");
    t.fails("echo $Y", 2, "$Y: variable is not set");
    assert_eq!(
        t.out("echo $(unset X; echo a; exit 3; echo b) $X"),
        "a out\n"
    );
    assert_eq!(t.sh.exit, None);
    // nor does an error in it
    t.fails(
        "echo a $(cd /d; echo $NOPE) b",
        0,
        "$NOPE: variable is not set",
    );
    assert_eq!(t.out("pwd"), "/\n");
}

#[test]
fn command_substitution_refuses_what_it_cannot_do() {
    let mut t = T::new();
    for (line, what) in [("X=$(bg spin)", "'bg'"), ("X=$(echo a &)", "'&'")] {
        t.fails(line, 2, &format!("{what} is not supported inside $(...)"));
    }
    t.put("/bg.sh", b"echo a &\n");
    t.fails("X=$(sh /bg.sh)", 2, "'&' is not supported inside $(...)");
    assert!(t.sys.spawned.is_empty());
    t.put("/zero", b"a\0b");
    t.fails("echo $(cat /zero)", 2, "has a zero byte in it");
    t.put("/latin", b"\xe9t\xe9");
    t.fails("echo $(cat /latin)", 2, "is not valid UTF-8");
    t.sys.fail_read_pipe = Some(EACCES_);
    t.fails("echo $(uptime)", 2, "the output of $(...) cannot be read");
    t.fails("echo $((1 + 2))", 2, "arithmetic");
    t.fails("echo $(", 2, "syntax error");
    // a syntax error in it is found before anything runs
    t.fails("echo a > /made; echo $(echo |)", 2, "syntax error");
    assert!(t.sys.stat("/made").is_err());
    // scripts cannot get around the limit on the nesting
    let deep = |n: usize, s: &str| "echo $(".repeat(n) + s + &")".repeat(n);
    let max = fsh::parse::SUBST_DEPTH_MAX;
    assert_eq!(t.out(&deep(max, "echo x")), "x\n");
    t.fails(&deep(max + 1, "echo x"), 2, "nested more than 8 deep");
    t.put("/deep.sh", deep(max, "echo x").as_bytes());
    let (_, o) = t.run("echo $(sh /deep.sh)");
    assert!(o.contains("nested more than 8 deep"), "{o}");
    // a stage that cannot start leaves nothing behind
    t.sys.refuse = Some(("cat".into(), -24));
    t.fails("X=$(echo a | cat)", 1, "cat: cannot start");
    t.sys.refuse = None;
    assert_eq!(t.sh.live_children(), 0);
    assert_eq!(t.out("echo $(echo fine)"), "fine\n");
}

#[test]
fn variable_assignments_are_strict() {
    let mut t = T::new();
    t.fails("X=1 echo hi", 2, "must be a command of its own");
    t.fails("X=1 | cat", 2, "must be a command of its own");
    t.fails("echo a | X=1", 2, "must be a command of its own");
    t.fails("X=1 > /o", 2, "must be a command of its own");
    t.fails("X=1 &", 2, "must be a command of its own");
    assert!(t.sys.stat("/o").is_err());
    // not a valid name: it is simply a command that does not exist
    t.fails("1X=3", 127, "command not found");
    t.fails("-a=3", 127, "command not found");
    // a quoted word is never an assignment
    t.fails("'X=1'", 127, "command not found");
    t.fails("\"X\"=1", 127, "command not found");
    // limits are errors, not truncation
    let long = "v".repeat(ush::VAR_VALUE_MAX + 1);
    t.fails(&format!("V={long}"), 2, "longer than 4096 bytes");
    t.out(&format!("V={}", "v".repeat(ush::VAR_VALUE_MAX)));
    let name = "n".repeat(ush::VAR_NAME_MAX + 1);
    t.fails(&format!("{name}=1"), 127, "command not found");
    for i in 0..ush::VARS_MAX - 1 {
        t.out(&format!("A{i}=1"));
    }
    t.fails("OVER=1", 2, "too many variables");
    // an existing variable can still change at the limit, and unsetting makes room
    t.out("V=short");
    t.out("unset V");
    // a failing expansion in the value leaves the variable as it was
    t.out("K=1");
    t.fails("K=$NOPE", 2, "NOPE: variable is not set");
    assert_eq!(t.out("echo $K"), "1\n");
}

#[test]
fn syntax_errors_are_explicit() {
    let mut t = T::new();
    for (line, needle) in [
        ("echo 'oops", "syntax error"),
        ("echo >", "syntax error"),
        ("echo |", "syntax error"),
        ("| echo", "syntax error"),
        ("echo a & &", "syntax error"),
        ("echo a >&2", "'>&2'"),
        ("echo a 2>", "syntax error"),
        ("> /x", "needs a command"),
        ("echo a && && echo b", "syntax error"),
    ] {
        t.fails(line, 2, needle);
    }
    assert!(t.sys.stat("/x").is_err());
    // a syntax error sets $? so scripts can see it
    assert_eq!(t.out("echo $?"), "2\n");
    assert_eq!(t.out("echo ''x"), "x\n");
    t.fails("'' a", 2, "empty command name");
    t.fails("nosuch a", 127, "nosuch: command not found");
}

#[test]
fn connectors() {
    let mut t = T::new();
    assert_eq!(t.out("true && echo yes"), "yes\n");
    assert_eq!(t.run("false && echo no").1, "");
    assert_eq!(t.out("false || echo or"), "or\n");
    assert_eq!(t.run("true || echo no").1, "");
    // left to right: a failed && chain falls through to ||
    assert_eq!(t.out("false && echo a || echo b"), "b\n");
    assert_eq!(t.out("true && echo a || echo b"), "a\n");
    assert_eq!(t.out("false; echo after"), "after\n");
    assert_eq!(t.out("echo a; echo b"), "a\nb\n");
    assert_eq!(t.run("echo a # comment").1, "a\n");
    assert_eq!(t.run("").0, 0);
    assert_eq!(t.run("   ; ").0, 0);
}

#[test]
fn pipes() {
    let mut t = T::new();
    t.put("/words", b"apple\nbanana\ncherry\navocado\n");
    assert_eq!(t.out("cat /words | grep a | wc"), "3 3 21\n");
    assert_eq!(t.out("cat /words | grep -c a"), "3\n");
    assert_eq!(t.out("cat /words | head -n 2 | tail -n 1"), "banana\n");
    assert_eq!(t.out("echo hi | cat | cat"), "hi\n");
    // a pipeline's status is that of the last stage; a failing earlier stage still lets it run
    let (s, o) = t.run("cat /missing | wc");
    assert_eq!(s, 0);
    assert_eq!(o, "cat: /missing: no such file or directory\n0 0 0\n");
    let (s, o) = t.run("echo x | false");
    assert_eq!((s, o.as_str()), (1, ""));
    // redirect inside a pipeline: the next stage sees empty input
    assert_eq!(t.out("echo data > /p1 | wc"), "0 0 0\n");
    assert_eq!(t.file("/p1"), b"data\n");
    // redirected input beats the pipe, last redirect wins
    assert_eq!(t.out("echo ignored | cat < /words | head -n 1"), "apple\n");
    // pipe to a file
    t.out("cat /words | grep an > /out");
    assert_eq!(t.file("/out"), b"banana\n");
    // errors never enter the pipe
    assert_eq!(
        t.run("cat /nope | cat").1,
        "cat: /nope: no such file or directory\n"
    );
}

#[test]
fn utilities_are_not_started_with_run_or_bg() {
    let mut t = T::new();
    t.fails(
        "run ls /",
        2,
        "ls is a utility: start it by its name, not with run",
    );
    t.fails(
        "bg cat",
        2,
        "cat is a utility: start it by its name, not with bg",
    );
}

#[test]
fn pipelines_stream_any_amount_of_data() {
    let mut t = T::new();
    // far more than a pipe buffer (4096) or a script limit holds
    let data: Vec<u8> = (0..300_000u32).map(|i| b'a' + (i % 23) as u8).collect();
    t.put("/big", &data);
    assert_eq!(t.out("cat /big | wc -c"), "300000\n");
    assert_eq!(t.out("cat /big | cat | cat | wc -c"), "300000\n");
    t.out("cat /big | cat > /copy");
    assert_eq!(t.file("/copy").len(), data.len());
    assert!(t.file("/copy") == data, "content differs");
    // redirected input of any size reaches a filter
    assert_eq!(t.out("wc -c < /big"), "300000\n");
    // the stage headers say what each process was given
    let started = &t.sys.started;
    let wc = started.iter().rev().find(|s| s.0 == "wc").unwrap();
    assert!(
        matches!(wc.2.stdin, In::File(ref p) if p == "/big"),
        "{:?}",
        wc.2
    );
    assert!(wc.2.fs, "a file redirect needs a session");
}

#[test]
fn each_stage_gets_exactly_the_session_it_needs() {
    let mut t = T::new();
    t.put("/f", b"x\n");
    t.out("ls / | grep f | wc");
    let s = &t.sys.started;
    let by = |n: &str| s.iter().rev().find(|x| x.0 == n).unwrap().2.clone();
    assert!(by("ls").fs, "ls names files");
    assert!(!by("grep").fs, "grep PATTERN only filters standard input");
    assert!(
        !by("wc").fs,
        "wc without operands only counts standard input"
    );
    assert_eq!(by("ls").cwd, "/");
    t.out("cd /; echo a | grep a");
    // the working directory travels in the header
    t.out("mkdir /d; cd /d; pwd");
    assert_eq!(t.sys.started.last().unwrap().2.cwd, "/d");
}

#[test]
fn a_stage_that_cannot_start_stops_the_pipeline() {
    let mut t = T::new();
    t.sys.refuse = Some(("wc".into(), -24));
    let (s, o) = t.run("echo hi | cat | wc");
    assert_eq!(s, 1);
    assert_eq!(o, "sh: wc: cannot start: too many open files\n");
    // nothing is left behind: the next command works and no child is pending
    t.sys.refuse = None;
    assert_eq!(t.sh.live_children(), 0);
    assert_eq!(t.out("echo fine"), "fine\n");
}

#[test]
fn background_pipelines_and_jobs() {
    let mut t = T::new();
    let o = t.out("echo bg-output &");
    // (the in-process test double runs the job at once, so its output comes first)
    let line = o.lines().find(|l| l.starts_with('[')).unwrap();
    let pid: u64 = line[1..line.find(']').unwrap()].parse().unwrap();
    assert_eq!(o, format!("bg-output\n[{pid}] echo\n"));
    assert_eq!(t.sh.last_bg, Some(pid));
    // the job is announced as done once, with its status
    let j = t.out("jobs");
    assert_eq!(j, format!("[{pid}] done 0 echo\n"));
    assert_eq!(t.out("jobs"), "");
    assert_eq!(
        t.run(&format!("wait {pid}")).0,
        0,
        "its status stays available to wait"
    );
    // a background job gets no standard input
    let started = &t.sys.started;
    assert!(matches!(started.last().unwrap().2.stdin, In::Null));
    // & with other commands on the line
    assert!(t.out("echo a & echo b; wait").matches('\n').count() >= 3);
    t.fails("cd / &", 2, "cannot run in the background");
    t.fails("jobs x", 2, "no arguments");
}

#[test]
fn built_ins_in_pipelines_and_with_redirects() {
    let mut t = T::new();
    t.out("mkdir /d; X=one");
    let help = t.out("help");
    assert_eq!(t.out("help | cat"), help);
    assert_eq!(
        t.out("help | cat | cat | wc -c"),
        format!("{}\n", help.len())
    );
    t.out("help > /h; id >> /h");
    assert_eq!(t.file("/h"), format!("{help}uid=1000 gid=100\n").as_bytes());
    // several, and at the end, where nothing reads the pipe
    assert_eq!(t.out("set | id | cat"), "uid=1000 gid=100\n");
    assert_eq!(t.out("cat /h | id"), "uid=1000 gid=100\n");
    // the job table is the shell's own
    t.out("bg spin");
    assert_eq!(t.out("jobs | grep -c 'running spin'"), "1\n");
    t.out("kill $!; wait");
    // in a substitution, where a pipe holds less than what is printed
    let big = "y".repeat(2 * PIPE);
    t.put("/big.sh", format!("echo {big}\nid\n").as_bytes());
    let want = format!("{big}\nuid=1000 gid=100\n");
    assert_eq!(t.out("echo $(sh /big.sh | cat)"), want);
    assert_eq!(t.out("sh /big.sh | cat"), want);
    t.out("sh /big.sh > /copy");
    assert_eq!(t.file("/copy"), want.as_bytes());

    // in a pipeline nothing changes in the shell; with a redirect it does
    t.out("cd /d | cat; X=two; unset X | cat; exit 3 | cat");
    assert_eq!(t.sh.exit, None);
    assert_eq!(t.out("pwd; echo $X"), "/\ntwo\n");
    t.out("cd /d > /empty; unset X >> /empty");
    assert_eq!(t.out("pwd"), "/d\n");
    assert_eq!(t.file("/empty"), b"");
    t.fails("echo $X", 2, "$X: variable is not set");

    // the status is that of the last stage, the built-in's if it is one
    assert_eq!(t.run("cd /missing | cat").0, 0);
    t.fails("echo a | cd /missing", 1, "cd: /missing: no such file");
    t.fails("cd /missing > /h", 1, "cd: /missing: no such file");
    assert_eq!(t.run("exit 4 > /h").0, 4);
    assert_eq!(t.sh.exit, Some(4));
}

#[test]
fn built_ins_that_cannot_be_piped_or_redirected_do_nothing() {
    let mut t = T::new();
    t.put("/s.sh", b"cat\n");
    for (line, why) in [
        ("echo a | bg spin", "write 'run NAME &'"),
        ("bg spin > /out", "write 'run NAME &'"),
        ("run", "usage"),
        ("run > /out", "usage"),
        ("echo a | run cat > /out", "cat is a utility"),
        ("echo a | sh /s.sh", "cannot read a script's input"),
        ("sh /s.sh < /s.sh", "cannot read a script's input"),
        ("cd / 2> /out", "error messages redirected"),
        ("cd / > /out 2>&1", "error messages redirected"),
        ("sh /s.sh &", "cannot run in the background"),
        // the prompt would come back only when the script has ended
        ("sh /s.sh | cat &", "cannot run in the background"),
        ("wait | cat &", "cannot run in the background"),
        ("cat /s.sh | id &", "cannot run in the background"),
    ] {
        t.fails(line, 2, why);
    }
    assert!(t.sys.spawned.is_empty() && t.sys.started.is_empty());
    assert!(t.sys.stat("/out").is_err());
    // a redirect that cannot work stops it too
    t.out("mkdir /d");
    t.fails("cd /d > /no/such", 1, "/no/such: no such file");
    assert_eq!(t.out("pwd"), "/\n");
    // more than an argument can carry
    t.put("/max", "y".repeat(ush::SUBST_MAX).as_bytes());
    t.put("/over.sh", b"cat /max\necho more\necho no > /no\n");
    t.fails(
        "sh /over.sh | cat",
        2,
        "the output of sh is longer than 24576 bytes",
    );
    assert!(t.sys.stat("/no").is_err());
    assert_eq!(t.sh.exit, None);
    t.put("/max.sh", b"cat /max\n");
    t.fails("sh /max.sh | cat", 2, "sh: arguments too long");
    assert_eq!(t.out("echo fine"), "fine\n");
}

#[test]
fn large_files_cross_the_transfer_buffer() {
    let mut t = T::new();
    let data: Vec<u8> = (0..(BUF_SIZE * 2 + 4321))
        .map(|i| (i % 251) as u8)
        .collect();
    t.put("/big", &data);
    t.out("cp /big /big2");
    assert_eq!(t.file("/big2"), data);
    t.out("cat /big > /big3");
    assert_eq!(t.file("/big3"), data);
    assert_eq!(t.out("wc -c /big"), format!("{} /big\n", data.len()));
    t.out("cat /big >> /big3");
    assert_eq!(t.file("/big3").len(), data.len() * 2);
    // cp over an existing, longer file truncates it
    t.put("/short", b"abc");
    t.out("cp /short /big2");
    assert_eq!(t.file("/big2"), b"abc");
}

#[test]
fn ls_variants() {
    let mut t = T::new();
    t.out("mkdir /d");
    t.out("echo hello > /d/b");
    t.out("echo -n > /d/a");
    t.out("mkdir /d/sub");
    assert_eq!(t.out("ls /d"), "a\nb\nsub\n");
    let l = t.out("ls -l /d");
    assert_eq!(
        l,
        "-rw-r--r--        0 a\n-rw-r--r--        6 b\ndrwxr-xr-x     4096 sub\n"
    );
    t.out("cd /d");
    assert_eq!(t.out("ls"), "a\nb\nsub\n");
    assert_eq!(t.out("ls b"), "b\n");
    assert_eq!(t.out("ls -l b"), "-rw-r--r--        6 b\n");
    assert_eq!(t.out("ls sub"), "");
    assert_eq!(t.out("ls /d/sub /d/b"), "/d/sub:\n/d/b\n");
    // hidden names only when asked for, or named
    t.out("touch /d/.dot; cd /d");
    assert_eq!(t.out("ls"), "a\nb\nsub\n");
    assert_eq!(t.out("ls -a"), ".dot\na\nb\nsub\n");
    assert_eq!(t.out("ls -la").lines().count(), 4);
    assert_eq!(t.out("ls .dot"), ".dot\n");
    t.fails("ls /nope", 1, "ls: /nope: no such file or directory");
    t.fails("ls -z", 2, "invalid option -- 'z'");
    t.fails("ls /d /nope", 1, "no such file");
    // -- ends options, a lone - is an operand
    t.fails("ls -- -x", 1, "no such file");
    t.fails("ls -", 1, "no such file");
    assert_eq!(t.out("ls /"), "d\n");
}

#[test]
fn cd_pwd_and_relative_paths() {
    let mut t = T::new();
    assert_eq!(t.out("pwd"), "/\n");
    t.out("mkdir -p /a/b/c");
    t.out("cd /a/b");
    assert_eq!(t.out("pwd"), "/a/b\n");
    assert_eq!(t.out("cd ..; pwd"), "/a\n");
    assert_eq!(t.out("cd ../../..; pwd"), "/\n");
    t.out("cd /a/b/c");
    t.out("echo x > ../f");
    assert_eq!(t.file("/a/b/f"), b"x\n");
    assert_eq!(t.out("cd; pwd"), "/\n");
    t.fails("cd /nope", 1, "no such file");
    t.fails("cd /a/b/f", 1, "not a directory");
    t.fails("cd a b", 2, "too many");
    t.fails("pwd x", 2, "takes no arguments");
    assert_eq!(t.sh.cwd, "/");
}

#[test]
fn cp_edge_cases() {
    let mut t = T::new();
    t.out("echo data > /f");
    t.out("mkdir /d");
    t.out("cp /f /g");
    assert_eq!(t.file("/g"), b"data\n");
    t.out("cp /f /d"); // into a directory
    assert_eq!(t.file("/d/f"), b"data\n");
    t.out("cp /f /g /d/");
    t.fails("cp /f /f", 1, "same file");
    t.fails("cp /f /d/../f", 1, "same file");
    assert_eq!(t.file("/f"), b"data\n"); // not destroyed
    t.fails("cp /d /e", 1, "is a directory");
    t.fails("cp /nope /e", 1, "no such file");
    assert!(t.sys.stat("/e").is_err());
    t.fails("cp /f /nodir/x", 1, "no such file");
    t.fails("cp /f /g /h", 2, "not a directory");
    t.fails("cp /f", 2, "usage");
    t.fails("cp -r /d /e", 2, "invalid option -- 'r'");
    // onto a directory-looking name that is a file
    t.fails("cp /f /g/x", 1, "not a directory");
    // copy to a path that is too long
    let long = format!("/{}", "n".repeat(MAX_PATH));
    t.fails(&format!("cp /f {long}"), 1, "file name too long");
    // a write failure midway is reported, not swallowed
    t.sys.fail_write_after = Some(0);
    t.fails("cp /f /h", 1, "no space");
}

#[test]
fn mv_edge_cases() {
    let mut t = T::new();
    t.out("echo data > /f");
    t.out("mkdir /d /e");
    t.out("mv /f /d");
    assert!(t.sys.stat("/f").is_err());
    assert_eq!(t.file("/d/f"), b"data\n");
    t.out("mv /d/f /e/renamed");
    assert_eq!(t.file("/e/renamed"), b"data\n");
    t.out("mv /d /e/dd"); // directory across parents
    assert!(t.sys.stat("/e/dd").is_ok());
    t.fails("mv /e/renamed /e/renamed", 1, "same file");
    t.fails("mv /nope /x", 1, "no such file");
    t.fails("mv / /x", 1, "refusing to move protected system path '/'");
    t.fails("mv /e /e/dd/inside", 1, ""); // into its own subtree: the server refuses
    assert!(t.sys.stat("/e/dd").is_ok());
    t.out("echo a > /a; echo b > /b; mkdir /dst");
    t.out("mv /a /b /dst");
    assert_eq!(t.file("/dst/b"), b"b\n");
    t.fails("mv /a", 2, "usage");
    t.fails("mv /dst/a /dst/b /e/renamed", 2, "not a directory");
}

#[test]
fn rm_edge_cases() {
    let mut t = T::new();
    t.out("mkdir -p /d/x/y; echo 1 > /d/x/y/f; echo 2 > /d/g; echo 3 > /top");
    t.fails("rm /d", 1, "is a directory (use -r)");
    t.fails("rm /nope", 1, "no such file");
    assert_eq!(t.run("rm -f /nope").0, 0);
    t.fails("rm -f /d", 1, "is a directory");
    t.fails("rm", 2, "missing operand");
    assert_eq!(t.run("rm -f").0, 0);
    t.out("rm /top");
    assert!(t.sys.stat("/top").is_err());
    t.fails("rmdir /d", 1, "directory not empty");
    t.fails("rm -r /", 1, "refusing to remove protected system path '/'");
    t.fails(
        "rm -r /d/..",
        1,
        "refusing to remove protected system path '/'",
    );
    t.out("cd /d/x");
    t.fails("rm -r /d", 1, "refusing to remove the current directory");
    t.fails("rm -r .", 1, "refusing");
    t.fails("rm -r ..", 1, "refusing");
    t.out("cd /");
    t.out("rm -r /d");
    assert!(t.sys.stat("/d").is_err());
    assert_eq!(t.out("ls /"), "");
    // rm on a missing path with a path component that is a file
    t.out("echo x > /file");
    t.fails("rm /file/y", 1, "not a directory");
    t.fails("rm -z /file", 2, "invalid option");
    t.out("rm -rf /file /nothing");
    assert_eq!(t.out("ls /"), "");
}

#[test]
fn mkdir_rmdir_touch_stat() {
    let mut t = T::new();
    t.out("mkdir /a");
    t.fails("mkdir /a", 1, "file exists");
    t.fails("mkdir /x/y", 1, "no such file");
    t.out("mkdir -p /x/y/z");
    assert_eq!(t.run("mkdir -p /x/y/z").0, 0); // existing directory is fine with -p
    t.out("echo 1 > /file");
    t.fails("mkdir -p /file", 1, "file exists");
    t.fails("mkdir -p /file/sub", 1, "not a directory");
    t.fails("mkdir", 2, "missing operand");
    t.out("mkdir /m1 /m2");
    t.out("rmdir /m1 /m2");
    t.fails("rmdir /m1", 1, "no such file");
    t.fails("rmdir /x", 1, "not empty");
    t.fails("rmdir /file", 1, "not a directory");
    t.out("touch /t");
    assert_eq!(t.file("/t"), b"");
    t.out("echo keep > /t; touch /t");
    assert_eq!(t.file("/t"), b"keep\n");
    t.fails("touch /a", 1, "is a directory");
    t.fails("touch /nodir/f", 1, "no such file");
    let s = t.out("stat /t /a");
    assert!(s.contains("/t: file, 5 bytes, mode 644, 1 links"), "{s}");
    assert!(s.contains("/a: directory"), "{s}");
    t.fails("stat /nope", 1, "no such file");
    // path and name limits
    let long = format!("{}/n", t.dir_of_len(MAX_PATH - 2));
    assert_eq!(long.len(), MAX_PATH);
    t.out(&format!("touch {long}"));
    t.fails(&format!("touch {long}x"), 1, "file name too long");
    t.out(&format!("touch /{}", "n".repeat(MAX_NAME)));
    t.fails(
        &format!("touch /{}", "n".repeat(MAX_NAME + 1)),
        1,
        "file name too long",
    );
}

#[test]
fn text_utilities() {
    let mut t = T::new();
    t.put("/t", b"one\ntwo\nthree\nfour\nfive");
    assert_eq!(t.out("head -n 2 /t"), "one\ntwo\n");
    assert_eq!(t.out("head /t").lines().count(), 5);
    assert_eq!(t.out("tail -n 2 /t"), "four\nfive");
    assert_eq!(t.out("head -n 0 /t"), "");
    assert_eq!(t.out("tail -n 0 /t"), "");
    assert_eq!(t.out("head -n 99 /t").len(), 23);
    assert_eq!(t.out("tail -n 99 /t").len(), 23);
    for bad in [
        "head -n x /t",
        "head -n -1 /t",
        "head -n 1.5 /t",
        "tail -n '' /t",
        "head -n +3 /t",
        "head -n 99999999999999999999999 /t",
    ] {
        t.fails(bad, 2, "invalid number of lines");
    }
    t.fails("head -n", 2, "requires an argument");
    t.fails("head -x /t", 2, "invalid option");
    t.fails("head /t /t", 2, "only one file");
    t.fails("head /nope", 1, "no such file");
    assert_eq!(t.out("wc /t"), "4 5 23 /t\n");
    assert_eq!(t.out("wc -l /t"), "4 /t\n");
    assert_eq!(t.out("wc -w -c /t"), "5 23 /t\n");
    assert_eq!(t.out("wc /t /t"), "4 5 23 /t\n4 5 23 /t\n8 10 46 total\n");
    assert_eq!(t.out("echo a b | wc -w"), "2\n");
    t.fails("wc /nope /t", 1, "no such file");
    // grep
    assert_eq!(t.out("grep o /t"), "one\ntwo\nfour\n");
    assert_eq!(t.out("grep -n e /t"), "1:one\n3:three\n5:five\n");
    assert_eq!(t.out("grep -v o /t"), "three\nfive\n");
    assert_eq!(t.out("grep -c e /t"), "3\n");
    assert_eq!(t.out("grep five /t"), "five\n"); // last line without newline
    t.fails("grep zzz /t", 1, "");
    assert_eq!(t.run("grep zzz /t").1, "");
    assert_eq!(t.out("grep '' /t").lines().count(), 5);
    t.fails("grep", 2, "usage");
    t.fails("grep -z a /t", 2, "invalid option");
    t.fails("grep a /nope", 2, "no such file");
    t.fails("grep 'a.*' /t", 1, ""); // a pattern is a fixed string
    t.fails("echo -n | grep a", 1, "");
}

#[test]
fn run_starts_an_executable_file() {
    let mut t = T::new();
    // room for a file over the size limit for programs
    t.sys.server = Server::new(4 << 20);
    t.sys.slot = t.sys.server.open_session(1, perm::Cred::ROOT).unwrap();
    let elf = b"\x7fELF and the rest of a program";
    t.out("mkdir /bin");
    t.put("/bin/prog", elf);
    // not executable: nothing is started
    t.fails(
        "run /bin/prog",
        2,
        "/bin/prog: permission denied (not executable)",
    );
    t.sys.chmod("/bin/prog", 0o755).unwrap();
    assert_eq!(t.run("run /bin/prog a 'b c'").0, 7);
    let (image, argv) = t.sys.images.pop().unwrap();
    assert_eq!(image, elf);
    assert_eq!(argv, ["/bin/prog", "a", "b c"]);
    // a relative path is resolved against the working directory
    t.out("cd /bin");
    assert_eq!(t.run("run ./prog").0, 7);
    assert_eq!(t.sys.images.pop().unwrap().1, ["/bin/prog"]);
    assert!(t.sys.spawned.is_empty());

    // the execute bit of the caller's class counts, not just any of them
    t.sys.chmod("/bin/prog", 0o744).unwrap();
    t.fails("run /bin/prog", 2, "not executable");
    t.sys.chown("/bin/prog", 1000, 100).unwrap();
    assert_eq!(t.run("run /bin/prog").0, 7);
    t.sys.chown("/bin/prog", 0, 100).unwrap();
    t.sys.chmod("/bin/prog", 0o754).unwrap();
    assert_eq!(t.run("run /bin/prog").0, 7);
    t.sys.images.clear();
    // any path the file service takes
    let dir = t.dir_of_len(MAX_PATH - 5);
    let deep = format!("{dir}/prog");
    assert_eq!(deep.len(), MAX_PATH);
    t.put(&deep, elf);
    t.sys.chmod(&deep, 0o755).unwrap();
    assert_eq!(t.run(&format!("run {deep}")).0, 7);
    assert_eq!(t.sys.images.pop().unwrap().1, [deep]);

    t.put("/bin/junk", b"not a program");
    t.sys.chmod("/bin/junk", 0o755).unwrap();
    t.fails(
        "run /bin/junk",
        2,
        "/bin/junk: not a program this system can run",
    );
    t.fails("run /bin/none", 2, "no such file or directory");
    t.fails("run /bin", 2, "is a directory");
    // a file over the limit is refused (it needs a file service with room for it)
    let mut big = T {
        sys: TestSys::with_capacity(spawnargs::MAX_IMAGE + (1 << 20)),
        sh: Shell::new(),
    };
    big.sys.mkdir("/bin").unwrap();
    big.put("/bin/huge", &vec![0x7f; spawnargs::MAX_IMAGE + 1]);
    big.sys.chmod("/bin/huge", 0o755).unwrap();
    big.fails(
        "run /bin/huge",
        2,
        &format!(
            "larger than the {}-byte limit for programs",
            spawnargs::MAX_IMAGE
        ),
    );
    let long = format!("run /{}", "a".repeat(MAX_PATH));
    t.fails(&long, 2, "file name too long");
    t.fails("run '/bin/a\u{1}b'", 2, "no control characters");
    t.sys.ident = None;
    t.fails("run /bin/prog", 2, "permission denied");
    assert!(t.sys.images.is_empty());
}

#[test]
fn id_reports_what_the_file_service_says() {
    let mut t = T::new();
    assert_eq!(t.out("id"), "uid=1000 gid=100\n");
    assert_eq!(t.out("id | cat"), "uid=1000 gid=100\n");
    t.fails("id extra", 2, "usage");
    t.sys.ident = None;
    t.fails("id", 1, "permission denied");
    assert_eq!(t.out("echo still works"), "still works\n");
}

#[test]
fn processes() {
    let mut t = T::new();
    assert_eq!(t.run("run hello").0, 0);
    assert_eq!(t.run("run fail").0, 3);
    assert_eq!(t.out("echo $?"), "3\n");
    t.fails("run nosuch", 2, "nosuch: no such program");
    t.fails("run", 2, "usage");
    // arguments reach the program exactly as written, empty ones and quoted ones included
    assert_eq!(t.run("run hello a 'b c' \"\" d").0, 0);
    assert_eq!(
        t.sys.spawned.last().unwrap(),
        &(
            "hello".to_string(),
            vec![
                "a".to_string(),
                "b c".to_string(),
                String::new(),
                "d".to_string()
            ]
        )
    );
    assert_eq!(t.run("run hello").0, 0);
    assert!(t.sys.spawned.last().unwrap().1.is_empty());
    // the limits of the spawn call are checked before anything starts
    let n = t.sys.spawned.len();
    let many = vec!["x"; 33].join(" ");
    t.fails(
        &format!("run hello {many}"),
        2,
        "too many arguments (at most 32)",
    );
    let long = "y".repeat(spawnargs::MAX_BYTES);
    t.fails(&format!("run hello {long}"), 2, "arguments too long");
    assert_eq!(
        t.run(&format!("run hello {}", &long[1..])).0,
        0,
        "the longest argument plus its terminator fits"
    );
    assert_eq!(
        t.run(&format!("run hello {}", vec!["x"; 32].join(" "))).0,
        0
    );
    assert_eq!(
        t.sys.spawned.len(),
        n + 2,
        "the refused ones started nothing"
    );
    t.fails("bg", 2, "usage");
    // a background process: visible in ps, killable, status 137 from wait
    let o = t.out("bg spin");
    assert!(o.starts_with("[") && o.ends_with("] spin\n"), "{o}");
    let pid: u64 = o[1..o.find(']').unwrap()].parse().unwrap();
    assert_eq!(t.sh.last_bg, Some(pid));
    assert_eq!(t.sh.live_children(), 1);
    assert_eq!(t.out("echo $!"), format!("{pid}\n"));
    let ps = t.out("ps");
    assert!(ps.starts_with("  PID S   TICKS NAME\n"), "{ps}");
    assert!(
        ps.contains("  500 R       9 sh\n") && ps.contains(&format!("{pid:>5} r       1 spin\n")),
        "{ps}"
    );
    assert_eq!(
        t.out("ps | grep spin"),
        format!("{pid:>5} r       1 spin\n")
    );
    t.out("kill $!");
    assert_eq!(t.run("wait $!").0, 137);
    assert_eq!(t.sh.live_children(), 0);
    // already waited for: explicit error
    t.fails("wait $!", 127, "not a child of this shell");
    t.fails("kill $!", 1, "not a child of this shell");
    t.fails("kill 1", 1, "not a child of this shell");
    t.fails("kill abc", 2, "not a process id");
    t.fails("kill -9 1", 2, "usage");
    t.fails("kill -9", 2, "not a process id");
    t.fails("kill", 2, "usage");
    t.fails("wait abc", 2, "not a process id");
    // a child that exits while waiting for another is remembered
    let a = t.out("bg hello");
    let b = t.out("bg fail");
    let pa: u64 = a[1..a.find(']').unwrap()].parse().unwrap();
    let pb: u64 = b[1..b.find(']').unwrap()].parse().unwrap();
    assert_eq!(t.run(&format!("wait {pb}")).0, 3);
    assert_eq!(t.run(&format!("wait {pa}")).0, 0);
    // wait with no operands waits for everything
    t.out("bg hello; bg fail");
    assert_eq!(t.run("wait").0, 0);
    assert_eq!(t.sh.live_children(), 0);
    assert_eq!(t.run("wait").0, 0);
    t.fails("ps x", 2, "no arguments");
}

#[test]
fn date_prints_the_clock_and_refuses_what_it_cannot_tell() {
    let mut t = T::new();
    assert_eq!(t.out("date"), "2023-11-14 22:13:20 UTC\n");
    t.fails("date now", 2, "takes no arguments");
    t.sys.clock = 0;
    t.fails("date", 1, "no real-time clock");
}

#[test]
fn misc_commands() {
    let mut t = T::new();
    assert_eq!(t.out("uptime"), "up 1234 ms\n");
    assert_eq!(t.run("sleep 25").0, 0);
    assert_eq!(t.sys.slept, [25]);
    for bad in ["sleep", "sleep x", "sleep -1", "sleep 1 2", "sleep ''"] {
        assert_eq!(t.run(bad).0, 2, "{bad}");
    }
    assert!(t.out("help").contains("built-ins:"));
    t.fails("true x", 2, "takes no arguments");
    assert_eq!(t.run("false").0, 1);
    t.fails("exit 256", 2, "not an exit status");
    t.fails("exit -1", 2, "not an exit status");
    t.fails("exit 1 2", 2, "too many");
    assert!(t.sh.exit.is_none());
    t.run("exit 7");
    assert_eq!(t.sh.exit, Some(7));
}

#[test]
fn a_redirect_names_the_file_it_named_when_it_was_typed() {
    let mut t = T::new();
    t.out("mkdir /d; cd /d > rel");
    assert_eq!(t.file("/rel"), b"");
    assert!(t.sys.stat("/d/rel").is_err());
    t.out("cd /");

    // a script that goes elsewhere, where there is a file of the same name
    t.put("/build.sh", b"echo start\ncd /d\necho done\n");
    t.put("/d/log", b"keep\n");
    t.out("sh build.sh > log");
    assert_eq!(t.file("/log"), b"start\ndone\n");
    assert_eq!(t.out("pwd"), "/d\n");
    t.out("cd /; sh build.sh >> log");
    assert_eq!(t.file("/log"), b"start\ndone\n".repeat(2));
    t.out("cd /; sh build.sh | cat > log; cat < log > copy");
    assert_eq!(t.file("/log"), b"start\ndone\n");
    assert_eq!(t.file("/copy"), b"start\ndone\n");
    // one that takes the directory away
    t.put("/away.sh", b"cd /\nrm -r /gone\necho x\n");
    t.out("mkdir /gone; cd /gone");
    t.fails("sh /away.sh > log", 1, "sh: /gone/log: no such file");
    t.out("cd /");
    assert_eq!(t.file("/d/log"), b"keep\n");
}

#[test]
fn no_built_in_runs_when_a_file_of_the_pipeline_cannot_be_opened() {
    let mut t = T::new();
    t.put("/s.sh", b"echo ran > /ran\n");
    for (line, status, why) in [
        ("sh /s.sh | cat > /no/such", 1, "sh: /no/such: no such file"),
        ("sh /s.sh | cat < /missing", 1, "sh: /missing: no such file"),
        (
            "sh /s.sh | cat 2> /no/such",
            1,
            "sh: /no/such: no such file",
        ),
        ("sh /s.sh | cat > /o 2> /o", 2, "both go to /o"),
        ("sh /s.sh | cat | nosuch", 127, "nosuch: command not found"),
    ] {
        t.fails(line, status, why);
    }
    // more commands than a pipeline can have
    t.fails(&["set"; 33].join("|"), 2, "more than 32 commands");
    t.fails(
        &("sh /s.sh".to_string() + &"|cat".repeat(32)),
        2,
        "more than 32",
    );
    assert!(t.sys.stat("/ran").is_err());
    assert!(t.sys.started.is_empty());
}

#[test]
fn the_output_of_the_built_ins_of_a_pipeline_is_bounded() {
    let mut t = T::new();
    for i in 0..5 {
        t.out(&format!("V{i}={}", "v".repeat(ush::VAR_VALUE_MAX)));
    }
    assert!(t.out("set | cat").len() > 20_000);
    t.out("set | set | set | cat");
    t.fails(
        &["set"; 32].join("|"),
        2,
        "the output of set is more than the shell can hold",
    );
    // it is not counted any more afterwards
    for _ in 0..10 {
        t.out("set | cat");
    }
}

#[test]
fn what_goes_wrong_with_the_output_of_a_built_in_bears_its_name() {
    let mut t = T::new();
    t.sys.fail_write_after = Some(0);
    let (s, o) = t.run("id > /f");
    assert_eq!(
        (s, o.as_str()),
        (1, "id: write error: no space left on device\n")
    );
    // the limits of what `echo` can be given say who printed that much
    t.sys.fail_write_after = None;
    t.put("/max", "y".repeat(ush::SUBST_MAX - 10).as_bytes());
    t.put("/max.sh", b"cat /max\n");
    t.fails("sh /max.sh | cat", 2, "sh: arguments too long");
    // it is refused in such a script, and the message fits
    t.put("/bg.sh", b"echo a &\n");
    let why =
        "'&' is not supported inside $(...), nor in a script whose output goes to a pipe or a file";
    t.fails("sh /bg.sh > /f", 2, why);
    t.fails("sh /bg.sh | cat; false", 1, why);
}

#[test]
fn scripts() {
    let mut t = T::new();
    t.put(
        "/s.sh",
        b"echo one\n# comment\n\necho two > /o\nfalse\necho status=$?\ncat /o\n",
    );
    assert_eq!(t.out("sh /s.sh"), "one\nstatus=1\ntwo\n");
    // errors carry file and line
    t.put("/bad.sh", b"echo ok\necho 'unterminated\necho after\n");
    let (s, o) = t.run("sh /bad.sh");
    assert_eq!(s, 0); // the script's last line succeeded
    assert!(o.contains("sh: /bad.sh:2: syntax error"), "{o}");
    assert!(o.ends_with("after\n"), "{o}");
    // exit stops the script and the shell
    t.put("/e.sh", b"echo a\nexit 5\necho never\n");
    let (s, o) = t.run("sh /e.sh; echo not-reached");
    assert_eq!((s, o.as_str()), (5, "a\n"));
    assert_eq!(t.sh.exit, Some(5));
    // recursion is bounded
    let mut t = T::new();
    t.put("/r.sh", b"echo level; sh /r.sh\n");
    let o = t.run("sh /r.sh").1;
    assert_eq!(o.matches("level").count(), 4, "{o}");
    assert!(o.contains("nested more than 4 deep"), "{o}");
    t.fails("sh /missing", 1, "no such file");
    t.fails("sh", 2, "usage");
    t.fails("sh /", 1, "is a directory");
    // not UTF-8
    t.put("/bin.sh", &[0xff, 0xfe, b'\n']);
    t.fails("sh /bin.sh", 1, "not valid UTF-8");
    // too big
    t.put("/long.sh", "echo x\n".repeat(10_000).as_bytes());
    t.fails("sh /long.sh", 1, "larger than the 65536-byte limit");
}

#[test]
fn a_line_with_too_many_words_is_not_run() {
    let mut t = T::new();
    let many = ["echo first\n", &"a;".repeat(32_750), "\necho last\n"].concat();
    t.put("/many.sh", many.as_bytes());
    let (s, o) = t.run("sh /many.sh");
    let why = "sh: /many.sh:2: syntax error: more than 1500 words and operators";
    assert!(o.starts_with(&format!("first\n{why}")), "{o}");
    assert!(o.ends_with("\nlast\n"), "{o}");
    assert_eq!((s, o.lines().count()), (0, 3), "{o}");
    // the lines that wait for a script to end count too, and no longer
    let long = ["false && echo", &" a".repeat(1200), "\n"].concat();
    t.put("/inner.sh", long.as_bytes());
    t.put("/outer.sh", ["sh /inner.sh; ", &long].concat().as_bytes());
    for _ in 0..2 {
        assert_eq!(t.run("sh /inner.sh"), (1, String::new()));
        let o = t.run("sh /outer.sh").1;
        assert!(
            o.starts_with("sh: /inner.sh:1: syntax error: more than"),
            "{o}"
        );
    }
}

#[test]
fn write_errors_are_reported() {
    let mut t = T::new();
    t.out("echo x > /f");
    t.sys.fail_write_after = Some(0);
    t.fails("echo hi > /f", 1, "write error: no space");
}

#[test]
fn system_paths_cannot_be_removed_or_moved() {
    let mut t = T::new();
    t.out("mkdir /etc /tmp /home /home/root /home/alice /scratch");
    t.out("echo root:x:0:0 > /etc/passwd; echo keep > /home/root/note; echo a > /home/alice/f");
    // the whole operand is refused, with its name, and nothing below it is touched
    for p in [
        "/etc",
        "/etc/",
        "/home/root",
        "/home",
        "/tmp",
        "/etc/passwd",
        "/etc/../etc",
        "/./home//root",
    ] {
        t.fails(&format!("rm -rf {p}"), 1, "protected system path");
        t.fails(&format!("rm {p}"), 1, "protected system path");
        t.fails(&format!("rmdir {p}"), 1, "protected system path");
        t.fails(&format!("mv {p} /scratch/x"), 1, "protected system path");
    }
    assert_eq!(t.file("/etc/passwd"), b"root:x:0:0\n");
    assert_eq!(t.file("/home/root/note"), b"keep\n");
    assert_eq!(t.file("/home/alice/f"), b"a\n");
    // from a protected directory, relative and parent forms are refused too
    t.out("cd /etc");
    t.fails("rm -rf ../etc", 1, "protected system path");
    t.fails("rm -f passwd", 1, "protected system path");
    t.fails("mv passwd /scratch/p", 1, "protected system path");
    t.out("cd /");
    // renaming onto an existing protected name is refused by the file service itself
    t.out("echo evil > /scratch/passwd");
    t.fails("mv /scratch/passwd /etc/passwd", 1, "protected system path");
    assert_eq!(t.file("/etc/passwd"), b"root:x:0:0\n");
    // a directory moved *into* a protected one is an ordinary move
    t.out("mkdir /scratch/in; mv /scratch/in /home/root");
    t.out("rmdir /home/root/in");
    // unprotected neighbours and children can still be removed
    t.out("rm -rf /home/alice /scratch");
    assert!(t.sys.stat("/home/alice").is_err());
    t.out("echo x > /tmp/t; rm /tmp/t");
}

#[test]
fn a_utility_that_appends_to_the_file_it_reads_stops_at_the_old_end() {
    for (line, want) in [
        ("cat /f >> /f", "ax\nb\nax\nb\n"),
        ("cat < /f >> /f", "ax\nb\nax\nb\n"),
        ("cat /f | cat >> /f", "ax\nb\nax\nb\n"),
        ("grep x /f >> /f", "ax\nb\nax\n"),
        ("grep x < /f >> /f", "ax\nb\nax\n"),
        ("head -n 1000000 /f >> /f", "ax\nb\nax\nb\n"),
        ("head -n 1000000 < /f >> /f", "ax\nb\nax\nb\n"),
        ("tail -n 1 /f >> /f", "ax\nb\nb\n"),
    ] {
        let mut t = T::new();
        t.put("/f", b"ax\nb\n");
        t.out(line);
        assert_eq!(t.file("/f"), want.as_bytes(), "{line}");
    }
    // more than one read chunk, so the read has to be cut in the middle of the file
    let mut t = T::new();
    let data = "line of text\n".repeat(1000);
    t.put("/big", data.as_bytes());
    t.out("cat /big >> /big");
    assert_eq!(t.file("/big"), data.repeat(2).as_bytes());
}

#[test]
fn a_wildcard_match_that_begins_with_a_dash_is_not_an_option() {
    let mut t = T::new();
    t.out("mkdir /d /d/sub");
    t.put("/d/-rf", b"");
    t.put("/d/keep", b"");
    t.put("/d/sub/precious", b"data");
    t.out("cd /d");
    assert_eq!(t.out("echo *"), "./-rf keep sub\n");
    t.fails("rm *", 1, "sub: is a directory (use -r)");
    assert_eq!(t.file("/d/sub/precious"), b"data");
    assert_eq!(
        t.out("ls"),
        "sub\n",
        "the file called -rf was removed as a file"
    );
}

#[test]
fn only_wildcard_matches_get_the_dot_slash() {
    let mut t = T::new();
    t.out("mkdir /d /d/-x /d/sub");
    t.put("/d/-x/a", b"");
    t.put("/d/sub/-inner", b"");
    t.out("cd /d");
    // typed or quoted words are passed on as they are
    assert_eq!(t.out("echo -rf '-rf' \"-*\" '-x'"), "-rf -rf -* -x\n");
    // a match inside a directory whose name begins with a dash begins with a dash too
    assert_eq!(t.out("echo -x/*"), "./-x/a\n");
    assert_eq!(t.out("echo */a"), "./-x/a\n");
    assert_eq!(t.out("echo -?"), "./-x\n");
    // a dash that is not first is nobody's option
    assert_eq!(t.out("echo sub/*"), "sub/-inner\n");
    assert_eq!(t.out("echo /d/-*"), "/d/-x\n");
}

impl T {
    fn chmod(&mut self, path: &str, mode: u16) {
        self.sys.call(Request::Chmod { path, mode }).unwrap();
    }
    fn chown(&mut self, path: &str, uid: u32, gid: u32) {
        self.sys.call(Request::Chown { path, uid, gid }).unwrap();
    }
    fn owner(&mut self, path: &str) -> (u64, u64) {
        let r = self.sys.call(Request::Owner { path }).unwrap();
        (r.a, r.b)
    }
    /// From here on the shell and its utilities act as this user.
    fn become_user(&mut self, uid: u32, gid: u32) {
        let cred = perm::Cred::new(uid, gid, &[]).unwrap();
        self.sys.slot = self.sys.server.open_session(2, cred).unwrap();
    }
}

#[test]
fn cp_that_fails_leaves_the_destination_as_it_was() {
    let data = "new contents\n".repeat(20_000); // four chunks of a copy
    // the disk fills up before the first chunk, and after it
    for after in [0, 1, 3] {
        let mut t = T::new();
        t.out("mkdir /d");
        t.put("/src", data.as_bytes());
        t.put("/d/dst", b"the old version");
        t.sys.fail_write_after = Some(after);
        t.fails("cp /src /d/dst", 1, "no space left on device");
        t.sys.fail_write_after = None;
        assert_eq!(t.file("/d/dst"), b"the old version", "after {after} writes");
        assert_eq!(t.out("ls /d"), "dst\n", "nothing is left behind");
    }
}

#[test]
fn cp_that_fails_reading_leaves_the_destination_as_it_was() {
    let mut t = T::new();
    t.out("mkdir /d");
    t.put("/src", "x".repeat(200_000).as_bytes());
    t.put("/d/dst", b"the old version");
    t.sys.fail_read_after = Some(2);
    t.fails("cp /src /d/dst", 1, "cp: /src: ");
    t.sys.fail_read_after = None;
    assert_eq!(t.file("/d/dst"), b"the old version");
    assert_eq!(t.out("ls /d"), "dst\n");
}

#[test]
fn cp_to_a_new_name_that_fails_leaves_no_partial_file() {
    let mut t = T::new();
    t.out("mkdir /d");
    t.put("/src", "x".repeat(200_000).as_bytes());
    t.sys.fail_write_after = Some(1);
    t.fails("cp /src /d/new", 1, "no space left on device");
    t.sys.fail_write_after = None;
    assert_eq!(t.out("ls /d"), "");
}

#[test]
fn cp_over_a_file_keeps_its_mode_and_owner() {
    let mut t = T::new();
    t.out("mkdir /d");
    t.put("/src", b"new");
    t.put("/d/dst", b"old");
    t.chmod("/d/dst", 0o600);
    t.chown("/d/dst", 1000, 100);
    t.out("cp /src /d/dst");
    assert_eq!(t.file("/d/dst"), b"new");
    assert_eq!(t.sys.stat("/d/dst").unwrap().mode, 0o600);
    assert_eq!(t.owner("/d/dst"), (1000, 100));
    assert_eq!(t.out("ls /d"), "dst\n");
    assert_eq!(t.file("/src"), b"new", "the source stays");
}

#[test]
fn cp_needs_write_permission_on_the_destination_itself() {
    let mut t = T::new();
    t.out("mkdir /d");
    t.chown("/d", 1000, 100);
    t.become_user(1000, 100);
    t.put("/d/src", b"new");
    t.put("/d/dst", b"old");
    t.chmod("/d/dst", 0o400);
    t.fails("cp /d/src /d/dst", 1, "permission denied");
    assert_eq!(t.file("/d/dst"), b"old");
    assert_eq!(t.out("ls /d"), "dst\nsrc\n");
}

#[test]
fn cp_onto_somebody_elses_writable_file_leaves_it_theirs() {
    let mut t = T::new();
    t.out("mkdir /d");
    t.chmod("/d", 0o777);
    t.put("/d/dst", b"old");
    t.chmod("/d/dst", 0o666);
    t.become_user(1000, 100);
    t.put("/d/src", b"new");
    t.out("cp /d/src /d/dst");
    assert_eq!(t.file("/d/dst"), b"new");
    assert_eq!(t.owner("/d/dst"), (0, 0));
    assert_eq!(t.sys.stat("/d/dst").unwrap().mode, 0o666);
    assert_eq!(t.out("ls /d"), "dst\nsrc\n");
}

#[test]
fn cp_in_a_directory_that_cannot_be_written_leaves_the_destination_alone() {
    let mut t = T::new();
    t.out("mkdir /d");
    t.put("/d/dst", b"old");
    t.chown("/d/dst", 1000, 100);
    t.put("/src", b"new");
    t.become_user(1000, 100);
    t.fails("cp /src /d/dst", 1, "temporary file");
    assert_eq!(t.file("/d/dst"), b"old");
}

#[test]
fn cp_over_a_protected_file_changes_its_contents_only() {
    let mut t = T::new();
    t.out("mkdir /etc");
    t.put("/etc/passwd", b"old");
    t.put("/src", b"new");
    t.out("echo old > /etc/passwd");
    // the protection is of the name; whoever may write the file may do so with cp as with a redirect
    t.out("cp /src /etc/passwd");
    assert_eq!(t.file("/etc/passwd"), b"new");
    t.fails("rm /etc/passwd", 1, "protected system path");
    assert_eq!(t.out("ls /etc"), "passwd\n");
}

#[test]
fn cp_over_a_file_whose_path_is_as_long_as_a_path_can_be() {
    for name in ["x", "name.txt"] {
        let mut t = T::new();
        let dir = t.dir_of_len(MAX_PATH - 1 - name.len());
        let dst = format!("{dir}/{name}");
        assert_eq!(dst.len(), MAX_PATH);
        t.put("/src", b"new");
        t.put(&dst, b"old");
        t.sys.fail_write_after = Some(0);
        t.fails(&format!("cp /src {dst}"), 1, "no space left on device");
        t.sys.fail_write_after = None;
        assert_eq!(t.file(&dst), b"old");
        t.out(&format!("cp /src {dst}"));
        assert_eq!(t.file(&dst), b"new");
        assert_eq!(t.out(&format!("ls {dir}")), format!("{name}\n"));
    }
}

#[test]
fn cp_over_ones_own_file_keeps_mode_owner_and_group() {
    for (mode, gid) in [(0o600, 100), (0o640, 10)] {
        let mut t = T::new();
        t.out("mkdir /d");
        t.chown("/d", 1000, 100);
        t.put("/d/dst", b"old");
        t.chown("/d/dst", 1000, gid);
        t.chmod("/d/dst", mode);
        let cred = perm::Cred::new(1000, 100, &[10]).unwrap();
        t.sys.slot = t.sys.server.open_session(2, cred).unwrap();
        t.put("/d/src", b"new");
        t.out("cp /d/src /d/dst");
        assert_eq!(t.file("/d/dst"), b"new");
        assert_eq!(t.sys.stat("/d/dst").unwrap().mode, mode);
        assert_eq!(t.owner("/d/dst"), (1000, u64::from(gid)));
        assert_eq!(t.out("ls /d"), "dst\nsrc\n");
    }
}

#[test]
fn ls_lists_a_directory_of_any_size() {
    // names are printed as they are read: collecting them ran the utility out of its heap
    let mut t = T::new();
    t.sys.server.vfs_mut().metadata_capacity = 4 << 20;
    t.out("mkdir /many");
    let mut want = String::new();
    for i in 0..5000 {
        let name = format!("f{i:04}");
        let path = format!("/many/{name}");
        t.sys
            .server
            .vfs_mut()
            .create_file("/", &path, 0o644)
            .unwrap();
        want += &name;
        want.push('\n');
    }
    assert!(
        t.out("ls /many") == want,
        "the listing is incomplete or out of order"
    );
}

#[test]
fn cp_to_a_new_name_keeps_the_mode_of_the_source() {
    let mut t = T::new();
    t.out("mkdir /d");
    t.put("/src", b"contents");
    // group and others never get write permission they did not ask for by chmod
    for (mode, want) in [
        (0o600, 0o600),
        (0o644, 0o644),
        (0o400, 0o400),
        (0o750, 0o750),
        (0o666, 0o644),
    ] {
        t.chmod("/src", mode);
        t.out("cp /src /d/new");
        assert_eq!(t.file("/d/new"), b"contents");
        assert_eq!(t.sys.stat("/d/new").unwrap().mode, want, "{mode:o}");
        t.out("rm /d/new");
    }
}

#[test]
fn ln_and_readlink() {
    let mut t = T::new();
    t.out("mkdir /d");
    t.out("echo data > /d/f");
    t.out("ln -s f /d/soft");
    t.out("ln /d/f /d/hard");
    assert_eq!(t.out("cat /d/soft /d/hard"), "data\ndata\n");
    assert_eq!(t.out("readlink /d/soft"), "f\n");
    t.fails("readlink /d/f", 1, "not a symbolic link");
    t.fails("readlink /d/none", 1, "no such file");
    t.fails("readlink", 2, "missing operand");
    let listing = t.out("ls -l /d");
    assert!(listing.contains("soft -> f\n"), "{listing}");
    assert!(t.out("stat /d/soft").contains("symlink"));
    assert!(t.out("stat /d/hard").contains("2 links"));
    t.fails("ln -s f /d/soft", 1, "file exists");
    t.fails("ln /d /dd", 1, "a directory cannot have a second name");
    t.fails("ln /d/none /x", 1, "no such file");
    t.fails("ln /d/f", 2, "usage");
    // into a directory, under the target's name
    t.out("mkdir /e");
    t.out("ln -s /d/f /e");
    assert_eq!(t.out("readlink /e/f"), "/d/f\n");
    t.out("cd /d");
    t.out("ln hard again");
    assert_eq!(t.out("cat again"), "data\n");
}

#[test]
fn a_long_link_target_comes_back_whole() {
    let mut t = T::new();
    let target = format!("/{}", "a/".repeat(400));
    t.out(&format!("ln -s {target} /l"));
    assert_eq!(t.out("readlink /l"), format!("{target}\n"));
}

#[test]
fn rm_r_removes_a_symlink_and_leaves_what_it_names() {
    let mut t = T::new();
    t.out("mkdir /keep /gone");
    t.out("echo precious > /keep/f");
    t.out("ln -s /keep /gone/to-dir");
    t.out("ln -s /keep/f /gone/to-file");
    t.out("ln -s nowhere /gone/dangling");
    t.out("ln -s loop /gone/loop");
    t.out("rm -r /gone");
    assert!(t.sys.lstat("/gone").is_err());
    assert_eq!(t.file("/keep/f"), b"precious\n");
    // and a link given as the operand itself
    t.out("ln -s /keep /alias");
    t.out("rm -r /alias");
    assert!(t.sys.lstat("/alias").is_err());
    assert_eq!(t.file("/keep/f"), b"precious\n");
    t.out("ln -s /keep /alias");
    t.out("rm /alias");
    assert_eq!(t.file("/keep/f"), b"precious\n");
}

#[test]
fn rm_r_of_a_tree_far_deeper_than_a_call_stack() {
    let mut t = T::new();
    let mut p = String::new();
    for _ in 0..1500 {
        p += "/d";
        t.sys.mkdir(&p).unwrap();
    }
    t.out("rm -r /d");
    assert!(t.sys.lstat("/d").is_err());
}

#[test]
fn dangling_links_are_listed_and_matched() {
    let mut t = T::new();
    t.out("mkdir /g");
    t.out("ln -s nowhere /g/broken");
    assert_eq!(t.out("ls /g"), "broken\n");
    assert!(t.out("ls -l /g/broken").contains("-> nowhere"));
    assert_eq!(t.out("ls /g/broken"), "/g/broken\n");
    assert_eq!(t.out("echo /*/broken"), "/g/broken\n");
}

#[test]
fn cp_onto_a_symlink_replaces_what_it_names() {
    let mut t = T::new();
    t.out("echo old > /real");
    t.out("echo new > /src");
    t.out("ln -s /real /alias");
    t.out("cp /src /alias");
    assert_eq!(t.file("/real"), b"new\n");
    assert_eq!(t.out("readlink /alias"), "/real\n");
    // copying a file onto itself by another name leaves it as it is
    t.out("cp /real /alias");
    assert_eq!(t.file("/real"), b"new\n");
    // a link to nothing: neither replaced nor followed
    t.out("ln -s nothing /broken");
    t.fails("cp /src /broken", 1, "symbolic link to nothing");
    assert_eq!(t.out("readlink /broken"), "nothing\n");
    assert!(t.sys.lstat("/nothing").is_err());
    // a redirect does make the file the link leads to
    t.out("echo made > /broken");
    assert_eq!(t.file("/nothing"), b"made\n");
    assert_eq!(t.out("readlink /broken"), "nothing\n");
}

#[test]
fn cp_onto_a_hard_linked_file_changes_it_under_every_name() {
    let mut t = T::new();
    t.out("echo old > /one");
    t.out("echo new > /src");
    t.out("ln /one /two");
    t.out("cp /src /two");
    assert_eq!(t.file("/one"), b"new\n");
    assert_eq!(t.file("/two"), b"new\n");
    assert!(t.out("stat /two").contains("2 links"));
}

#[test]
fn cksum_prints_the_crc32c_and_the_size() {
    let mut t = T::new();
    t.put("/check", b"123456789");
    t.put("/empty", b"");
    assert_eq!(t.out("cksum /check"), "e3069283 9 /check\n");
    assert_eq!(
        t.out("cksum /empty /check"),
        "00000000 0 /empty\ne3069283 9 /check\n"
    );
    t.fails("cksum /nope", 1, "no such file");
    t.fails("cksum", 2, "usage");
}

#[test]
fn a_program_that_run_starts_is_a_command_like_any_other() {
    let mut t = T::new();
    t.put("/in", b"from a file\n");
    // its streams are the terminal, a pipe, or a file that somebody else reads or writes for it
    assert_eq!(t.run("run shout a b").1, "TERMINALshout[\"a\", \"b\"]\n");
    assert_eq!(t.run("echo hi | run shout"), (4, "HI\nshout[]\n".into()));
    assert_eq!(t.run("echo hi | run shout | cat").0, 0);
    assert_eq!(
        t.run("run shout < /in"),
        (4, "FROM A FILE\nshout[]\n".into())
    );
    assert_eq!(t.run("run shout < /in > /out"), (4, "shout[]\n".into()));
    assert_eq!(t.file("/out"), b"FROM A FILE\n");
    assert_eq!(t.run("run shout < /in 2> /err >> /out"), (4, String::new()));
    assert_eq!(t.file("/out"), b"FROM A FILE\nFROM A FILE\n");
    assert_eq!(t.file("/err"), b"shout[]\n");
    assert_eq!(t.run("run shout < /in > /out 2>&1"), (4, String::new()));
    assert_eq!(t.file("/out"), b"FROM A FILE\nshout[]\n");
    assert_eq!(
        t.out("run shout x < /in 2>&1 | grep -v FILE"),
        "shout[\"x\"]\n"
    );
    // a file wins over a pipe, as for a utility
    assert_eq!(
        t.run("echo no | run shout < /in").1,
        "FROM A FILE\nshout[]\n"
    );
    // in a substitution
    assert_eq!(t.out("echo $(echo hi | run shout 2> /err)"), "HI\n");
    t.put("/s.sh", b"run shout < /in 2> /err\n");
    assert_eq!(t.out("sh /s.sh | cat"), "FROM A FILE\n");
    // in the background, where the terminal is not to be read
    let shown = t.out("run shout & wait");
    assert!(
        shown.contains("] shout\n") && shown.contains("NOTHING"),
        "{shown}"
    );
    // the status when it cannot start; nothing is left, and what came before is ended
    t.fails(
        "cat /in | run nosuch > /out",
        2,
        "run: nosuch: no such program",
    );
    t.fails("run shout < /none", 1, "/none: no such file");
    t.sys.refuse = Some(("cat".into(), -11));
    t.fails("run shout < /in", 2, "cat: cannot start");
    t.fails("run shout > /out", 2, "cat: cannot start");
    assert_eq!(t.sh.live_children(), 0);
}

#[test]
fn the_processes_of_a_pipeline_are_one_job() {
    let mut t = T::new();
    t.put("/in", b"x\n");
    t.sys.jobs.clear();
    t.out("cat /in | cat | wc -l");
    t.run("run shout < /in > /out");
    t.out("echo a & wait");
    let jobs = core::mem::take(&mut t.sys.jobs);
    let shape: Vec<_> = jobs.iter().map(|(fg, pids)| (*fg, pids.len())).collect();
    assert_eq!(shape, [(true, 3), (true, 3), (false, 1)]);
    // each command of a list and of a substitution is a job of its own
    t.out("echo a; echo $(echo b)");
    let shape: Vec<_> = t
        .sys
        .jobs
        .iter()
        .map(|(fg, pids)| (*fg, pids.len()))
        .collect();
    assert_eq!(shape, [(true, 1); 3]);
}

#[test]
fn an_interrupt_ends_the_line_and_the_script() {
    let mut t = T::new();
    for line in [
        "run interrupted; echo more",
        "run interrupted || echo more",
        "run interrupted | cat; echo more",
        "echo $(run interrupted) more",
        "echo $(run interrupted; echo more)",
        "X=$(run interrupted); echo more",
    ] {
        assert_eq!(t.run(line), (INTERRUPTED, String::new()), "{line}");
        // the next line runs again
        assert_eq!(t.out("echo $?"), "130\n", "{line}");
    }
    // before the first command starts
    t.sys.typed_interrupt = true;
    assert_eq!(t.run("echo x; echo y"), (INTERRUPTED, String::new()));
    assert_eq!(t.out("echo $?"), "130\n");
    t.put("/s.sh", b"echo one\nrun interrupted\necho two\n");
    assert_eq!(t.run("sh /s.sh; echo three"), (INTERRUPTED, "one\n".into()));
    // while the shell itself waits
    let shown = t.out("bg spin");
    let pid: u64 = shown[1..shown.find(']').unwrap()].parse().unwrap();
    for line in ["wait", "wait $!"] {
        t.sys.interrupt_when_waiting = true;
        assert_eq!(
            t.run(&format!("{line}; echo more")),
            (INTERRUPTED, String::new())
        );
    }
    assert!(t.out("jobs").contains(&format!("[{pid}] running spin")));
}

#[test]
fn useradd_asks_twice_and_puts_it_to_the_login_service() {
    use authproto::Status;
    let mut t = T::new();
    t.sys.ident = Some((0, 0));
    let typed = |t: &mut T, lines: [&str; 2]| {
        t.sys.typed = lines.map(|l| Ok(Some(l.to_string()))).into();
    };
    t.sys.login = Some((Status::AccountDone, 1002));
    typed(&mut t, ["correct horse", "correct horse"]);
    let out = t.out("useradd carol");
    assert!(out.contains("carol can sign in now (uid 1002, home /home/carol)"));
    assert!(!out.contains("horse"), "{out}");
    let want = authproto::Request::AddUser {
        user: "carol",
        password: b"correct horse",
    };
    assert_eq!(t.sys.asked, [format!("{want:?}")]);
    // the account is there, but nobody is told that all is well
    t.sys.login = Some((Status::AccountUnfinished, 1003));
    typed(&mut t, ["correct horse", "correct horse"]);
    let r = t.out("useradd erin");
    assert!(
        r.contains("not in all files yet") && r.contains("uid 1003"),
        "{r}"
    );
    assert!(!r.contains("can sign in now"), "{r}");
    // nothing is asked for a password that was typed differently, given up or too long
    t.sys.asked.clear();
    typed(&mut t, ["correct horse", "correct house"]);
    t.fails("useradd carol", 1, "do not match");
    t.sys.typed = [Ok(None)].into();
    t.fails("useradd carol", 1, "nothing was changed");
    t.sys.typed = [Ok(Some("p".into())), Ok(None)].into();
    t.fails("useradd carol", 1, "nothing was changed");
    t.sys.typed = [Ok(Some("p".repeat(129)))].into();
    t.fails("useradd carol", 1, "at most 128 characters");
    t.sys.typed = [Err(ENOSYS)].into();
    t.fails("useradd carol", 1, "only be typed at a terminal");
    assert_eq!(t.sys.asked, [""; 0]);
    // every refusal has its own words
    for (status, words) in [
        (Status::Denied, "only root"),
        (Status::TooShort, "at least 8"),
        (Status::NoEntropy, "random number source"),
        (Status::NameTaken, "of this name"),
        (Status::BadName, "not a name"),
        (Status::HomeTaken, "home directory exists"),
        (Status::TooMany, "(16)"),
        (Status::Full, "no room"),
        (Status::Changed, "changed by hand"),
        (Status::Conflict, "in each other's way"),
        (Status::Failed, "could not do it"),
    ] {
        t.sys.login = Some((status, 0));
        typed(&mut t, ["correct horse", "correct horse"]);
        t.fails("useradd carol", 1, words);
    }
    t.fails("useradd", 2, "usage: useradd NAME");
    t.fails("useradd carol secret", 2, "usage: useradd NAME");
    t.fails(&format!("useradd {}", "x".repeat(33)), 1, "not a name");
    // anybody else is told before being asked for a password
    t.sys.ident = Some((1000, 100));
    t.fails("useradd carol", 1, "only root");
    assert!(t.sys.typed.is_empty());
}

#[test]
fn passwd_asks_for_the_old_password_and_root_only_for_its_own() {
    use authproto::{Request, Status};
    let mut t = T::new();
    let typed = |t: &mut T, lines: &[&str]| {
        t.sys.typed = lines.iter().map(|l| Ok(Some(l.to_string()))).collect();
    };
    let confirm = |user, password| format!("{:?}", Request::Confirm { user, password });
    let set = |user, password| format!("{:?}", Request::SetPassword { user, password });
    let all = ["the old one", "correct horse", "correct horse"];
    let changed = "passwd: the password is changed\n";
    // one's own, with and without the name
    for (line, user) in [("passwd", ""), ("passwd bob", "bob")] {
        t.sys.ident = Some((1001, 100));
        t.sys.asked.clear();
        t.sys.answers = [(Status::Confirmed, 0), (Status::PasswordSet, 0)].into();
        typed(&mut t, &all);
        let out = t.out(line);
        assert!(out.ends_with(changed) && !out.contains("horse"), "{out}");
        assert_eq!(
            t.sys.asked,
            [confirm(user, b"the old one"), set(user, b"correct horse")]
        );
    }
    // the old one has to be right before a new one is asked for
    for (answer, words) in [
        ((Status::WrongPassword, 0), "that is not the password"),
        ((Status::Locked, 29_500), "try again in 30 seconds"),
        ((Status::Busy, 0), "try again later"),
        ((Status::Denied, 0), "somebody else's password"),
        ((Status::Failed, 0), "could not do it"),
    ] {
        t.sys.answers = [answer].into();
        typed(&mut t, &["a guess"]);
        t.fails("passwd alice", 1, words);
        assert!(t.sys.typed.is_empty());
    }
    // root: somebody else's at once, its own with the old one
    t.sys.ident = Some((0, 0));
    t.sys.asked.clear();
    t.sys.answers = [(Status::PasswordSet, 0)].into();
    typed(&mut t, &["correct horse", "correct horse"]);
    assert!(t.out("passwd bob").ends_with(changed));
    assert_eq!(t.sys.asked, [set("bob", b"correct horse")]);
    let new = set("root", b"correct horse");
    let old = confirm("root", b"the old one");
    t.sys.asked.clear();
    t.sys.answers = [(Status::Confirmed, 0), (Status::PasswordSet, 0)].into();
    typed(&mut t, &all);
    assert!(t.out("passwd root").ends_with(changed));
    assert_eq!(t.sys.asked, [old.clone(), new.clone()]);
    // too long over the new one: the old one is asked for again
    t.sys.asked.clear();
    t.sys.answers = [
        (Status::Confirmed, 0),
        (Status::ConfirmFirst, 0),
        (Status::Confirmed, 0),
        (Status::PasswordSet, 0),
    ]
    .into();
    typed(
        &mut t,
        &[
            "the old one",
            "correct horse",
            "correct horse",
            "the old one",
        ],
    );
    assert!(t.out("passwd root").ends_with(changed));
    assert_eq!(t.sys.asked, [old.clone(), new.clone(), old, new]);
    // no new one after all, by ^C, a mismatch or one that is too long: what the old one allowed is given
    // back, and whoever types here next has to say it
    let given_up: [(&[Option<&str>], &str); 4] = [
        (&[None], "nothing was changed"),
        (&[Some("correct horse"), None], "nothing was changed"),
        (
            &[Some("correct horse"), Some("correct house")],
            "do not match",
        ),
        (&[Some(&"x".repeat(200))], "a password has at most"),
    ];
    for uid in [0, 1001] {
        t.sys.ident = Some((uid, 100));
        let (line, user) = [("passwd", ""), ("passwd root", "root")][usize::from(uid == 0)];
        for (lines, words) in given_up {
            t.sys.asked.clear();
            t.sys.answers = [(Status::Confirmed, 0), (Status::ConfirmFirst, 0)].into();
            t.sys.typed = [Some("the old one")]
                .iter()
                .chain(lines)
                .map(|l| Ok(l.map(String::from)))
                .collect();
            t.fails(line, 1, words);
            assert_eq!(
                t.sys.asked,
                [
                    confirm(user, b"the old one"),
                    format!("{:?}", Request::Withdraw)
                ]
            );
        }
    }
    t.sys.ident = Some((0, 0));
    for (status, words) in [
        (Status::TooShort, "at least 8"),
        (Status::NoSuchUser, "no such account"),
        (Status::SystemAccount, "of the system"),
        (Status::Changed, "changed by hand"),
    ] {
        t.sys.answers = [(status, 0)].into();
        typed(&mut t, &["correct horse", "correct horse"]);
        t.fails("passwd bob", 1, words);
    }
    // it counts, and not all files have it
    t.sys.answers = [(Status::AccountUnfinished, 0)].into();
    typed(&mut t, &["correct horse", "correct horse"]);
    let r = t.out("passwd bob");
    assert!(r.contains("the new password counts, but") && r.contains("not in all files yet"));
    t.sys.asked.clear();
    typed(&mut t, &["correct horse", "correct house"]);
    t.fails("passwd bob", 1, "passwd: the passwords do not match");
    t.sys.typed = [Ok(None)].into();
    t.fails("passwd", 1, "nothing was changed");
    t.fails("passwd bob new", 2, "usage: passwd [NAME]");
    assert_eq!(t.sys.asked, [""; 0]);
}

/// What was asked of the login service, without what was in it.
fn requests(t: &mut T) -> Vec<String> {
    let name = |r: String| r.split(' ').next().unwrap().to_string();
    t.sys.asked.drain(..).map(name).collect()
}

#[test]
fn an_interrupt_at_a_hidden_question_ends_the_whole_command_line() {
    use authproto::Status;
    let mut t = T::new();
    let one = || Ok(Some(String::from("correct horse")));
    let cases: [(u32, &str, usize, &[&str]); 5] = [
        (0, "useradd eve", 0, &[]),
        (0, "useradd eve", 1, &[]),
        (1001, "passwd", 0, &[]),
        (1001, "passwd", 1, &["Confirm", "Withdraw"]),
        (1001, "passwd", 2, &["Confirm", "Withdraw"]),
    ];
    for (uid, line, answers, asked) in cases {
        for (key, status) in [(Err(EINTR), INTERRUPTED), (Ok(None), 0)] {
            t.sys.ident = Some((uid, 100));
            t.sys.answers = [(Status::Confirmed, 0), (Status::Failed, 0)].into();
            t.sys.typed = (0..answers).map(|_| one()).chain([key]).collect();
            let (got, out) = t.run(&format!("{line}; echo went on"));
            assert_eq!(got, status, "{line}, {answers} answers: {out}");
            assert!(out.contains("nothing was changed"), "{out}");
            // ^D only ends the question
            assert_eq!(out.contains("went on"), status == 0, "{out}");
            assert!(t.sys.typed.is_empty());
            assert_eq!(requests(&mut t), asked);
        }
    }
    assert_eq!(t.out("echo next"), "next\n");
}

#[test]
fn an_interrupt_while_a_password_is_checked_comes_before_the_next_question() {
    use authproto::Status::{ConfirmFirst, Confirmed, Failed, PasswordSet};
    let mut t = T::new();
    let line = "passwd; echo went on";
    let answer = |n: usize| (0..n).map(|_| Ok(Some("correct horse".into()))).collect();
    t.sys.interrupt_request = Some("Confirm");
    t.sys.answers = [(Confirmed, 0), (Failed, 0)].into();
    t.sys.typed = answer(1);
    let (status, out) = t.run(line);
    assert_eq!(status, INTERRUPTED, "{out}");
    assert!(
        !out.contains("New password") && !out.contains("went on"),
        "{out}"
    );
    assert!(out.contains("nothing was changed"), "{out}");
    assert_eq!(requests(&mut t), ["Confirm", "Withdraw"]);
    // the login service wants to hear the old one again
    t.sys.ident = Some((0, 0));
    t.sys.answers = [(ConfirmFirst, 0), (Confirmed, 0), (Failed, 0)].into();
    t.sys.typed = answer(3);
    let (status, out) = t.run("passwd bob; echo went on");
    assert_eq!(status, INTERRUPTED, "{out}");
    assert!(
        out.contains("nothing was changed") && !out.contains("went on"),
        "{out}"
    );
    assert_eq!(requests(&mut t), ["SetPassword", "Confirm", "Withdraw"]);
    // a change that has been asked for is made, and that is said
    t.sys.ident = Some((1001, 100));
    t.sys.interrupt_request = Some("SetPassword");
    t.sys.answers = [(Confirmed, 0), (PasswordSet, 0)].into();
    t.sys.typed = answer(3);
    let (status, out) = t.run(line);
    assert_eq!(status, INTERRUPTED, "{out}");
    assert!(out.ends_with("passwd: the password is changed\n"), "{out}");
}

#[test]
fn what_was_typed_ahead_of_a_question_that_did_not_come_is_thrown_away() {
    use authproto::Status;
    let mut t = T::new();
    let answers = |n: usize| (0..n).map(|_| Ok(Some("correct horse".into()))).collect();
    for refused in [
        Status::WrongPassword,
        Status::Locked,
        Status::Busy,
        Status::Denied,
    ] {
        t.sys.answers = [(refused, 0)].into();
        t.sys.typed = answers(1);
        t.run("passwd");
    }
    t.sys.typed = answers(1); // and no answer from the login service
    t.run("passwd");
    assert_eq!(std::mem::take(&mut t.sys.asked_and_worked), [false; 5]);
    t.sys.answers = [(Status::Confirmed, 0), (Status::PasswordSet, 0)].into();
    t.sys.typed = answers(3);
    t.out("passwd; echo more");
    assert_eq!(t.sys.asked_and_worked, [true]);
}

#[test]
fn userdel_leaves_the_decision_to_the_login_service() {
    use authproto::Status;
    let mut t = T::new();
    t.sys.login = Some((Status::Denied, 0));
    t.fails("userdel bob", 1, "only root");
    assert_eq!(t.sys.asked, ["DeleteUser { user: \"bob\" }"]);
    t.sys.login = Some((Status::SignedIn, 0));
    t.fails("userdel bob", 1, "is signed in, or has programs running");
    t.sys.login = Some((Status::SystemAccount, 0));
    t.fails("userdel root", 1, "of the system");
    t.sys.login = Some((Status::NoSuchUser, 0));
    t.fails("userdel nobody", 1, "no such account");
    t.sys.login = Some((Status::AccountDone, 1001));
    assert!(t.out("userdel bob").contains("still belong to uid 1001"));
    t.sys.login = Some((Status::AccountUnfinished, 1001));
    let r = t.out("userdel bob");
    assert!(
        r.contains("not in all files yet") && r.contains("uid 1001"),
        "{r}"
    );
    t.sys.login = None;
    t.fails("userdel bob", 1, "no way to the login service");
    t.fails("userdel", 2, "usage: userdel NAME");
}

#[test]
fn accounts_are_changed_at_the_terminal_only() {
    let mut t = T::new();
    t.sys.ident = Some((0, 0));
    t.sys.login = Some((authproto::Status::AccountDone, 1002));
    t.out("echo 'useradd carol' > /add.sh");
    t.out("echo carol > /names");
    for name in ["useradd", "userdel", "passwd"] {
        let bg = "cannot run in the background";
        let apart = "cannot be redirected or part of a pipeline (it changes the accounts";
        let errors = "cannot have its error messages redirected";
        let inside = "is not supported inside $(...)";
        for (line, why) in [
            (format!("{name} carol &"), bg),
            (format!("echo x | {name} carol &"), bg),
            (format!("{name} carol | cat"), apart),
            (format!("echo x | {name} carol"), apart),
            (format!("echo x | {name} carol | cat"), apart),
            (format!("{name} carol > /made"), apart),
            (format!("{name} carol >> /made"), apart),
            (format!("{name} carol < /names"), apart),
            (format!("{name} carol 2> /made"), errors),
            (format!("echo $({name} carol)"), inside),
            (format!("X=$({name} carol)"), inside),
            (format!("C={name}; $C carol | cat"), apart),
        ] {
            let out = t.run(&line).1;
            assert!(out.contains(why), "{line}: {out}");
        }
    }
    // nor through a script whose output goes elsewhere
    for line in [
        "sh /add.sh | cat",
        "sh /add.sh > /log",
        "echo $(sh /add.sh)",
    ] {
        let out = t.run(line).1;
        assert!(
            out.contains("'useradd' is not supported inside"),
            "{line}: {out}"
        );
    }
    // no password was asked for, nothing was put to the login service, no file was made
    assert_eq!(t.sys.asked, [""; 0]);
    assert!(t.sys.stat("/made").is_err());
    // a script that is run at the terminal can do it
    t.sys.typed = ["correct horse"; 2].map(|l| Ok(Some(l.to_string()))).into();
    assert!(t.out("sh /add.sh").contains("carol can sign in now"));
    assert_eq!(t.sys.asked.len(), 1);
}
