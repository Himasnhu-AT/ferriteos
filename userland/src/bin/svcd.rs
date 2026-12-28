//! The service manager: it runs the programs that files in [DIR] describe (units, see `libs/units`), and
//! starts, stops and restarts them.
//!
//! The kernel starts it, and starts it again when it ends. Handle 0 is good for finding one service, the way
//! to the login service that whoever starts that one leaves for this program ([MANAGER_SERVICE]). Until it
//! is there nothing happens, and when the login service ends every unit does, because the file service their
//! sessions are at has gone or goes with it; then the wait starts again.
//!
//! This program holds nothing that lets it act as somebody. For each start of a unit it asks the login
//! service for a file-service session of the account that the unit names, which it gets if root has listed
//! the account in [units::accounts::FILE]. The unit files it reads with an identity of its own, which owns
//! nothing. A unit's process is started as that account, at the head of a job of its own, by way of
//! `unitrun`, which gives up what the unit is not to have.
//!
//! What root's shell asks comes over a capability that the login service lends a live session of root's, so
//! nothing else is looked at here than the badge. The requests are those of `units::wire`.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::{format, string::String, vec, vec::Vec};
use authd::units::only_roots;
use authproto::{MANAGER_SERVICE, SESSION_BADGE_BASE, Status};
use fsproto::wire::{ENOENT, O_READ, status_msg};
use linked_list_allocator::LockedHeap;
use units::wire::{MAX_MSG, MAX_WHY, Reply, Request, Shown, Told};
use units::{Action, Failure, Manager, Origin, Problem, State, Unit};
use userland::fs::{Fs, FsError, Res};
use userland::*;

const HEAP_SIZE: usize = 1024 * 1024;
const REGISTRY: u64 = 0;
/// Where the files of units are. The directory and the files must be root's, and nobody else's to write.
const DIR: &str = "/etc/units";
/// Most names of the directory that are looked at.
const MAX_FILES: u32 = 256;
/// The parts of the system that will be units some day. A file cannot take their names.
const SYSTEM: [&str; 5] = ["vfsd", "authd", "auditd", "deskd", "svcd"];
const PART_OF_THE_SYSTEM: &str =
    "part of the system; the service manager cannot start or stop it yet";
/// How long to wait between looks for the login service, and for anything that no message tells of.
const LOOK_MS: u64 = 1000;
/// The same while a unit starts, runs or stops: how late its end is noticed at most.
const TICK_MS: u64 = 100;
/// When a unit that got no session, through no fault of its own, tries again.
const ROOM_MS: u64 = 2000;
/// How long the login service has to take a request, and to answer (it may be hashing a password).
const SEND_MS: u64 = 10_000;
const ANSWER_MS: u64 = 60_000;
/// How long root's shell has to take an answer.
const REPLY_MS: u64 = 500;
const PAGES_PER_MIB: u64 = 256;
const SIGTERM: u64 = 15;

#[global_allocator]
static ALLOC: LockedHeap = LockedHeap::empty();

#[unsafe(link_section = ".bss.heap")]
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

/// What the login service says to a request.
enum Answer {
    Granted {
        session: u64,
        uid: u32,
        home: String,
        cap: u64,
    },
    Refused(Status),
    /// None, or one that makes no sense.
    Failed,
}

/// Puts a request to the login service, which sends its answer to `reply`.
fn ask(authd: u64, req: &authproto::Request, reply: u64) -> Answer {
    let mut m = [0u8; authproto::MAX_MSG];
    let Ok(n) = req.encode(&mut m) else {
        return Answer::Failed;
    };
    let tx = cap_derive(reply, R_SEND | R_GRANT);
    if tx < 0 {
        return Answer::Failed;
    }
    let sent = send_timeout(authd, &m[..n], tx as u64, SEND_MS);
    cap_close(tx as u64);
    if sent != 0 {
        return Answer::Failed;
    }
    let (n, cap) = recv_reply(reply, &mut m, ANSWER_MS);
    let answer = authproto::Reply::decode(&m[..n.max(0) as usize]);
    match answer {
        Ok(r) if r.status == Status::Ok && cap >= 0 => Answer::Granted {
            session: r.value,
            uid: r.uid,
            home: r.home.into(),
            cap: cap as u64,
        },
        other => {
            if cap >= 0 {
                cap_close(cap as u64);
            }
            match other {
                Ok(r) if r.status != Status::Ok => Answer::Refused(r.status),
                _ => Answer::Failed,
            }
        }
    }
}

/// [ask] with an endpoint for this answer alone.
fn ask_once(authd: u64, req: &authproto::Request) -> Answer {
    let ep = ep_create();
    if ep < 0 {
        return Answer::Failed;
    }
    let a = ask(authd, req, ep as u64);
    cap_close(ep as u64);
    a
}

/// Why a unit cannot have a session, and whether asking again without anybody's doing is of no use.
fn refusal(status: Status, user: &str) -> (String, bool) {
    let file = units::accounts::FILE;
    match status {
        Status::NotListed => (format!("{user} is not in {file}"), true),
        Status::BadList => (
            format!("{file} is of no use (the login service says why on the console)"),
            true,
        ),
        Status::SystemAccount => (format!("{user} is an account of the system"), true),
        Status::NoSuchUser => (format!("there is no account {user}"), true),
        _ => ("the login service gave it no session".into(), false),
    }
}

/// Text for a table: what does not fit is cut off, and what is not printable ASCII is shown as `?`.
fn shown(s: &str) -> String {
    let plain = |c: char| if (' '..='~').contains(&c) { c } else { '?' };
    s.chars().map(plain).take(MAX_WHY).collect()
}

fn problem(p: &Problem) -> String {
    match p {
        Problem::Needs(n) => format!("needs {n}, which is not there or cannot run"),
        Problem::Circle => "needs itself, directly or through others".into(),
        Problem::With(n) => format!("cannot run with {n}"),
        Problem::NameTaken => "there is a unit of this name".into(),
        Problem::TooMany => format!("there are {} units already", units::MAX_UNITS),
    }
}

/// The process of a unit, and what goes with it.
struct Run {
    name: String,
    pid: i64,
    uid: u32,
    /// Its session at the file service.
    session: u64,
    /// The badge of its messages to this program.
    badge: u64,
}

/// What is said about a unit besides its state.
#[derive(Default)]
struct Note {
    name: String,
    why: String,
    /// The session that asked for the start or stop that is under way.
    by: Option<u64>,
}

struct Units {
    list: Manager,
    /// Units that cannot be managed, with the reason.
    bad: Vec<(String, String)>,
    runs: Vec<Run>,
    notes: Vec<Note>,
    /// The next run's badge. They are far below those of sessions.
    next_badge: u64,
    /// The list is to be replaced once what is not in the next one has stopped: that, and which units
    /// with another text are to stay stopped.
    next: Option<(Vec<(String, Unit)>, Vec<(String, String)>, Vec<String>)>,
}

struct Service {
    authd: u64,
    /// Where requests arrive, and what units say.
    ep: u64,
    files: Fs,
    units: Units,
}

/// Reads a file that is root's word (see [only_roots]) and not a link to one. Only root can put another in
/// its place between the two looks, because the directory is root's.
fn roots_file(fs: &Fs, path: &str, most: usize) -> Result<Vec<u8>, String> {
    let said = |FsError(e)| String::from(status_msg(e));
    if fs.lstat(path).map_err(said)?.kind != b'-' {
        return Err("not a plain file".into());
    }
    let file = fs.open(path, O_READ).map_err(said)?;
    let st = file.stat().map_err(said)?;
    let (_, uid) = file.ident().map_err(said)?;
    if !only_roots(st.kind, false, st.mode, uid) {
        return Err("not a plain file that only root can change".into());
    }
    let mut text = vec![0; most + 1];
    let n = file.read(0, &mut text).map_err(said)?;
    text.truncate(n);
    Ok(text)
}

/// What is in the directory: the units, and those whose file is of no use, with the reason.
type Found = (Vec<(String, Unit)>, Vec<(String, String)>);

fn look(fs: &Fs) -> Result<Found, String> {
    let said = |FsError(e)| format!("{DIR}: {}", status_msg(e));
    let (mut good, mut bad) = (Vec::new(), Vec::new());
    let st = match fs.lstat(DIR) {
        Err(FsError(ENOENT)) => return Ok((good, bad)),
        r => r.map_err(said)?,
    };
    let (uid, _) = fs.owner(DIR).map_err(said)?;
    if !only_roots(st.kind, true, st.mode, uid) {
        return Err(format!(
            "{DIR} is not a directory that only root can change"
        ));
    }
    for i in 0.. {
        let Some(file) = fs.read_dir(DIR, i).map_err(said)? else {
            break;
        };
        if i == MAX_FILES {
            uprintln!("svcd: {DIR} has more than {MAX_FILES} files; the others are left out");
            break;
        }
        let file = file.as_str();
        let Some(name) = units::name_of_file(file) else {
            if file.ends_with(".unit") {
                uprintln!("svcd: {DIR}/{}: not a name for a unit", shown(file));
            }
            continue;
        };
        let name = String::from(name);
        if SYSTEM.contains(&&*name) {
            uprintln!("svcd: {DIR}/{file}: the name belongs to a part of the system");
            continue;
        }
        let text = roots_file(fs, &format!("{DIR}/{file}"), units::MAX_BYTES);
        match text.map(|t| Unit::parse(&t, Origin::Disk)) {
            Ok(Ok(unit)) => good.push((name, unit)),
            Ok(Err(e)) => bad.push((name, format!("line {}: {:?}", e.line, e.kind))),
            Err(why) => bad.push((name, why)),
        }
    }
    Ok((good, bad))
}

impl Units {
    fn note(&mut self, name: &str) -> &mut Note {
        let at = self.notes.iter().position(|n| n.name == name);
        let at = at.unwrap_or_else(|| {
            self.notes.push(Note {
                name: name.into(),
                ..Note::default()
            });
            self.notes.len() - 1
        });
        &mut self.notes[at]
    }

    fn set(&mut self, good: Vec<(String, Unit)>, mut bad: Vec<(String, String)>) {
        let (list, not) = Manager::new(good);
        bad.extend(not.iter().map(|(n, p)| (n.clone(), problem(p))));
        for (name, why) in &bad {
            uprintln!("svcd: {name} cannot run: {}", shown(why));
        }
        let old = core::mem::replace(&mut self.list, list);
        self.list.go_on_from(old);
        self.bad = bad;
        let known = |n: &Note| self.list.find(&n.name).is_some();
        self.notes.retain(known);
    }

    fn row(&self, index: usize) -> Option<(String, Shown, String)> {
        if let Some(name) = SYSTEM.get(index) {
            return Some(((*name).into(), Shown::System, PART_OF_THE_SYSTEM.into()));
        }
        let i = index - SYSTEM.len();
        if i >= self.list.len() {
            let (name, why) = self.bad.get(i - self.list.len())?;
            return Some((name.clone(), Shown::Bad, why.clone()));
        }
        let name = self.list.name(i);
        let note = self.notes.iter().find(|n| n.name == name);
        let why = note.map_or(String::new(), |n| n.why.clone());
        let ended = |status: Option<u64>| match status {
            Some(n) if why.is_empty() => format!("ended with status {n}"),
            Some(n) => format!("ended with status {n}: {why}"),
            None => why.clone(),
        };
        let pid = self
            .runs
            .iter()
            .find(|r| r.name == name)
            .map_or(0, |r| r.pid);
        let user = self.list.unit(i).user.as_deref().unwrap_or("-");
        let (state, why) = match self.list.state(i) {
            State::Down if !self.list.wanted(i) => (Shown::Stopped, String::new()),
            State::Down => (
                Shown::Waiting,
                match self.list.waits_for(i) {
                    Some(n) => format!("for {}", self.list.name(n)),
                    None => String::new(),
                },
            ),
            State::Starting(_) => (Shown::Starting, format!("pid {pid}, as {user}")),
            State::Up => (Shown::Running, format!("pid {pid}, as {user}")),
            State::Stopping { .. } => (Shown::Stopping, format!("pid {pid}, as {user}")),
            State::Pausing(_) => (Shown::Pausing, why),
            State::Finished => (Shown::Finished, String::new()),
            State::Failed(Failure::Once(status)) => (Shown::Failed, ended(status)),
            State::Failed(Failure::TooOften(status)) => {
                (Shown::Failed, format!("again and again; {}", ended(status)))
            }
        };
        Some((name.into(), state, why))
    }
}

impl Service {
    fn start(&mut self, i: usize, now: u64) {
        let name = String::from(self.units.list.name(i));
        let unit = self.units.list.unit(i).clone();
        // every unit from the disk names an account
        let user = unit.user.clone().unwrap_or_default();
        let badge = self.units.next_badge;
        self.units.next_badge += 1;
        let request = authproto::Request::UnitSession {
            unit: &name,
            user: &user,
        };
        let (why, for_good) = match ask_once(self.authd, &request) {
            Answer::Granted {
                session,
                uid,
                cap,
                home: _,
            } => {
                let pid = self.spawn(&unit, cap, badge, uid);
                cap_close(cap);
                if pid >= 0 {
                    let note = self.units.note(&name);
                    note.why.clear();
                    let by = note.by.take();
                    unit_record(true, &name, pid, uid, by);
                    self.units.runs.push(Run {
                        name,
                        pid,
                        uid,
                        session,
                        badge,
                    });
                    return;
                }
                self.end_session(session);
                (format!("cannot start a process (error {pid})"), false)
            }
            Answer::Refused(Status::UnitsFull) => {
                self.units.note(&name).why = "as many units run as there can be".into();
                self.units.list.postpone(i, now + ROOM_MS);
                return;
            }
            Answer::Refused(status) => refusal(status, &user),
            Answer::Failed => {
                // no fault of the unit's
                self.units.note(&name).why = "the login service does not answer".into();
                self.units.list.postpone(i, now + ROOM_MS);
                return;
            }
        };
        uprintln!("svcd: {name} was not started: {why}");
        let note = self.units.note(&name);
        note.why = why;
        // the next try is nobody's request
        note.by = None;
        if for_good {
            self.units.list.refused(i);
        } else {
            self.units.list.could_not_start(i, now);
        }
    }

    fn spawn(&self, unit: &Unit, files: u64, badge: u64, uid: u32) -> i64 {
        let tell = cap_derive_badged(self.ep, R_SEND | R_GRANT, badge);
        if tell < 0 {
            return tell;
        }
        let pages = format!("{}", u64::from(unit.memory_mib) * PAGES_PER_MIB);
        let processes = format!("{}", unit.processes);
        let mut args = vec![&*pages, &*processes];
        args.extend(unit.run.iter().map(String::as_str));
        let caps = [(files, R_SEND), (tell as u64, R_SEND)];
        let pid = if unit.network {
            spawn_caps_user("unitrun", &args, &caps, uid)
        } else {
            spawn_caps_user_nonet("unitrun", &args, &caps, uid)
        };
        cap_close(tell as u64);
        pid
    }

    fn end_session(&self, session: u64) {
        let request = authproto::Request::EndUnit { session };
        if !matches!(
            ask_once(self.authd, &request),
            Answer::Refused(Status::LoggedOut)
        ) {
            uprintln!("svcd: the login service did not end the session of a unit");
        }
    }

    fn act(&mut self, now: u64) {
        while let Some(action) = self.units.list.next(now) {
            let pid = |i: usize| {
                let name = self.units.list.name(i);
                self.units
                    .runs
                    .iter()
                    .find(|r| r.name == name)
                    .map(|r| r.pid)
            };
            match action {
                Action::Start(i) => self.start(i, now),
                Action::Ask(i) => {
                    if let Some(pid) = pid(i) {
                        kill_signal(pid, SIGTERM);
                    }
                }
                Action::Kill(i) => {
                    if let Some(pid) = pid(i) {
                        kill_job(pid);
                    }
                }
            }
        }
    }

    /// Collects the units whose first process has ended. Nothing of a unit goes on without that one.
    fn collect(&mut self, now: u64) {
        loop {
            let (pid, status) = wait_timeout(0);
            if pid < 0 {
                return;
            }
            let Some(at) = self.units.runs.iter().position(|r| r.pid == pid) else {
                continue;
            };
            let run = self.units.runs.swap_remove(at);
            kill_job(pid);
            self.end_session(run.session);
            let by = self.units.note(&run.name).by;
            unit_record(false, &run.name, pid, run.uid, by);
            if let Some(i) = self.units.list.find(&run.name) {
                self.units.list.ended(i, status as u64, now);
                // whoever asked for a restart asked for the start that comes now, too
                if !self.units.list.wanted(i) {
                    self.units.note(&run.name).by = None;
                }
                if let State::Failed(_) | State::Pausing(_) = self.units.list.state(i) {
                    let note = self.units.note(&run.name);
                    if note.why.is_empty() {
                        note.why = format!("ended with status {status}");
                    }
                    uprintln!("svcd: {}: {}", run.name, shown(&note.why));
                }
            }
        }
    }

    /// The list with what is in the directory now takes the place of the last one when all that is not the
    /// same in both has stopped.
    fn replace(&mut self) {
        let Some((good, ..)) = &self.units.next else {
            return;
        };
        let list = &self.units.list;
        let runs = &self.units.runs;
        let goes_on = |name: &str| {
            let old = list.find(name).map(|i| list.unit(i));
            good.iter().any(|(n, u)| n == name && Some(u) == old)
        };
        if runs.iter().any(|r| !goes_on(&r.name)) {
            return;
        }
        if let Some((good, bad, stopped)) = self.units.next.take() {
            self.units.set(good, bad);
            for name in stopped {
                if let Some(i) = self.units.list.find(&name) {
                    self.units.list.stop(i);
                }
            }
        }
    }

    fn reload(&mut self) -> Result<(), String> {
        let (good, bad) = look(&self.files)?;
        let list = &mut self.units.list;
        // one whose file has changed is stopped for the change, and stays stopped only if it was before
        let mut stopped = match self.units.next.take() {
            Some((.., stopped)) => stopped,
            None => Vec::new(),
        };
        for i in 0..list.len() {
            let name = list.name(i);
            if good.iter().any(|(n, u)| n == name && u == list.unit(i)) {
                continue;
            }
            if !list.wanted(i) {
                stopped.push(name.into());
            }
            list.stop(i);
        }
        self.units.next = Some((good, bad, stopped));
        Ok(())
    }

    /// Does what the session `by` asks and says what came of it.
    fn request(&mut self, r: &Request, by: u64, now: u64) -> Result<(), String> {
        let (Request::Start { name } | Request::Stop { name } | Request::Restart { name }) = *r
        else {
            return self.reload();
        };
        if SYSTEM.contains(&name) {
            return Err(PART_OF_THE_SYSTEM.into());
        }
        if self.units.next.is_some() {
            return Err("the units are being read again; try once more".into());
        }
        let Some(i) = self.units.list.find(name) else {
            let bad = self.units.bad.iter().find(|(n, _)| n == name);
            return Err(bad.map_or(String::new(), |(_, why)| why.clone()));
        };
        let running = self.units.runs.iter().any(|r| r.name == name);
        let note = self.units.note(name);
        match r {
            // it does so already
            Request::Start { .. } if running => {}
            Request::Stop { .. } if !running => note.by = None,
            _ => note.by = Some(by),
        }
        match r {
            Request::Start { .. } => self.units.list.start(i),
            Request::Stop { .. } => self.units.list.stop(i),
            _ => self.units.list.restart(i),
        }
        self.act(now);
        // what is refused at once is said at once
        match self.units.list.state(i) {
            State::Failed(_) if !matches!(r, Request::Stop { .. }) => {
                Err(self.units.note(name).why.clone())
            }
            _ => Ok(()),
        }
    }

    fn answer(&mut self, msg: &[u8], reply: u64, by: u64, now: u64) {
        let mut m = [0u8; MAX_MSG];
        let n = match Request::decode(msg) {
            Ok(Request::Unit { index }) => match self.units.row(index as usize) {
                Some((name, state, why)) => Reply::Unit {
                    name: &name,
                    shown: state,
                    why: &shown(&why),
                }
                .encode(&mut m),
                None => Reply::NoSuchUnit.encode(&mut m),
            },
            Ok(r) => match self.request(&r, by, now) {
                Ok(()) => Reply::Done.encode(&mut m),
                Err(why) if why.is_empty() => Reply::NoSuchUnit.encode(&mut m),
                Err(why) => Reply::Refused { why: &shown(&why) }.encode(&mut m),
            },
            Err(_) => Reply::Refused {
                why: "not a request",
            }
            .encode(&mut m),
        };
        if let Ok(n) = n {
            send_timeout(reply, &m[..n], NO_CAP, REPLY_MS);
        }
    }

    /// A unit's process says something.
    fn told(&mut self, msg: &[u8], badge: u64, now: u64) {
        let Some(run) = self.units.runs.iter().find(|r| r.badge == badge) else {
            return; // of a run that is over
        };
        let name = run.name.clone();
        match Told::decode(msg) {
            Ok(Told::Ready) => {
                if let Some(i) = self.units.list.find(&name) {
                    self.units.list.ready(i, now);
                }
            }
            Ok(Told::NotRun { why }) => self.units.note(&name).why = why.into(),
            Err(_) => {}
        }
    }

    /// Runs the units until the login service has gone.
    fn serve(&mut self) {
        loop {
            let now = uptime_ms();
            self.collect(now);
            self.replace();
            self.act(now);
            if peer_dead(self.authd) != 0 {
                return;
            }
            let busy = !self.units.runs.is_empty() || self.units.next.is_some();
            let tick = if busy { TICK_MS } else { LOOK_MS };
            let until = self.units.list.wake_at().unwrap_or(u64::MAX);
            let wait = until.saturating_sub(uptime_ms()).clamp(1, tick);
            let mut m = [0u8; 256];
            let (n, cap, badge) = recv_full(self.ep, &mut m, wait);
            if n < 0 {
                continue;
            }
            let msg = &m[..n as usize];
            let now = uptime_ms();
            // the badge says whether a session of root's asks or a unit tells something
            if badge >= SESSION_BADGE_BASE && cap >= 0 {
                self.answer(msg, cap as u64, badge - SESSION_BADGE_BASE, now);
            } else if badge != 0 {
                self.told(msg, badge, now);
            }
            if cap >= 0 {
                cap_close(cap as u64);
            }
        }
    }

    /// Everything that was started ends, without being asked: what it works on is gone.
    fn kill_all(&mut self) {
        for run in &self.units.runs {
            kill_job(run.pid);
        }
        while !self.units.runs.is_empty() {
            let (pid, _) = wait_timeout(LOOK_MS);
            if let Some(at) = self.units.runs.iter().position(|r| r.pid == pid) {
                let run = self.units.runs.swap_remove(at);
                unit_record(false, &run.name, pid, run.uid, None);
            } else if pid < 0 && pid != ETIMEDOUT {
                return; // no children
            }
        }
    }
}

/// A file-service session of this program's own.
fn own_files(authd: u64) -> Option<(Fs, u64)> {
    let Answer::Granted { cap, .. } = ask_once(authd, &authproto::Request::ManagerFiles) else {
        return None;
    };
    let fs: Res<Fs> = Fs::connect(cap);
    match fs {
        Ok(fs) => Some((fs, cap)),
        Err(_) => {
            cap_close(cap);
            None
        }
    }
}

/// Works with the login service `authd` until it has gone. False: it could not be worked with. `stopped` has
/// the units that root stopped while there was another login service, and gets those of this one.
fn work(authd: u64, stopped: &mut Vec<String>) -> bool {
    let ep = ep_create();
    if ep < 0 {
        return false;
    }
    let ep = ep as u64;
    // units of a service manager before this one have ended with it; the login service forgets them now
    let known = matches!(
        ask(authd, &authproto::Request::Manage, ep),
        Answer::Refused(Status::ManagerHere)
    );
    let Some((files, cap)) = known.then(|| own_files(authd)).flatten() else {
        cap_close(ep);
        return false;
    };
    let mut service = Service {
        authd,
        ep,
        files,
        units: Units {
            list: Manager::new(Vec::new()).0,
            bad: Vec::new(),
            runs: Vec::new(),
            notes: Vec::new(),
            next_badge: 1,
            next: None,
        },
    };
    match look(&service.files) {
        Ok((good, bad)) => {
            uprintln!("svcd: {} units in {DIR}", good.len() + bad.len());
            service.units.set(good, bad);
        }
        Err(why) => uprintln!("svcd: no units: {why}"),
    }
    let list = &mut service.units.list;
    for name in stopped.drain(..) {
        if let Some(i) = list.find(&name) {
            list.stop(i);
        }
    }
    service.serve();
    let list = &service.units.list;
    let by_root = |i: &usize| {
        let ended = matches!(list.state(*i), State::Down | State::Stopping { .. });
        ended && !list.wanted(*i)
    };
    stopped.extend((0..list.len()).filter(by_root).map(|i| list.name(i).into()));
    service.kill_all();
    service.files.close();
    cap_close(cap);
    cap_close(ep);
    true
}

/// The kernel lets this program start units as people's accounts and nothing else, whatever it is told.
#[cfg(feature = "selftest")]
fn held_to_units() {
    const EPERM: i64 = -1;
    let as_user = |name, uid| spawn_user(name, &[], NO_CAP, 0, uid);
    let refused = [
        as_user("unitrun", 0),
        as_user("unitrun", authproto::AUTHD_UID),
        as_user("unitrun", 10_000),
        as_user("sh", 1000),
        spawn_args("unitrun", &[], NO_CAP, 0),
        spawn_args("installer", &[], NO_CAP, 0),
        fork(),
        exec_embedded("sh", &[]),
    ];
    if refused.iter().any(|r| *r != EPERM) {
        uprintln!("svcd: it can start more than units: {refused:?}");
        exit(1)
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    // SAFETY: HEAP is a private static handed to the allocator exactly once, before any allocation.
    unsafe { ALLOC.lock().init((&raw mut HEAP).cast::<u8>(), HEAP_SIZE) };
    #[cfg(feature = "selftest")]
    held_to_units();
    // said once for each login service that cannot be worked with
    let mut said = false;
    let mut stopped = Vec::new();
    loop {
        let authd = service_connect(REGISTRY, MANAGER_SERVICE);
        if authd >= 0 {
            let worked = work(authd as u64, &mut stopped);
            cap_close(authd as u64);
            if !worked && !said {
                uprintln!("svcd: the login service cannot be worked with; trying again");
            }
            said = !worked;
        }
        sleep_ms(LOOK_MS);
    }
}
