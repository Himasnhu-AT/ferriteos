//! `deskd`: the desktop's session daemon in EL0.
//!
//! Started by the kernel at boot with two stream capabilities: handle 0 is the pipe the desktop
//! sends [`ToDeskd`] frames on, handle 1 the pipe it reads [`FromDeskd`] frames from. Handle 2 is the
//! service registry, where the login service is registered. The daemon
//! starts the file service, runs the installer (the system files and the accounts), starts the
//! login service authd and says [`FromDeskd::Ready`].
//!
//! It checks no passwords itself: a sign-in at the desktop (`Auth`) is put to authd, the same
//! service and the same /etc/shadow as the text login, and a granted one comes back as
//! file-service sessions that authd bound to the user's identity. On `Start` the daemon starts
//! `sh -t HOME` with one of them and two pipes for the terminal, and relays: keystrokes to the
//! shell, the shell's output to the desktop. The desktop's file manager and editor send file
//! requests that the daemon carries out in the other session of the same user. The shell runs as
//! the user's uid and heads a job of its own. On `Stop`, on a new `Start` and when the shell ends,
//! that whole job is killed (background programs and what they started included), the shell is
//! collected and the user's identity is revoked. The file service lives for the whole boot, so
//! files survive log-outs.
//!
//! A frame that does not decode ends the daemon: a stream that is out of step cannot be trusted.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::{string::String, vec, vec::Vec};
use authd::userdb::UserDb;
use authproto::{AUTHD_BADGE, AUTHD_GID, AUTHD_UID, BOOT_MSG, MAX_MSG, Reply, Request, Status};
use deskproto::files::{Files, Ident, UserFs};
use deskproto::session::{Drained, PUMP_BUDGET, drain};
use deskproto::{
    AuthReply, Framer, FromDeskd, FsRep, MAX_USERS, Message, SetupReply, ToDeskd, chunks,
};
use fsproto::wire::*;
use linked_list_allocator::LockedHeap;
use userland::fs::{Control, Fs, FsError};
use userland::*;

const HEAP_SIZE: usize = 1024 * 1024;
// every account that can sign in has its place in the list
const _: () = assert!(authd::userdb::MAX_SIGN_INS <= MAX_USERS);
const CMD_IN: u64 = 0;
const EVENTS_OUT: u64 = 1;
/// The service registry.
const REGISTRY: u64 = 2;
/// How long the daemon waits for the desktop between looks at the shell's output.
const TICK_MS: u64 = 10;
/// How long it waits between looks at its services while nobody is signed in.
const IDLE_TICK_MS: u64 = 200;
/// How long the last output of a shell that has ended is waited for. Its job has been killed by
/// then, so this is the time those processes take to die.
const LAST_OUTPUT_MS: u64 = 500;
/// How often the audit service is started before the daemon gives up on it.
const MAX_AUDITD_STARTS: u32 = 5;
/// In place of the pid of a service that does not run (wait_timeout has other negative results).
const NOBODY: i64 = i64::MIN;
const INSTALLER_BADGE: u64 = 1;
/// The badge the daemon reads the account names with, before authd takes over.
const READER_BADGE: u64 = 2;
/// How long to wait for authd to take a request, and for its answer (one Argon2 hash and more).
const AUTHD_SEND_MS: u64 = 10_000;
const AUTHD_ANSWER_MS: u64 = 60_000;

#[global_allocator]
static ALLOC: LockedHeap = LockedHeap::empty();

#[unsafe(link_section = ".bss.heap")]
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

fn die(why: &str) -> ! {
    uprintln!("deskd: {why}");
    exit(1)
}

fn send(m: &FromDeskd) {
    let Ok(bytes) = m.encode() else {
        die("a message does not fit a frame")
    };
    if stream_write_all(EVENTS_OUT, &bytes).is_err() {
        // the desktop closed the pipe: nobody is left to serve
        exit(0)
    }
}

fn fail(session: u32, why: &str) {
    uprintln!("deskd: {why}");
    send(&FromDeskd::Fail {
        session,
        why: String::from(why),
    });
}

/// Overwrites a password that has done its job.
fn wipe(b: &mut [u8]) {
    b.fill(0);
    core::hint::black_box(b);
}

/// What authd answered. `cap` is the session capability of a granted login, owned by the receiver.
enum Answer {
    Granted {
        session: u64,
        uid: u32,
        home: String,
        cap: u64,
    },
    Refused(Status, u64),
    Account {
        name: String,
        gid: u32,
        signs_in: bool,
    },
    /// No answer, or one that does not make sense.
    Failed,
}

fn ask(authd: u64, req: &Request) -> Answer {
    let reply_ep = ep_create();
    if reply_ep < 0 {
        return Answer::Failed;
    }
    let reply_ep = reply_ep as u64;
    let tx = cap_derive(reply_ep, R_SEND | R_GRANT);
    if tx < 0 {
        cap_close(reply_ep);
        return Answer::Failed;
    }
    let mut m = [0u8; MAX_MSG];
    let sent = match req.encode(&mut m) {
        Ok(n) => send_timeout(authd, &m[..n], tx as u64, AUTHD_SEND_MS),
        Err(_) => -1,
    };
    wipe(&mut m);
    cap_close(tx as u64);
    if sent < 0 {
        cap_close(reply_ep);
        return Answer::Failed;
    }
    let mut b = [0u8; MAX_MSG];
    // ends at once if authd dies before it has answered
    let (n, cap) = recv_reply(reply_ep, &mut b, AUTHD_ANSWER_MS);
    cap_close(reply_ep);
    if n < 0 {
        return Answer::Failed;
    }
    let a = match Reply::decode(&b[..n as usize]) {
        Ok(r) if r.status == Status::Ok && cap >= 0 => {
            return Answer::Granted {
                session: r.value,
                uid: r.uid,
                home: String::from(r.home),
                cap: cap as u64,
            };
        }
        Ok(r) if r.status != Status::Ok => match r.as_account() {
            Some((name, gid, signs_in)) => Answer::Account {
                name: String::from(name),
                gid,
                signs_in,
            },
            None => Answer::Refused(r.status, r.value),
        },
        _ => Answer::Failed,
    };
    if cap >= 0 {
        cap_close(cap as u64); // a capability that came with a refusal is not wanted
    }
    a
}

fn logout(authd: u64, session: u64) {
    if !matches!(
        ask(authd, &Request::Logout { session }),
        Answer::Refused(Status::LoggedOut, _)
    ) {
        uprintln!("deskd: cannot revoke the session identity");
    }
}

/// A sign-in that authd granted and that no session has been started for yet.
struct Grant {
    /// The identity of the sign-in request, and of the session it is for.
    id: u32,
    /// authd's name for the login session.
    login: u64,
    uid: u32,
    home: String,
    /// File-service sessions of the user: one for the shell, one for the daemon.
    shell_cap: u64,
    fs_cap: u64,
}

struct Session {
    /// The identity the desktop gave the session; every message about it carries this.
    id: u32,
    shell: i64,
    /// authd's name for the login session both file-service sessions belong to.
    login: u64,
    /// The identity the user's file requests run under (a second session next to the shell's).
    fs: Fs,
    /// The capability `fs` was connected with.
    fs_cap: u64,
    /// What the desktop's file requests are served with.
    files: Files,
    /// Handle of the pipe the shell reads, and of the one it prints to.
    to_shell: u64,
    from_shell: u64,
    /// Keystrokes the pipe did not take yet.
    pending: Vec<u8>,
}

struct Daemon {
    /// Send capability for authd's requests.
    authd: u64,
    vfsd: i64,
    /// The file service keeps its files on the disk.
    persistent: bool,
    /// The file service runs in memory in the place of a disk that cannot be used: there is no
    /// first password to set on it.
    fallback: bool,
    authd_pid: i64,
    /// The audit service's pid, and the capability it is started with.
    auditd: (i64, u64),
    auditd_starts: u32,
    /// (name, primary group) of the accounts, for telling the desktop who signed in.
    groups: Vec<(String, u32)>,
    /// What the login screen starts with.
    setup: bool,
    users: Vec<String>,
    grant: Option<Grant>,
    session: Option<Session>,
}

/// Starts the file service on `ep` and connects to its control channel. With `disk` the files are
/// kept on the block device. A disk the service refuses to use is left alone, and the daemon ends
/// after telling the desktop: the accounts are on that disk, so a file service in memory would be a
/// system without a password, open to whoever is at the screen. Only a build with the development
/// accounts goes on in memory. Returns the service, the channel and whether it is on disk.
fn file_service(ep: u64, root: u64, mut disk: bool) -> (i64, Control, bool) {
    let start = |disk: bool| {
        let args: &[&str] = if disk { &["--disk"] } else { &[] };
        let pid = spawn_args("vfsd", args, ep, R_RECV | R_SEND | R_GRANT);
        if pid < 0 {
            die("cannot start the file service")
        }
        pid
    };
    let mut vfsd = start(disk);
    let t0 = uptime_ms();
    loop {
        // the service takes its first request once the disk is mounted or formatted
        if let Ok(control) = Control::connect(root) {
            if !disk {
                uprintln!("deskd: files are kept in memory only and are lost at power off");
            }
            return (vfsd, control, disk);
        }
        let (p, _) = wait_timeout(0);
        if p == vfsd {
            if !disk {
                die("the file service stopped while starting")
            }
            uprintln!("deskd: the disk cannot be used (see the file service's message above)");
            if !cfg!(feature = "dev-accounts") {
                send(&FromDeskd::NoDisk);
                exit(1)
            }
            disk = false;
            vfsd = start(disk);
        } else if uptime_ms() > t0 + 120_000 {
            die("cannot reach the file service control channel")
        }
    }
}

/// The account database as the login screen needs it: read as root through a session of its own,
/// before authd takes the file service's control channel over.
fn read_accounts(ep: u64, control: &Control) -> UserDb {
    if control.bind(READER_BADGE, 0, 0, &[]).is_err() {
        die("cannot bind the account reader")
    }
    let cap = cap_derive_badged(ep, R_SEND | R_GRANT, READER_BADGE);
    if cap < 0 {
        die("cannot derive the account reader capability")
    }
    let Ok(mut fs) = Fs::connect(cap as u64) else {
        die("cannot open the account reader session")
    };
    // with a change that counts already, also if the files do not show it yet
    let Ok((files, _)) = authd::accounts::read(&mut fs) else {
        die("cannot read the account files")
    };
    fs.close();
    cap_close(cap as u64);
    if control.unbind(READER_BADGE).is_err() {
        die("cannot retire the account reader session")
    }
    #[allow(unused_mut)]
    let Ok(mut db) = UserDb::parse(&files.passwd, &files.group, &files.shadow) else {
        die("the account files do not parse")
    };
    wipe(&mut files.shadow.into_bytes());
    #[cfg(not(feature = "dev-accounts"))]
    authd::firstboot::lock_development_hashes(&mut db);
    db
}

/// The user's file-service session as the desktop's file requests use it (see [deskproto::files]).
struct UserSession<'a>(&'a Fs);

fn no(e: FsError) -> i32 {
    e.0
}

impl UserFs for UserSession<'_> {
    fn stat(&mut self, path: &str) -> Result<(u64, bool, u16), i32> {
        let st = self.0.stat(path).map_err(no)?;
        Ok((st.size, st.kind == b'd', st.mode))
    }
    fn is_dir_name(&mut self, path: &str) -> Result<bool, i32> {
        Ok(self.0.lstat(path).map_err(no)?.kind == b'd')
    }
    fn ident(&mut self, path: &str) -> Result<Ident, i32> {
        let (ino, uid) = self.0.ident(path).map_err(no)?;
        Ok(Ident { ino, uid })
    }
    fn entry(&mut self, path: &str, index: u32) -> Result<Option<String>, i32> {
        let name = self.0.read_dir(path, index).map_err(no)?;
        Ok(name.map(|n| String::from(n.as_str())))
    }
    fn read(&mut self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, i32> {
        let f = self.0.open(path, O_READ).map_err(no)?;
        let mut buf = vec![0u8; len];
        let n = f.read(offset, &mut buf).map_err(no)?;
        buf.truncate(n);
        f.close().map_err(no)?;
        Ok(buf)
    }
    fn open(&mut self, path: &str) -> Result<(u32, Ident), i32> {
        let f = self.0.open(path, O_READ).map_err(no)?;
        let (ino, uid) = f.ident().map_err(no)?;
        Ok((f.into_handle(), Ident { ino, uid }))
    }
    fn read_open(&mut self, handle: u32, offset: u64, len: usize) -> Result<Vec<u8>, i32> {
        let f = self.0.file(handle);
        let mut buf = vec![0u8; len];
        let n = f.read(offset, &mut buf);
        f.into_handle(); // stays open until close()
        buf.truncate(n.map_err(no)?);
        Ok(buf)
    }
    fn close(&mut self, handle: u32) {
        let _ = self.0.file(handle).close();
    }
    fn write(
        &mut self,
        path: &str,
        offset: u64,
        truncate: bool,
        data: &[u8],
    ) -> Result<usize, i32> {
        let flags = if truncate {
            O_WRITE | O_CREATE | O_TRUNC
        } else {
            O_WRITE
        };
        let f = self.0.open(path, flags).map_err(no)?;
        let n = f.write(offset, data).map_err(no)?;
        f.close().map_err(no)?;
        Ok(n)
    }
    fn create(&mut self, path: &str) -> Result<(), i32> {
        let flags = O_WRITE | O_CREATE | O_EXCL | O_PRIVATE;
        self.0.open(path, flags).map_err(no)?.close().map_err(no)
    }
    fn mkdir(&mut self, path: &str) -> Result<(), i32> {
        self.0.mkdir(path).map_err(no)
    }
    fn unlink(&mut self, path: &str) -> Result<(), i32> {
        self.0.unlink(path).map_err(no)
    }
    fn rmdir(&mut self, path: &str) -> Result<(), i32> {
        self.0.rmdir(path).map_err(no)
    }
    fn rename(&mut self, from: &str, to: &str) -> Result<(), i32> {
        self.0.rename(from, to).map_err(no)
    }
    fn rename_new(&mut self, from: &str, to: &str) -> Result<(), i32> {
        self.0.rename_new(from, to).map_err(no)
    }
    fn chmod(&mut self, path: &str, mode: u16) -> Result<(), i32> {
        self.0.chmod(path, mode).map_err(no)
    }
    fn replace_from(&mut self, from: &str, to: &str, expect: Ident) -> Result<(), i32> {
        self.0
            .replace_from_if(from, to, (expect.ino, expect.uid))
            .map_err(no)
    }
}

impl Daemon {
    /// `pid` is a child that has been collected. Without one of its services the daemon ends: the
    /// desktop's supervisor kills what is left and starts over with a new daemon.
    fn collected(&mut self, pid: i64) {
        if pid == self.vfsd {
            die("the file service stopped")
        }
        // nobody's work depends on this one: it is started again without ending the session
        if pid == self.auditd.0 {
            self.auditd.0 = NOBODY;
            if self.auditd_starts < MAX_AUDITD_STARTS {
                self.auditd_starts += 1;
                self.auditd.0 = spawn("auditd", self.auditd.1, R_SEND);
            }
            uprintln!(
                "deskd: the audit service stopped; {}",
                if self.auditd.0 >= 0 {
                    "started it again"
                } else {
                    "what is refused is not logged until a restart"
                }
            );
        }
        if pid == self.authd_pid {
            die("the login service stopped")
        }
    }

    fn boot(disk: bool) -> Daemon {
        let ep = ep_create();
        if ep < 0 {
            die("no endpoint")
        }
        let ep = ep as u64;
        let root = cap_derive(ep, R_SEND | R_GRANT);
        if root < 0 {
            die("cannot derive the control capability")
        }
        let (vfsd, control, persistent) = file_service(ep, root as u64, disk);
        if control.bind(INSTALLER_BADGE, 0, 0, &[]).is_err() {
            die("cannot bind the installer")
        }
        let cap = cap_derive_badged(ep, R_SEND | R_GRANT, INSTALLER_BADGE);
        if cap < 0 {
            die("cannot derive the installer capability")
        }
        let installer = spawn("installer", cap as u64, R_SEND);
        cap_close(cap as u64);
        if installer < 0 {
            die("cannot start the installer")
        }
        loop {
            let (p, code) = wait();
            if p == installer {
                if code != 0 {
                    die("the installer failed")
                }
                break;
            }
            if p < 0 {
                die("lost the installer")
            }
        }
        if control.unbind(INSTALLER_BADGE).is_err() {
            die("cannot retire the installer session")
        }
        let db = read_accounts(ep, &control);
        if control
            .bind(AUTHD_BADGE, AUTHD_UID, AUTHD_GID, &[])
            .is_err()
        {
            die("cannot bind the login service")
        }
        let auditd = start_auditd(&control, ep).unwrap_or_else(|why| die(why));
        let auth_ep = ep_create();
        if auth_ep < 0 {
            die("no endpoint for the login service")
        }
        let auth_ep = auth_ep as u64;
        let authd_pid = spawn("authd", auth_ep, R_RECV);
        if authd_pid < 0 {
            die("cannot start the login service")
        }
        // from here on the control channel is authd's: the daemon does not use it again
        if send_timeout(auth_ep, BOOT_MSG, root as u64, 10_000) != 0 {
            die("the login service did not take its bootstrap message")
        }
        cap_close(root as u64);
        if service_register(REGISTRY, "authd", auth_ep) != 0 {
            die("cannot register the login service")
        }
        let users = db
            .users()
            .iter()
            .filter(|u| u.hash.is_some())
            .take(MAX_USERS)
            .map(|u| u.name.clone())
            .collect();
        Daemon {
            authd: auth_ep,
            vfsd,
            persistent,
            fallback: disk && !persistent,
            authd_pid,
            auditd,
            auditd_starts: 1,
            groups: db.users().iter().map(|u| (u.name.clone(), u.gid)).collect(),
            setup: authd::firstboot::password_needed(&db) && !(disk && !persistent),
            users,
            grant: None,
            session: None,
        }
    }

    fn drop_grant(&mut self) {
        if let Some(g) = self.grant.take() {
            cap_close(g.shell_cap);
            cap_close(g.fs_cap);
            logout(self.authd, g.login);
        }
    }

    /// Puts a name and password to authd.
    fn sign_in(&mut self, id: u32, unlock: bool, name: &str, password: &[u8]) -> AuthReply {
        if !unlock {
            self.drop_grant();
        }
        let (login, uid, home, cap) = match ask(
            self.authd,
            &Request::Login {
                user: name,
                password,
            },
        ) {
            Answer::Granted {
                session,
                uid,
                home,
                cap,
            } => (session, uid, home, cap),
            Answer::Refused(Status::Denied, _) => return AuthReply::Denied,
            Answer::Refused(Status::Locked, ms) => return AuthReply::Locked { retry_after_ms: ms },
            Answer::Refused(Status::Busy, _) => return AuthReply::Busy,
            _ => return AuthReply::Failed,
        };
        let gid = match self.groups.iter().find(|(n, _)| n == name) {
            Some((_, gid)) => *gid,
            None => uid,
        };
        if unlock {
            // only the answer was wanted
            cap_close(cap);
            logout(self.authd, login);
            return AuthReply::Granted { uid, gid, home };
        }
        match ask(self.authd, &Request::Share { session: login }) {
            Answer::Granted { cap: fs_cap, .. } => {
                self.grant = Some(Grant {
                    id,
                    login,
                    uid,
                    home: home.clone(),
                    shell_cap: cap,
                    fs_cap,
                });
                AuthReply::Granted { uid, gid, home }
            }
            _ => {
                cap_close(cap);
                logout(self.authd, login);
                AuthReply::Failed
            }
        }
    }

    fn set_first_password(&mut self, password: &[u8]) -> SetupReply {
        if self.fallback {
            return SetupReply::Failed;
        }
        match ask(self.authd, &Request::SetFirst { password }) {
            Answer::Refused(Status::SetupDone, _) => {
                self.setup = false;
                self.users = vec![String::from(authd::firstboot::ACCOUNT)];
                SetupReply::Done
            }
            Answer::Refused(Status::Denied, _) => SetupReply::AlreadySet,
            Answer::Refused(Status::TooShort, _) => SetupReply::TooShort,
            Answer::Refused(Status::NoEntropy, _) => SetupReply::NoEntropy,
            _ => SetupReply::Failed,
        }
    }

    fn accounts(&self) -> FromDeskd {
        FromDeskd::Accounts {
            setup: self.setup,
            users: self.users.clone(),
        }
    }

    /// Tells the desktop about accounts that were added or deleted, if any were. Only root's session
    /// can do that, so it is asked when a session has ended.
    fn refresh_accounts(&mut self) {
        let (mut users, mut groups) = (Vec::new(), Vec::new());
        for index in 0.. {
            match ask(self.authd, &Request::Account { index }) {
                Answer::Account {
                    name,
                    gid,
                    signs_in,
                } => {
                    if signs_in && users.len() < MAX_USERS {
                        users.push(name.clone());
                    }
                    groups.push((name, gid));
                }
                Answer::Refused(Status::NoSuchUser, _) => break,
                _ => {
                    uprintln!(
                        "deskd: cannot ask for the accounts; the sign-in list stays as it is"
                    );
                    return;
                }
            }
        }
        self.groups = groups;
        if users != self.users {
            self.users = users;
            send(&self.accounts());
        }
    }

    fn start(&mut self, id: u32) {
        let fail = |why: &str| fail(id, why);
        // a session that was never stopped must not outlive the sign-in that replaces it, also
        // when the new one then fails to start
        self.end();
        if !self.grant.as_ref().is_some_and(|g| g.id == id) {
            return fail("nobody has signed in for this session");
        }
        let Grant {
            login,
            uid,
            home,
            shell_cap: theirs,
            fs_cap: mine,
            ..
        } = self.grant.take().expect("checked above");
        let authd = self.authd;
        let undo = move || {
            cap_close(theirs);
            cap_close(mine);
            logout(authd, login);
        };
        let Ok(fs) = Fs::connect(mine) else {
            undo();
            return fail("cannot open the user's file-service session");
        };
        let (Ok((in_r, in_w)), Ok((out_r, out_w))) = (pipe(), pipe()) else {
            fs.close();
            undo();
            return fail("cannot create the terminal pipes");
        };
        // the shell's own way to the login service: its badge says which session asks, and it is not
        // for passing on
        let accounts = cap_derive_badged(self.authd, R_SEND | R_GRANT, login);
        let shell = spawn_caps_user(
            "sh",
            &["-t", &home],
            // the shell passes its stream capabilities on to the programs it starts, so it needs the
            // right to grant them (as the shell of a console session has for the console, from login)
            &[
                (theirs, R_SEND),
                (in_r, R_RECV | R_GRANT),
                (out_w, R_SEND | R_GRANT),
                // an error is no handle, and then there is no shell either
                (accounts as u64, R_SEND),
            ],
            uid,
        );
        if accounts >= 0 {
            cap_close(accounts as u64);
        }
        // the shell has its own copies now: ours must go, or the pipes never report end of file
        for c in [in_r, out_w] {
            cap_close(c);
        }
        if shell < 0 {
            for c in [in_w, out_r] {
                cap_close(c);
            }
            fs.close();
            undo();
            return fail("cannot start the shell");
        }
        cap_close(theirs);
        self.session = Some(Session {
            id,
            shell,
            login,
            fs,
            fs_cap: mine,
            files: Files::new(&home, uid),
            to_shell: in_w,
            from_shell: out_r,
            pending: Vec::new(),
        });
        send(&FromDeskd::Started { session: id });
    }

    /// Drops everything a finished session held and revokes its identity at the file service.
    fn teardown(&self, s: Session) {
        cap_close(s.to_shell);
        cap_close(s.from_shell);
        s.fs.close();
        cap_close(s.fs_cap);
        logout(self.authd, s.login);
    }

    /// Ends the session, if there is one: the shell and everything it started are killed, the
    /// shell is collected, its pipes and identity are dropped.
    fn end(&mut self) {
        let Some(s) = self.session.take() else { return };
        // the shell heads the session's job. An error means nothing of the job is left to kill;
        // either way the shell's exit is collected below
        let _ = kill_job(s.shell);
        loop {
            let (p, _) = wait();
            if p == s.shell || p < 0 {
                break; // collected now, or there is no such child any more
            }
            self.collected(p);
        }
        self.teardown(s);
    }

    fn handle(&mut self, m: ToDeskd) {
        match m {
            ToDeskd::Auth {
                id,
                unlock,
                name,
                mut password,
            } => {
                let reply = self.sign_in(id, unlock, &name, &password);
                wipe(&mut password);
                send(&FromDeskd::Auth { id, reply });
            }
            ToDeskd::Setup { id, mut password } => {
                let reply = self.set_first_password(&password);
                wipe(&mut password);
                if reply == SetupReply::Done {
                    send(&self.accounts());
                }
                send(&FromDeskd::Setup { id, reply });
            }
            ToDeskd::Start { session } => self.start(session),
            ToDeskd::Input(b) => {
                // without a session this was typed at one that has just ended
                if let Some(s) = &mut self.session {
                    s.pending.extend_from_slice(&b);
                }
            }
            // the shell may have ended by itself while the request was on its way
            ToDeskd::Stop => {
                let ended = self.session.is_some();
                self.end();
                self.drop_grant();
                if ended {
                    self.refresh_accounts();
                }
            }
            ToDeskd::Fs { id, req } => {
                let rep = match &mut self.session {
                    Some(s) => s.files.serve(&mut UserSession(&s.fs), req),
                    None => FsRep::Err(EACCES),
                };
                send(&FromDeskd::Fs { id, rep });
            }
        }
    }

    /// Moves keystrokes into the shell's pipe and a bounded amount of its output out; reports the
    /// shell's end. True if more output is waiting.
    fn pump(&mut self) -> bool {
        if self.session.is_none() {
            let (p, _) = wait_timeout(0);
            self.collected(p);
            return false;
        }
        let Some(s) = &mut self.session else {
            return false;
        };
        while !s.pending.is_empty() {
            let n = stream_write(s.to_shell, &s.pending, 0);
            if n <= 0 {
                break; // full (the shell is busy) or gone: try again next tick
            }
            s.pending.drain(..n as usize);
        }
        let (id, out) = (s.id, s.from_shell);
        let forward = |bytes: &[u8]| {
            for c in chunks(bytes) {
                send(&FromDeskd::Output {
                    session: id,
                    data: c.to_vec(),
                });
            }
        };
        let mut buf = [0u8; 512];
        let drained = drain(PUMP_BUDGET, &mut buf, |b| stream_read(out, b, 0), forward);
        let (p, code) = wait_timeout(0);
        if p == s.shell {
            // already collected. What it left running is killed, which also closes the last
            // writers of its output; then the rest of that output goes out before the end is told
            let s = self.session.take().expect("session");
            let _ = kill_job(s.shell);
            let t0 = uptime_ms();
            drain(
                4 * PUMP_BUDGET,
                &mut buf,
                |b| stream_read(out, b, LAST_OUTPUT_MS.saturating_sub(uptime_ms() - t0)),
                forward,
            );
            self.teardown(s);
            send(&FromDeskd::Exited { session: id, code });
            self.refresh_accounts();
            return false;
        } else if p >= 0 {
            self.collected(p);
            uprintln!("deskd: child {p} exited");
        }
        drained == Drained::More
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    // SAFETY: HEAP is a private static handed to the allocator exactly once, before any allocation.
    unsafe { ALLOC.lock().init((&raw mut HEAP).cast::<u8>(), HEAP_SIZE) };
    let disk = match args(ptr, len) {
        Ok(a) if a.is_empty() => false,
        Ok(a) if a.len() == 1 && a.get(0) == Some("--disk") => true,
        _ => die("usage: deskd [--disk]"),
    };
    let mut d = Daemon::boot(disk);
    send(&FromDeskd::Ready {
        persistent: d.persistent,
    });
    send(&d.accounts());
    let mut framer = Framer::new();
    let mut buf = [0u8; 512];
    let mut more = false;
    loop {
        // with output waiting, only look whether a command has arrived
        let wait_ms = match (&d.session, more) {
            (None, _) => IDLE_TICK_MS,
            (Some(_), false) => TICK_MS,
            (Some(_), true) => 0,
        };
        let n = stream_read(CMD_IN, &mut buf, wait_ms);
        if n > 0 {
            framer.push(&buf[..n as usize]);
            loop {
                match framer.pop::<ToDeskd>() {
                    Ok(Some(m)) => d.handle(m),
                    Ok(None) => break,
                    Err(_) => die("the desktop sent a frame that does not decode"),
                }
            }
        } else if n == 0 {
            // the desktop is gone: stop everything
            d.end();
            kill(d.authd_pid);
            kill(d.auditd.0);
            kill(d.vfsd);
            exit(0)
        } else if n != ETIMEDOUT {
            die("reading the desktop's pipe failed")
        }
        more = d.pump();
    }
}
