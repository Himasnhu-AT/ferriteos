//! The login authority.
//!
//! Handle 0 is the endpoint login requests arrive on. The first message (from whoever started
//! this service) carries the file service's root capability; with it authd opens its own session
//! (badge [AUTHD_BADGE], bound to the service account by the starter), reads /etc/passwd,
//! /etc/group and /etc/shadow, parses them strictly and then serves:
//!
//! - Login: check name and password (Argon2id, failed-login backoff, same answer and same work for
//!   unknown names and wrong passwords). On success it allocates a fresh session badge (never
//!   reused), binds it at the file service to the user's credentials, and replies with a send
//!   capability for that badge. The user's identity exists only in that binding: nothing the login
//!   program or the shell says can change it. A password whose stored hash is weaker than what new
//!   ones get (it is from an older image) is then hashed again and stored.
//! - Logout: unbinds a session this service created, and every session shared from it.
//! - Share: a second badge with the identity of a live login session (the desktop's session daemon
//!   reads and writes files for the user next to the user's shell).
//! - AddUser / DeleteUser: change the accounts (`authd::accounts` keeps such a change whole when the
//!   power goes out). They come from a session's own programs, not from the login program: over a
//!   capability whose badge is the session's id, so who asks is not something the request says. Only a
//!   live session of root's may.
//! - Confirm / SetPassword: change a password, as such a change too. Whoever is signed in can change their
//!   own after saying the old one, which is checked and counted like a sign-in: a terminal that was left
//!   alone gives nobody free guesses. That is good for one attempt to change it, and Withdraw gives it back.
//!   Root can give anybody else a new one.
//! - Account: the accounts one by one, for the desktop's login screen.
//! - ManagerFiles / UnitSession / EndUnit: sessions for the service manager, which asks over a capability
//!   of its own: one that reads the files of units, and one for each unit that runs, as the account the unit
//!   names. There is no password in such a request, so this service reads the list of accounts that root
//!   has allowed for each (`authd::units`). Such a session is no login: nothing that is asked over a
//!   session's capability comes from one, and it has no part in the counting of failed sign-ins.
//! - Manage / Manager: the service manager leaves a capability to itself here, and a live session of
//!   root's is lent it, with the session's id as its badge, until it asks again or ends.
//! - Setup / SetFirst: while no account has a password at all, the first one can be set for root
//!   (see `authd::firstboot`). This is how a system without built-in passwords is first entered.
//!
//! The failed-login state is stored (`authd::sysfs::LOCKOUT`) before a failed attempt is answered, and
//! read back at the start, so that restarting this service or the machine buys no guesses. When it
//! cannot be stored (a full or read-only disk, a file service that does not answer) this is said on
//! the console, the state in memory still counts, and every attempt tries to store it again; what is
//! not stored by the time of a restart is forgotten.
//!
//! Anything unexpected on startup (bad bootstrap, unreadable or malformed database, scratch memory
//! that does not fit) stops the service with a message instead of running with a guess.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::{string::String, vec, vec::Vec};
use authd::accounts::{self, Accounts, Change, State, Trouble, Unfinished};
use authd::argon2::{Block, Params, ZERO_BLOCK};
use authd::auth::{AuthError, Authenticator};
use authd::confirm::Confirmation;
use authd::defaults::{Files, PARAMS, POLICY};
use authd::firstboot::{self, Refused};
use authd::patience::Patience;
use authd::phc::{NEW_SALT_LEN, PasswordHash};
use authd::sysfs::{LOCKOUT, SHADOW, Stored, settled, swap_shadow};
use authd::units::{Listed, Unusable, only_roots};
use authd::userdb::{AddError, DeleteError, PasswordError, UserDb};
use authproto::{
    AUTHD_BADGE, Asker, BOOT_MSG, MAX_HOME, MAX_MSG, Reply, Request, SESSION_BADGE_BASE, SVCD_GID,
    SVCD_UID, Status,
};
use core::cell::Cell;
use linked_list_allocator::LockedHeap;
use userland::fs::{Control, Fs};
use userland::*;

/// Most Argon2 scratch memory this service will allocate, in blocks of 1 KiB: enough for what a
/// production build stores, also in a development build that is given such a disk.
const SCRATCH_LIMIT_BLOCKS: usize = Params::DEFAULT.blocks();
const _: () = assert!(PARAMS.blocks() <= SCRATCH_LIMIT_BLOCKS);
/// The scratch memory, and 2 MiB for the database.
const HEAP_SIZE: usize = SCRATCH_LIMIT_BLOCKS * size_of::<Block>() + 2 * 1024 * 1024;
/// Sessions of people that can be open at once, those shared from them included.
const MAX_LIVE: usize = 8;
/// How long to wait for a system program to take a reply before treating it as gone.
const REPLY_TIMEOUT_MS: u64 = 2000;
/// Where the transfer buffer of the short sessions as root goes; the service's own is at [SHM_BASE].
const ROOT_BUFFER: u64 = SHM_BASE + 0x10_0000;
const _: () = assert!(fsproto::wire::BUF_SIZE <= 0x10_0000);
/// How long to keep trying to read a file back after a store that got no answer. Well inside
/// the time a client waits for this service's answer.
const READ_BACK_MS: u64 = 20_000;

#[global_allocator]
static ALLOC: LockedHeap = LockedHeap::empty();

#[unsafe(link_section = ".bss.heap")]
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

fn die(code: u64, msg: &str) -> ! {
    print("authd: ");
    print(msg);
    print("\n");
    exit(code)
}

/// Overwrites secrets in place. Volatile writes, so the stores are not optimised away.
fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        // SAFETY: x is a valid, aligned, exclusive reference to one byte.
        unsafe { core::ptr::write_volatile(x, 0) };
    }
}

/// What the file `path` holds after a request to replace it that got no answer (nothing, if there is
/// no such file); None if the file service does not come back in time.
fn read_back(fs: &mut Fs, path: &str) -> Option<String> {
    let t0 = uptime_ms();
    loop {
        if fs.reattach().is_ok()
            && let Ok(text) = accounts::text(fs, path)
        {
            return Some(text.unwrap_or_default());
        }
        if uptime_ms() - t0 >= READ_BACK_MS {
            return None;
        }
        sleep_ms(500);
    }
}

fn reattach(fs: &mut Fs) -> Result<(), i32> {
    fs.reattach().map_err(|e| e.0)
}

/// [accounts::read], once more if there is no answer; an error comes with what could not be read.
fn read_accounts(fs: &mut Fs, in_doubt: &mut bool) -> Result<Accounts, (&'static str, i32)> {
    let mut at = "the account files";
    settled(fs, in_doubt, reattach, |fs| {
        accounts::read(fs).map_err(|(path, e)| {
            at = path;
            e
        })
    })
    .map_err(|e| (at, e))
}

/// Milliseconds since the Unix epoch, for the failed-login state: a clock that goes on while the
/// machine is off. It is read once, and runs with the uptime from then on.
struct Clock {
    at_boot_ms: u64,
}

impl Clock {
    fn new() -> Clock {
        Clock {
            at_boot_ms: clock_secs()
                .saturating_mul(1000)
                .saturating_sub(uptime_ms()),
        }
    }
    fn now(&self) -> u64 {
        self.at_boot_ms.saturating_add(uptime_ms())
    }
}

fn new_salt() -> Result<[u8; NEW_SALT_LEN], Status> {
    let mut salt = [0u8; NEW_SALT_LEN];
    match getrandom(&mut salt) {
        Ok(()) => Ok(salt),
        Err(e) if e == errno::ENOTSUP => Err(Status::NoEntropy),
        Err(_) => Err(Status::Failed),
    }
}

/// Whoever waits for an answer.
struct Client {
    ep: u64,
    /// How long it is waited for, if it is not there already.
    wait_ms: u64,
    /// How long it has been waited for; None if it was there.
    waited: Cell<Option<u64>>,
}

fn reply(ep: &Client, status: Status, value: u64, home: &str, xfer: u64) -> bool {
    let Ok(r) = Reply::new(status, value, home) else {
        return false;
    };
    send_reply(ep, &r, xfer)
}

/// The answer to an accepted login: it names the account's uid, which the login program passes to
/// the kernel when it starts the shell.
fn reply_granted(ep: &Client, session: u64, uid: u32, home: &str, xfer: u64) -> bool {
    let Ok(r) = Reply::granted(session, uid, home) else {
        return false;
    };
    send_reply(ep, &r, xfer)
}

fn send_reply(ep: &Client, r: &Reply, xfer: u64) -> bool {
    let mut m = [0u8; MAX_MSG];
    let Ok(n) = r.encode(&mut m) else {
        return false;
    };
    let mut sent = send_timeout(ep.ep, &m[..n], xfer, 0);
    if sent == ETIMEDOUT && ep.wait_ms > 0 {
        let t0 = uptime_ms();
        sent = send_timeout(ep.ep, &m[..n], xfer, ep.wait_ms);
        ep.waited.set(Some(uptime_ms() - t0));
    }
    sent == 0
}

/// A file-service session this service bound.
struct Live {
    badge: u64,
    patience: Patience,
    /// The login session this one was shared from; None for a login session itself.
    owner: Option<u64>,
    cred: perm::Cred,
    /// The name it signed in with.
    user: String,
    home: String,
    /// Whether the session has just said its own password.
    confirmed: Confirmation,
    /// The unit it is for; None for a session of somebody who signed in.
    unit: Option<String>,
    /// What takes back the way to the service manager that the session was lent.
    lent: Option<u64>,
}

impl Live {
    /// The session of somebody who signed in, as opposed to one shared from it or one of a unit.
    fn is_login(&self) -> bool {
        self.owner.is_none() && self.unit.is_none()
    }
}

struct Service {
    auth: Authenticator,
    clock: Clock,
    /// It has been said that the failed-login state cannot be stored.
    unstored: bool,
    scratch: Vec<Block>,
    root: u64,
    /// The service's own file-service session (it owns /etc/shadow).
    fs: Fs,
    /// A request on it had no answer (see [settled]).
    in_doubt: bool,
    control: Control,
    /// The account files as this service last read or stored them.
    files: Files,
    /// What is known about changes to the accounts; without it they cannot be changed.
    accounts: Result<State, Trouble>,
    next_badge: u64,
    live: Vec<Live>,
    /// For all sessions that are over.
    patience: Patience,
    /// The way to the service manager, if it has said that it is there.
    manager: Option<u64>,
    /// The file-service session of the service manager.
    manager_files: Option<u64>,
    /// It is not known what the account files hold: the service stops once it has said so.
    lost: bool,
}

impl Service {
    fn patience(&mut self, badge: u64) -> &mut Patience {
        match self.live.iter_mut().find(|l| l.badge == badge) {
            Some(l) => &mut l.patience,
            None => &mut self.patience,
        }
    }

    /// Who asked over a capability with this badge, to be answered on `ep`.
    fn client(&mut self, ep: u64, badge: u64) -> Client {
        let wait_ms = if badge == 0 {
            REPLY_TIMEOUT_MS
        } else {
            self.patience(badge).left(uptime_ms())
        };
        Client {
            ep,
            wait_ms,
            waited: Cell::new(None),
        }
    }

    /// Notes how long the client was waited for.
    fn answered(&mut self, client: Client, badge: u64) {
        if badge != 0
            && let Some(ms) = client.waited.get()
        {
            self.patience(badge).waited(ms);
        }
        cap_close(client.ep);
    }

    fn login(&mut self, ep: &Client, user: &str, password: &[u8]) {
        let now = self.clock.now();
        let result = self
            .auth
            .authenticate(user, password, now, &mut self.scratch);
        if result.is_err() {
            self.store_lockout(now);
        }
        match result {
            Ok(cred) => {
                self.accept(ep, user, &cred);
                self.store_lockout(now);
                self.strengthen(user, password);
            }
            Err(AuthError::Denied) | Err(AuthError::PasswordTooLong) => {
                reply(ep, Status::Denied, 0, "", NO_CAP);
            }
            Err(AuthError::Locked { retry_after_ms }) => {
                // never 0: a lock that expires within this millisecond still has a time to wait
                reply(ep, Status::Locked, retry_after_ms.max(1), "", NO_CAP);
            }
            Err(AuthError::Busy) => {
                reply(ep, Status::Busy, 0, "", NO_CAP);
            }
            Err(e) => {
                print(&alloc::format!(
                    "authd: login of a correct password failed: {e:?}\n"
                ));
                reply(ep, Status::Failed, 0, "", NO_CAP);
            }
        }
    }

    /// Stores the failed-login state if it is not what is stored. When that is not possible (a
    /// read-only or full disk, a file service that does not answer) the service goes on with what it
    /// has in memory, says so once, and tries again at the next attempt.
    fn store_lockout(&mut self, now: u64) {
        let Some(text) = self.auth.lockout_to_save(now) else {
            return;
        };
        let stored = settled(&mut self.fs, &mut self.in_doubt, reattach, |fs| {
            authd::sysfs::store_lockout(fs, &text)
        });
        match stored {
            Ok(()) => {
                self.auth.lockout_saved();
                self.unstored = false;
            }
            Err(e) if !self.unstored => {
                self.unstored = true;
                print(&alloc::format!(
                    "authd: failed sign-ins will be forgotten at a restart: cannot write {LOCKOUT}: {}\n",
                    fsproto::wire::status_msg(e)
                ));
            }
            Err(_) => {}
        }
    }

    /// Stores the password `user` just signed in with under today's parameters if its hash has weaker
    /// ones. The client has its answer already, and the old hash is as valid as the new one: when
    /// this fails it is said, and the next sign-in tries again.
    fn strengthen(&mut self, user: &str, password: &[u8]) {
        let Some(old) = self.auth.outdated(user) else {
            return;
        };
        match self.store_new_hash(user, password) {
            Ok(()) => print(&alloc::format!(
                "authd: the password of {user} is now hashed with {PARAMS} (it was {old})\n"
            )),
            Err(why) => print(&alloc::format!(
                "authd: the password of {user} stays hashed with {old}: {why}\n"
            )),
        }
    }

    fn store_new_hash(&mut self, user: &str, password: &[u8]) -> Result<(), String> {
        // a change of the accounts that is not in the files yet would undo this one
        self.finish()
            .map_err(|_| "an earlier change is not in the account files yet")?;
        let db = match self.auth.with_new_hash(user, password, &mut self.scratch) {
            Ok(Some(db)) => db,
            Ok(None) => return Err("the account has no password".into()),
            Err(e) => return Err(alloc::format!("{e:?}")),
        };
        let text = db.to_shadow();
        // the whole file is replaced: a change root made to it since it was read must not be undone.
        // If it stays unknown what became of the store, either text lets the same people in, and the
        // next sign-in finds the one there is (the same password gives the same text)
        let stored = settled(&mut self.fs, &mut self.in_doubt, reattach, |fs| {
            swap_shadow(fs, &self.files.shadow, &text, |fs| {
                accounts::text(fs, SHADOW)?.ok_or(fsproto::wire::ENOENT)
            })
        });
        match stored {
            Ok(true) => {}
            Ok(false) => return Err("/etc/shadow was changed; restart to use it".into()),
            Err(e) => return Err(fsproto::wire::status_msg(e).into()),
        }
        *self.auth.db_mut() = db;
        self.files.shadow = text;
        Ok(())
    }

    fn accept(&mut self, ep: &Client, user: &str, cred: &perm::Cred) {
        let Some(home) = self.auth.db().user(user).map(|u| u.home.clone()) else {
            print("authd: authenticated user vanished from the database\n");
            reply(ep, Status::Failed, 0, "", NO_CAP);
            return;
        };
        if home.len() > MAX_HOME {
            print("authd: cannot start a session (home too long)\n");
            reply(ep, Status::Failed, 0, "", NO_CAP);
            return;
        }
        self.grant(ep, *cred, user, home, None, None);
    }

    /// Binds a new badge to `cred` and replies with the capability for it.
    fn grant(
        &mut self,
        ep: &Client,
        cred: perm::Cred,
        user: &str,
        home: String,
        owner: Option<u64>,
        unit: Option<&str>,
    ) {
        let others = self.live.iter().filter(|l| l.unit.is_none()).count();
        if unit.is_none() && others >= MAX_LIVE {
            print("authd: cannot start a session (too many sessions)\n");
            reply(ep, Status::Failed, 0, "", NO_CAP);
            return;
        }
        if let Some(badge) = self.bind_and_send(ep, &cred, &home) {
            self.live.push(Live {
                badge,
                patience: Patience::default(),
                owner,
                cred,
                user: user.into(),
                home,
                confirmed: Confirmation::default(),
                unit: unit.map(String::from),
                lent: None,
            });
        }
    }

    /// Binds a new badge to `cred` and replies with the capability for it. Returns the badge if the client
    /// has it; if not it is said why, and there is no such session.
    fn bind_and_send(&mut self, ep: &Client, cred: &perm::Cred, home: &str) -> Option<u64> {
        let badge = self.next_badge;
        let Some(next) = badge.checked_add(1) else {
            die(5, "session badges exhausted");
        };
        if let Err(e) = self
            .control
            .bind(badge, cred.uid(), cred.gid(), cred.supplementary())
        {
            print(&alloc::format!(
                "authd: file service refused the binding: {}\n",
                fsproto::wire::status_msg(e.0)
            ));
            reply(ep, Status::Failed, 0, "", NO_CAP);
            return None;
        }
        self.next_badge = next;
        let cap = cap_derive_badged(self.root, R_SEND | R_GRANT, badge);
        if cap < 0 {
            print("authd: cannot mint the session capability\n");
            let _ = self.control.unbind(badge);
            reply(ep, Status::Failed, 0, "", NO_CAP);
            return None;
        }
        let sent = reply_granted(ep, badge, cred.uid(), home, cap as u64);
        cap_close(cap as u64);
        if !sent {
            // the client went away: do not leave a usable identity behind
            let _ = self.control.unbind(badge);
        }
        sent.then_some(badge)
    }

    fn share(&mut self, ep: &Client, session: u64) {
        let Some(l) = self
            .live
            .iter()
            .find(|l| l.badge == session && l.is_login())
        else {
            reply(ep, Status::BadRequest, 0, "", NO_CAP);
            return;
        };
        let (cred, user, home) = (l.cred, l.user.clone(), l.home.clone());
        self.grant(ep, cred, &user, home, Some(session), None);
    }

    /// Ends the session `session`, one of a unit's or another one.
    fn end(&mut self, ep: &Client, session: u64, of_unit: bool) {
        let known = |l: &Live| l.badge == session && l.unit.is_some() == of_unit;
        if !self.live.iter().any(known) {
            reply(ep, Status::BadRequest, 0, "", NO_CAP);
            return;
        }
        self.take_back(session);
        let ending: Vec<u64> = self
            .live
            .iter()
            .filter(|l| l.badge == session || l.owner == Some(session))
            .map(|l| l.badge)
            .collect();
        let mut failed = false;
        for badge in ending {
            failed |= !self.unbind(badge);
        }
        let status = if failed {
            Status::Failed
        } else {
            Status::LoggedOut
        };
        reply(ep, status, 0, "", NO_CAP);
    }

    /// Ends the identity of a session. If that fails the session goes on, and with it the hold on its account.
    fn unbind(&mut self, badge: u64) -> bool {
        match self.control.unbind(badge) {
            Ok(()) => {
                self.live.retain(|l| l.badge != badge);
                true
            }
            Err(e) => {
                print(&alloc::format!(
                    "authd: unbind failed: {}\n",
                    fsproto::wire::status_msg(e.0)
                ));
                false
            }
        }
    }

    /// Ends what the session was lent.
    fn take_back(&mut self, session: u64) {
        let live = self.live.iter_mut().find(|l| l.badge == session);
        if let Some(loan) = live.and_then(|l| l.lent.take()) {
            loan_end(loan);
            cap_close(loan);
        }
    }

    /// The service manager is there, and answers at `ep`.
    fn manage(&mut self, ep: &Client) {
        let to = cap_derive(ep.ep, R_SEND | R_GRANT);
        if to < 0 || !reply(ep, Status::ManagerHere, 0, "", NO_CAP) {
            print("authd: the service manager gave no capability to pass on\n");
            if to >= 0 {
                cap_close(to as u64);
            }
            return;
        }
        if let Some(old) = self.manager.replace(to as u64) {
            cap_close(old);
        }
        // what the one before this had started has ended with it
        let of_units: Vec<u64> = self
            .live
            .iter()
            .filter(|l| l.unit.is_some())
            .map(|l| l.badge)
            .collect();
        for badge in of_units {
            self.unbind(badge);
        }
    }

    /// Lends the session `asker` the way to the service manager, if it is one of root's.
    fn lend_manager(&mut self, ep: &Client, asker: u64) {
        if !self.is_root(asker) {
            reply(ep, Status::Denied, 0, "", NO_CAP);
            return;
        }
        self.take_back(asker);
        if let Some(gone) = self.manager.take_if(|m| peer_dead(*m) != 0) {
            cap_close(gone);
        }
        // the session's programs cannot pass it on, and nobody but the manager can receive with it
        let lent = self
            .manager
            .and_then(|m| cap_lend_badged(m, R_SEND | R_HAND, asker).ok());
        let Some((cap, loan)) = lent else {
            reply(ep, Status::NoManager, 0, "", NO_CAP);
            return;
        };
        reply(ep, Status::ManagerHere, 0, "", cap);
        cap_close(cap);
        // taken back later also if the answer did not arrive
        if let Some(l) = self.live.iter_mut().find(|l| l.badge == asker) {
            l.lent = Some(loan);
        }
    }

    /// A session for the service manager's own files.
    fn manager_files(&mut self, ep: &Client) {
        if let Some(old) = self.manager_files.take()
            && let Err(e) = self.control.unbind(old)
        {
            print(&alloc::format!(
                "authd: unbind failed: {}\n",
                fsproto::wire::status_msg(e.0)
            ));
        }
        let Ok(cred) = perm::Cred::new(SVCD_UID, SVCD_GID, &[]) else {
            reply(ep, Status::Failed, 0, "", NO_CAP);
            return;
        };
        self.manager_files = self.bind_and_send(ep, &cred, "/");
    }

    /// A session for a unit, as an account that root has listed for that.
    fn unit_session(&mut self, ep: &Client, unit: &str, user: &str) {
        if self.live.iter().filter(|l| l.unit.is_some()).count() >= authd::units::MAX_SESSIONS {
            reply(ep, Status::UnitsFull, 0, "", NO_CAP);
            return;
        }
        let listed = self.listed(user);
        match authd::units::account(self.auth.db(), user, listed) {
            Ok((cred, home)) if units::valid_name(unit) && home.len() <= MAX_HOME => {
                self.grant(ep, cred, user, home, None, Some(unit));
            }
            Ok(_) => {
                reply(ep, Status::Failed, 0, "", NO_CAP);
            }
            Err(status) => {
                reply(ep, status, 0, "", NO_CAP);
            }
        }
    }

    /// Whether root has listed `user` for units. The file is read each time: taking a name out counts from
    /// the next start on. Without the file nobody is listed.
    fn listed(&mut self, user: &str) -> Listed {
        use units::accounts::{FILE, MAX_BYTES, listed};
        let text = settled(&mut self.fs, &mut self.in_doubt, reattach, |fs| {
            let file = match fs.open(FILE, fsproto::wire::O_READ) {
                Err(e) if e.0 == fsproto::wire::ENOENT => return Ok(Some(Vec::new())),
                r => r.map_err(|e| e.0)?,
            };
            let st = file.stat().map_err(|e| e.0)?;
            let (_, uid) = file.ident().map_err(|e| e.0)?;
            if !only_roots(st.kind, false, st.mode, uid) {
                return Ok(None);
            }
            let mut text = vec![0; MAX_BYTES + 1];
            let n = file.read(0, &mut text).map_err(|e| e.0)?;
            text.truncate(n);
            Ok(Some(text))
        });
        let why: String = match text {
            Ok(Some(text)) => match listed(&text, user) {
                Ok(yes) => return Ok(yes),
                Err(e) => alloc::format!("line {}: {:?}", e.line, e.kind),
            },
            Ok(None) => "it is not a plain file that only root can change".into(),
            Err(e) => fsproto::wire::status_msg(e).into(),
        };
        print(&alloc::format!(
            "authd: {FILE} is of no use, no unit is started: {why}\n"
        ));
        Err(Unusable)
    }

    fn setup(&mut self, ep: &Client) {
        let status = if firstboot::password_needed(self.auth.db()) {
            Status::SetupNeeded
        } else {
            Status::SetupDone
        };
        reply(ep, status, 0, "", NO_CAP);
    }

    fn set_first(&mut self, ep: &Client, password: &[u8]) {
        let status = match self.store_first_password(password) {
            Ok(()) => {
                print(&alloc::format!(
                    "authd: the first password is set, hashed with {PARAMS}\n"
                ));
                Status::SetupDone
            }
            Err(s) => s,
        };
        reply(ep, status, 0, "", NO_CAP);
        self.stop_if_lost();
    }

    /// Serving on would check passwords against files that may say something else, and could offer the
    /// first password a second time. The next start reads the files.
    fn stop_if_lost(&self) {
        if self.lost {
            die(7, "cannot tell whether the account files were stored");
        }
    }

    fn store_first_password(&mut self, password: &[u8]) -> Result<(), Status> {
        let refused = |r: Refused| match r {
            Refused::AlreadySet => Status::Denied,
            Refused::TooShort => Status::TooShort,
            Refused::NoAccount | Refused::Hash(_) => Status::Failed,
        };
        firstboot::check(self.auth.db(), password).map_err(refused)?;
        self.finish()?;
        let salt = new_salt()?;
        let db =
            firstboot::with_password(self.auth.db(), password, PARAMS, &salt, &mut self.scratch)
                .map_err(refused)?;
        let not_stored = |e| {
            print(&alloc::format!(
                "authd: cannot store the password: {}\n",
                fsproto::wire::status_msg(e)
            ));
            Status::Failed
        };
        let text = db.to_shadow();
        if self.in_doubt {
            reattach(&mut self.fs).map_err(not_stored)?;
            self.in_doubt = false;
        }
        match authd::sysfs::store_shadow_settled(&mut self.fs, &text, |fs| read_back(fs, SHADOW)) {
            Stored::Yes => {}
            Stored::No(e) => return Err(not_stored(e)),
            Stored::Unknown(e) => {
                self.lost = true;
                return Err(not_stored(e));
            }
        }
        // only what is stored becomes what is checked against
        *self.auth.db_mut() = db;
        self.files.shadow = text;
        Ok(())
    }

    /// Answers a request to change the accounts that came from the session `asker`.
    fn change(&mut self, ep: &Client, asker: u64, what: &str, user: &str, password: Option<&[u8]>) {
        let done = if !self.is_root(asker) {
            Err(Status::Denied)
        } else if let Some(password) = password {
            self.add_user(user, password)
        } else {
            self.delete_user(user)
        };
        match done {
            Ok(uid) => {
                print(&alloc::format!(
                    "authd: {what} the account {user} (uid {uid})\n"
                ));
                // why it is not has been said
                let status = match &self.accounts {
                    Ok(s) if s.pending.is_some() => Status::AccountUnfinished,
                    _ => Status::AccountDone,
                };
                reply(ep, status, u64::from(uid), "", NO_CAP);
            }
            Err(Status::RunsUnit) => {
                let runs = |l: &&Live| l.user == user && l.unit.is_some();
                let unit = self.live.iter().find(runs).and_then(|l| l.unit.as_deref());
                match unit.map(Reply::runs_unit) {
                    Some(Ok(r)) => send_reply(ep, &r, NO_CAP),
                    _ => reply(ep, Status::SignedIn, 0, "", NO_CAP),
                };
            }
            Err(status) => {
                reply(ep, status, 0, "", NO_CAP);
            }
        }
        self.stop_if_lost();
    }

    /// Whether the capability with this badge is that of a live session of root's.
    fn is_root(&self, asker: u64) -> bool {
        let root = |l: &Live| l.badge == asker && l.is_login() && l.cred.uid() == 0;
        self.live.iter().any(root)
    }

    /// The login session that asks over a capability with this badge.
    fn session(&mut self, asker: u64) -> Option<&mut Live> {
        self.live
            .iter_mut()
            .find(|l| l.badge == asker && l.is_login())
    }

    fn confirm(&mut self, ep: &Client, asker: u64, user: &str, password: &[u8]) {
        let own = match self.session(asker) {
            Some(l) if user.is_empty() || user == l.user => {
                l.confirmed.withdraw(); // a wrong password now, and an earlier right one is no use
                l.user.clone()
            }
            _ => {
                reply(ep, Status::Denied, 0, "", NO_CAP);
                return;
            }
        };
        let now = self.clock.now();
        let result = self
            .auth
            .authenticate(&own, password, now, &mut self.scratch);
        // before the answer, as for a sign-in
        self.store_lockout(now);
        let (status, value) = match result {
            Ok(_) => {
                if let Some(l) = self.session(asker) {
                    l.confirmed.give(uptime_ms());
                }
                (Status::Confirmed, 0)
            }
            Err(AuthError::Denied | AuthError::PasswordTooLong) => (Status::WrongPassword, 0),
            Err(AuthError::Locked { retry_after_ms }) => (Status::Locked, retry_after_ms.max(1)),
            Err(AuthError::Busy) => (Status::Busy, 0),
            Err(e) => {
                print(&alloc::format!(
                    "authd: checking a password failed: {e:?}\n"
                ));
                (Status::Failed, 0)
            }
        };
        // who does not hear that the password is right does not set a new one next, nor gives it back
        if !reply(ep, status, value, "", NO_CAP)
            && let Some(l) = self.session(asker)
        {
            l.confirmed.withdraw();
        }
    }

    /// The session does not change its password after all.
    fn withdraw(&mut self, ep: &Client, asker: u64) {
        let status = match self.session(asker) {
            Some(l) => {
                l.confirmed.withdraw();
                Status::ConfirmFirst
            }
            None => Status::Denied,
        };
        reply(ep, status, 0, "", NO_CAP);
    }

    fn set_password(&mut self, ep: &Client, asker: u64, user: &str, password: &[u8]) {
        let status = match self.new_password(asker, user, password) {
            Ok(name) => {
                print(&alloc::format!("authd: {name} has a new password\n"));
                match &self.accounts {
                    Ok(s) if s.pending.is_some() => Status::AccountUnfinished,
                    _ => Status::PasswordSet,
                }
            }
            Err(status) => status,
        };
        reply(ep, status, 0, "", NO_CAP);
        self.stop_if_lost();
    }

    /// Returns whose password it is.
    fn new_password(&mut self, asker: u64, user: &str, password: &[u8]) -> Result<String, Status> {
        let l = self.session(asker).ok_or(Status::Denied)?;
        let own = user.is_empty() || user == l.user;
        if !own && l.cred.uid() != 0 {
            return Err(Status::Denied);
        }
        // used up by the attempt, whatever comes of it
        if own && !l.confirmed.take(uptime_ms()) {
            return Err(Status::ConfirmFirst);
        }
        let name = if own { l.user.clone() } else { user.into() };
        if password.len() < firstboot::MIN_PASSWORD {
            return Err(Status::TooShort);
        }
        let last_id = self.ready_to_change()?;
        let salt = new_salt()?;
        let hash = PasswordHash::create(PARAMS, password, &salt, &mut self.scratch)
            .map_err(|_| Status::Failed)?;
        let (db, _) = self
            .auth
            .db()
            .with_password(&name, hash)
            .map_err(|e| match e {
                PasswordError::NoSuchUser => Status::NoSuchUser,
                PasswordError::System => Status::SystemAccount,
                PasswordError::TooMany => Status::TooMany,
            })?;
        self.store_accounts(db, last_id, None)?;
        // who has said the old password somewhere else has not said this one
        for l in self.live.iter_mut().filter(|l| l.user == name) {
            l.confirmed.withdraw();
        }
        self.forget_failures(&name);
        Ok(name)
    }

    fn add_user(&mut self, name: &str, password: &[u8]) -> Result<u32, Status> {
        if password.len() < firstboot::MIN_PASSWORD {
            return Err(Status::TooShort);
        }
        let last_id = self.ready_to_change()?;
        let salt = new_salt()?;
        let hash = PasswordHash::create(PARAMS, password, &salt, &mut self.scratch)
            .map_err(|_| Status::Failed)?;
        let (db, id) = self
            .auth
            .db()
            .with_user(name, last_id, hash)
            .map_err(|e| match e {
                AddError::BadName => Status::BadName,
                AddError::NameTaken => Status::NameTaken,
                AddError::NoIdLeft => Status::Full,
                AddError::TooMany => Status::TooMany,
            })?;
        // whatever is there belongs to somebody else, a deleted account of the same name for one
        let home = alloc::format!("/home/{name}");
        let there = settled(&mut self.fs, &mut self.in_doubt, reattach, |fs| {
            fs.lstat(&home).map_err(|e| e.0)
        });
        match there {
            Err(fsproto::wire::ENOENT) => {}
            Ok(_) => return Err(Status::HomeTaken),
            Err(_) => return Err(Status::Failed),
        }
        self.store_accounts(db, id, Some((home, id)))?;
        self.forget_failures(name);
        Ok(id)
    }

    fn delete_user(&mut self, name: &str) -> Result<u32, Status> {
        let last_id = self.ready_to_change()?;
        let db = self.auth.db().without_user(name).map_err(|e| match e {
            DeleteError::NoSuchUser => Status::NoSuchUser,
            DeleteError::System => Status::SystemAccount,
        })?;
        let uid = self
            .auth
            .db()
            .user(name)
            .map(|u| u.uid)
            .ok_or(Status::NoSuchUser)?;
        if self
            .live
            .iter()
            .any(|l| l.cred.uid() == uid && l.unit.is_some())
        {
            return Err(Status::RunsUnit);
        }
        // a session, or programs of one that has ended
        if self.live.iter().any(|l| l.cred.uid() == uid) || processes_of(uid) != 0 {
            return Err(Status::SignedIn);
        }
        // not only the uid: files can also carry the number of a group that is deleted with the account
        let last_id = last_id.max(self.auth.db().highest_id());
        self.store_accounts(db, last_id, None)?;
        self.forget_failures(name);
        Ok(uid)
    }

    /// Sees to it that nothing is in the way of a change, and returns the highest id given out so far.
    fn ready_to_change(&mut self) -> Result<u32, Status> {
        let last_id = match &self.accounts {
            Ok(s) => s.last_id,
            Err(why) => {
                print(&alloc::format!(
                    "authd: accounts cannot be changed: {} is of no use ({why:?})\n",
                    accounts::STATE
                ));
                return Err(Status::Failed);
            }
        };
        self.finish()?;
        // the whole files are replaced: a change root made to them must not be undone
        match read_accounts(&mut self.fs, &mut self.in_doubt) {
            Ok((files, _)) if files == self.files => Ok(last_id),
            Ok(_) => Err(Status::Changed),
            Err((path, e)) => {
                print(&alloc::format!(
                    "authd: cannot read {path}: {}\n",
                    fsproto::wire::status_msg(e)
                ));
                Err(Status::Failed)
            }
        }
    }

    /// Makes `db` the accounts. Once this returns Ok the change is on the disk and counts, whether or
    /// not it could be carried through to the three files at once.
    fn store_accounts(
        &mut self,
        db: UserDb,
        last_id: u32,
        home: Option<(String, u32)>,
    ) -> Result<(), Status> {
        let files = Files {
            passwd: db.to_passwd(),
            group: db.to_group(),
            shadow: db.to_shadow(),
        };
        let state = State {
            last_id,
            pending: Some(Change::new(&self.files, files.clone(), home)),
        };
        if state.encode().len() > fsproto::wire::BUF_SIZE {
            return Err(Status::Full);
        }
        let read_back = |fs: &mut Fs| read_back(fs, accounts::STATE);
        let e = match accounts::commit(&mut self.fs, &state, read_back) {
            Stored::Yes => {
                self.files = files;
                self.accounts = Ok(state);
                *self.auth.db_mut() = db;
                // if this fails, what is still pending says so
                let _ = self.finish();
                return Ok(());
            }
            Stored::No(e) => e,
            Stored::Unknown(e) => {
                self.lost = true;
                e
            }
        };
        print(&alloc::format!(
            "authd: cannot store the accounts: {}\n",
            fsproto::wire::status_msg(e)
        ));
        Err(Status::Failed)
    }

    /// Carries a change that counts through to the account files; Ok if there is none left to carry.
    /// /etc is root's, so this takes a session as root, which exists only for as long as that takes.
    fn finish(&mut self) -> Result<(), Status> {
        let Ok(state) = &self.accounts else {
            return Ok(()); // nothing is known to be waiting
        };
        if state.pending.is_none() {
            return Ok(());
        }
        let badge = self.next_badge;
        let Some(next) = badge.checked_add(1) else {
            die(5, "session badges exhausted");
        };
        self.next_badge = next;
        let done = match self.control.bind(badge, 0, 0, &[]) {
            Ok(()) => {
                let done = as_root(self.root, badge, |fs| accounts::finish(fs, state));
                // a badge that stays bound is one nobody has a capability for any more
                let _ = self.control.unbind(badge);
                done
            }
            Err(e) => Err(Unfinished::Fs("a session as root".into(), e.0)),
        };
        match done {
            Ok(()) => {
                self.accounts = Ok(State {
                    last_id: state.last_id,
                    pending: None,
                });
                Ok(())
            }
            Err(why) => {
                print(&alloc::format!(
                    "authd: a change of the accounts counts but is not in all files yet: {why}\n"
                ));
                Err(match why {
                    Unfinished::Fs(..) => Status::Failed,
                    Unfinished::Changed { .. } => Status::Conflict,
                })
            }
        }
    }

    /// The failed sign-ins of a name say nothing about the account that has it now.
    fn forget_failures(&mut self, name: &str) {
        self.auth.forget(name);
        self.store_lockout(self.clock.now());
    }

    fn account(&self, ep: &Client, index: u32) {
        let user = usize::try_from(index)
            .ok()
            .and_then(|i| self.auth.db().users().get(i));
        match user.map(|u| Reply::account(&u.name, u.gid, u.hash.is_some())) {
            Some(Ok(r)) => send_reply(ep, &r, NO_CAP),
            Some(Err(_)) => reply(ep, Status::Failed, 0, "", NO_CAP),
            None => reply(ep, Status::NoSuchUser, 0, "", NO_CAP),
        };
    }
}

/// Runs `f` on a file-service session of its own over `badge`, which is bound to root.
fn as_root(
    root: u64,
    badge: u64,
    f: impl FnOnce(&mut Fs) -> Result<(), Unfinished>,
) -> Result<(), Unfinished> {
    let no_session = |e| Unfinished::Fs("a session as root".into(), e);
    let cap = cap_derive_badged(root, R_SEND, badge);
    if cap < 0 {
        return Err(no_session(cap as i32));
    }
    let done = match Fs::connect_at(cap as u64, ROOT_BUFFER) {
        Ok(mut fs) => {
            let done = f(&mut fs);
            fs.close();
            done
        }
        Err(e) => Err(no_session(e.0)),
    };
    cap_close(cap as u64);
    done
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    // SAFETY: HEAP is a private static handed to the allocator exactly once, before any allocation.
    unsafe { ALLOC.lock().init((&raw mut HEAP).cast::<u8>(), HEAP_SIZE) };
    let mut buf = [0u8; 256];

    // bootstrap: the first message must be the boot message with the file service's root capability
    let (n, root, _) = recv_full(0, &mut buf, 10_000);
    if n < 0 {
        die(1, "no bootstrap message");
    }
    if &buf[..n as usize] != BOOT_MSG || root < 0 {
        die(1, "the first message is not the bootstrap message");
    }
    let root = root as u64;

    let own = cap_derive_badged(root, R_SEND, AUTHD_BADGE);
    if own < 0 {
        die(2, "cannot derive the service session capability");
    }
    let mut fs = Fs::connect(own as u64).unwrap_or_else(|e| {
        die(
            2,
            &alloc::format!(
                "cannot open a file service session: {}",
                fsproto::wire::status_msg(e.0)
            ),
        )
    });
    let mut in_doubt = false;
    let (files, accounts) = read_accounts(&mut fs, &mut in_doubt).unwrap_or_else(|(path, e)| {
        die(
            2,
            &alloc::format!("cannot read {path}: {}", fsproto::wire::status_msg(e)),
        )
    });
    if let Err(why) = &accounts {
        print(&alloc::format!(
            "authd: {} is of no use ({why:?}): accounts cannot be added or deleted\n",
            accounts::STATE
        ));
    }
    #[allow(unused_mut)]
    let mut db = UserDb::parse(&files.passwd, &files.group, &files.shadow).unwrap_or_else(|e| {
        die(
            3,
            &alloc::format!("{:?}:{}: {:?}", e.file, e.line, e.reason),
        )
    });
    #[cfg(not(feature = "dev-accounts"))]
    firstboot::lock_development_hashes(&mut db);
    let mut auth = Authenticator::new(db, POLICY, PARAMS)
        .unwrap_or_else(|e| die(3, &alloc::format!("bad hash parameters: {e:?}")));
    let clock = Clock::new();
    let now = clock.now();
    let trouble = match settled(&mut fs, &mut in_doubt, reattach, |fs| {
        accounts::text(fs, LOCKOUT)
    }) {
        Ok(None) => None,
        Ok(Some(text)) => auth
            .restore_lockout(&text, now)
            .err()
            .map(|e| alloc::format!("line {} is wrong", e.line)),
        Err(e) => {
            auth.distrust_everybody(now);
            Some(fsproto::wire::status_msg(e).into())
        }
    };
    if let Some(why) = trouble {
        print(&alloc::format!(
            "authd: {LOCKOUT} cannot be used ({why}): for now the first wrong password locks a name\n"
        ));
    }
    let blocks = auth.scratch_blocks();
    if blocks > SCRATCH_LIMIT_BLOCKS {
        die(
            4,
            &alloc::format!(
                "a stored hash needs {blocks} KiB of scratch memory, more than the {SCRATCH_LIMIT_BLOCKS} this service has"
            ),
        );
    }
    let control = Control::connect(root).unwrap_or_else(|e| {
        die(
            2,
            &alloc::format!(
                "cannot open the control channel: {}",
                fsproto::wire::status_msg(e.0)
            ),
        )
    });
    let mut svc = Service {
        auth,
        clock,
        unstored: false,
        scratch: vec![ZERO_BLOCK; blocks],
        root,
        fs,
        in_doubt,
        control,
        files,
        accounts,
        next_badge: SESSION_BADGE_BASE,
        live: Vec::new(),
        patience: Patience::default(),
        manager: None,
        manager_files: None,
        lost: false,
    };
    print("authd: serving\n");

    loop {
        let (n, cap, badge) = recv_full(0, &mut buf, FOREVER);
        if n < 0 {
            die(6, "receive failed");
        }
        if cap < 0 {
            wipe(&mut buf);
            continue; // nothing to answer on
        }
        let client = svc.client(cap as u64, badge);
        let ep = &client;
        match Request::decode(&buf[..n as usize]) {
            // each capability is good for the requests of whoever it was given to and for nothing else
            Ok(req) if req.asker() != Asker::of_badge(badge) => {
                reply(ep, Status::BadRequest, 0, "", NO_CAP);
            }
            Ok(Request::AddUser { user, password }) => {
                svc.change(ep, badge, "added", user, Some(password))
            }
            Ok(Request::DeleteUser { user }) => svc.change(ep, badge, "deleted", user, None),
            Ok(Request::Confirm { user, password }) => svc.confirm(ep, badge, user, password),
            Ok(Request::Withdraw) => svc.withdraw(ep, badge),
            Ok(Request::SetPassword { user, password }) => {
                svc.set_password(ep, badge, user, password)
            }
            Ok(Request::Account { index }) => svc.account(ep, index),
            Ok(Request::Login { user, password }) => svc.login(ep, user, password),
            Ok(Request::Logout { session }) => svc.end(ep, session, false),
            Ok(Request::Manager) => svc.lend_manager(ep, badge),
            Ok(Request::Manage) => svc.manage(ep),
            Ok(Request::ManagerFiles) => svc.manager_files(ep),
            Ok(Request::UnitSession { unit, user }) => svc.unit_session(ep, unit, user),
            Ok(Request::EndUnit { session }) => svc.end(ep, session, true),
            Ok(Request::Share { session }) => svc.share(ep, session),
            Ok(Request::Setup) => svc.setup(ep),
            Ok(Request::SetFirst { password }) => svc.set_first(ep, password),
            Err(_) => {
                reply(ep, Status::BadRequest, 0, "", NO_CAP);
            }
        }
        svc.answered(client, badge);
        wipe(&mut buf);
    }
}
