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
use authd::argon2::{Block, Params, ZERO_BLOCK};
use authd::auth::{AuthError, Authenticator};
use authd::defaults::{PARAMS, POLICY};
use authd::firstboot::{self, Refused};
use authd::phc::NEW_SALT_LEN;
use authd::sysfs::{LOCKOUT, SHADOW, Stored, settled, swap_shadow};
use authd::userdb::UserDb;
use authproto::{
    AUTHD_BADGE, BOOT_MSG, MAX_HOME, MAX_MSG, Reply, Request, SESSION_BADGE_BASE, Status,
};
use linked_list_allocator::LockedHeap;
use userland::fs::{Control, Fs};
use userland::*;

/// Most Argon2 scratch memory this service will allocate, in blocks of 1 KiB: enough for what a
/// production build stores, also in a development build that is given such a disk.
const SCRATCH_LIMIT_BLOCKS: usize = Params::DEFAULT.blocks();
const _: () = assert!(PARAMS.blocks() <= SCRATCH_LIMIT_BLOCKS);
/// The scratch memory, and 2 MiB for the database.
const HEAP_SIZE: usize = SCRATCH_LIMIT_BLOCKS * size_of::<Block>() + 2 * 1024 * 1024;
/// Sessions that can be open at once (the file service has fewer slots than this anyway).
const MAX_LIVE: usize = 8;
/// How long to wait for a client to take a reply before treating it as gone.
const REPLY_TIMEOUT_MS: u64 = 2000;
/// How long to keep trying to read /etc/shadow back after a store that got no answer. Well inside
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

fn read_text(fs: &Fs, path: &str) -> String {
    let f = fs.open(path, fsproto::wire::O_READ).unwrap_or_else(|e| {
        die(
            2,
            &alloc::format!("cannot open {path}: {}", fsproto::wire::status_msg(e.0)),
        )
    });
    let mut data = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let n = f.read(data.len() as u64, &mut chunk).unwrap_or_else(|e| {
            die(
                2,
                &alloc::format!("cannot read {path}: {}", fsproto::wire::status_msg(e.0)),
            )
        });
        if n == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..n]);
        if data.len() > 64 * 1024 {
            die(2, &alloc::format!("{path} is larger than 64 KiB"));
        }
    }
    String::from_utf8(data).unwrap_or_else(|_| die(2, &alloc::format!("{path} is not valid UTF-8")))
}

/// What /etc/shadow holds after a request to replace it that got no answer; None if the file
/// service does not come back in time.
fn read_shadow_back(fs: &mut Fs) -> Option<String> {
    let t0 = uptime_ms();
    loop {
        if fs.reattach().is_ok()
            && let Ok(text) = try_read(fs, SHADOW)
        {
            return Some(text);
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

fn try_read(fs: &Fs, path: &str) -> Result<String, i32> {
    let f = fs.open(path, fsproto::wire::O_READ).map_err(|e| e.0)?;
    let mut data = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        match f.read(data.len() as u64, &mut chunk).map_err(|e| e.0)? {
            0 => return String::from_utf8(data).map_err(|_| fsproto::wire::EIO),
            n if data.len() + n <= 64 * 1024 => data.extend_from_slice(&chunk[..n]),
            _ => return Err(fsproto::wire::EIO),
        }
    }
}

/// The failed-login state an earlier run of this service left, if there is one.
fn read_lockout(fs: &Fs) -> Result<Option<String>, i32> {
    match try_read(fs, LOCKOUT) {
        Err(fsproto::wire::ENOENT) => Ok(None),
        r => r.map(Some),
    }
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

fn reply(ep: u64, status: Status, value: u64, home: &str, xfer: u64) -> bool {
    let Ok(r) = Reply::new(status, value, home) else {
        return false;
    };
    send_reply(ep, &r, xfer)
}

/// The answer to an accepted login: it names the account's uid, which the login program passes to
/// the kernel when it starts the shell.
fn reply_granted(ep: u64, session: u64, uid: u32, home: &str, xfer: u64) -> bool {
    let Ok(r) = Reply::granted(session, uid, home) else {
        return false;
    };
    send_reply(ep, &r, xfer)
}

fn send_reply(ep: u64, r: &Reply, xfer: u64) -> bool {
    let mut m = [0u8; MAX_MSG];
    let Ok(n) = r.encode(&mut m) else {
        return false;
    };
    send_timeout(ep, &m[..n], xfer, REPLY_TIMEOUT_MS) == 0
}

/// A file-service session this service bound.
struct Live {
    badge: u64,
    /// The login session this one was shared from; None for a login session itself.
    owner: Option<u64>,
    cred: perm::Cred,
    home: String,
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
    /// The text of /etc/shadow as this service last read or stored it.
    shadow: String,
    next_badge: u64,
    live: Vec<Live>,
    /// It is not known what /etc/shadow holds: the service stops once it has said so.
    lost: bool,
}

impl Service {
    fn login(&mut self, ep: u64, user: &str, password: &[u8]) {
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
            swap_shadow(fs, &self.shadow, &text, |fs| try_read(fs, SHADOW))
        });
        match stored {
            Ok(true) => {}
            Ok(false) => return Err("/etc/shadow was changed; restart to use it".into()),
            Err(e) => return Err(fsproto::wire::status_msg(e).into()),
        }
        *self.auth.db_mut() = db;
        self.shadow = text;
        Ok(())
    }

    fn accept(&mut self, ep: u64, user: &str, cred: &perm::Cred) {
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
        self.grant(ep, *cred, home, None);
    }

    /// Binds a new badge to `cred` and replies with the capability for it.
    fn grant(&mut self, ep: u64, cred: perm::Cred, home: String, owner: Option<u64>) {
        if self.live.len() >= MAX_LIVE {
            print("authd: cannot start a session (too many sessions)\n");
            reply(ep, Status::Failed, 0, "", NO_CAP);
            return;
        }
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
            return;
        }
        self.next_badge = next;
        let cap = cap_derive_badged(self.root, R_SEND | R_GRANT, badge);
        if cap < 0 {
            print("authd: cannot mint the session capability\n");
            let _ = self.control.unbind(badge);
            reply(ep, Status::Failed, 0, "", NO_CAP);
            return;
        }
        let sent = reply_granted(ep, badge, cred.uid(), &home, cap as u64);
        cap_close(cap as u64);
        if sent {
            self.live.push(Live {
                badge,
                owner,
                cred,
                home,
            });
        } else {
            // the client went away: do not leave a usable identity behind
            let _ = self.control.unbind(badge);
        }
    }

    fn share(&mut self, ep: u64, session: u64) {
        let Some(l) = self
            .live
            .iter()
            .find(|l| l.badge == session && l.owner.is_none())
        else {
            reply(ep, Status::BadRequest, 0, "", NO_CAP);
            return;
        };
        let (cred, home) = (l.cred, l.home.clone());
        self.grant(ep, cred, home, Some(session));
    }

    fn logout(&mut self, ep: u64, session: u64) {
        if !self.live.iter().any(|l| l.badge == session) {
            reply(ep, Status::BadRequest, 0, "", NO_CAP);
            return;
        }
        let ending: Vec<u64> = self
            .live
            .iter()
            .filter(|l| l.badge == session || l.owner == Some(session))
            .map(|l| l.badge)
            .collect();
        let mut failed = false;
        for badge in ending {
            match self.control.unbind(badge) {
                Ok(()) => self.live.retain(|l| l.badge != badge),
                Err(e) => {
                    print(&alloc::format!(
                        "authd: unbind failed: {}\n",
                        fsproto::wire::status_msg(e.0)
                    ));
                    failed = true;
                }
            }
        }
        let status = if failed {
            Status::Failed
        } else {
            Status::LoggedOut
        };
        reply(ep, status, 0, "", NO_CAP);
    }

    fn setup(&mut self, ep: u64) {
        let status = if firstboot::password_needed(self.auth.db()) {
            Status::SetupNeeded
        } else {
            Status::SetupDone
        };
        reply(ep, status, 0, "", NO_CAP);
    }

    fn set_first(&mut self, ep: u64, password: &[u8]) {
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
        if self.lost {
            // serving on would check passwords against a file that may say something else, and
            // could offer the first password a second time. The next start reads the file.
            die(7, "cannot tell whether the password was stored");
        }
    }

    fn store_first_password(&mut self, password: &[u8]) -> Result<(), Status> {
        let refused = |r: Refused| match r {
            Refused::AlreadySet => Status::Denied,
            Refused::TooShort => Status::TooShort,
            Refused::NoAccount | Refused::Hash(_) => Status::Failed,
        };
        firstboot::check(self.auth.db(), password).map_err(refused)?;
        let mut salt = [0u8; NEW_SALT_LEN];
        match getrandom(&mut salt) {
            Ok(()) => {}
            Err(e) if e == errno::ENOTSUP => return Err(Status::NoEntropy),
            Err(_) => return Err(Status::Failed),
        }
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
        match authd::sysfs::store_shadow_settled(&mut self.fs, &text, read_shadow_back) {
            Stored::Yes => {}
            Stored::No(e) => return Err(not_stored(e)),
            Stored::Unknown(e) => {
                self.lost = true;
                return Err(not_stored(e));
            }
        }
        // only what is stored becomes what is checked against
        *self.auth.db_mut() = db;
        self.shadow = text;
        Ok(())
    }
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
    let (passwd, group, shadow) = (
        read_text(&fs, "/etc/passwd"),
        read_text(&fs, "/etc/group"),
        read_text(&fs, SHADOW),
    );
    #[allow(unused_mut)]
    let mut db = UserDb::parse(&passwd, &group, &shadow).unwrap_or_else(|e| {
        die(
            3,
            &alloc::format!("{:?}:{}: {:?}", e.file, e.line, e.reason),
        )
    });
    #[cfg(not(feature = "dev-accounts"))]
    firstboot::lock_development_hashes(&mut db);
    drop((passwd, group));
    let mut auth = Authenticator::new(db, POLICY, PARAMS)
        .unwrap_or_else(|e| die(3, &alloc::format!("bad hash parameters: {e:?}")));
    let clock = Clock::new();
    let now = clock.now();
    let mut in_doubt = false;
    let trouble = match settled(&mut fs, &mut in_doubt, reattach, |fs| read_lockout(fs)) {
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
        shadow,
        next_badge: SESSION_BADGE_BASE,
        live: Vec::new(),
        lost: false,
    };
    print("authd: serving\n");

    loop {
        let (n, cap, _) = recv_full(0, &mut buf, FOREVER);
        if n < 0 {
            die(6, "receive failed");
        }
        if cap < 0 {
            wipe(&mut buf);
            continue; // nothing to answer on
        }
        let ep = cap as u64;
        match Request::decode(&buf[..n as usize]) {
            Ok(Request::Login { user, password }) => svc.login(ep, user, password),
            Ok(Request::Logout { session }) => svc.logout(ep, session),
            Ok(Request::Share { session }) => svc.share(ep, session),
            Ok(Request::Setup) => svc.setup(ep),
            Ok(Request::SetFirst { password }) => svc.set_first(ep, password),
            Err(_) => {
                reply(ep, Status::BadRequest, 0, "", NO_CAP);
            }
        }
        cap_close(ep);
        wipe(&mut buf);
    }
}
