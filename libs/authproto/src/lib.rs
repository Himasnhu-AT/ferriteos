//! The login service's wire protocol, between the login program and authd, plus the identities and
//! limits both sides and the installer must agree on.
//!
//! A request carries the reply endpoint as its capability; an accepted login's reply carries the
//! new file-service session capability. Decoding is strict (unknown opcodes, truncated or trailing
//! bytes, over-long or non-UTF-8 fields are errors). Every failure the caller can observe about a
//! name or password is the same status, [Status::Denied].
#![no_std]
#![forbid(unsafe_code)]

pub const MAX_MSG: usize = 256;
/// Longest user name (the same limit as /etc/passwd names).
pub const MAX_USER: usize = 32;
/// Longest password accepted from the console.
pub const MAX_PASSWORD: usize = 128;
/// Longest home directory a reply carries.
pub const MAX_HOME: usize = 120;

/// The first message authd receives: it carries (as its capability) the file service's root
/// capability. Anything else first is a startup error.
pub const BOOT_MSG: &[u8] = b"ferrite-authd-boot-v1";
/// The service account authd runs as: owner of /etc/shadow.
pub const AUTHD_UID: u32 = 50;
pub const AUTHD_GID: u32 = 50;
/// The file-service badge authd's own session uses.
pub const AUTHD_BADGE: u64 = 0x4155_5448_4400_0001;
/// The service manager's identity at the file service, with which it reads the files that describe units.
/// It has no name in the account files: nobody can sign in as it, and no unit can run as it.
pub const SVCD_UID: u32 = 52;
pub const SVCD_GID: u32 = 52;
/// The badge the service manager's requests come with.
pub const MANAGER_BADGE: u64 = 0x5356_4344_0000_0001;
/// The name under which whoever starts the login service offers the service manager a way to it.
pub const MANAGER_SERVICE: &str = "svcd";
/// Badges for login sessions are allocated upwards from here, never reused.
pub const SESSION_BADGE_BASE: u64 = 0x4c4f_4749_4e00_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    BadOp,
    Truncated,
    Trailing,
    /// A field longer than its limit.
    TooLong,
    /// A user name or home that is not valid UTF-8 or contains NUL or control characters.
    BadString,
    NoSpace,
    /// A reply whose status and value do not go together.
    BadReply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request<'a> {
    /// Check a name and password. The capability sent with the message is the reply endpoint.
    Login { user: &'a str, password: &'a [u8] },
    /// End a login session created by this service, and the sessions shared from it.
    Logout { session: u64 },
    /// Does the system need its first password? Answered with [Status::SetupNeeded] or
    /// [Status::SetupDone].
    Setup,
    /// Sets the system's first password (root's). Refused with [Status::Denied] once any account
    /// has a password. Answered with [Status::SetupDone] when it is stored.
    SetFirst { password: &'a [u8] },
    /// Another file-service session with the identity of the login session `session`, for a
    /// program that needs one next to the shell's. Answered like an accepted login; it ends with
    /// the login session.
    Share { session: u64 },
    /// Adds an account that signs in with this password. Only over a session's capability (see
    /// [session requests](Request::from_session)), and only root's. Answered with
    /// [Status::AccountDone] or [Status::AccountUnfinished] and the new uid.
    AddUser { user: &'a str, password: &'a [u8] },
    /// Deletes an account; its files stay. As [Request::AddUser], with the uid it had.
    DeleteUser { user: &'a str },
    /// The password of the account that the asking session belongs to, checked and counted like a sign-in.
    /// Only over a session's capability. Answered with [Status::Confirmed]: for the next few minutes the
    /// session may try once to change that password. An empty `user` is the session's own; anybody else's
    /// is [Status::Denied].
    Confirm { user: &'a str, password: &'a [u8] },
    /// Gives back what [Request::Confirm] allowed: the password is not changed after all. Only over a
    /// session's capability. Answered with [Status::ConfirmFirst], also if there was nothing to give back.
    Withdraw,
    /// A new password for an account; an empty `user` is the asking session's own. Only over a session's
    /// capability. One's own needs [Request::Confirm] first, also for root (else [Status::ConfirmFirst]),
    /// and again after every attempt, whether it worked or not;
    /// anybody else's is for root to change. Answered with [Status::PasswordSet].
    SetPassword { user: &'a str, password: &'a [u8] },
    /// The `index`th account. Answered with [Status::Account] or, past the end,
    /// [Status::NoSuchUser].
    Account { index: u32 },
    /// A way to the service manager. Only over a session's capability, and only root's. Answered with
    /// [Status::ManagerHere] and a capability that is good for sending until the session asks again or
    /// ends, and cannot be passed on, or with [Status::NoManager].
    Manager,
    /// The service manager says that it is there. The capability that comes with this is for its own
    /// requests from root's sessions; the answer, [Status::ManagerHere], is sent there too. The only
    /// capability that sends there without a badge is the login service's.
    Manage,
    /// A file-service session for the service manager itself, as [SVCD_UID]. Answered like an accepted
    /// login; the one it had before is over.
    ManagerFiles,
    /// A file-service session for the unit `unit`, which runs as `user`. No password is asked for: the
    /// login service grants it only if root has listed the account for that. Answered like an accepted login.
    UnitSession { unit: &'a str, user: &'a str },
    /// Ends the session of a unit. Answered with [Status::LoggedOut].
    EndUnit { session: u64 },
}

/// Who a request comes from, by the badge of the capability it came over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asker {
    /// A program that starts sessions: its capability has no badge.
    Starter,
    /// The service manager.
    Manager,
    /// The programs of a login session: the badge is its id.
    Session,
}

impl Asker {
    pub fn of_badge(badge: u64) -> Asker {
        match badge {
            0 => Asker::Starter,
            MANAGER_BADGE => Asker::Manager,
            _ => Asker::Session,
        }
    }
}

impl Request<'_> {
    /// Whose request this is. From anybody else it is refused.
    pub fn asker(&self) -> Asker {
        match self {
            Request::AddUser { .. }
            | Request::DeleteUser { .. }
            | Request::Confirm { .. }
            | Request::Withdraw
            | Request::SetPassword { .. }
            | Request::Manager => Asker::Session,
            Request::Manage
            | Request::ManagerFiles
            | Request::UnitSession { .. }
            | Request::EndUnit { .. } => Asker::Manager,
            Request::Login { .. }
            | Request::Logout { .. }
            | Request::Setup
            | Request::SetFirst { .. }
            | Request::Share { .. }
            | Request::Account { .. } => Asker::Starter,
        }
    }
}

const OP_LOGIN: u8 = 1;
const OP_LOGOUT: u8 = 2;
const OP_SETUP: u8 = 16;
const OP_SET_FIRST: u8 = 17;
const OP_SHARE: u8 = 18;
const OP_ADD_USER: u8 = 19;
const OP_DELETE_USER: u8 = 20;
const OP_ACCOUNT: u8 = 21;
const OP_CONFIRM: u8 = 22;
const OP_SET_PASSWORD: u8 = 23;
const OP_WITHDRAW: u8 = 24;
const OP_MANAGER: u8 = 25;
const OP_MANAGE: u8 = 26;
const OP_MANAGER_FILES: u8 = 27;
const OP_UNIT_SESSION: u8 = 28;
const OP_END_UNIT: u8 = 29;

fn put(out: &mut [u8], n: &mut usize, b: &[u8]) -> Result<(), WireError> {
    let end = n.checked_add(b.len()).ok_or(WireError::NoSpace)?;
    out.get_mut(*n..end)
        .ok_or(WireError::NoSpace)?
        .copy_from_slice(b);
    *n = end;
    Ok(())
}

fn text_ok(s: &str, max: usize) -> Result<(), WireError> {
    if s.len() > max {
        return Err(WireError::TooLong);
    }
    if s.chars().any(|c| c.is_control()) {
        return Err(WireError::BadString);
    }
    Ok(())
}

struct In<'a> {
    b: &'a [u8],
    n: usize,
}

impl<'a> In<'a> {
    fn take(&mut self, k: usize) -> Result<&'a [u8], WireError> {
        let end = self.n.checked_add(k).ok_or(WireError::Truncated)?;
        let s = self.b.get(self.n..end).ok_or(WireError::Truncated)?;
        self.n = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }
    fn user(&mut self) -> Result<&'a str, WireError> {
        let len = self.u8()? as usize;
        if len > MAX_USER {
            return Err(WireError::TooLong);
        }
        let user = core::str::from_utf8(self.take(len)?).map_err(|_| WireError::BadString)?;
        text_ok(user, MAX_USER)?;
        Ok(user)
    }
    fn u32(&mut self) -> Result<u32, WireError> {
        let mut a = [0u8; 4];
        a.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(a))
    }
    fn u64(&mut self) -> Result<u64, WireError> {
        let mut a = [0u8; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(a))
    }
    fn done(&self) -> Result<(), WireError> {
        if self.n == self.b.len() {
            Ok(())
        } else {
            Err(WireError::Trailing)
        }
    }
}

impl<'a> Request<'a> {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let mut n = 0;
        match *self {
            Request::Login { user, password }
            | Request::AddUser { user, password }
            | Request::Confirm { user, password }
            | Request::SetPassword { user, password } => {
                text_ok(user, MAX_USER)?;
                if password.len() > MAX_PASSWORD {
                    return Err(WireError::TooLong);
                }
                let op = match self {
                    Request::Login { .. } => OP_LOGIN,
                    Request::Confirm { .. } => OP_CONFIRM,
                    Request::SetPassword { .. } => OP_SET_PASSWORD,
                    _ => OP_ADD_USER,
                };
                put(out, &mut n, &[op, user.len() as u8])?;
                put(out, &mut n, user.as_bytes())?;
                put(out, &mut n, &[password.len() as u8])?;
                put(out, &mut n, password)?;
            }
            Request::UnitSession { unit, user } => {
                put(out, &mut n, &[OP_UNIT_SESSION])?;
                for s in [unit, user] {
                    text_ok(s, MAX_USER)?;
                    put(out, &mut n, &[s.len() as u8])?;
                    put(out, &mut n, s.as_bytes())?;
                }
            }
            Request::Logout { session } | Request::EndUnit { session } => {
                let op = match self {
                    Request::Logout { .. } => OP_LOGOUT,
                    _ => OP_END_UNIT,
                };
                put(out, &mut n, &[op])?;
                put(out, &mut n, &session.to_le_bytes())?;
            }
            Request::Setup => put(out, &mut n, &[OP_SETUP])?,
            Request::Withdraw => put(out, &mut n, &[OP_WITHDRAW])?,
            Request::Manager => put(out, &mut n, &[OP_MANAGER])?,
            Request::Manage => put(out, &mut n, &[OP_MANAGE])?,
            Request::ManagerFiles => put(out, &mut n, &[OP_MANAGER_FILES])?,
            Request::SetFirst { password } => {
                if password.len() > MAX_PASSWORD {
                    return Err(WireError::TooLong);
                }
                put(out, &mut n, &[OP_SET_FIRST, password.len() as u8])?;
                put(out, &mut n, password)?;
            }
            Request::Share { session } => {
                put(out, &mut n, &[OP_SHARE])?;
                put(out, &mut n, &session.to_le_bytes())?;
            }
            Request::DeleteUser { user } => {
                text_ok(user, MAX_USER)?;
                put(out, &mut n, &[OP_DELETE_USER, user.len() as u8])?;
                put(out, &mut n, user.as_bytes())?;
            }
            Request::Account { index } => {
                put(out, &mut n, &[OP_ACCOUNT])?;
                put(out, &mut n, &index.to_le_bytes())?;
            }
        }
        Ok(n)
    }

    pub fn decode(b: &'a [u8]) -> Result<Request<'a>, WireError> {
        let mut i = In { b, n: 0 };
        let r = match i.u8()? {
            op @ (OP_LOGIN | OP_ADD_USER | OP_CONFIRM | OP_SET_PASSWORD) => {
                let user = i.user()?;
                let pl = i.u8()? as usize;
                if pl > MAX_PASSWORD {
                    return Err(WireError::TooLong);
                }
                let password = i.take(pl)?;
                match op {
                    OP_LOGIN => Request::Login { user, password },
                    OP_CONFIRM => Request::Confirm { user, password },
                    OP_SET_PASSWORD => Request::SetPassword { user, password },
                    _ => Request::AddUser { user, password },
                }
            }
            OP_DELETE_USER => Request::DeleteUser { user: i.user()? },
            OP_ACCOUNT => Request::Account { index: i.u32()? },
            OP_LOGOUT => Request::Logout { session: i.u64()? },
            OP_SETUP => Request::Setup,
            OP_WITHDRAW => Request::Withdraw,
            OP_MANAGER => Request::Manager,
            OP_MANAGE => Request::Manage,
            OP_MANAGER_FILES => Request::ManagerFiles,
            OP_UNIT_SESSION => Request::UnitSession {
                unit: i.user()?,
                user: i.user()?,
            },
            OP_END_UNIT => Request::EndUnit { session: i.u64()? },
            OP_SET_FIRST => {
                let pl = i.u8()? as usize;
                if pl > MAX_PASSWORD {
                    return Err(WireError::TooLong);
                }
                Request::SetFirst {
                    password: i.take(pl)?,
                }
            }
            OP_SHARE => Request::Share { session: i.u64()? },
            _ => return Err(WireError::BadOp),
        };
        i.done()?;
        Ok(r)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Login accepted: the reply carries the session capability, the session id and the home.
    Ok = 0,
    /// Wrong name or password, or an account that cannot log in. Always the same answer.
    Denied = 1,
    /// Too many recent failures: retry after the given milliseconds.
    Locked = 2,
    /// The failure table is full of locked names: try again later.
    Busy = 3,
    /// The service could not complete a correct login (file service refused the binding, ...).
    Failed = 4,
    /// The request was not valid (or named a session that is not this service's).
    BadRequest = 5,
    /// A logout that worked.
    LoggedOut = 6,
    /// No account has a password yet: the first one has to be set.
    SetupNeeded = 16,
    /// Some account has a password (also the answer to a [Request::SetFirst] that worked).
    SetupDone = 17,
    /// A new password shorter than the system accepts.
    TooShort = 18,
    /// A new password cannot be stored safely: the machine has no random number source.
    NoEntropy = 19,
    /// The account was added or deleted; the reply's value is its uid.
    AccountDone = 32,
    NoSuchUser = 33,
    /// There is a user or a group of this name.
    NameTaken = 34,
    /// Not a name an account can have.
    BadName = 35,
    /// There is something in the place of the new account's home directory.
    HomeTaken = 36,
    /// The account has an open session, or programs that still run.
    SignedIn = 37,
    /// root, or the account of a service.
    SystemAccount = 38,
    /// No id, or no room in the account files, is left.
    Full = 39,
    /// The account files are not what the login service last read or wrote.
    Changed = 40,
    /// One account (see [Reply::account]).
    Account = 41,
    /// As many accounts can sign in as there may be.
    TooMany = 42,
    /// A change made earlier and one made by hand to the account files are in each other's way. The
    /// service says on the console what can be done.
    Conflict = 43,
    /// Like AccountDone, and the change counts, but it is not in all files yet and a new account may be
    /// without its home directory. The service carries on with it at its next chance.
    AccountUnfinished = 44,
    /// The password is the one of the account the session belongs to.
    Confirmed = 45,
    /// It is not. (Not [Status::Denied]: whose account it is is no secret here.)
    WrongPassword = 46,
    /// The session has to say its own password before it changes it.
    ConfirmFirst = 47,
    /// The new password counts. ([Status::AccountUnfinished] if it is not in all files yet.)
    PasswordSet = 48,
    /// The account runs a unit of the service manager's, which the reply names (see [Reply::runs_unit]).
    RunsUnit = 49,
    /// The service manager can be reached: see [Request::Manager] and [Request::Manage].
    ManagerHere = 50,
    NoManager = 51,
    /// Root has not listed the account for units.
    NotListed = 52,
    /// The list of accounts for units is not a plain file that only root can change, or has a mistake.
    BadList = 53,
    /// As many units have a session as there may be.
    UnitsFull = 54,
}

impl Status {
    fn from_u8(v: u8) -> Option<Status> {
        Some(match v {
            0 => Status::Ok,
            1 => Status::Denied,
            2 => Status::Locked,
            3 => Status::Busy,
            4 => Status::Failed,
            5 => Status::BadRequest,
            6 => Status::LoggedOut,
            16 => Status::SetupNeeded,
            17 => Status::SetupDone,
            18 => Status::TooShort,
            19 => Status::NoEntropy,
            32 => Status::AccountDone,
            33 => Status::NoSuchUser,
            34 => Status::NameTaken,
            35 => Status::BadName,
            36 => Status::HomeTaken,
            37 => Status::SignedIn,
            38 => Status::SystemAccount,
            39 => Status::Full,
            40 => Status::Changed,
            41 => Status::Account,
            42 => Status::TooMany,
            43 => Status::Conflict,
            44 => Status::AccountUnfinished,
            45 => Status::Confirmed,
            46 => Status::WrongPassword,
            47 => Status::ConfirmFirst,
            48 => Status::PasswordSet,
            49 => Status::RunsUnit,
            50 => Status::ManagerHere,
            51 => Status::NoManager,
            52 => Status::NotListed,
            53 => Status::BadList,
            54 => Status::UnitsFull,
            _ => return None,
        })
    }
}

/// A reply. [value] is the session id for Ok, the wait in milliseconds for Locked, the uid for
/// AccountDone and AccountUnfinished, and zero for every other status but Account (see [Reply::account]);
/// [home] is only present for Ok, Account and RunsUnit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply<'a> {
    pub status: Status,
    pub value: u64,
    pub home: &'a str,
    /// The account's uid for Ok (the login program starts the shell as this uid through the
    /// kernel's checked spawn); zero for every other status.
    pub uid: u32,
}

impl<'a> Reply<'a> {
    pub fn new(status: Status, value: u64, home: &'a str) -> Result<Reply<'a>, WireError> {
        let r = Reply {
            status,
            value,
            home,
            uid: 0,
        };
        r.check()?;
        Ok(r)
    }

    /// An accepted login of the account with this uid.
    pub fn granted(session: u64, uid: u32, home: &'a str) -> Result<Reply<'a>, WireError> {
        let r = Reply {
            status: Status::Ok,
            value: session,
            home,
            uid,
        };
        r.check()?;
        Ok(r)
    }

    /// Tells about an account: its name, its primary group and whether it has a password.
    pub fn account(name: &'a str, gid: u32, signs_in: bool) -> Result<Reply<'a>, WireError> {
        Reply::new(
            Status::Account,
            u64::from(gid) << 1 | u64::from(signs_in),
            name,
        )
    }

    /// The account cannot be deleted because this unit runs as it.
    pub fn runs_unit(unit: &'a str) -> Result<Reply<'a>, WireError> {
        Reply::new(Status::RunsUnit, 0, unit)
    }

    /// What [Reply::account] was made of.
    pub fn as_account(&self) -> Option<(&'a str, u32, bool)> {
        (self.status == Status::Account).then_some((
            self.home,
            (self.value >> 1) as u32,
            self.value & 1 != 0,
        ))
    }

    fn check(&self) -> Result<(), WireError> {
        text_ok(self.home, MAX_HOME)?;
        // u32::MAX is "no id" everywhere; only an accepted login names an account
        if self.uid == u32::MAX || (self.uid != 0 && self.status != Status::Ok) {
            return Err(WireError::BadReply);
        }
        let ok = match self.status {
            Status::Ok => self.value != 0 && self.home.starts_with('/'),
            Status::Locked => self.value != 0 && self.home.is_empty(),
            Status::AccountDone | Status::AccountUnfinished => {
                self.value != 0 && self.value < u64::from(u32::MAX) && self.home.is_empty()
            }
            Status::Account => {
                self.value >> 1 < u64::from(u32::MAX) && (1..=MAX_USER).contains(&self.home.len())
            }
            Status::RunsUnit => self.value == 0 && (1..=MAX_USER).contains(&self.home.len()),
            _ => self.value == 0 && self.home.is_empty(),
        };
        if ok { Ok(()) } else { Err(WireError::BadReply) }
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        self.check()?;
        let mut n = 0;
        put(out, &mut n, &[self.status as u8])?;
        put(out, &mut n, &self.value.to_le_bytes())?;
        put(out, &mut n, &self.uid.to_le_bytes())?;
        put(out, &mut n, &[self.home.len() as u8])?;
        put(out, &mut n, self.home.as_bytes())?;
        Ok(n)
    }

    pub fn decode(b: &'a [u8]) -> Result<Reply<'a>, WireError> {
        let mut i = In { b, n: 0 };
        let status = Status::from_u8(i.u8()?).ok_or(WireError::BadOp)?;
        let value = i.u64()?;
        let mut u = [0u8; 4];
        u.copy_from_slice(i.take(4)?);
        let uid = u32::from_le_bytes(u);
        let hl = i.u8()? as usize;
        if hl > MAX_HOME {
            return Err(WireError::TooLong);
        }
        let home = core::str::from_utf8(i.take(hl)?).map_err(|_| WireError::BadString)?;
        i.done()?;
        let r = Reply {
            status,
            value,
            home,
            uid,
        };
        r.check()?;
        Ok(r)
    }
}

/// Seconds to show for a wait in milliseconds, rounded up (a wait of 1 ms is "1 second", never 0).
pub fn wait_seconds(ms: u64) -> u64 {
    ms.div_ceil(1000)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{boxed::Box, string::String, vec, vec::Vec};

    fn rt(r: Request) -> Request {
        let b = Box::leak(vec![0u8; MAX_MSG].into_boxed_slice());
        let n = r.encode(b).unwrap();
        Request::decode(&b[..n]).unwrap()
    }

    #[test]
    fn requests_round_trip() {
        let l = Request::Login {
            user: "alice",
            password: b"pass word",
        };
        assert_eq!(rt(l), l);
        let l = Request::Login {
            user: "",
            password: b"",
        };
        assert_eq!(rt(l), l);
        let max_user = "u".repeat(MAX_USER);
        let pw = [b'p'; MAX_PASSWORD];
        let l = Request::Login {
            user: &max_user,
            password: &pw,
        };
        assert_eq!(rt(l), l);
        assert_eq!(
            rt(Request::Logout { session: u64::MAX }),
            Request::Logout { session: u64::MAX }
        );
    }

    #[test]
    fn setup_and_share_round_trip() {
        for r in [
            Request::Setup,
            Request::SetFirst {
                password: b"correct horse",
            },
            Request::Share { session: 42 },
        ] {
            assert_eq!(rt(r), r);
        }
        let mut b = [0u8; MAX_MSG];
        assert_eq!(
            Request::SetFirst {
                password: &[0; MAX_PASSWORD + 1]
            }
            .encode(&mut b),
            Err(WireError::TooLong)
        );
        assert_eq!(Request::decode(&[OP_SETUP, 0]), Err(WireError::Trailing));
        assert_eq!(
            Request::decode(&[OP_SET_FIRST, 3, 1]),
            Err(WireError::Truncated)
        );
        for s in [
            Status::SetupNeeded,
            Status::SetupDone,
            Status::TooShort,
            Status::NoEntropy,
        ] {
            let r = Reply::new(s, 0, "").unwrap();
            let n = r.encode(&mut b).unwrap();
            assert_eq!(Reply::decode(&b[..n]).unwrap(), r);
        }
    }

    #[test]
    fn account_requests_and_replies_round_trip() {
        let max_user = "u".repeat(MAX_USER);
        for r in [
            Request::AddUser {
                user: &max_user,
                password: &[b'p'; MAX_PASSWORD],
            },
            Request::DeleteUser { user: "carol" },
            Request::Confirm {
                user: "",
                password: b"mine",
            },
            Request::Withdraw,
            Request::SetPassword {
                user: &max_user,
                password: &[b'p'; MAX_PASSWORD],
            },
            Request::Account { index: u32::MAX },
        ] {
            assert_eq!(rt(r), r);
        }
        let long = "u".repeat(MAX_USER + 1);
        let mut b = [0u8; MAX_MSG];
        assert_eq!(
            Request::DeleteUser { user: &long }.encode(&mut b),
            Err(WireError::TooLong)
        );
        let replies = [
            Reply::new(Status::AccountDone, 1002, "").unwrap(),
            Reply::new(Status::AccountUnfinished, 1002, "").unwrap(),
            Reply::account("carol", 1002, true).unwrap(),
            Reply::account(&max_user, 0, false).unwrap(),
        ];
        for r in replies {
            let n = r.encode(&mut b).unwrap();
            assert_eq!(Reply::decode(&b[..n]).unwrap(), r);
        }
        assert_eq!(replies[2].as_account(), Some(("carol", 1002, true)));
        assert_eq!(replies[3].as_account(), Some((&*max_user, 0, false)));
        assert_eq!(replies[0].as_account(), None);
        assert!(Reply::account("", 1, true).is_err());
        assert!(Reply::account("x", u32::MAX, true).is_err());
        assert!(Reply::new(Status::AccountDone, 0, "").is_err());
        assert!(Reply::new(Status::AccountUnfinished, 0, "").is_err());
        for s in 32..=54 {
            assert_eq!(Status::from_u8(s).unwrap() as u8, s);
        }
    }

    #[test]
    fn each_request_is_for_one_kind_of_asker() {
        let password = b"";
        let user = "root";
        for r in [
            Request::Login { user, password },
            Request::Logout { session: 1 },
            Request::Setup,
            Request::SetFirst { password },
            Request::Share { session: 1 },
            Request::Account { index: 0 },
        ] {
            assert_eq!(r.asker(), Asker::Starter, "{r:?}");
        }
        for r in [
            Request::AddUser { user, password },
            Request::DeleteUser { user },
            Request::Confirm { user, password },
            Request::Withdraw,
            Request::SetPassword { user, password },
            Request::Manager,
        ] {
            assert_eq!(r.asker(), Asker::Session, "{r:?}");
        }
        for r in [
            Request::Manage,
            Request::ManagerFiles,
            Request::UnitSession { unit: "web", user },
            Request::EndUnit { session: 1 },
        ] {
            assert_eq!(r.asker(), Asker::Manager, "{r:?}");
            assert_eq!(rt(r), r);
        }
        assert_eq!(rt(Request::Manager), Request::Manager);
        assert_eq!(Asker::of_badge(0), Asker::Starter);
        assert_eq!(Asker::of_badge(MANAGER_BADGE), Asker::Manager);
        for session in [SESSION_BADGE_BASE, SESSION_BADGE_BASE + (1 << 32)] {
            assert_eq!(Asker::of_badge(session), Asker::Session);
        }
        const { assert!(MANAGER_BADGE > SESSION_BADGE_BASE + (1 << 40)) };
    }

    #[test]
    fn a_unit_session_names_the_unit_and_the_account() {
        let mut b = [0u8; MAX_MSG];
        let long = "u".repeat(MAX_USER);
        let r = Request::UnitSession {
            unit: &long,
            user: &long,
        };
        let n = r.encode(&mut b).unwrap();
        assert_eq!(Request::decode(&b[..n]), Ok(r));
        for cut in 0..n {
            assert!(Request::decode(&b[..cut]).is_err(), "cut at {cut}");
        }
        assert_eq!(Request::decode(&b[..n + 1]), Err(WireError::Trailing));
        let too_long = "u".repeat(MAX_USER + 1);
        let r = Request::UnitSession {
            unit: "web",
            user: &too_long,
        };
        assert_eq!(r.encode(&mut b), Err(WireError::TooLong));
        let n = Reply::runs_unit("web").unwrap().encode(&mut b).unwrap();
        let r = Reply::decode(&b[..n]).unwrap();
        assert_eq!((r.status, r.home), (Status::RunsUnit, "web"));
        assert!(Reply::runs_unit("").is_err());
        assert!(Reply::new(Status::NotListed, 0, "alice").is_err());
    }

    #[test]
    fn a_password_may_be_any_bytes() {
        // the console only produces ASCII, but nothing here depends on that
        let pw = [0u8, 255, 10, 13, 0];
        let l = Request::Login {
            user: "a",
            password: &pw,
        };
        assert_eq!(rt(l), l);
    }

    #[test]
    fn limits_are_enforced_both_ways() {
        let mut b = [0u8; MAX_MSG];
        let long_user = "u".repeat(MAX_USER + 1);
        assert_eq!(
            Request::Login {
                user: &long_user,
                password: b""
            }
            .encode(&mut b),
            Err(WireError::TooLong)
        );
        assert_eq!(
            Request::Login {
                user: "a",
                password: &[0u8; MAX_PASSWORD + 1]
            }
            .encode(&mut b),
            Err(WireError::TooLong)
        );
        // hand-built overlong fields
        let mut raw = vec![OP_LOGIN, (MAX_USER + 1) as u8];
        raw.extend(vec![b'a'; MAX_USER + 1]);
        raw.push(0);
        assert_eq!(Request::decode(&raw), Err(WireError::TooLong));
        let mut raw = vec![OP_LOGIN, 1, b'a', (MAX_PASSWORD + 1) as u8];
        raw.extend(vec![b'p'; MAX_PASSWORD + 1]);
        assert_eq!(Request::decode(&raw), Err(WireError::TooLong));
        // the largest request fits in one message
        let pw = [b'p'; MAX_PASSWORD];
        let max_user = "u".repeat(MAX_USER);
        let n = Request::Login {
            user: &max_user,
            password: &pw,
        }
        .encode(&mut b)
        .unwrap();
        assert!(n <= MAX_MSG);
    }

    #[test]
    fn strings_are_validated() {
        let mut b = [0u8; MAX_MSG];
        for bad in ["a\0b", "a\nb", "tab\t", "del\u{7f}"] {
            assert_eq!(
                Request::Login {
                    user: bad,
                    password: b""
                }
                .encode(&mut b),
                Err(WireError::BadString),
                "{bad:?}"
            );
        }
        assert_eq!(
            Request::decode(&[OP_LOGIN, 1, 0xff, 0]),
            Err(WireError::BadString)
        );
        assert_eq!(
            Request::decode(&[OP_LOGIN, 1, 0, 0]),
            Err(WireError::BadString)
        );
        assert_eq!(
            Request::decode(&[OP_LOGIN, 1, b'\n', 0]),
            Err(WireError::BadString)
        );
    }

    #[test]
    fn decoder_is_strict() {
        assert_eq!(Request::decode(&[]), Err(WireError::Truncated));
        assert_eq!(Request::decode(&[0]), Err(WireError::BadOp));
        assert_eq!(Request::decode(&[3]), Err(WireError::BadOp));
        let mut b = [0u8; MAX_MSG];
        let n = Request::Login {
            user: "bob",
            password: b"pw",
        }
        .encode(&mut b)
        .unwrap();
        for cut in 0..n {
            assert!(Request::decode(&b[..cut]).is_err(), "cut at {cut}");
        }
        b[n] = 0;
        assert_eq!(Request::decode(&b[..n + 1]), Err(WireError::Trailing));
        let n = Request::Logout { session: 7 }.encode(&mut b).unwrap();
        for cut in 0..n {
            assert!(Request::decode(&b[..cut]).is_err());
        }
        assert_eq!(Request::decode(&b[..n + 1]), Err(WireError::Trailing));
    }

    #[test]
    fn encode_into_a_small_buffer_fails() {
        let mut b = [0u8; 4];
        assert_eq!(
            Request::Login {
                user: "alice",
                password: b"x"
            }
            .encode(&mut b),
            Err(WireError::NoSpace)
        );
    }

    #[test]
    fn replies_round_trip() {
        let mut b = [0u8; MAX_MSG];
        let ok = Reply::new(Status::Ok, 99, "/home/alice").unwrap();
        let n = ok.encode(&mut b).unwrap();
        assert_eq!(Reply::decode(&b[..n]).unwrap(), ok);
        for s in [
            Status::Denied,
            Status::Busy,
            Status::Failed,
            Status::BadRequest,
            Status::LoggedOut,
        ] {
            let r = Reply::new(s, 0, "").unwrap();
            let n = r.encode(&mut b).unwrap();
            assert_eq!(Reply::decode(&b[..n]).unwrap(), r);
        }
        let l = Reply::new(Status::Locked, 1500, "").unwrap();
        let n = l.encode(&mut b).unwrap();
        assert_eq!(Reply::decode(&b[..n]).unwrap(), l);
    }

    #[test]
    fn status_and_value_must_agree() {
        assert_eq!(Reply::new(Status::Ok, 0, "/h"), Err(WireError::BadReply));
        assert_eq!(Reply::new(Status::Ok, 1, ""), Err(WireError::BadReply));
        assert_eq!(Reply::new(Status::Ok, 1, "rel"), Err(WireError::BadReply));
        assert_eq!(Reply::new(Status::Locked, 0, ""), Err(WireError::BadReply));
        assert_eq!(
            Reply::new(Status::Locked, 5, "/h"),
            Err(WireError::BadReply)
        );
        // a denial leaks nothing: no value, no home
        assert_eq!(Reply::new(Status::Denied, 3, ""), Err(WireError::BadReply));
        assert_eq!(
            Reply::new(Status::Denied, 0, "/home/alice"),
            Err(WireError::BadReply)
        );
        // the same rules hold for what arrives from the wire
        let mut raw = vec![Status::Denied as u8];
        raw.extend_from_slice(&5u64.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.push(0);
        assert_eq!(Reply::decode(&raw), Err(WireError::BadReply));
    }

    #[test]
    fn reply_decoder_is_strict() {
        assert_eq!(Reply::decode(&[]), Err(WireError::Truncated));
        assert_eq!(
            Reply::decode(&[9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            Err(WireError::BadOp)
        );
        let mut b = [0u8; MAX_MSG];
        let n = Reply::new(Status::Ok, 4, "/home/a")
            .unwrap()
            .encode(&mut b)
            .unwrap();
        for cut in 0..n {
            assert!(Reply::decode(&b[..cut]).is_err(), "cut {cut}");
        }
        assert_eq!(Reply::decode(&b[..n + 1]), Err(WireError::Trailing));
        let long = String::from("/") + &"h".repeat(MAX_HOME);
        assert_eq!(Reply::new(Status::Ok, 1, &long), Err(WireError::TooLong));
        let mut raw = vec![Status::Ok as u8];
        raw.extend_from_slice(&1u64.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.push((MAX_HOME + 1) as u8);
        raw.extend(vec![b'x'; MAX_HOME + 1]);
        assert_eq!(Reply::decode(&raw), Err(WireError::TooLong));
    }

    #[test]
    fn every_single_byte_mutation_is_handled() {
        let mut b = [0u8; MAX_MSG];
        let n = Request::Login {
            user: "alice",
            password: b"secret",
        }
        .encode(&mut b)
        .unwrap();
        let m = Reply::new(Status::Ok, 3, "/home/alice")
            .unwrap()
            .encode(&mut [0u8; MAX_MSG])
            .unwrap();
        let mut rb = [0u8; MAX_MSG];
        Reply::new(Status::Ok, 3, "/home/alice")
            .unwrap()
            .encode(&mut rb)
            .unwrap();
        for i in 0..n {
            for v in [0u8, 1, 0x7f, 0x80, 0xff] {
                let mut x = b;
                x[i] = v;
                let _ = Request::decode(&x[..n]);
            }
        }
        for i in 0..m {
            for v in [0u8, 1, 0x7f, 0x80, 0xff] {
                let mut x = rb;
                x[i] = v;
                let _ = Reply::decode(&x[..m]);
            }
        }
    }

    #[test]
    fn wait_is_rounded_up() {
        assert_eq!(wait_seconds(0), 0);
        assert_eq!(wait_seconds(1), 1);
        assert_eq!(wait_seconds(1000), 1);
        assert_eq!(wait_seconds(1001), 2);
        assert_eq!(wait_seconds(u64::MAX), u64::MAX / 1000 + 1);
    }

    #[test]
    fn identities_do_not_collide() {
        const {
            assert!(
                AUTHD_BADGE < SESSION_BADGE_BASE || AUTHD_BADGE > SESSION_BADGE_BASE + (1 << 32)
            )
        };
        let _: Vec<u8> = Vec::new();
    }

    #[test]
    fn the_uid_travels_with_an_accepted_login_only() {
        let b = &mut [0u8; MAX_MSG];
        for uid in [0u32, 1000, 10_000, u32::MAX - 1] {
            let r = Reply::granted(7, uid, "/home/a").unwrap();
            let n = r.encode(b).unwrap();
            assert_eq!(Reply::decode(&b[..n]).unwrap(), r);
        }
        assert_eq!(Reply::granted(7, u32::MAX, "/h"), Err(WireError::BadReply));
        assert_eq!(Reply::granted(0, 1000, "/h"), Err(WireError::BadReply));
        // a refusal never names an account: forge one on the wire
        let n = Reply::new(Status::Denied, 0, "")
            .unwrap()
            .encode(b)
            .unwrap();
        b[9] = 1; // first byte of the uid
        assert_eq!(Reply::decode(&b[..n]), Err(WireError::BadReply));
        // and a truncated uid is truncation
        let n = Reply::granted(7, 1000, "/h").unwrap().encode(b).unwrap();
        assert_eq!(Reply::decode(&b[..10]), Err(WireError::Truncated));
        assert!(n > 10);
    }
}
