//! The built-ins that change who can sign in: `useradd` and `userdel`. They are not programs of their
//! own because the capability they need, the session's way to the login service, stays with the shell:
//! nothing the shell starts gets it. The login service decides; it knows which session asks from the
//! capability, and refuses everybody's but root's.
use crate::{Procs, Shell, errmsg};
use alloc::{format, string::String};
use authproto::{MAX_PASSWORD, MAX_USER, Request, Status};
use fsproto::wire::ENOSYS;

const ONLY_ROOT: &str = "only root can change the accounts";
const BAD_NAME: &str = "not a name for an account: use small letters, digits, _ and -, starting with a letter or _, at most 32 in all";

const UNFINISHED: &str = "the change is not in all files yet (the login service says why on the console, and carries on before the next change or at the next start)";

/// Overwrites a password that has done its job.
fn wipe(s: String) {
    let mut b = s.into_bytes();
    b.fill(0);
    core::hint::black_box(&b);
}

/// The one argument, or None after saying what is wrong.
fn name_arg<'a, P: Procs>(sys: &mut P, who: &str, args: &'a [String]) -> Result<&'a str, i32> {
    let [name] = args else {
        Shell::err(sys, who, &format!("usage: {who} NAME"));
        return Err(2);
    };
    if name.is_empty() || name.len() > MAX_USER {
        Shell::err(sys, who, &format!("{name}: {BAD_NAME}"));
        return Err(1);
    }
    Ok(name)
}

/// A change that the login service made.
struct Done {
    uid: u64,
    /// Whether it is in all files.
    finished: bool,
}

/// Puts the request to the login service; its answer in words, or what it did.
fn change<P: Procs>(sys: &mut P, req: &Request) -> Result<Done, String> {
    let (status, value) = sys.change_account(req).map_err(|e| match e {
        ENOSYS => String::from("this shell has no way to the login service"),
        e => format!("the login service does not answer: {}", errmsg(e)),
    })?;
    Err(String::from(match status {
        Status::AccountDone | Status::AccountUnfinished => {
            return Ok(Done {
                uid: value,
                finished: status == Status::AccountDone,
            });
        }
        Status::Denied => ONLY_ROOT,
        Status::TooShort => "a password has at least 8 characters",
        Status::NoEntropy => {
            "a password cannot be stored safely: this machine has no random number source (add -device virtio-rng-device)"
        }
        Status::NoSuchUser => "no such account",
        Status::NameTaken => "there is an account or a group of this name",
        Status::BadName => BAD_NAME,
        Status::HomeTaken => "its home directory exists already: move or remove that first",
        Status::SignedIn => "is signed in, or has programs running",
        Status::SystemAccount => "an account of the system cannot be deleted",
        Status::Full => "there is no room for another account",
        Status::TooMany => "as many accounts can sign in as there may be (16)",
        Status::Changed => {
            "the files in /etc were changed by hand; restart before changing accounts"
        }
        Status::Conflict => {
            "an earlier change of the accounts and one by hand in /etc are in each other's way (the login service says on the console what can be done)"
        }
        _ => "the login service could not do it (it says why on the console)",
    }))
}

/// Asks for a new password twice; None after saying why there is none.
fn new_password<P: Procs>(sys: &mut P) -> Option<String> {
    let mut entry = |prompt: &str| match sys.hidden_line(prompt) {
        Ok(Some(line)) if line.len() > MAX_PASSWORD => {
            wipe(line);
            let why = format!("a password has at most {MAX_PASSWORD} characters");
            Shell::err(sys, "useradd", &why);
            None
        }
        Ok(Some(line)) => Some(line),
        Ok(None) => {
            Shell::err(sys, "useradd", "nothing was changed");
            None
        }
        Err(ENOSYS) => {
            Shell::err(sys, "useradd", "a password can only be typed at a terminal");
            None
        }
        Err(e) => {
            Shell::err(
                sys,
                "useradd",
                &format!("cannot read the password: {}", errmsg(e)),
            );
            None
        }
    };
    let first = entry("New password: ")?;
    let Some(second) = entry("Again: ") else {
        wipe(first);
        return None;
    };
    let same = first == second;
    wipe(second);
    if !same {
        wipe(first);
        Shell::err(sys, "useradd", "the passwords do not match");
        return None;
    }
    Some(first)
}

pub(crate) fn useradd<P: Procs>(sh: &mut Shell, sys: &mut P, args: &[String]) -> i32 {
    let name = match name_arg(sys, "useradd", args) {
        Ok(n) => n,
        Err(status) => return status,
    };
    // the login service has the last word; this only spares others the questions
    if !matches!(sys.whoami(), Ok((0, _))) {
        Shell::err(sys, "useradd", ONLY_ROOT);
        return 1;
    }
    let Some(password) = new_password(sys) else {
        return 1;
    };
    let answer = change(
        sys,
        &Request::AddUser {
            user: name,
            password: password.as_bytes(),
        },
    );
    wipe(password);
    match answer {
        Ok(Done {
            uid,
            finished: true,
        }) => {
            sh.say(
                sys,
                &format!("useradd: {name} can sign in now (uid {uid}, home /home/{name})\n"),
            );
            0
        }
        Ok(Done { uid, .. }) => {
            let what = format!(
                "{name} is an account now (uid {uid}), but {UNFINISHED}; until then it may have no home directory"
            );
            Shell::err(sys, "useradd", &what);
            0
        }
        Err(why) => {
            Shell::err(sys, "useradd", &format!("{name}: {why}"));
            1
        }
    }
}

pub(crate) fn userdel<P: Procs>(sh: &mut Shell, sys: &mut P, args: &[String]) -> i32 {
    let name = match name_arg(sys, "userdel", args) {
        Ok(n) => n,
        Err(status) => return status,
    };
    match change(sys, &Request::DeleteUser { user: name }) {
        Ok(Done { uid, finished }) => {
            if !finished {
                Shell::err(sys, "userdel", &format!("{name}: {UNFINISHED}"));
            }
            sh.say(
                sys,
                &format!(
                    "userdel: {name} is deleted; its files stay, and still belong to uid {uid}\n"
                ),
            );
            0
        }
        Err(why) => {
            Shell::err(sys, "userdel", &format!("{name}: {why}"));
            1
        }
    }
}
