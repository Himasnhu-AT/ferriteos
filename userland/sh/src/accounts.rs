//! What the built-ins `useradd`, `userdel`, `passwd` and `svc` need from the system: a line typed without echo, and the
//! session's way to the login service.
use alloc::{string::String, vec::Vec};
use authproto::{MAX_MSG, Reply, Request, Status};
use core::cell::RefCell;
use fsproto::wire::{EBADF, EINVAL, EIO, ENOSYS, EPERM, EPROTO};
use lineedit::{Console, Done, LineReader};
use userland::*;
use ush::{E, ESRCH, LoginAnswer, Res};

/// The capability for requests to the login service, badged with this session's id. The shell has it
/// from whoever signed the user in, keeps it to itself and gives it to nothing it starts.
const LOGIN_SERVICE: u64 = 3;
const SEND_MS: u64 = 10_000;
/// A new password is hashed, and a store that gets no answer is waited for.
const ANSWER_MS: u64 = 60_000;

/// The console of an interactive shell, with the editor that may hold lines typed ahead. The shell
/// reads its command lines and its built-ins their questions through the same one.
pub struct Terminal<'a, C> {
    pub con: &'a mut C,
    pub rd: LineReader,
}

/// [Terminal] for whoever does not know the kind of console.
pub trait Ask {
    fn hidden_line(&self, prompt: &str) -> Res<Option<String>>;
}

impl<C: Console> Ask for RefCell<Terminal<'_, C>> {
    fn hidden_line(&self, prompt: &str) -> Res<Option<String>> {
        // the shell is not reading while one of its built-ins runs
        let t = &mut *self.borrow_mut();
        t.con.write(prompt.as_bytes());
        // the editor ends the line on the screen itself, and keeps none in its history without echo
        let line = match t.rd.read_line(t.con, false, FOREVER) {
            Ok(Done::Line) => Ok(Some(String::from(t.rd.line()))),
            Ok(Done::Interrupted | Done::Eof) => Ok(None),
            Ok(Done::Rejected(_)) => Err(EINVAL),
            Err(_) => Err(EIO),
        };
        t.rd.wipe();
        line
    }
}

fn status(r: i64) -> Res<u64> {
    if r < 0 { Err(r as E) } else { Ok(r as u64) }
}

/// Sends the message `m` to `to` with an endpoint for the answer, which goes into `b`. Returns its length
/// and the capability that came with it, if any.
fn exchange(to: u64, m: &[u8], b: &mut [u8]) -> Res<(usize, Option<u64>)> {
    let reply = status(ep_create())?;
    let sent = status(cap_derive(reply, R_SEND | R_GRANT)).and_then(|tx| {
        let sent = send_timeout(to, m, tx, SEND_MS);
        cap_close(tx);
        status(sent)
    });
    let got = sent.and_then(|_| {
        let (n, cap) = recv_reply(reply, b, ANSWER_MS);
        let cap = (cap >= 0).then_some(cap as u64);
        match status(n) {
            Ok(n) => Ok((n as usize, cap)),
            Err(e) => {
                cap.map(cap_close);
                Err(e)
            }
        }
    });
    cap_close(reply);
    got
}

/// Puts a request to the login service. Returns its answer and the capability that came with it.
fn ask(req: &Request) -> Res<(LoginAnswer, Option<u64>)> {
    let mut m = [0u8; MAX_MSG];
    let n = req.encode(&mut m).map_err(|_| EINVAL)?;
    let mut b = [0u8; MAX_MSG];
    let got = exchange(LOGIN_SERVICE, &m[..n], &mut b);
    m.fill(0);
    core::hint::black_box(&m);
    // a shell that was started without one: from a script, say
    let (n, cap) = got.map_err(|e| if e == EBADF { ENOSYS } else { e })?;
    let Ok(r) = Reply::decode(&b[..n]) else {
        cap.map(cap_close);
        return Err(EPROTO);
    };
    let answer = LoginAnswer {
        status: r.status,
        value: r.value,
        unit: match r.status {
            Status::RunsUnit => r.home.into(),
            _ => String::new(),
        },
    };
    Ok((answer, cap))
}

/// Puts a request about accounts to the login service.
pub fn change(req: &Request) -> Res<LoginAnswer> {
    let (answer, cap) = ask(req)?;
    cap.map(cap_close); // none comes with an answer to these requests
    Ok(answer)
}

/// Puts a request to the service manager. The login service lends root's sessions the way to it, for this
/// one request: nothing of it is left in the shell afterwards.
pub fn manage(req: &units::wire::Request) -> Res<Vec<u8>> {
    let mut m = [0u8; units::wire::MAX_MSG];
    let n = req.encode(&mut m).map_err(|_| EINVAL)?;
    let to = match ask(&Request::Manager)? {
        (answer, Some(cap)) if answer.status == Status::ManagerHere => cap,
        (answer, cap) => {
            cap.map(cap_close);
            return Err(match answer.status {
                Status::Denied => EPERM,
                Status::NoManager => ESRCH,
                _ => EPROTO,
            });
        }
    };
    let mut b = [0u8; units::wire::MAX_MSG];
    let got = exchange(to, &m[..n], &mut b);
    cap_close(to);
    let (n, cap) = got?;
    cap.map(cap_close); // none comes with these answers either
    Ok(b[..n].to_vec())
}
