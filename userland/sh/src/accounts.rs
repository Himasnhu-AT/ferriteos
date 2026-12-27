//! What the built-ins `useradd`, `userdel` and `passwd` need from the system: a line typed without echo, and the
//! session's way to the login service.
use alloc::string::String;
use authproto::{MAX_MSG, Reply, Request, Status};
use core::cell::RefCell;
use fsproto::wire::{EINVAL, EIO, ENOSYS, EPROTO};
use lineedit::{Console, Done, LineReader};
use userland::*;
use ush::{E, Res};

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

/// Puts a request to the login service.
pub fn change(req: &Request) -> Res<(Status, u64)> {
    let status = |r: i64| if r < 0 { Err(r as E) } else { Ok(r as u64) };
    let mut m = [0u8; MAX_MSG];
    let n = req.encode(&mut m).map_err(|_| EINVAL)?;
    let reply = status(ep_create())?;
    let sent = status(cap_derive(reply, R_SEND | R_GRANT)).map(|tx| {
        let sent = send_timeout(LOGIN_SERVICE, &m[..n], tx, SEND_MS);
        cap_close(tx);
        sent
    });
    m.fill(0);
    core::hint::black_box(&m);
    let mut b = [0u8; MAX_MSG];
    let got = match sent {
        // a shell that was started without one: from a script, say
        Ok(errno::EBADF) => Err(ENOSYS),
        Ok(r) => status(r).and_then(|_| {
            let (n, cap) = recv_reply(reply, &mut b, ANSWER_MS);
            if cap >= 0 {
                cap_close(cap as u64); // none comes with an answer to these requests
            }
            status(n)
        }),
        Err(e) => Err(e),
    };
    cap_close(reply);
    let r = Reply::decode(&b[..got? as usize]).map_err(|_| EPROTO)?;
    Ok((r.status, r.value))
}
