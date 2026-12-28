//! What the built-ins `useradd`, `userdel` and `passwd` need from the system: a line typed without echo, and the
//! session's way to the login service.
use alloc::string::String;
use authproto::{MAX_MSG, Reply, Request, Status};
use fsproto::wire::{EINVAL, EIO, ENOSYS, EPROTO};
use lineedit::{Console, Done, LineReader};
use userland::console::PipeConsole;
use userland::*;
use ush::{E, EINTR, Res};

/// The capability for requests to the login service, badged with this session's id. The shell has it
/// from whoever signed the user in, keeps it to itself and gives it to nothing it starts.
const LOGIN_SERVICE: u64 = 2;
/// A new password is hashed, and a store that gets no answer is waited for.
const ANSWER_MS: u64 = 60_000;

/// The terminal of an interactive shell as its line editor sees it. The shell reads its command lines and
/// its built-ins their questions through the same one.
pub struct Keyboard {
    pub con: PipeConsole,
    pub rd: LineReader,
}

impl Keyboard {
    /// The terminal must have the settings for the line editor: it shows what is typed otherwise. None after
    /// ^D, EINTR after ^C.
    pub fn hidden_line(&mut self, prompt: &str) -> Res<Option<String>> {
        self.con.write(prompt.as_bytes());
        // the editor ends the line on the screen itself, and keeps none in its history without echo
        let line = match self.rd.read_line(&mut self.con, false, FOREVER) {
            Ok(Done::Line) => Ok(Some(String::from(self.rd.line()))),
            Ok(Done::Interrupted) => Err(EINTR),
            Ok(Done::Eof) => Ok(None),
            Ok(Done::Rejected(_)) => Err(EINVAL),
            Err(_) => Err(EIO),
        };
        self.rd.wipe();
        line
    }
}

/// Puts a request to the login service. Once it has taken the request a ^C waits for the answer: the change
/// is made then, and the user is told so.
pub fn change(req: &Request) -> Res<(Status, u64)> {
    let status = |r: i64| if r < 0 { Err(r as E) } else { Ok(r as u64) };
    let reply = status(ep_create())?;
    // from here to the wipe there is no way out: the request can be a password
    let mut m = [0u8; MAX_MSG];
    let mut b = [0u8; MAX_MSG];
    let encoded = req.encode(&mut m).map_err(|_| EINVAL);
    let got = encoded.and_then(|n| {
        let tx = status(cap_derive(reply, R_SEND | R_GRANT))?;
        let (n, cap) = call(LOGIN_SERVICE, &m[..n], tx, reply, &mut b, ANSWER_MS);
        cap_close(tx);
        if cap >= 0 {
            cap_close(cap as u64); // none comes with an answer to these requests
        }
        match n {
            // a shell that was started without one: from a script, say
            errno::EBADF => Err(ENOSYS),
            n => status(n),
        }
    });
    m.fill(0);
    core::hint::black_box(&m);
    cap_close(reply);
    let r = Reply::decode(&b[..got? as usize]).map_err(|_| EPROTO)?;
    Ok((r.status, r.value))
}
