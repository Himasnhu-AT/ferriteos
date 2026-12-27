//! Starting and ending `deskd`, for the supervisor in `deskproto::link`.
use alloc::{format, string::String};
use deskproto::link::{Closed, Read, Starter, Wire};
use userland::*;

/// The desktop's ends of the two pipes to the daemon.
pub struct Pipes {
    commands: u64,
    events: u64,
}

impl Wire for Pipes {
    fn write(&mut self, data: &[u8]) -> Result<usize, Closed> {
        match stream_write(self.commands, data, 0) {
            ETIMEDOUT => Ok(0),
            n => usize::try_from(n).map_err(|_| Closed),
        }
    }

    fn read(&mut self, out: &mut [u8]) -> Read {
        match stream_read(self.events, out, 0) {
            ETIMEDOUT => Read::Empty,
            n if n > 0 => Read::Data(n as usize),
            _ => Read::End,
        }
    }
}

impl Drop for Pipes {
    fn drop(&mut self) {
        cap_close(self.commands);
        cap_close(self.events);
    }
}

pub struct Daemons {
    /// The file service keeps the files on the disk.
    pub disk: bool,
    /// The endpoint of the window server, which the daemon makes the capabilities of programs from.
    pub windows: u64,
}

impl Starter for Daemons {
    type Wire = Pipes;

    fn start(&mut self) -> Result<(i64, Pipes), String> {
        let no_pipe = |e| format!("cannot start deskd: no pipe (error {e})");
        let (theirs, commands) = pipe().map_err(no_pipe)?;
        let (events, their_events) = pipe().map_err(|e| {
            cap_close(theirs);
            cap_close(commands);
            no_pipe(e)
        })?;
        let ours = Pipes { commands, events };
        let caps = [
            (theirs, R_RECV),
            (their_events, R_SEND),
            // handle 2 is kept for the registry of services (#87); this gives no rights
            (self.windows, 0),
            (self.windows, R_SEND | R_GRANT),
        ];
        let args: &[&str] = if self.disk { &["--disk"] } else { &[] };
        let pid = spawn_caps("deskd", args, &caps);
        cap_close(theirs);
        cap_close(their_events);
        if pid < 0 {
            return Err(format!("cannot start deskd (error {pid})"));
        }
        Ok((pid, ours))
    }

    fn end(&mut self, pid: i64) -> usize {
        let left = kill_below(pid);
        // the exit status says nothing that the supervisor does not know
        while wait_timeout(0).0 >= 0 {}
        left
    }

    fn failed(&mut self, why: &str) {
        uprintln!("desktop: {why}");
    }
}
