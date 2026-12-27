//! The kernel's end of the link to `deskd`, the EL0 session daemon (see `libs/deskproto`).
//!
//! The kernel creates two pipes, starts the daemon with their far ends as capabilities 0 (commands
//! in) and 1 (events out), and keeps the near ends. Capability 2 is kept for the registry of
//! services; capability 3 is the window server's endpoint, which the daemon makes the capabilities of
//! the programs it starts from. The desktop loop must never wait for a process, so everything here
//! uses the pipes' non-blocking calls: frames that do not fit are queued in an outbox (bounded) and
//! sent on the next call.
use crate::ipc::{self, Cap, Obj};
use crate::pipe::{self, Poll};
use alloc::{string::String, sync::Arc, vec::Vec};
use deskproto::supervise::Restarts;
use deskproto::{Framer, FromDeskd, Message, ToDeskd};

/// Most bytes waiting for the daemon before the link is declared stuck.
const MAX_OUTBOX: usize = 64 * 1024;
/// Most bytes taken from the pipe per call, so a chatty shell cannot starve the desktop's repaints.
const MAX_READ_PER_POLL: usize = 16 * 1024;

pub struct Link {
    /// The daemon's process id.
    pub pid: u32,
    cmd: Arc<pipe::End>,
    events: Arc<pipe::End>,
    outbox: Vec<u8>,
    framer: Framer,
}

/// Starts the daemon; with `disk` its file service keeps the files on the block device. An error
/// is a boot-time bug (no memory, program missing).
pub fn spawn(disk: bool, windows: &Cap) -> Result<Link, String> {
    let args: &[&str] = if disk { &["--disk"] } else { &[] };
    let mut blob = alloc::vec![0u8; spawnargs::MAX_BYTES]; // too large for a kernel stack
    let n = spawnargs::encode(args, &mut blob).map_err(|_| "cannot encode deskd's arguments")?;
    let (cmd_r, cmd_w) = pipe::create().ok_or("no memory for the command pipe")?;
    let (ev_r, ev_w) = pipe::create().ok_or("no memory for the event pipe")?;
    let caps = alloc::vec![
        Cap {
            obj: Obj::Pipe(cmd_r),
            rights: ipc::R_RECV,
            badge: 0,
        },
        Cap {
            obj: Obj::Pipe(ev_w),
            rights: ipc::R_SEND,
            badge: 0,
        },
        // handle 2 is kept for the registry of services (#87); this stands in, and gives no rights
        Cap {
            rights: 0,
            ..Cap::new_endpoint()
        },
        windows.clone(),
    ];
    let image = crate::proc::find_program("deskd").ok_or("the deskd program is not embedded")?;
    let pid = crate::proc::spawn_elf(
        "deskd",
        image,
        caps,
        &blob[..n],
        crate::sched::Origin::Kernel,
        true,
    )
    .map_err(|e| alloc::format!("cannot start deskd: {e}"))?;
    Ok(Link {
        pid,
        cmd: cmd_w,
        events: ev_r,
        outbox: Vec::new(),
        framer: Framer::new(),
    })
}

impl Link {
    /// Queues a message and sends what the pipe takes.
    pub fn send(&mut self, m: &ToDeskd) -> Result<(), String> {
        let bytes = m
            .encode()
            .map_err(|e| alloc::format!("cannot encode a message: {e:?}"))?;
        if self.outbox.len() + bytes.len() > MAX_OUTBOX {
            return Err(String::from(
                "the session daemon is not reading its commands",
            ));
        }
        self.outbox.extend_from_slice(&bytes);
        self.flush()
    }

    fn flush(&mut self) -> Result<(), String> {
        while !self.outbox.is_empty() {
            match pipe::try_write(&self.cmd, &self.outbox) {
                Ok(0) => break, // full: the rest goes next time
                Ok(n) => {
                    self.outbox.drain(..n);
                }
                Err(e) => return Err(alloc::format!("the session daemon is gone ({e:?})")),
            }
        }
        Ok(())
    }

    /// Sends queued bytes and collects the messages that arrived. An error means the daemon ended
    /// or sent something that is not a frame: the link cannot be used afterwards.
    pub fn poll(&mut self, out: &mut Vec<FromDeskd>) -> Result<(), String> {
        self.poll_at_most(MAX_READ_PER_POLL, out)
    }

    /// [Link::poll], taking at most `max` bytes from the daemon (the self-test reads slowly).
    pub fn poll_at_most(&mut self, max: usize, out: &mut Vec<FromDeskd>) -> Result<(), String> {
        self.flush()?;
        let mut buf = [0u8; 512];
        let mut taken = 0;
        while taken < max {
            let room = buf.len().min(max - taken);
            match pipe::try_read(&self.events, &mut buf[..room]) {
                Poll::Data(n) => {
                    taken += n;
                    self.framer.push(&buf[..n]);
                    loop {
                        match self.framer.pop::<FromDeskd>() {
                            Ok(Some(m)) => out.push(m),
                            Ok(None) => break,
                            Err(e) => {
                                return Err(alloc::format!("the daemon sent a bad frame ({e:?})"));
                            }
                        }
                    }
                }
                Poll::Empty => return Ok(()),
                Poll::Eof => return Err(String::from("the session daemon exited")),
            }
        }
        Ok(())
    }
}

/// Keeps a session daemon running. When the daemon ends (it also does when one of its services
/// dies), what it started is killed, the file service with its claim on the disk included, and a
/// new daemon is started after a pause that grows with every failure in a row.
pub struct Supervisor {
    disk: bool,
    /// Lets programs reach the window server; each daemon gets a copy.
    windows: Cap,
    phase: Phase,
    restarts: Restarts,
    /// False once a daemon said it has no disk, in an image without the development accounts: the
    /// accounts died with it, and its successor would offer the next person to set a password.
    restartable: bool,
    /// The last daemon that said anything about the disk said it cannot use it.
    no_disk: bool,
}

enum Phase {
    Up(Link),
    /// The daemon (by process id) ended or is ending, and what it started with it.
    Ending(u32),
    /// The next daemon is started at this uptime in milliseconds.
    Waiting(u64),
    Off,
}

impl Supervisor {
    pub fn start(disk: bool, windows: Cap) -> Result<Supervisor, String> {
        let link = spawn(disk, &windows)?;
        Ok(Supervisor {
            disk,
            windows,
            phase: Phase::Up(link),
            restarts: Restarts::default(),
            restartable: true,
            no_disk: false,
        })
    }

    /// Whether it was the disk that ended the last daemon, and no other one will be tried.
    pub fn disk_unusable(&self) -> bool {
        self.no_disk && !self.coming()
    }

    /// Whether a daemon is running or one will be.
    pub fn coming(&self) -> bool {
        match self.phase {
            Phase::Up(_) => true,
            Phase::Ending(_) => self.restartable,
            Phase::Waiting(_) => true,
            Phase::Off => false,
        }
    }

    pub fn up(&self) -> bool {
        matches!(self.phase, Phase::Up(_))
    }

    pub fn send(&mut self, m: &ToDeskd) -> Result<(), String> {
        match &mut self.phase {
            Phase::Up(link) => link.send(m),
            _ => Err(String::from("the session daemon is not running")),
        }
    }

    /// Ends a daemon that cannot be talked to any more; it is replaced like one that died.
    pub fn abandon(&mut self) {
        if let Phase::Up(link) = &self.phase {
            let pid = link.pid;
            crate::sched::kill(pid);
            self.phase = Phase::Ending(pid);
        }
    }

    /// Call regularly: collects what the daemon sent and moves a restart along. Returns why the
    /// daemon was lost, once, from the call that noticed.
    pub fn poll(&mut self, out: &mut Vec<FromDeskd>) -> Option<String> {
        let now = crate::desktop::uptime_ms();
        match &mut self.phase {
            Phase::Up(link) => {
                let status = link.poll(out);
                let mut no_disk = false;
                for m in out.iter() {
                    match m {
                        FromDeskd::Ready { persistent } => {
                            self.restarts.ready(now);
                            self.no_disk = false;
                            if *persistent {
                                self.restarts.served_from_disk();
                            } else if !cfg!(feature = "dev-accounts") {
                                self.restartable = false;
                            }
                        }
                        FromDeskd::NoDisk => no_disk = true,
                        _ => {}
                    }
                }
                if no_disk {
                    // the daemon ends on purpose after this
                    self.no_disk = true;
                    if self.restarts.no_disk_is_final() {
                        self.phase = Phase::Off;
                        return None;
                    }
                    // the desktop is told that this daemon is lost, not that the disk is
                    out.retain(|m| !matches!(m, FromDeskd::NoDisk));
                    self.abandon();
                    return Some(String::from("the session daemon cannot use the disk"));
                }
                let why = status.err()?;
                self.abandon();
                Some(why)
            }
            Phase::Ending(pid) => {
                if crate::sched::kill_owned_by(*pid) == 0 {
                    self.wait_or_give_up(now);
                }
                None
            }
            Phase::Waiting(at) => {
                if now >= *at {
                    match spawn(self.disk, &self.windows) {
                        Ok(link) => self.phase = Phase::Up(link),
                        Err(e) => {
                            crate::sys::klog(&e);
                            self.wait_or_give_up(now);
                        }
                    }
                }
                None
            }
            Phase::Off => None,
        }
    }

    fn wait_or_give_up(&mut self, now: u64) {
        self.phase = match self.restarts.failed(now) {
            Some(pause) if self.restartable => Phase::Waiting(now + pause),
            _ => Phase::Off,
        };
    }

    /// The running daemon's link, for closing it.
    #[cfg(all(feature = "selftest", feature = "dev-accounts"))]
    pub fn into_link(self) -> Option<Link> {
        match self.phase {
            Phase::Up(link) => Some(link),
            _ => None,
        }
    }

    #[cfg(all(feature = "selftest", feature = "dev-accounts"))]
    pub fn pid(&self) -> Option<u32> {
        match &self.phase {
            Phase::Up(link) => Some(link.pid),
            _ => None,
        }
    }
}
