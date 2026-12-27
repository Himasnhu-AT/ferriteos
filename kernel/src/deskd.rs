//! The boot tests' end of the link to `deskd`, the EL0 session daemon: kernel pipes and processes behind
//! what `libs/deskproto` asks of them. In the product the compositor starts the daemon
//! (userland/compositor), with the same link and supervisor.
//!
//! The daemon starts with the far ends of two pipes as capabilities 0 (commands in) and 1 (events
//! out). Capability 2 is kept for the registry of services; capability 3 is the window server's
//! endpoint, which the daemon makes the capabilities of the programs it starts from.
use crate::ipc::{self, Cap, Obj};
use crate::pipe::{self, Poll};
use alloc::{string::String, sync::Arc};
#[cfg(feature = "dev-accounts")]
use deskproto::link::Starter;
use deskproto::link::{self, Closed, Read, Wire};

pub struct Pipes {
    /// The daemon's process id.
    pub pid: u32,
    cmd: Arc<pipe::End>,
    events: Arc<pipe::End>,
}

impl Wire for Pipes {
    fn write(&mut self, data: &[u8]) -> Result<usize, Closed> {
        pipe::try_write(&self.cmd, data).map_err(|_| Closed)
    }

    fn read(&mut self, out: &mut [u8]) -> Read {
        match pipe::try_read(&self.events, out) {
            Poll::Data(n) => Read::Data(n),
            Poll::Empty => Read::Empty,
            Poll::Eof => Read::End,
        }
    }
}

pub type Link = link::Link<Pipes>;
#[cfg(feature = "dev-accounts")]
pub type Supervisor = link::Supervisor<Daemons>;

/// Starts the daemon; with `disk` its file service keeps the files on the block device.
pub fn spawn(disk: bool, windows: &Cap) -> Result<Link, String> {
    start(disk, windows).map(Link::new)
}

fn start(disk: bool, windows: &Cap) -> Result<Pipes, String> {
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
    Ok(Pipes {
        pid,
        cmd: cmd_w,
        events: ev_r,
    })
}

#[cfg(feature = "dev-accounts")]
pub struct Daemons {
    pub disk: bool,
    pub windows: Cap,
}

#[cfg(feature = "dev-accounts")]
impl Starter for Daemons {
    type Wire = Pipes;

    fn start(&mut self) -> Result<(i64, Pipes), String> {
        let wire = start(self.disk, &self.windows)?;
        Ok((i64::from(wire.pid), wire))
    }

    fn end(&mut self, pid: i64) -> usize {
        crate::sched::kill_below(pid as u32, None) // the number start() returned
    }

    fn failed(&mut self, why: &str) {
        crate::println!("{why}");
    }
}
