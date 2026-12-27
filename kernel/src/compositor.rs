//! Keeps the compositor running: the process that draws the desktop and everything on it. It is the
//! only program that gets the capabilities for the devices ([crate::device]), and only the kernel
//! starts it (`sandbox::KERNEL_PROGRAMS`).
//!
//! When it ends, whoever was signed in is signed out: the screen is cleared at once, everything the
//! compositor started is killed (the session daemon, the services, the session's programs), what was
//! typed meanwhile is thrown away, and a new compositor begins at the login screen. It never learns
//! that there was a session, so it cannot come back unlocked.
use crate::ipc::{Cap, Obj, R_SEND};
use crate::{device, sched, sys};
use alloc::vec::Vec;
use deskproto::supervise::Restarts;
use devproto::Device;

pub struct Guard {
    args: Vec<&'static str>,
    state: State,
    restarts: Restarts,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum State {
    Up(u32),
    /// The compositor with this process id has ended; what it started is being killed.
    Ending(u32),
    /// The next one is started at this time in milliseconds.
    Waiting(u64),
    Off,
}

fn spawn(args: &[&str]) -> Result<u32, crate::proc::SpawnError> {
    use crate::proc::SpawnError;
    let mut blob = alloc::vec![0u8; spawnargs::MAX_BYTES]; // too large for a kernel stack
    let n = spawnargs::encode(args, &mut blob).map_err(|_| SpawnError::BadArguments)?;
    // without the grant right: the capabilities stay with this one process
    let caps = [Device::Display, Device::Input, Device::Machine].map(|d| Cap {
        obj: Obj::Device(d),
        rights: R_SEND,
        badge: 0,
    });
    let image = crate::proc::find_program("compositor").ok_or(SpawnError::UnknownProgram)?;
    crate::proc::spawn_elf(
        "compositor",
        image,
        caps.into(),
        &blob[..n],
        sched::Origin::Kernel,
        true,
    )
}

impl Guard {
    /// Starts the first compositor. Its arguments: `--disk` if there is a disk for the file service,
    /// `--console` if the sign-in is on the serial console.
    pub fn start(disk: bool, console: bool) -> Guard {
        let mut args = Vec::new();
        if disk {
            args.push("--disk");
        }
        if console {
            args.push("--console");
        }
        let mut g = Guard {
            args,
            state: State::Waiting(0),
            restarts: Restarts::default(),
        };
        g.launch(sys::uptime_ms());
        g
    }

    fn launch(&mut self, now: u64) {
        match spawn(&self.args) {
            Ok(pid) => {
                self.restarts.ready(now);
                self.state = State::Up(pid);
            }
            Err(e) => {
                crate::println!("compositor: cannot start: {e}");
                self.wait_or_give_up(now);
            }
        }
    }

    fn wait_or_give_up(&mut self, now: u64) {
        self.state = match self.restarts.failed(now) {
            Some(pause) => State::Waiting(now + pause),
            None => {
                crate::println!("compositor: keeps failing, not started again");
                device::say("The desktop keeps failing. Restart the machine.");
                State::Off
            }
        };
    }

    /// Call regularly.
    pub fn poll(&mut self) {
        let now = sys::uptime_ms();
        match self.state {
            State::Up(pid) if sched::is_live(pid) => {}
            State::Up(pid) => {
                device::clear();
                crate::println!("compositor: stopped; its session is over");
                self.state = State::Ending(pid);
            }
            State::Ending(pid) => {
                if sched::kill_below(pid, None) == 0 {
                    self.wait_or_give_up(now);
                }
            }
            State::Waiting(at) if now >= at => {
                device::drop_input();
                self.launch(now);
            }
            State::Waiting(_) | State::Off => {}
        }
    }

    #[cfg(all(feature = "selftest", feature = "dev-accounts"))]
    pub fn pid(&self) -> Option<u32> {
        match self.state {
            State::Up(pid) => Some(pid),
            _ => None,
        }
    }

    #[cfg(all(feature = "selftest", feature = "dev-accounts"))]
    pub fn given_up(&self) -> bool {
        self.state == State::Off
    }

    /// Ends the compositor for good.
    #[cfg(all(feature = "selftest", feature = "dev-accounts"))]
    pub fn stop(self) {
        if let State::Up(pid) | State::Ending(pid) = self.state {
            while sched::kill_below(pid, None) > 0 {
                sched::sleep_ms(10);
            }
        }
    }
}
