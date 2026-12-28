//! Keeps the service manager `svcd` running, which starts and stops the units that files describe. It is
//! nobody's child: the session daemon and the console login come and go, and it waits for whichever login
//! service there is.
use crate::sched;
use deskproto::supervise::Restarts;

/// The name in the registry under which the login service is to be found by the service manager.
const LOGIN_SERVICE: &str = "svcd";

enum Phase {
    Up(u32),
    /// It has ended, and what it started is ending.
    Ending(u32),
    /// The next one is started at this uptime in milliseconds.
    Waiting(u64),
    Off,
}

pub struct ServiceManager {
    phase: Phase,
    restarts: Restarts,
}

impl ServiceManager {
    pub fn start() -> ServiceManager {
        ServiceManager {
            phase: Phase::Waiting(0),
            restarts: Restarts::default(),
        }
    }

    /// Call regularly. Nothing waits here.
    pub fn poll(&mut self) {
        let now = crate::desktop::uptime_ms();
        match self.phase {
            Phase::Up(pid) if !sched::is_live_process(pid) => self.phase = Phase::Ending(pid),
            // the next one knows nothing of these: a unit must not run twice
            Phase::Ending(pid) if sched::kill_owned_by(pid) == 0 => self.failed(now),
            Phase::Waiting(at) if now >= at => match spawn() {
                Ok(pid) => {
                    self.restarts.ready(now);
                    self.phase = Phase::Up(pid);
                }
                Err(e) => {
                    crate::sys::klog(&alloc::format!("cannot start the service manager: {e}"));
                    self.failed(now);
                }
            },
            _ => {}
        }
    }

    fn failed(&mut self, now: u64) {
        self.phase = match self.restarts.failed(now) {
            Some(pause) => Phase::Waiting(now + pause),
            None => {
                crate::sys::klog("the service manager keeps failing; units do not run");
                Phase::Off
            }
        };
    }
}

fn spawn() -> Result<u32, alloc::string::String> {
    let image = crate::proc::find_program(sandbox::SERVICE_MANAGER).ok_or("it is not embedded")?;
    let way =
        crate::service::client_cap(LOGIN_SERVICE).ok_or("a bad name for its login service")?;
    crate::proc::spawn_elf(
        sandbox::SERVICE_MANAGER,
        image,
        alloc::vec![way],
        &[],
        sched::Origin::Kernel,
        true,
    )
    .map_err(|e| alloc::format!("{e}"))
}
