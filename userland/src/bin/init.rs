#![no_std]
#![no_main]

use userland::*;

/// What init does when a service exits.
#[derive(Clone, Copy, PartialEq)]
enum Restart {
    /// Run once; report the exit status.
    Never,
    /// Restart after a non-zero exit, up to `max_restarts` times with doubling backoff; then give up.
    OnFailure,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Pending,
    Running,
    /// Waiting for its restart time (uptime in ms).
    Backoff(u64),
    Done,
    Failed,
    Skipped,
}

struct Service {
    name: &'static str,
    policy: Restart,
    max_restarts: u32,
    /// The service must send a ready message within this many ms of starting (0 = no readiness protocol).
    ready_ms: u64,
    /// Index of a service that must be ready before this one is started.
    needs: Option<usize>,
    /// Kill the service this many ms after it started (0 = never); tests kill of a running process.
    kill_after_ms: u64,
    restarts: u32,
    pid: i64,
    state: State,
    ready: bool,
}

const BACKOFF_BASE_MS: u64 = 10;

fn num(n: u64, out: &mut [u8; 20]) -> &str {
    let mut i = out.len();
    let mut v = n;
    loop {
        i -= 1;
        out[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    core::str::from_utf8(&out[i..]).unwrap()
}

fn spawn_service(s: &mut Service, ready_tx: u64) -> bool {
    s.pid = spawn(s.name, ready_tx, R_SEND);
    s.ready = false;
    if s.pid < 0 {
        print_parts(&["init: cannot start ", s.name, "\n"]);
        s.state = State::Failed;
        return false;
    }
    s.state = State::Running;
    true
}

/// Waits until the service with this pid reports ready or ready_ms passes. Messages from other
/// (late or restarted) services are ignored: they carry their own pid.
fn await_ready(ep: u64, pid: i64, ready_ms: u64) -> bool {
    let end = uptime_ms() + ready_ms;
    let mut buf = [0u8; 256];
    loop {
        let now = uptime_ms();
        if now >= end {
            return false;
        }
        let (n, _) = recv_timeout(ep, &mut buf, end - now);
        if n == ETIMEDOUT {
            return false;
        }
        if n == 8 && u64::from_le_bytes(buf[..8].try_into().unwrap()) as i64 == pid {
            return true;
        }
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    let mut svc = [
        Service::new("svc-ok", Restart::Never, 0, 500, None, 0),
        Service::new("svc-dep", Restart::Never, 0, 500, Some(0), 0),
        Service::new("svc-late", Restart::Never, 0, 200, None, 0),
        Service::new("svc-orphan", Restart::Never, 0, 500, Some(2), 0),
        Service::new("crasher", Restart::OnFailure, 3, 0, None, 0),
        Service::new("segv", Restart::Never, 0, 0, None, 0),
        Service::new("spin", Restart::Never, 0, 0, None, 40),
    ];
    let ready_ep = ep_create();
    if ready_ep < 0 {
        exit(1);
    }
    let ready_ep = ready_ep as u64;
    let mut nbuf = [0u8; 20];
    print("init: starting services\n");

    // Start phase, in table order: a service whose dependency is not ready is skipped, and a service
    // that has a readiness deadline is started only after the previous one settled.
    for i in 0..svc.len() {
        if let Some(d) = svc[i].needs
            && !svc[d].ready
        {
            print_parts(&[
                "init: skipping ",
                svc[i].name,
                ": ",
                svc[d].name,
                " is not ready\n",
            ]);
            svc[i].state = State::Skipped;
            continue;
        }
        print_parts(&["init: starting ", svc[i].name, "\n"]);
        if !spawn_service(&mut svc[i], ready_ep) {
            continue;
        }
        if svc[i].ready_ms > 0 {
            if await_ready(ready_ep, svc[i].pid, svc[i].ready_ms) {
                svc[i].ready = true;
                print_parts(&["init: ", svc[i].name, " ready\n"]);
            } else {
                print_parts(&[
                    "init: ",
                    svc[i].name,
                    " not ready after ",
                    num(svc[i].ready_ms, &mut nbuf),
                    " ms, killing\n",
                ]);
                kill(svc[i].pid);
            }
        }
    }
    let started = uptime_ms();

    // Supervise: handle exits as they happen and restarts when their backoff expires. A long-running
    // init would keep going forever; this one ends when nothing is running or waiting to restart.
    loop {
        let now = uptime_ms();
        let mut next: Option<u64> = None;
        for s in svc.iter_mut() {
            if let State::Backoff(at) = s.state {
                if at <= now {
                    print_parts(&[
                        "init: restarting ",
                        s.name,
                        " (",
                        num(s.restarts as u64, &mut nbuf),
                        ")\n",
                    ]);
                    spawn_service(s, ready_ep);
                } else {
                    next = Some(next.map_or(at, |n: u64| n.min(at)));
                }
            }
            if s.state == State::Running && s.kill_after_ms > 0 && now >= started + s.kill_after_ms
            {
                print_parts(&["init: killing ", s.name, "\n"]);
                kill(s.pid);
                s.kill_after_ms = 0;
            }
            if s.state == State::Running && s.kill_after_ms > 0 {
                let at = started + s.kill_after_ms;
                next = Some(next.map_or(at, |n: u64| n.min(at)));
            }
        }
        let timeout = next.map_or(FOREVER, |at| at.saturating_sub(uptime_ms()));
        let (pid, code) = wait_timeout(timeout);
        if pid == ETIMEDOUT {
            continue;
        }
        if pid == ECHILD {
            if svc.iter().any(|s| matches!(s.state, State::Backoff(_))) {
                // nothing running but a restart is pending: sleep until it is due
                sleep_ms(5);
                continue;
            }
            break;
        }
        if pid < 0 {
            exit(3);
        }
        let Some(s) = svc
            .iter_mut()
            .find(|s| s.pid == pid && s.state == State::Running)
        else {
            continue;
        };
        let mut cbuf = [0u8; 20];
        if code == 0 {
            print_parts(&["init: ", s.name, " finished\n"]);
            s.state = State::Done;
        } else if s.policy == Restart::OnFailure && s.restarts < s.max_restarts {
            let delay = BACKOFF_BASE_MS << s.restarts;
            s.restarts += 1;
            print_parts(&[
                "init: ",
                s.name,
                " failed with status ",
                num(code as u64, &mut cbuf),
                ", restart in ",
                num(delay, &mut nbuf),
                " ms\n",
            ]);
            s.state = State::Backoff(uptime_ms() + delay);
        } else if s.policy == Restart::OnFailure {
            print_parts(&[
                "init: ",
                s.name,
                " failed permanently after ",
                num(s.restarts as u64, &mut nbuf),
                " restarts\n",
            ]);
            s.state = State::Failed;
        } else {
            print_parts(&[
                "init: ",
                s.name,
                " exited with status ",
                num(code as u64, &mut cbuf),
                "\n",
            ]);
            s.state = State::Failed;
        }
    }
    print("init: all services settled\n");
    exit(0)
}

impl Service {
    const fn new(
        name: &'static str,
        policy: Restart,
        max_restarts: u32,
        ready_ms: u64,
        needs: Option<usize>,
        kill_after_ms: u64,
    ) -> Service {
        Service {
            name,
            policy,
            max_restarts,
            ready_ms,
            needs,
            kill_after_ms,
            restarts: 0,
            pid: -1,
            state: State::Pending,
            ready: false,
        }
    }
}
