#![no_std]
#![no_main]

use fsproto::wire::*;
use userland::fs::Control;
use userland::*;

/// Sessions the file service can have at once (fsserver::MAX_SESSIONS).
const SESSIONS: u64 = 64;

/// One request on `ep` with its answer from `reply`; the capability `xfer` goes with it.
fn ask(ep: u64, reply: u64, req: Request, xfer: u64) -> i32 {
    let mut m = [0u8; MAX_MSG];
    let Ok(n) = req.encode(&mut m) else { exit(10) };
    if send_timeout(ep, &m[..n], xfer, CALL_TIMEOUT_MS) != 0 {
        exit(11);
    }
    let (n, _) = recv_timeout(reply, &mut m, CALL_TIMEOUT_MS);
    if n < 0 {
        exit(12);
    }
    Reply::decode(&m[..n as usize])
        .unwrap_or_else(|_| exit(13))
        .status
}

/// As many sessions as there can be, all attached at once: the service has a reply endpoint and a
/// buffer for each. The one after the last is refused, and gets in when another ends.
fn full_house(ep: u64, ctl: &Control) {
    let (reply, shm) = (ep_create(), shm_create(BUF_PAGES as u64));
    if reply < 0 || shm < 0 {
        exit(14);
    }
    let answer = cap_derive(reply as u64, R_SEND | R_GRANT);
    // one object for all of them: each session has it at an address of its own
    let buffer = cap_derive(shm as u64, R_MAP | R_WRITE | R_GRANT);
    if answer < 0 || buffer < 0 {
        exit(14);
    }
    let badge = |i: u64| 100 + i;
    let attach = |i: u64| {
        let c = cap_derive_badged(ep, R_SEND, badge(i));
        if c < 0 {
            exit(15);
        }
        let attached = ask(c as u64, reply as u64, Request::AttachReply, answer as u64);
        if attached != OK {
            cap_close(c as u64);
            return attached;
        }
        let pages = BUF_PAGES as u32;
        let shared = ask(
            c as u64,
            reply as u64,
            Request::AttachShm { pages },
            buffer as u64,
        );
        let status = match shared {
            OK => ask(c as u64, reply as u64, Request::Stat { path: "/" }, NO_CAP),
            e => e,
        };
        cap_close(c as u64);
        status
    };
    for i in 0..=SESSIONS {
        if ctl.bind(badge(i), 0, 0, &[]).is_err() {
            exit(16);
        }
    }
    for i in 0..SESSIONS {
        if attach(i) != OK {
            uprintln!("vfs-demo: session {} of {SESSIONS} was refused", i + 1);
            exit(17);
        }
    }
    if attach(SESSIONS) != EACCES {
        exit(18);
    }
    if ctl.unbind(badge(0)).is_err() || attach(SESSIONS) != OK {
        exit(19);
    }
    for i in 1..=SESSIONS {
        if ctl.unbind(badge(i)).is_err() {
            exit(20);
        }
    }
    for c in [reply, shm, answer, buffer] {
        cap_close(c as u64);
    }
    uprintln!("vfs-demo: {SESSIONS} sessions at once OK");
}

/// Starts the file service and two clients with separately badged capabilities, waits for them,
/// then stops the service.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    let ep = ep_create() as u64;
    let vfsd = spawn("vfsd", ep, R_RECV | R_SEND | R_GRANT);
    if vfsd < 0 {
        exit(1);
    }
    // bind both badges to root through the control channel (the unbadged capability); a badge that
    // is not bound would be refused
    let ctl_cap = cap_derive(ep, R_SEND);
    if ctl_cap < 0 {
        exit(5);
    }
    let Ok(ctl) = Control::connect(ctl_cap as u64) else {
        exit(6)
    };
    if ctl.bind(1, 0, 0, &[]).is_err() || ctl.bind(2, 0, 0, &[]).is_err() {
        exit(7);
    }
    // each client gets a send-only capability stamped with its own badge
    let mut clients = 0;
    for (name, badge) in [("vfs-client", 1u64), ("vfs-client2", 2u64)] {
        let c = cap_derive_badged(ep, R_SEND | R_GRANT, badge);
        if c < 0 || spawn(name, c as u64, R_SEND) < 0 {
            exit(2);
        }
        cap_close(c as u64);
        clients += 1;
    }
    let mut bad = 0;
    while clients > 0 {
        let (pid, code) = wait();
        if pid < 0 {
            exit(3);
        }
        if code != 0 {
            print("vfs-demo: a client failed\n");
            bad += 1;
        }
        clients -= 1;
    }
    if ctl.unbind(1).is_err() || ctl.unbind(2).is_err() {
        exit(8);
    }
    full_house(ep, &ctl);
    kill(vfsd);
    wait(); // collect the service so nothing outlives the demo
    if bad == 0 {
        print("vfs-demo: file service OK\n");
        exit(0);
    }
    exit(4)
}
