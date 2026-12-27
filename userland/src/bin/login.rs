//! The text login. Prompts on the console, asks authd to check the name and password, and starts
//! `sh` as that user: the shell is given the file-service session capability authd made for this
//! login (its identity is bound at the file service; the shell cannot claim another).
//!
//! Handle 0 is a send capability for authd's request endpoint (each session's shell gets one of its
//! own made from it, with the session's badge) and handle 1 the capability for
//! console input, which is passed on to the shell of each session and to nothing else. Options: `--sessions N` leaves
//! after N completed sessions (used by the boot test); without it login runs forever.
//!
//! Every failure to authenticate prints the same line, whether the name exists or not. While no
//! account has a password at all (a system without the development accounts, on its first boot),
//! login asks for root's password twice and has authd store it before it shows the prompt.
#![no_std]
#![no_main]

use authproto::{MAX_HOME, MAX_MSG, MAX_PASSWORD, MAX_USER, Reply, Request, Status, wait_seconds};
use lineedit::{Done, IoError, LineReader};
use userland::console::SysConsole;
use userland::*;

/// Handle of the console input capability.
const CONSOLE_IN: u64 = 1;
/// How long a prompt waits for the next key before it gives up (the kernel allows at most 60 s).
const IDLE_MS: u64 = 60_000;
/// How long the processes of a finished session get to die before login says they have not.
const JOB_END_MS: u64 = 2000;
/// How long to wait for authd to take a request, and for its answer (one Argon2 hash and more).
const SEND_MS: u64 = 10_000;
const ANSWER_MS: u64 = 60_000;

enum Answer {
    Granted {
        session: u64,
        uid: u32,
        cap: u64,
        home: [u8; MAX_HOME],
        home_len: usize,
    },
    Denied,
    LoggedOut,
    SetupNeeded,
    SetupDone,
    TooShort,
    NoEntropy,
    Locked(u64),
    Busy,
    Failed,
    /// The service did not take the request or did not answer (a negative system call status).
    Unavailable(i64),
    /// An answer that does not decode or make sense.
    Garbled,
}

fn ask(req: &Request) -> Answer {
    let reply_ep = ep_create();
    if reply_ep < 0 {
        return Answer::Unavailable(reply_ep);
    }
    let reply_ep = reply_ep as u64;
    let tx = cap_derive(reply_ep, R_SEND | R_GRANT);
    if tx < 0 {
        cap_close(reply_ep);
        return Answer::Unavailable(tx);
    }
    let mut m = [0u8; MAX_MSG];
    let Ok(n) = req.encode(&mut m) else {
        cap_close(tx as u64);
        cap_close(reply_ep);
        return Answer::Garbled;
    };
    let s = send_timeout(0, &m[..n], tx as u64, SEND_MS);
    m.fill(0);
    core::hint::black_box(&m);
    cap_close(tx as u64);
    if s < 0 {
        cap_close(reply_ep);
        return Answer::Unavailable(s);
    }
    let mut b = [0u8; 256];
    let (n, cap, _) = recv_full(reply_ep, &mut b, ANSWER_MS);
    cap_close(reply_ep);
    if n < 0 {
        return Answer::Unavailable(n);
    }
    let a = match Reply::decode(&b[..n as usize]) {
        Ok(r) => match r.status {
            Status::Ok if cap >= 0 => {
                let mut home = [0u8; MAX_HOME];
                home[..r.home.len()].copy_from_slice(r.home.as_bytes());
                return Answer::Granted {
                    session: r.value,
                    uid: r.uid,
                    cap: cap as u64,
                    home,
                    home_len: r.home.len(),
                };
            }
            Status::Ok => Answer::Garbled, // a granted login without its capability
            Status::Denied => Answer::Denied,
            Status::Locked => Answer::Locked(r.value),
            Status::Busy => Answer::Busy,
            Status::Failed | Status::BadRequest => Answer::Failed,
            Status::LoggedOut => Answer::LoggedOut,
            Status::SetupNeeded => Answer::SetupNeeded,
            Status::SetupDone => Answer::SetupDone,
            Status::TooShort => Answer::TooShort,
            Status::NoEntropy => Answer::NoEntropy,
            _ => Answer::Garbled, // an answer to a request this program does not make
        },
        Err(_) => Answer::Garbled,
    };
    if cap >= 0 {
        cap_close(cap as u64); // a capability that came with a refusal is not wanted
    }
    a
}

/// Asks for the system's first password and has authd store it. Returns when there is nothing
/// (more) to ask for: a password is set, or authd could not be asked (the login prompt says so).
fn first_password(con: &mut SysConsole, rd: &mut LineReader) {
    while matches!(ask(&Request::Setup), Answer::SetupNeeded) {
        print("This system has no password yet. Choose one for root.\nNew password: ");
        let mut first = [0u8; MAX_PASSWORD];
        let len = match rd.read_line(con, false, IDLE_MS) {
            Ok(Done::Line) => {
                first[..rd.line().len()].copy_from_slice(rd.line().as_bytes());
                rd.line().len()
            }
            Ok(Done::Rejected(_)) => {
                print("login: that cannot be typed as a password\n");
                continue;
            }
            Ok(Done::Interrupted) | Ok(Done::Eof) | Err(IoError::Timeout) => {
                print("\n");
                continue;
            }
            Err(IoError::Lost) => {
                print("\nlogin: console input was lost; start again\n");
                continue;
            }
            Err(IoError::Other(e)) => {
                uprintln!("login: console read failed ({e})");
                exit(1)
            }
        };
        rd.wipe();
        print("Again: ");
        let same = matches!(rd.read_line(con, false, IDLE_MS), Ok(Done::Line))
            && rd.line().as_bytes() == &first[..len];
        rd.wipe();
        let answer = if same {
            Some(ask(&Request::SetFirst {
                password: &first[..len],
            }))
        } else {
            None
        };
        first.fill(0);
        core::hint::black_box(&first);
        match answer {
            None => print("login: the passwords do not match\n"),
            Some(Answer::SetupDone) => print("login: password set; sign in as root\n"),
            Some(Answer::TooShort) => print("login: use at least 8 characters\n"),
            // somebody set it at the desktop in the meantime
            Some(Answer::Denied) => {}
            Some(Answer::NoEntropy) => {
                print(
                    "login: a password cannot be stored safely: this machine has no random number source (add -device virtio-rng-device)\n",
                );
                sleep_ms(5000);
            }
            Some(_) => {
                print("login: the password could not be stored\n");
                sleep_ms(5000);
            }
        }
    }
}

fn usage() -> ! {
    print("usage: login [--sessions N]\n");
    exit(2)
}

fn parse_args(ptr: usize, len: usize) -> u64 {
    let Ok(a) = args(ptr, len) else { usage() };
    let mut it = a.iter();
    match (it.next(), it.next(), it.next()) {
        (None, ..) => 0,
        (Some("--sessions"), Some(n), None) => match n.parse::<u64>() {
            Ok(v) if v >= 1 && n.bytes().all(|b| b.is_ascii_digit()) && !n.starts_with('0') => v,
            _ => usage(),
        },
        _ => usage(),
    }
}

/// Ends what the shell `pid` left running: it headed the session's job, which still holds its
/// background programs and whatever they started.
fn end_job(pid: i64) {
    let n = kill_job(pid);
    if n <= 0 {
        return; // nothing was left
    }
    // a kill only marks a process: wait until the job is empty
    let t0 = uptime_ms();
    while kill_job(pid) >= 0 {
        if uptime_ms() - t0 >= JOB_END_MS {
            uprintln!("login: programs of the session are still running");
            return;
        }
        sleep_ms(10);
    }
    uprintln!("login: stopped {n} program(s) the session left running");
}

fn run_session(user: &str, session: u64, uid: u32, cap: u64, home: &str) -> bool {
    uprintln!("login: starting a session for {user} (uid {uid})");
    // the shell runs as the account's uid through the kernel's checked path: only a system process
    // (this one) can choose a uid, and the shell and everything it starts cannot change it
    // and it gets the console from here: a program started as a user has none of its own
    let console_out = console_cap(true);
    // the shell's own way to the login service: its badge says which session asks, and it is not for
    // passing on
    let accounts = cap_derive_badged(0, R_SEND | R_GRANT, session);
    let caps = [
        (cap, R_SEND),
        (CONSOLE_IN, R_RECV | R_GRANT),
        (console_out as u64, R_SEND | R_GRANT),
        (accounts as u64, R_SEND),
    ];
    let pid = if console_out < 0 {
        console_out
    } else if accounts < 0 {
        accounts
    } else {
        spawn_caps_user("sh", &["-i", home], &caps, uid)
    };
    cap_close(cap);
    for c in [console_out, accounts] {
        if c >= 0 {
            cap_close(c as u64);
        }
    }
    if pid < 0 {
        uprintln!("login: cannot start the shell (error {pid})");
    } else {
        loop {
            let (p, code) = wait();
            if p == pid {
                uprintln!("login: session ended (status {code})");
                end_job(pid);
                break;
            }
            if p < 0 {
                uprintln!("login: lost track of the shell (error {p})");
                break;
            }
        }
    }
    // the identity is revoked at the file service whether or not the shell ran
    match ask(&Request::Logout { session }) {
        Answer::LoggedOut => true,
        _ => {
            uprintln!("login: the login service did not confirm the logout");
            false
        }
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let limit = parse_args(ptr, len);
    let mut con = SysConsole;
    let mut rd = LineReader::new(MAX_PASSWORD);
    let mut done = 0u64;
    loop {
        // a password line that was abandoned or refused does not wait for the next read to go
        rd.wipe();
        first_password(&mut con, &mut rd);
        print("login: ");
        let mut user = [0u8; MAX_USER];
        let user_len = match rd.read_line(&mut con, true, IDLE_MS) {
            Ok(Done::Line) if rd.line().is_empty() => continue,
            Ok(Done::Line) if rd.line().len() <= MAX_USER => {
                user[..rd.line().len()].copy_from_slice(rd.line().as_bytes());
                Some(rd.line().len())
            }
            Ok(Done::Line) | Ok(Done::Rejected(_)) => None, // cannot be a user name
            Ok(Done::Interrupted) | Ok(Done::Eof) => continue,
            Err(IoError::Timeout) => continue,
            Err(IoError::Lost) => {
                print("\nlogin: console input was lost; start again\n");
                continue;
            }
            Err(IoError::Other(e)) => {
                uprintln!("login: console read failed ({e})");
                exit(1)
            }
        };
        print("Password: ");
        let pw_ok = match rd.read_line(&mut con, false, IDLE_MS) {
            Ok(Done::Line) => true,
            Ok(Done::Rejected(_)) => false,
            Ok(Done::Interrupted) | Ok(Done::Eof) => continue,
            Err(IoError::Timeout) => {
                print("\nlogin: timed out\n");
                continue;
            }
            Err(IoError::Lost) => {
                print("\nlogin: console input was lost; start again\n");
                continue;
            }
            Err(IoError::Other(e)) => {
                uprintln!("login: console read failed ({e})");
                exit(1)
            }
        };
        let answer = match (user_len, pw_ok) {
            (Some(n), true) => {
                let user = core::str::from_utf8(&user[..n]).unwrap_or("");
                ask(&Request::Login {
                    user,
                    password: rd.line().as_bytes(),
                })
            }
            // a name or password that cannot be real is refused here, with the same answer
            _ => Answer::Denied,
        };
        // the password has done its job; a session can last for hours
        rd.wipe();
        match answer {
            Answer::Granted {
                session,
                uid,
                cap,
                home,
                home_len,
            } => {
                let user = core::str::from_utf8(&user[..user_len.unwrap_or(0)]).unwrap_or("");
                let home = core::str::from_utf8(&home[..home_len]).unwrap_or("/");
                run_session(user, session, uid, cap, home);
                done += 1;
                if limit != 0 && done >= limit {
                    print("login: done\n");
                    exit(0)
                }
            }
            Answer::Denied => print("Login incorrect\n"),
            Answer::Locked(ms) => {
                uprintln!(
                    "Login locked: too many failed attempts, try again in {} seconds",
                    wait_seconds(ms)
                )
            }
            Answer::Busy => print("Login unavailable: too many failed attempts, try again later\n"),
            Answer::Failed => print("login: the login service could not start the session\n"),
            Answer::Unavailable(e) => {
                uprintln!("login: the login service did not answer (error {e})")
            }
            Answer::Garbled
            | Answer::LoggedOut
            | Answer::SetupNeeded
            | Answer::SetupDone
            | Answer::TooShort
            | Answer::NoEntropy => print("login: unintelligible answer from the login service\n"),
        }
    }
}
