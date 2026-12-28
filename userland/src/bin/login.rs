//! The text login. Prompts on the console, asks authd to check the name and password, and starts
//! `sh` as that user: the shell is given the file-service session capability authd made for this
//! login (its identity is bound at the file service; the shell cannot claim another).
//!
//! Each session has a terminal of its own, which goes with it. The shell gets the side for programs.
//! Login keeps the other side and, for itself alone, the console: it copies what is typed there into the
//! terminal and what programs print out of it, so nothing of a session can reach the next prompt. When a
//! session is over, all its programs are ended, the serial terminal is reset and keys that were typed
//! ahead are thrown away.
//!
//! Handle 0 is a send capability for authd's request endpoint (each session's shell gets one of its
//! own made from it, with the session's badge) and handle 1 the capability for
//! console input. Options: `--sessions N` leaves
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
use userland::tty::Keys;
use userland::*;

/// What a serial terminal is taken to be: nothing tells its size.
const COLUMNS: u16 = 80;
const ROWS: u16 = 24;
/// How long to wait for a key before looking at the output, when there was none.
const TICK_MS: u64 = 10;
/// Most output that is shown before the keys are looked at again. It takes a serial line at 115200 baud
/// less than a tenth of a second.
const PIECE: usize = 1024;
/// How long the output of a session that has ended is still shown. All its programs are gone by then.
const LAST_OUTPUT_MS: u64 = 2000;
/// How long a prompt waits for the next key before it gives up (the kernel allows at most 60 s).
const IDLE_MS: u64 = 60_000;
/// How long the processes of a finished session get to die before login says that it waits for them.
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
/// background programs and whatever they started. Returns how many it ended, once all are gone: while one
/// is left it could read what the next user types.
fn end_job(pid: i64) -> i64 {
    let n = kill_job(pid);
    if n < 0 {
        return 0; // nobody is left
    }
    // 0: those that are left were ended before, and may not be gone yet
    // a kill only marks a process: wait until the job is empty
    let (t0, mut said) = (uptime_ms(), false);
    while kill_job(pid) >= 0 {
        if !said && uptime_ms() - t0 >= JOB_END_MS {
            print("\nlogin: waiting for the programs of the session to end\n");
            said = true;
        }
        sleep_ms(10);
    }
    n
}

/// Copies between the console and the terminal `master` until the session's shell `pid` has ended;
/// returns its exit status, or the error of the wait.
///
/// The keys are read whatever the programs do: neither a program that does not read nor one that prints
/// without end keeps a ^C from getting through.
fn converse(master: u64, pid: i64) -> Result<i64, i64> {
    let mut keys = Keys::default();
    let mut b = [0u8; PIECE];
    loop {
        let shown = show(master, &mut b, 0);
        let n = console_read(&mut b, if shown { 0 } else { TICK_MS });
        match n {
            ETIMEDOUT => {}
            EOVERFLOW => {
                keys.lost();
                print("\nlogin: console input was lost; the line was discarded\n");
            }
            n if n < 0 => return Err(n),
            n => {
                let typed = &mut b[..n as usize];
                if !keys.typed(typed) {
                    write(1, b"\x07");
                }
                // it may be a password
                typed.fill(0);
                core::hint::black_box(&b);
            }
        }
        // what the terminal does not take now is offered again
        keys.offer(|k| stream_write(master, k, 0).max(0) as usize);
        match wait_timeout(0) {
            (p, code) if p == pid => return Ok(code),
            (p, _) if p < 0 && p != ETIMEDOUT => return Err(p),
            _ => {}
        }
    }
}

/// Shows output of the terminal on the console, if some comes in time.
fn show(master: u64, b: &mut [u8], timeout_ms: u64) -> bool {
    let n = stream_read(master, b, timeout_ms);
    if n > 0 {
        write(1, &b[..n as usize]);
    }
    n > 0
}

/// Shows what the session left in its terminal, ends the terminal, and leaves the serial terminal as the
/// next user should find it.
fn last_output(master: u64) {
    let (t0, mut b) = (uptime_ms(), [0u8; PIECE]);
    while uptime_ms() - t0 < LAST_OUTPUT_MS && show(master, &mut b, 0) {}
    cap_close(master);
    print(tty::RESET);
    // what was typed for the session is not for the prompt
    while matches!(console_read(&mut b, 0), EOVERFLOW | 1..) {}
}

fn run_session(user: &str, session: u64, uid: u32, cap: u64, home: &str) -> bool {
    uprintln!("login: starting a session for {user} (uid {uid})");
    match tty::open_session(COLUMNS, ROWS) {
        Err(e) => {
            cap_close(cap);
            uprintln!("login: cannot make a terminal (error {e})");
        }
        Ok((master, slave)) => {
            // the shell runs as the account's uid through the kernel's checked path: only a system
            // process (this one) can choose a uid, and the shell and everything it starts cannot
            // change it. It gets no console
            // the shell's own way to the login service: its badge says which session asks, and it is
            // not for passing on
            let accounts = cap_derive_badged(0, R_SEND | R_GRANT, session);
            let caps = [
                (cap, R_SEND),
                (slave, R_SEND | R_RECV | R_GRANT | R_CONTROL),
                (accounts as u64, R_SEND),
            ];
            let pid = if accounts < 0 {
                accounts
            } else {
                spawn_caps_user("sh", &["-t", home], &caps, uid)
            };
            if accounts >= 0 {
                cap_close(accounts as u64);
            }
            cap_close(cap);
            // the shell has its own: the terminal is to notice when the last program is gone
            cap_close(slave);
            if pid < 0 {
                cap_close(master);
                uprintln!("login: cannot start the shell (error {pid})");
            } else {
                let end = converse(master, pid);
                let stopped = end_job(pid);
                last_output(master);
                match end {
                    Ok(code) => uprintln!("login: session ended (status {code})"),
                    Err(e) => uprintln!("login: lost the session (error {e})"),
                }
                if stopped > 0 {
                    uprintln!("login: stopped {stopped} program(s) the session left running");
                }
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
