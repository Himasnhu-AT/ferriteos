#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU64, Ordering::*};
use userland::tty::{Termios, When, Winsize, cc, iflag, lflag, oflag};
use userland::*;

#[path = "probe/scenes.rs"]
mod scenes;
use scenes::*;

/// Terminals as programs use them: the keys that send signals, who may read and write, waits that are cut
/// short, both kinds of end, rights and limits. What the bytes become is tested on the host (libs/tty).
///
/// As in jobcheck, every scenario is the first process of a sandbox job and of a session.
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(ptr: usize, len: usize) -> ! {
    let Ok(a) = args(ptr, len) else { exit(100) };
    if let (Some(what), Some(Ok(h))) = (a.get(0), a.get(1).map(str::parse)) {
        // a process of a scenario called exec, see [becomes]
        HANDLES[1].store(h, SeqCst);
        match what {
            "tries" => tries_everything(),
            "founds, and tries at the prompt" => tries_with_a_claim(true),
            "founds, and tries later" => tries_with_a_claim(false),
            _ => founds_its_group(),
        }
        exit(OK)
    }
    share_a_page();
    scenario("lines, echo and settings", lines);
    scenario("a long text through a terminal", long_text);
    scenario("the keys that send signals", keys);
    scenario("a program that floods its output", flood);
    scenario("the background", background);
    scenario("what a command left running", left_running);
    scenario("a shell that a program starts", inner_shell);
    scenario("shells inside shells", shells_in_shells);
    scenario("a stop that crosses with the shell", crossing_stop);
    scenario("a stopped reader and the next one", stopped_reader);
    scenario("waits that are cut short", waits);
    scenario("two at the master", two_at_the_master);
    scenario("a read with a time", timed_read);
    scenario("the size of the window", window);
    scenario("the master is closed", hang_up);
    scenario("the first process of the session ends", session_ends);
    scenario("whose terminal it is", owners);
    scenario("a terminal that no session took", nobodys);
    scenario("the rights of a handle", rights);
    scenario("the limit of a job", limit_of_a_job);
    limit_of_all();
    print("ttycheck: terminals, their keys, jobs, waits, ends, rights and limits OK\n");
    exit(0)
}

const ENOTTY: i64 = -25;
const EMFILE: i64 = -24;
const ENOMEM: i64 = -12;
const EIO: i64 = -5;
const EUSERS: i64 = -87;

/// The handles of the terminal of a scenario. A process that is forked has the same ones.
static HANDLES: [AtomicU64; 2] = [const { AtomicU64::new(NO_CAP) }; 2];

fn master() -> u64 {
    HANDLES[0].load(SeqCst)
}

fn slave() -> u64 {
    HANDLES[1].load(SeqCst)
}

/// Makes the terminal of the scenario.
fn open_terminal() {
    let Ok((m, s)) = tty::open(80, 24) else {
        check(false, "no terminal");
        exit(1)
    };
    HANDLES[0].store(m, SeqCst);
    HANDLES[1].store(s, SeqCst);
}

/// Makes the terminal of the scenario, as the terminal of its session.
fn terminal() {
    for h in 0..64 {
        cap_close(h);
    }
    open_terminal();
    check(tty::take_session(slave()) == 0, "cannot take the terminal");
}

fn types(data: &[u8]) {
    let n = stream_write(master(), data, SOON);
    check(
        n == data.len() as i64,
        "the terminal does not take the keys",
    );
}

fn reads(want: &[u8], what: &str) {
    let mut b = [0u8; 256];
    let n = stream_read(slave(), &mut b, SOON);
    if n != want.len() as i64 || &b[..want.len()] != want {
        uprintln!(
            "ttycheck: read {n} bytes: {:?}",
            &b[..n.clamp(0, 256) as usize]
        );
        check(false, what);
    }
}

/// What the terminal shows now.
fn shows(want: &[u8], what: &str) {
    let mut b = [0u8; 256];
    let n = stream_read(master(), &mut b, 0);
    let n = if n == ETIMEDOUT { 0 } else { n };
    if n != want.len() as i64 || &b[..want.len()] != want {
        uprintln!(
            "ttycheck: shown {n} bytes: {:?}",
            &b[..n.clamp(0, 256) as usize]
        );
        check(false, what);
    }
}

/// Starts `f` as a job in the foreground.
fn foreground_job(f: fn() -> !) -> i64 {
    let pid = job(f);
    check(
        tty::set_foreground(slave(), pid) == 0,
        "cannot set the foreground",
    );
    check(
        tty::foreground(slave()) == pid,
        "another group is in the foreground",
    );
    pid
}

/// The shell takes the terminal back, as one that ignores SIGTTOU.
fn back_to_the_shell() {
    check(sigaction(SIGTTOU, SIG_IGN, 0) >= 0, "sigaction failed");
    let me = getpid() as i64;
    check(
        tty::set_foreground(slave(), me) == 0,
        "cannot take the terminal back",
    );
    check(sigaction(SIGTTOU, SIG_DFL, 0) >= 0, "sigaction failed");
}

fn change(f: impl Fn(&mut Termios)) {
    let Ok(mut set) = tty::settings(slave()) else {
        check(false, "no settings");
        exit(1)
    };
    f(&mut set);
    check(
        tty::set(slave(), &set, When::Now) == 0,
        "cannot change the settings",
    );
    check(
        tty::settings(slave()) == Ok(set),
        "the settings are not kept",
    );
}

/// For a job: waits until it is in the foreground.
fn until_foreground() {
    let t0 = uptime_ms();
    while tty::foreground(slave()) != getpgid(0) {
        check(uptime_ms() < t0 + SOON, "never in the foreground");
        sleep_ms(5);
    }
}

/// A job that reads one line, which must be "for the job", and ends.
fn reads_a_line() -> ! {
    until_foreground();
    word(1).store(1, SeqCst);
    reads(b"for the job\n", "the job read something else");
    exit(OK)
}

fn lines() -> ! {
    terminal();
    check(
        tty::settings(master()) == Ok(Termios::default()),
        "the first settings",
    );
    types(b"ab\x7fc\n");
    reads(b"ac\n", "the line");
    shows(b"ab\x08 \x08c\r\n", "the echo");
    let mut b = [0u8; 8];
    check(
        stream_read(slave(), &mut b, 50) == ETIMEDOUT,
        "a line from nowhere",
    );
    types(b"\x04");
    check(stream_read(slave(), &mut b, SOON) == 0, "no end of input");
    check(stream_write(slave(), b"x\n", SOON) == 2, "cannot write");
    shows(b"x\r\n", "the output");
    // no echo, no lines
    change(|s| {
        s.local &= !(lflag::ECHO | lflag::ICANON | lflag::ISIG);
        s.keys[cc::VMIN] = 2;
    });
    types(b"\x03");
    check(
        stream_read(slave(), &mut b, 50) == ETIMEDOUT,
        "one byte is not two",
    );
    types(b"y");
    reads(b"\x03y", "raw bytes");
    shows(b"", "an echo without ECHO");
    // what is typed ahead of a prompt for a password goes away
    types(b"early");
    check(
        tty::set(slave(), &Termios::default(), When::Flushed) == 0,
        "TCSETSF failed",
    );
    types(b"late\n");
    reads(b"late\n", "TCSETSF kept old input");
    types(b"a\n");
    check(tty::flush(slave(), 2) == 0, "TCFLSH failed");
    check(
        stream_read(slave(), &mut b, 0) == ETIMEDOUT,
        "TCFLSH kept input",
    );
    shows(b"", "TCFLSH kept output");
    check(tty::flush(slave(), 3) == EINVAL, "TCFLSH 3");
    exit(OK)
}

const LONG: usize = 200_000;

fn long_byte(i: usize) -> u8 {
    (i / 253 + i) as u8
}

/// More than the buffers hold, in both directions at once: every byte arrives, in order.
fn long_text() -> ! {
    terminal();
    change(|s| {
        s.local = 0;
        s.input = 0;
        s.output = 0;
    });
    let writer = child(|| {
        // short ones too: a read that finds some of them gets the rest of a piece while it runs
        let mut part = [0u8; 9000];
        let mut lens = [part.len(), 100, 1, 300, 60, 257].into_iter().cycle();
        let mut at = 0;
        while at < LONG {
            let len = lens.next().unwrap_or(1).min(LONG - at);
            for (i, b) in part[..len].iter_mut().enumerate() {
                *b = long_byte(at + i);
            }
            check(
                stream_write_all(slave(), &part[..len]) == Ok(()),
                "cannot write",
            );
            at += len;
        }
        exit(OK)
    });
    let typist = child(|| {
        for at in 0..LONG / 8 {
            check(
                stream_write_all(master(), &[long_byte(at)]) == Ok(()),
                "cannot type",
            );
        }
        exit(OK)
    });
    let reader = child(|| {
        let (mut b, mut at) = ([0u8; 700], 0);
        while at < LONG / 8 {
            let n = stream_read(slave(), &mut b, SOON);
            check(n > 0, "the typed text ends early");
            let ok = (0..n as usize).all(|i| b[i] == long_byte(at + i));
            check(ok, "a wrong byte was typed");
            at += n as usize;
        }
        exit(OK)
    });
    let (mut b, mut at) = ([0u8; 3000], 0);
    while at < LONG {
        let n = stream_read(master(), &mut b, SOON);
        check(n > 0, "the output ends early");
        let ok = (0..n as usize).all(|i| b[i] == long_byte(at + i));
        check(ok, "a wrong byte was shown");
        at += n as usize;
    }
    for pid in [writer, typist, reader] {
        expect(pid, 0, ChildEvent::Ended(OK as i64), "a long text");
    }
    exit(OK)
}

fn keys() -> ! {
    terminal();
    // ^C and ^\ end a job that reads, one that computes, and every process of it
    for (key, sig) in [(b"\x03", SIGINT), (b"\x1c", SIGQUIT)] {
        for f in [reads_a_line as fn() -> !, counts] {
            let pid = foreground_job(f);
            let other = child(naps);
            check(setpgid(other, pid) == 0, "cannot join the job");
            types(key);
            let status = 128 + sig as i64;
            expect(pid, 0, ChildEvent::Ended(status), "a job after ^C");
            expect(other, 0, ChildEvent::Ended(status), "the other process");
            back_to_the_shell();
        }
    }
    // the shell, in another group, was not told; now it is in the foreground
    on(SIGINT, note, SA_RESTART);
    types(b"\x03");
    passes(
        word(100 + SIGINT as usize),
        0,
        "no signal for the foreground",
    );
    // ^Z stops the job, which goes on where it was
    let pid = foreground_job(reads_a_line);
    passes(word(1), 0, "the job does not run");
    types(b"\x1a");
    expect(pid, WUNTRACED, ChildEvent::Stopped(SIGTSTP), "^Z");
    back_to_the_shell();
    check(
        tty::set_foreground(slave(), pid) == 0,
        "cannot set the foreground",
    );
    send_to(pid, SIGCONT);
    types(b"for the job\n");
    expect(pid, 0, ChildEvent::Ended(OK as i64), "the job after fg");
    exit(OK)
}

fn floods() -> ! {
    until_foreground();
    word(1).store(1, SeqCst);
    loop {
        stream_write(
            slave(),
            b"all work and no play makes a dull program\n",
            FOREVER,
        );
        word(2).fetch_add(1, SeqCst);
    }
}

/// The master is not read at all: the keys get through all the same.
fn flood() -> ! {
    terminal();
    for (key, stop) in [(b"\x03", false), (b"\x1a", true)] {
        let pid = foreground_job(floods);
        passes(word(1), 0, "the job does not run");
        stands_still(word(2), "output without end is taken");
        types(key);
        if stop {
            expect(pid, WUNTRACED, ChildEvent::Stopped(SIGTSTP), "^Z");
            // it adds nothing once it is stopped, though there is room now
            let mut b = [0u8; 4096];
            // (what it was writing on another CPU when it was stopped may come behind the first)
            for _ in 0..2 {
                while stream_read(master(), &mut b, 0) > 0 {}
                stands_still(word(2), "a stopped program writes");
            }
            shows(b"", "a stopped program writes");
            let at = word(2).load(SeqCst);
            send_to(pid, SIGCONT);
            passes(word(2), at, "it does not go on");
            send_to(pid, SIGKILL);
            expect(pid, 0, ChildEvent::Ended(137), "SIGKILL");
        } else {
            expect(pid, 0, ChildEvent::Ended(130), "^C");
        }
        back_to_the_shell();
        check(tty::flush(slave(), 2) == 0, "TCFLSH failed");
        for w in [1, 2] {
            word(w).store(0, SeqCst);
        }
    }
    // 5000 bytes nobody reads, and then ^C
    let pid = foreground_job(naps);
    let mut n = 0;
    while stream_write(master(), b"typed for nobody\n", 0) > 0 {
        n += 1;
    }
    check(n >= 200, "there is not much room");
    types(b"\x03");
    expect(pid, 0, ChildEvent::Ended(130), "^C behind unread input");
    back_to_the_shell();
    // the same in one long write, with a ^V ^C on the way that is no key
    let pid = foreground_job(naps);
    while stream_write(master(), b"typed for nobody\n", 0) > 0 {}
    let mut long = [b'x'; 1500];
    (long[255], long[256], long[1499]) = (0x16, 0x03, 0x03);
    types(&long);
    expect(pid, 0, ChildEvent::Ended(130), "^C far behind unread input");
    exit(OK)
}

fn background() -> ! {
    terminal();
    // reading stops it, whatever the foreground reads
    let pid = job(|| {
        reads(b"for the job\n", "the job read something else");
        exit(OK)
    });
    expect(pid, WUNTRACED, ChildEvent::Stopped(SIGTTIN), "a read");
    types(b"for the shell\n");
    reads(b"for the shell\n", "the shell's line");
    check(
        tty::set_foreground(slave(), pid) == 0,
        "cannot set the foreground",
    );
    send_to(pid, SIGCONT);
    types(b"for the job\n");
    expect(pid, 0, ChildEvent::Ended(OK as i64), "the read after fg");
    back_to_the_shell();
    // writing does not, unless TOSTOP is set
    let writes = || {
        check(stream_write(slave(), b"hi", SOON) == 2, "cannot write");
        exit(OK)
    };
    expect(
        job(writes),
        WUNTRACED,
        ChildEvent::Ended(OK as i64),
        "a write",
    );
    change(|s| s.local |= lflag::TOSTOP);
    let pid = job(writes);
    expect(pid, WUNTRACED, ChildEvent::Stopped(SIGTTOU), "TOSTOP");
    change(|s| s.local &= !lflag::TOSTOP);
    send_to(pid, SIGCONT);
    expect(pid, 0, ChildEvent::Ended(OK as i64), "the write after bg");
    // changing the terminal does
    for f in [
        (|| exit(tty::set(slave(), &Termios::default(), When::Now) as u64)) as fn() -> !,
        || exit(tty::flush(slave(), 0) as u64),
        || exit(tty::set_foreground(slave(), getpgid(0)) as u64),
    ] {
        let pid = job(f);
        expect(pid, WUNTRACED, ChildEvent::Stopped(SIGTTOU), "a change");
        check(
            tty::foreground(slave()) == getpgid(0),
            "it changed the foreground",
        );
        send_to(pid, SIGKILL);
        expect(pid, 0, ChildEvent::Ended(137), "SIGKILL");
    }
    // one that does not listen gets an error for a read, and may change things while it is a copy of the shell
    let pid = job(|| {
        for sig in [SIGTTIN, SIGTTOU] {
            check(sigaction(sig, SIG_IGN, 0) >= 0, "sigaction failed");
        }
        let mut b = [0u8; 8];
        check(
            stream_read(slave(), &mut b, SOON) == EIO,
            "read all the same",
        );
        check(tty::flush(slave(), 0) == 0, "cannot change the terminal");
        exit(OK)
    });
    expect(
        pid,
        WUNTRACED,
        ChildEvent::Ended(OK as i64),
        "it ignores the signals",
    );
    // with a handler it is told, and asks again
    let pid = job(|| {
        on(SIGTTIN, note, 0);
        let mut b = [0u8; 8];
        check(stream_read(slave(), &mut b, SOON) == EINTR, "no EINTR");
        exit(OK)
    });
    expect(
        pid,
        WUNTRACED,
        ChildEvent::Ended(OK as i64),
        "a handler for SIGTTIN",
    );
    // nobody could continue a job whose shell is gone, so it is not stopped
    let shell = job(|| {
        job(|| {
            passes(word(5), 0, "the shell does not end");
            let mut b = [0u8; 8];
            let r = stream_read(slave(), &mut b, SOON);
            word(6).store(if r == EIO { 1 } else { 2 }, SeqCst);
            exit(OK)
        });
        exit(OK)
    });
    expect(
        shell,
        0,
        ChildEvent::Ended(OK as i64),
        "the shell of an orphan",
    );
    word(5).store(1, SeqCst);
    passes(word(6), 0, "the orphan waits");
    check(word(6).load(SeqCst) == 1, "an orphan did not get EIO");
    exit(OK)
}

/// Runs this program anew, for `what` with the terminal. A process that called exec is no copy of the shell.
fn becomes(what: &str) -> ! {
    exec_embedded("ttycheck", &[what, decimal(slave(), &mut [0; 20])]);
    check(false, "cannot exec");
    exit(1)
}

/// In the background, with a handle that has every right: tries all that would let it read what is typed for
/// others.
fn tries_everything() {
    let set = Termios::default();
    let mut b = [0u8; 32];
    for sig in [SIGTTIN, SIGTTOU] {
        check(sigaction(sig, SIG_IGN, 0) >= 0, "sigaction failed");
    }
    // from its group, and from one of its own
    for new in [false, true] {
        check(!new || setpgid(0, 0) == 0, "cannot start a group");
        for (group, what) in [
            (getsid(0), "joined the shell"),
            (tty::foreground(slave()), "joined the foreground"),
        ] {
            check(group > 0 && group != getpgid(0), "it is there already");
            check(setpgid(0, group) == EPERM, what);
            check(spawn_into(group) == EPERM, what);
        }
        let own = getpgid(0);
        for (r, what) in [
            (
                tty::set_foreground(slave(), own),
                "put itself in the foreground",
            ),
            (tty::set(slave(), &set, When::Now), "changed the settings"),
            (
                tty::set_size(slave(), Winsize::default()),
                "changed the size",
            ),
            (tty::flush(slave(), 0), "threw the input away"),
            (stream_read(slave(), &mut b, 0), "read the input"),
        ] {
            check(r == EIO, what);
        }
    }
}

/// A program that starts a group of its own while its job has the terminal, and has a claim to it for as
/// long. It tries when the shell has the terminal back, or when the next job has it.
fn tries_with_a_claim(at_the_prompt: bool) {
    let was = getpgid(0);
    check(setpgid(0, 0) == 0, "cannot start a group");
    let t0 = uptime_ms();
    loop {
        let now = tty::foreground(slave());
        if (now == getsid(0)) == at_the_prompt && now != was {
            break;
        }
        check(uptime_ms() < t0 + SOON, "the terminal goes nowhere");
        sleep_ms(5);
    }
    tries_everything()
}

/// Commands left processes behind, or go on in the background: copies that have not called exec, of the shell
/// and of a program; what these start; programs with a group that was founded while they could. They get
/// nothing of what is typed for the shell and for the next command, a password for example, and cannot
/// switch the echo on for it.
fn left_running() -> ! {
    terminal();
    job(|| {
        for round in 0..2 {
            passes(word(2), round, "the shell does not go on");
            tries_everything();
            word(4).store(round + 1, SeqCst);
        }
        exit(OK)
    });
    let command = foreground_job(|| {
        until_foreground();
        child(|| {
            let founders = [
                child(|| becomes("founds, and tries at the prompt")),
                child(|| becomes("founds, and tries later")),
            ];
            let t0 = uptime_ms();
            while founders.iter().any(|&f| getpgid(f) != f) {
                check(uptime_ms() < t0 + SOON, "a group is not founded");
                sleep_ms(5);
            }
            word(1).store(1, SeqCst);
            for (round, founder) in (0..).zip(founders) {
                passes(word(2), round, "the shell does not go on");
                let copy = child(|| {
                    tries_everything();
                    exit(OK)
                });
                expect(copy, 0, ChildEvent::Ended(OK as i64), "a copy of it");
                let pid = child(|| becomes("tries"));
                expect(pid, 0, ChildEvent::Ended(OK as i64), "a child of it");
                expect(founder, 0, ChildEvent::Ended(OK as i64), "a founder");
                tries_everything();
                word(3).store(round + 1, SeqCst);
            }
            exit(OK)
        });
        passes(word(1), 0, "a child does not run");
        exit(OK)
    });
    expect(command, 0, ChildEvent::Ended(OK as i64), "the command");
    back_to_the_shell();
    let pid = job(|| becomes("tries"));
    expect(pid, 0, ChildEvent::Ended(OK as i64), "in the background");
    types(b"for the ");
    word(2).store(1, SeqCst);
    passes(word(3), 0, "what was left does not run");
    passes(word(4), 0, "a copy of the shell does not run");
    types(b"shell\n");
    reads(b"for the shell\n", "the shell's line");
    is_untouched(&Termios::default());
    shows(b"for the shell\r\n", "the echo of the line");
    word(1).store(0, SeqCst);
    let next = foreground_job(reads_without_echo);
    passes(word(1), 0, "the next command does not run");
    types(b"for the ");
    word(2).store(2, SeqCst);
    passes(word(3), 1, "what was left does not run");
    passes(word(4), 1, "a copy of the shell does not run");
    types(b"job\n");
    expect(next, 0, ChildEvent::Ended(OK as i64), "the next command");
    shows(b"", "the line was echoed");
    exit(OK)
}

/// Nobody has changed the terminal since its settings became `set`.
fn is_untouched(set: &Termios) {
    check(tty::settings(slave()) == Ok(*set), "the settings changed");
    let size = tty::size(slave()).map(|s| (s.rows, s.columns));
    check(size == Ok((24, 80)), "the size changed");
}

/// Reads a line as a program that asks for a password does.
fn reads_without_echo() -> ! {
    until_foreground();
    let mut quiet = Termios::default();
    quiet.local &= !lflag::ECHO;
    check(
        tty::set(slave(), &quiet, When::Now) == 0,
        "cannot switch the echo off",
    );
    word(1).store(1, SeqCst);
    reads(b"for the job\n", "the job read something else");
    is_untouched(&quiet);
    exit(OK)
}

/// Every job lends the terminal to the next one, up to the 16 groups that it is lent through. The last one
/// cannot, and keeps it, until the shell takes it back from all of them.
fn shells_in_shells() -> ! {
    const JOBS: usize = 16;
    terminal();
    for i in 0..JOBS {
        let pid = job(|| {
            passes(word(1), 0, "the others do not start");
            let me = getpgid(0);
            let i = (0..JOBS).find(|i| word(10 + i).load(SeqCst) as i64 == me);
            let Some(next) = i.map(|i| i + 1).filter(|&next| next < JOBS) else {
                naps() // the one too many
            };
            until_foreground();
            let r = tty::set_foreground(slave(), pid_in(10 + next));
            // with the shell and the next one it would be this many groups
            let want = if next + 2 <= 16 { 0 } else { EUSERS };
            check(r == want, "the 17th group, or not the 16th, is refused");
            if want != 0 {
                check(tty::foreground(slave()) == me, "the terminal is gone");
                word(2).store(1, SeqCst);
            }
            naps()
        });
        word(10 + i).store(pid as u64, SeqCst);
    }
    let first = pid_in(10);
    check(
        tty::set_foreground(slave(), first) == 0,
        "cannot set the foreground",
    );
    word(1).store(1, SeqCst);
    passes(word(2), 0, "the terminal does not come to the last one");
    back_to_the_shell();
    for i in 0..JOBS {
        send_to(pid_in(10 + i), SIGKILL);
    }
    exit(OK)
}

/// A shell that a program starts puts itself in a group of its own and takes the terminal, until it ends.
fn inner_shell() -> ! {
    terminal();
    let command = foreground_job(|| {
        until_foreground();
        let shell = child(|| becomes("founds"));
        expect(shell, 0, ChildEvent::Ended(OK as i64), "the inner shell");
        reads(b"for the program\n", "the terminal did not come back");
        exit(OK)
    });
    types(b"for the inner shell\nfor the program\n");
    expect(command, 0, ChildEvent::Ended(OK as i64), "the program");
    exit(OK)
}

fn founds_its_group() {
    let was = getpgid(0);
    check(sigaction(SIGTTOU, SIG_IGN, 0) >= 0, "sigaction failed");
    check(setpgid(0, 0) == 0, "cannot start a group");
    let own = getpgid(0);
    check(
        own != was && tty::set_foreground(slave(), own) == 0,
        "cannot take the terminal",
    );
    reads(b"for the inner shell\n", "the line of the inner shell");
    check(
        tty::set_foreground(slave(), was) == 0,
        "cannot give it back",
    );
    check(
        tty::set_foreground(slave(), own) == EIO,
        "took it a second time",
    );
}

/// The job reads just when the shell gives it the terminal. Stopped or not, it goes on.
fn crossing_stop() -> ! {
    terminal();
    for i in 0..60 {
        word(1).store(0, SeqCst);
        let pid = job(|| {
            word(1).store(1, SeqCst);
            reads(b"for the job\n", "the job read something else");
            exit(OK)
        });
        while word(1).load(SeqCst) == 0 {
            core::hint::spin_loop();
        }
        for turn in 0..i * 40 {
            core::hint::black_box(turn);
        }
        check(
            tty::set_foreground(slave(), pid) == 0,
            "cannot set the foreground",
        );
        send_to(pid, SIGCONT);
        types(b"for the job\n");
        expect(
            pid,
            0,
            ChildEvent::Ended(OK as i64),
            "a job that was continued",
        );
        back_to_the_shell();
    }
    exit(OK)
}

/// A job is stopped while it waits for a line. The line is the shell's now.
fn stopped_reader() -> ! {
    terminal();
    let pid = foreground_job(reads_a_line);
    passes(word(1), 0, "the job does not run");
    sleep_ms(50); // now it waits in the read
    types(b"\x1a");
    expect(pid, WUNTRACED, ChildEvent::Stopped(SIGTSTP), "^Z");
    back_to_the_shell();
    for _ in 0..20 {
        types(b"for the shell\n");
        reads(b"for the shell\n", "a stopped job took the line");
    }
    // in the background it does not get one either
    send_to(pid, SIGCONT);
    types(b"for the shell\n");
    expect(
        pid,
        WUNTRACED,
        ChildEvent::Stopped(SIGTTIN),
        "the job after bg",
    );
    reads(b"for the shell\n", "a job in the background took the line");
    check(
        tty::set_foreground(slave(), pid) == 0,
        "cannot set the foreground",
    );
    send_to(pid, SIGCONT);
    types(b"for the job\n");
    expect(pid, 0, ChildEvent::Ended(OK as i64), "the job after fg");
    exit(OK)
}

/// Each side waits while the other is stopped or does nothing, and is stopped, continued and killed there.
fn waits() -> ! {
    terminal();
    let fills = || {
        word(1).store(1, SeqCst);
        let r = stream_write_all(slave(), &[b'.'; 20_000]);
        exit(if r == Ok(()) { OK } else { 1 })
    };
    let drains = || {
        word(1).store(1, SeqCst);
        let r = tty::set(slave(), &Termios::default(), When::Drained);
        exit(if r == 0 { OK } else { 1 })
    };
    let answers = || {
        word(1).store(1, SeqCst);
        reads(b"line\n", "the line");
        exit(OK)
    };
    let types_much = || {
        word(1).store(1, SeqCst);
        // in raw mode, where a long line does not ring the bell
        let r = stream_write_all(master(), &[b'k'; 20_000]);
        exit(if r == Ok(()) { OK } else { 1 })
    };
    let raw = || {
        change(|s| {
            s.local = 0;
            s.keys[cc::VMIN] = 1;
        })
    };
    for (n, f) in [fills as fn() -> !, drains, answers, types_much]
        .into_iter()
        .enumerate()
    {
        for ending in [SIGKILL, SIGTERM, 0] {
            check(tty::flush(master(), 2) == 0, "TCFLSH failed");
            word(1).store(0, SeqCst);
            match n {
                1 => check(stream_write(slave(), b"unread", 0) == 6, "no room"),
                3 => raw(),
                _ => {}
            }
            // in the shell's own group, so in the foreground
            let pid = child(f);
            passes(word(1), 0, "a process does not run");
            sleep_ms(30);
            for _ in 0..3 {
                send_to(pid, SIGSTOP);
                expect(pid, WUNTRACED, ChildEvent::Stopped(SIGSTOP), "SIGSTOP");
                send_to(pid, SIGCONT);
            }
            check(wait_timeout(30).0 == ETIMEDOUT, "it did not wait");
            if ending != 0 {
                send_to(pid, ending);
                let status = 128 + ending as i64;
                expect(pid, 0, ChildEvent::Ended(status), "a signal ends a wait");
            } else {
                // the other side does its part: nothing is missing and nothing is there twice
                let mut b = [0u8; 4096];
                let mut got = 0;
                match n {
                    0 | 3 => {
                        let from = if n == 0 { master() } else { slave() };
                        while got < 20_000 {
                            let r = stream_read(from, &mut b, SOON);
                            check(r > 0, "bytes are missing");
                            got += r;
                        }
                        check(got == 20_000, "too many bytes");
                    }
                    1 => check(stream_read(master(), &mut b, SOON) == 6, "the output"),
                    _ => types(b"line\n"),
                }
                expect(pid, 0, ChildEvent::Ended(OK as i64), "a wait that is over");
            }
            check(
                tty::set(slave(), &Termios::default(), When::Now) == 0,
                "TCSETS failed",
            );
        }
    }
    // a wait that is limited
    let mut b = [0u8; 8];
    let t0 = uptime_ms();
    check(
        stream_read(master(), &mut b, 100) == ETIMEDOUT,
        "output from nowhere",
    );
    check(uptime_ms() >= t0 + 100, "too early");
    exit(OK)
}

/// What one process does at the master side reaches another one that waits there.
fn two_at_the_master() -> ! {
    terminal();
    let sees = || {
        word(1).store(1, SeqCst);
        let mut b = [0u8; 8];
        let n = stream_read(master(), &mut b, SOON);
        exit(if n == 1 && b[0] == b'x' { OK } else { 1 })
    };
    let waits_in = |f: fn() -> !| {
        word(1).store(0, SeqCst);
        let pid = child(f);
        passes(word(1), 0, "a process does not run");
        sleep_ms(50); // now it waits
        pid
    };
    let pid = waits_in(sees);
    types(b"x");
    expect(pid, 0, ChildEvent::Ended(OK as i64), "the echo");
    // ^S holds the output back, ^Q lets it go on
    types(b"\x13");
    check(stream_write(slave(), b"x", SOON) == 1, "cannot write");
    let pid = waits_in(sees);
    check(wait_timeout(50).0 == ETIMEDOUT, "^S does not hold it back");
    types(b"\x11");
    expect(pid, 0, ChildEvent::Ended(OK as i64), "the output after ^Q");
    // input that is thrown away makes room
    change(|s| s.local = 0);
    while stream_write(master(), &[b'k'; 100], 0) > 0 {}
    let pid = waits_in(|| {
        word(1).store(1, SeqCst);
        let n = stream_write(master(), b"x", SOON);
        exit(if n == 1 { OK } else { 1 })
    });
    check(wait_timeout(50).0 == ETIMEDOUT, "there was room");
    check(tty::flush(master(), 0) == 0, "TCFLSH failed");
    expect(pid, 0, ChildEvent::Ended(OK as i64), "the key after TCFLSH");
    exit(OK)
}

fn timed_read() -> ! {
    terminal();
    change(|s| {
        s.local = 0;
        s.keys[cc::VMIN] = 0;
        s.keys[cc::VTIME] = 3;
    });
    let mut b = [0u8; 8];
    let t0 = uptime_ms();
    check(
        stream_read(slave(), &mut b, FOREVER) == 0,
        "a byte from nowhere",
    );
    check(uptime_ms() >= t0 + 290, "too early");
    // with VMIN the time runs from the first byte
    change(|s| s.keys[cc::VMIN] = 5);
    let pid = child(|| {
        sleep_ms(400);
        types(b"ab");
        exit(OK)
    });
    check(
        stream_read(slave(), &mut b, FOREVER) == 2,
        "not the two bytes",
    );
    check(uptime_ms() >= t0 + 690, "too early");
    expect(pid, 0, ChildEvent::Ended(OK as i64), "the typist");
    exit(OK)
}

fn window() -> ! {
    terminal();
    let size = |rows, columns| Winsize {
        rows,
        columns,
        ..Winsize::default()
    };
    check(tty::size(slave()) == Ok(size(24, 80)), "the first size");
    let told = word(100 + SIGWINCH as usize);
    on(SIGWINCH, note, 0);
    check(
        tty::set_size(master(), size(50, 132)) == 0,
        "TIOCSWINSZ failed",
    );
    passes(told, 0, "the foreground was not told");
    check(tty::size(slave()) == Ok(size(50, 132)), "the new size");
    check(
        tty::set_size(master(), size(50, 132)) == 0,
        "TIOCSWINSZ failed",
    );
    sleep_ms(50);
    check(told.load(SeqCst) == 1, "told of no change");
    // not the background
    let pid = foreground_job(|| {
        check(sigaction(SIGWINCH, SIG_DFL, 0) >= 0, "sigaction failed");
        naps()
    });
    passes(word(0), 0, "the job does not run");
    check(tty::set_size(slave(), size(1, 1)) == 0, "TIOCSWINSZ failed");
    sleep_ms(50);
    check(told.load(SeqCst) == 1, "the background was told");
    send_to(pid, SIGKILL);
    exit(OK)
}

/// A session of its own on the terminal whose handles it has, without the master.
fn new_session() {
    check(setsid() > 0, "setsid failed");
    check(tty::take_session(slave()) == 0, "cannot take the terminal");
    check(cap_close(master()) == 0, "cannot close the master");
}

fn hang_up() -> ! {
    for h in 0..64 {
        cap_close(h);
    }
    // the first process is told; it reads the end and cannot write. A writer that waits gets an error
    let quiet = || {
        new_session();
        on(SIGHUP, note, SA_RESTART);
        word(1).store(1, SeqCst);
        let mut b = [0u8; 8];
        for _ in 0..2 {
            check(stream_read(slave(), &mut b, SOON) == 0, "no end of input");
        }
        check(stream_write(slave(), b"x", SOON) == EIO, "wrote for nobody");
        passes(word(100 + SIGHUP as usize), 0, "no SIGHUP");
        exit(OK)
    };
    let writer = || {
        new_session();
        check(sigaction(SIGHUP, SIG_IGN, 0) >= 0, "sigaction failed");
        word(1).store(1, SeqCst);
        check(
            stream_write_all(slave(), &[b'.'; 20_000]) == Err(EIO),
            "wrote for nobody",
        );
        exit(OK)
    };
    let stopped = || {
        new_session();
        word(1).store(1, SeqCst);
        send_to(getpid() as i64, SIGSTOP);
        naps()
    };
    for (f, status) in [
        (quiet as fn() -> !, OK as i64),
        (writer, OK as i64),
        (stopped, 129),
    ] {
        word(1).store(0, SeqCst);
        open_terminal();
        let pid = child(f);
        passes(word(1), 0, "the session does not start");
        sleep_ms(50);
        cap_close(master());
        expect(
            pid,
            0,
            ChildEvent::Ended(status),
            "after the master was closed",
        );
        cap_close(slave());
    }
    // the other way round: what was written is read, then comes the end
    open_terminal();
    check(stream_write(slave(), b"bye", 0) == 3, "cannot write");
    cap_close(slave());
    let mut b = [0u8; 8];
    check(
        stream_read(master(), &mut b, SOON) == 3,
        "the last output is lost",
    );
    check(stream_read(master(), &mut b, SOON) == 0, "no end");
    check(
        stream_write(master(), b"x", SOON) == EIO,
        "typed for nobody",
    );
    exit(OK)
}

fn session_ends() -> ! {
    for h in 0..64 {
        cap_close(h);
    }
    open_terminal();
    let shell = child(|| {
        new_session();
        // one in the foreground, and one in the background that is not told
        foreground_job(|| {
            on(SIGHUP, note, 0);
            word(1).store(1, SeqCst);
            naps()
        });
        job(|| {
            on(SIGHUP, note, 0);
            word(2).store(1, SeqCst);
            naps()
        });
        passes(word(1), 0, "a job does not run");
        passes(word(2), 0, "a job does not run");
        word(3).store(1, SeqCst);
        passes(word(4), 0, "nobody types");
        exit(OK)
    });
    passes(word(3), 0, "the jobs do not run");
    types(b"typed for the shell\n");
    word(4).store(1, SeqCst);
    expect(shell, 0, ChildEvent::Ended(OK as i64), "the shell");
    let told = word(100 + SIGHUP as usize);
    passes(told, 0, "the foreground was not told");
    sleep_ms(50);
    check(told.load(SeqCst) == 1, "the background was told");
    // the terminal is free
    check(
        tty::foreground(master()) == ENOTTY,
        "still somebody's terminal",
    );
    check(tty::take_session(slave()) == 0, "cannot take the terminal");
    let mut b = [0u8; 32];
    check(
        stream_read(slave(), &mut b, 0) == ETIMEDOUT,
        "the next session reads what was typed for the last",
    );
    check(tty::session(slave()) == getsid(0), "not our terminal");
    // who is in the foreground is told, and that is us
    check(sigaction(SIGHUP, SIG_IGN, 0) >= 0, "sigaction failed");
    check(
        tty::leave_session(slave()) == 0,
        "cannot leave the terminal",
    );
    check(tty::session(slave()) == ENOTTY, "still our terminal");
    // a thread that takes the terminal while the first process ends does not leave it to a dead session
    for i in 0..40 {
        word(5).store(i * 50, SeqCst);
        let shell = child(|| {
            check(setsid() > 0, "setsid failed");
            start(takes_it, 0);
            let mut turns = word(5).load(SeqCst);
            while turns > 0 {
                turns = core::hint::black_box(turns - 1);
            }
            exit(OK)
        });
        expect(shell, 0, ChildEvent::Ended(OK as i64), "the shell");
        let t0 = uptime_ms();
        while tty::session(master()) != ENOTTY {
            check(uptime_ms() < t0 + SOON, "a dead session has the terminal");
            sleep_ms(5);
        }
    }
    exit(OK)
}

extern "C" fn takes_it(_: usize) -> ! {
    tty::take_session(slave());
    naps()
}

fn owners() -> ! {
    terminal();
    // a second one for the session, and one that is no first process
    let Ok((_, second)) = tty::open(80, 24) else {
        check(false, "no terminal");
        exit(1)
    };
    check(
        tty::take_session(second) == EPERM,
        "two terminals for a session",
    );
    check(tty::take_session(slave()) == 0, "ours is ours");
    let pid = child(|| {
        check(tty::take_session(slave()) == 0, "ours is ours");
        check(tty::leave_session(slave()) == EPERM, "left for the session");
        exit(OK)
    });
    expect(pid, 0, ChildEvent::Ended(OK as i64), "another process");
    // another session: whatever handle it was given, it can write and look, and no more
    word(3).store(getpid(), SeqCst);
    let pid = child(|| {
        check(setsid() > 0, "setsid failed");
        check(
            tty::take_session(slave()) == EPERM,
            "took another's terminal",
        );
        let mut b = [0u8; 8];
        check(stream_read(slave(), &mut b, 0) == EIO, "read the input");
        check(stream_write(slave(), b"x", SOON) == 1, "cannot write");
        let set = Termios::default();
        check(tty::settings(slave()) == Ok(set), "cannot look");
        for (r, what) in [
            (tty::set(slave(), &set, When::Now), "changed the settings"),
            (tty::flush(slave(), 2), "threw the output away"),
            (
                tty::set_size(slave(), Winsize::default()),
                "changed the size",
            ),
        ] {
            check(r == EIO, what);
        }
        check(
            tty::foreground(slave()) == ENOTTY,
            "looked at the foreground",
        );
        check(tty::session(slave()) == ENOTTY, "looked at the session");
        let me = getpid() as i64;
        check(
            tty::set_foreground(slave(), me) == EIO,
            "set the foreground",
        );
        check(
            tty::leave_session(slave()) == ENOTTY,
            "left another's terminal",
        );
        let first = word(3).load(SeqCst) as i64;
        check(
            tty::set_foreground(slave(), first) == EIO,
            "set the foreground",
        );
        word(1).store(1, SeqCst);
        naps()
    });
    passes(word(1), 0, "the other session does not start");
    check(
        tty::set_foreground(slave(), pid) == EPERM,
        "a group of another session",
    );
    check(
        tty::set_foreground(slave(), 1) == EINVAL,
        "a group from nowhere",
    );
    check(
        tty::set_foreground(slave(), pid + 1000) == EPERM,
        "a group that is not",
    );
    // its keys do not reach the other session
    on(SIGINT, note, SA_RESTART);
    types(b"\x03");
    passes(
        word(100 + SIGINT as usize),
        0,
        "no signal for the foreground",
    );
    check(
        wait_timeout(50).0 == ETIMEDOUT,
        "the other session was signalled",
    );
    send_to(pid, SIGKILL);
    exit(OK)
}

/// Reading a terminal, and having inherited it, does not make it the terminal of a session.
fn nobodys() -> ! {
    for h in 0..64 {
        cap_close(h);
    }
    open_terminal();
    let pid = child(|| {
        check(setsid() > 0, "setsid failed");
        check(cap_close(master()) == 0, "cannot close the master");
        word(1).store(1, SeqCst);
        reads(b"a line\n", "the line is not read");
        check(tty::session(slave()) == ENOTTY, "reading took the terminal");
        word(2).store(1, SeqCst);
        // the terminal of a session that is over is of no use to a process that left the session
        let mut b = [0u8; 8];
        check(stream_read(slave(), &mut b, SOON) == 0, "no end of input");
        check(stream_write(slave(), b"x", SOON) == EIO, "wrote for nobody");
        word(3).store(1, SeqCst);
        naps()
    });
    passes(word(1), 0, "the reader does not start");
    types(b"a line\n");
    passes(word(2), 0, "the reader does not read");
    types(b"\x03\x1c\x1a");
    check(
        tty::set_size(master(), Winsize::default()) == 0,
        "cannot set the size",
    );
    cap_close(master());
    passes(word(3), 0, "the end does not reach the reader");
    check(
        wait_for(pid, WUNTRACED, 100) == Err(ETIMEDOUT),
        "the keys reach a session that did not take the terminal",
    );
    send_to(pid, SIGKILL);
    exit(OK)
}

fn rights() -> ! {
    terminal();
    let look = cap_derive(slave(), R_RECV) as u64;
    let write = cap_derive(slave(), R_SEND) as u64;
    // what a program has that is given the terminal as its streams and no more
    let streams = cap_derive(slave(), R_SEND | R_RECV | R_GRANT) as u64;
    let control = cap_derive(slave(), R_CONTROL) as u64;
    let mut b = [0u8; 8];
    let set = Termios::default();
    check(tty::settings(look) == Ok(set), "cannot look");
    check(
        tty::size(look).is_ok() && tty::foreground(look) == getpgid(0),
        "cannot look",
    );
    check(
        stream_write(look, b"x", 0) == EPERM,
        "wrote with a handle to read",
    );
    let me = getpgid(0);
    for h in [look, write, streams] {
        for (r, what) in [
            (tty::set(h, &set, When::Now), "TCSETS"),
            (tty::set(h, &set, When::Flushed), "TCSETSF"),
            (tty::flush(h, 0), "TCFLSH"),
            (tty::set_size(h, Winsize::default()), "TIOCSWINSZ"),
            (tty::set_foreground(h, me), "TIOCSPGRP"),
            (tty::take_session(h), "TIOCSCTTY"),
            (tty::leave_session(h), "TIOCNOTTY"),
        ] {
            check(r == EPERM, what);
        }
    }
    check(tty::take_session(control) == EPERM, "TIOCSCTTY to control");
    check(
        stream_write(control, b"x", 0) == EPERM && stream_read(control, &mut b, 0) == EPERM,
        "a handle to control moves bytes",
    );
    let more = cap_derive(streams, R_SEND | R_RECV | R_CONTROL);
    check(more == EPERM, "a right came back");
    check(
        stream_read(write, &mut b, 0) == EPERM,
        "read with a handle to write",
    );
    check(tty::set(control, &set, When::Now) == 0, "cannot change");
    // what the master is not for, typing for the user, and what is no terminal
    check(
        tty::set(master(), &set, When::Now) == ENOTTY,
        "TCSETS on the master",
    );
    check(
        tty::take_session(master()) == ENOTTY,
        "TIOCSCTTY on the master",
    );
    check(
        tty::set_foreground(master(), me) == ENOTTY,
        "TIOCSPGRP on the master",
    );
    let key = b"x".as_ptr() as u64;
    let r = tty::control(slave(), 0x5412, key);
    check(
        r == ENOTTY && stream_read(slave(), &mut b, 0) == ETIMEDOUT,
        "TIOCSTI",
    );
    let Ok((r, _)) = pipe() else {
        check(false, "no pipe");
        exit(1)
    };
    check(tty::settings(r) == Err(ENOTTY), "a pipe is no terminal");
    check(tty::settings(63) == Err(-9), "no handle is no terminal");
    let r = tty::control(slave(), tty::TCGETS, 8);
    check(r == -14, "TCGETS to a bad address");
    change(|s| (s.input, s.output) = (iflag::IXON, oflag::OPOST));
    exit(OK)
}

fn limit_of_a_job() -> ! {
    for h in 0..64 {
        cap_close(h);
    }
    static MADE: [AtomicU64; 32] = [const { AtomicU64::new(NO_CAP) }; 32];
    let mut free = MADE.chunks_exact(2);
    let refused = loop {
        match (tty::open(80, 24), free.next()) {
            (Ok((m, s)), Some(place)) => {
                place[0].store(m, SeqCst);
                place[1].store(s, SeqCst);
            }
            (Ok(_), None) => check(false, "more than 16 terminals"),
            (Err(e), _) => break e,
        }
    };
    let full = MADE.iter().all(|h| h.load(SeqCst) != NO_CAP);
    check(full && refused == EMFILE, "not 16 terminals");
    // the job is what counts, not the process; and a terminal that is gone makes room
    let pid = child(|| {
        for h in &MADE {
            cap_close(h.load(SeqCst));
        }
        check(
            tty::open(80, 24) == Err(EMFILE),
            "a child has its own limit",
        );
        exit(OK)
    });
    expect(pid, 0, ChildEvent::Ended(OK as i64), "a child");
    cap_close(MADE[0].load(SeqCst));
    check(tty::open(80, 24) == Err(EMFILE), "half a terminal is one");
    cap_close(MADE[1].load(SeqCst));
    check(tty::open(80, 24).is_ok(), "no room after one was closed");
    exit(OK)
}

/// 64 for all jobs of users together. The handles of these processes go with them.
fn limit_of_all() {
    for i in 1..8 {
        word(i).store(0, SeqCst);
    }
    let hoard = || {
        let mut made = 0;
        while tty::open(80, 24).is_ok() {
            made += 1;
        }
        let r = tty::open(80, 24).err().unwrap_or(0);
        word(2).fetch_add(made, SeqCst);
        word(3).store(r.unsigned_abs(), SeqCst);
        word(1).fetch_add(1, SeqCst);
        naps()
    };
    let mut pids = [0; 5];
    for (i, pid) in pids.iter_mut().enumerate() {
        *pid = child(hoard);
        passes(word(1), i as u64, "a job does not run");
    }
    check(word(2).load(SeqCst) == 64, "not 64 terminals");
    check(word(3).load(SeqCst) == ENOMEM.unsigned_abs(), "not ENOMEM");
    // a system process is not refused
    let Ok((m, s)) = tty::open(80, 24) else {
        check(false, "a system process is refused");
        exit(1)
    };
    // but it takes no terminal, first process of a session though it is: no key signals a service
    check(getsid(0) == getpid() as i64, "not the first of a session");
    check(tty::take_session(s) == EPERM, "a system process took one");
    cap_close(m);
    cap_close(s);
    for pid in pids {
        check(kill_job(pid) > 0, "cannot end a job with terminals");
        expect(pid, 0, ChildEvent::Ended(137), "a job with terminals");
        end_job(pid);
    }
}
