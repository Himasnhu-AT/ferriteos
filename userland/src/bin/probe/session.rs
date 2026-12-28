//! Programs that the boot test starts with `run` in a session, on the serial console and in the
//! desktop's Terminal.
use userland::tty::{self, Termios, When, lflag};
use userland::*;

use super::authority::HELD;

const EPERM: i64 = -1;
const ENOTTY: i64 = -25;
/// What puts a byte into the input of a terminal on Linux.
const TIOCSTI: u64 = 0x5412;

fn check(ok: bool, why: &str) {
    if !ok {
        uprintln!("sandbox-probe: FAILED: session: {why}");
        exit(1)
    }
}

/// What a program finds in its handles, and that it cannot do more with them than it should. It leaves
/// the terminal as no program should.
pub fn terminal() -> ! {
    if !stdio::attach() {
        exit(2)
    }
    let set = tty::settings(stdio::STDOUT);
    let cooked = lflag::ISIG | lflag::ICANON | lflag::ECHO;
    check(
        matches!(set, Ok(s) if s.local & cooked == cooked),
        "the terminal does not edit lines",
    );
    let set = set.unwrap_or_default();
    check(
        tty::settings(stdio::STDIN) == Ok(set) && tty::settings(stdio::STDERR) == Ok(set),
        "input, output and errors are not one terminal",
    );
    check(
        matches!(tty::size(stdio::STDOUT), Ok(s) if s.rows > 0 && s.columns > 0),
        "the terminal has no size",
    );
    check(
        tty::session(stdio::STDOUT) == getsid(0) && getsid(0) != getpid() as i64,
        "it is not the terminal of the session",
    );
    // the shell gives the terminal to a job once it has started it
    let t0 = uptime_ms();
    while tty::foreground(stdio::STDOUT) != getpgid(0) {
        check(
            uptime_ms() < t0 + 20_000,
            "the program is not in the foreground",
        );
        sleep_ms(5);
    }
    check(
        getpgid(0) == getpid() as i64,
        "the program is not a job of its own",
    );
    children();
    check(
        tty::control(stdio::STDOUT, TIOCSTI, b"x".as_ptr() as u64) == ENOTTY,
        "a program can type",
    );
    check(
        tty::take_session(stdio::STDOUT) == EPERM,
        "a program can take the terminal from its shell",
    );
    check(
        write(1, b"") == EPERM && console_cap(true) == EPERM && console_cap(false) == EPERM,
        "the console was passed on",
    );
    // input can only be read, output only be written
    let mut b = [0];
    check(
        stream_write(stdio::STDIN, b"x", 0) == EPERM
            && stream_read(stdio::STDOUT, &mut b, 0) == EPERM,
        "a stream goes both ways",
    );
    let silent = Termios {
        local: 0,
        input: 0,
        output: 0,
        ..set
    };
    check(
        tty::set(stdio::STDOUT, &silent, When::Now) == EPERM
            && tty::set_foreground(stdio::STDERR, getpgid(0)) == EPERM
            && tty::flush(stdio::STDERR, 0) == EPERM,
        "output is enough to change the terminal",
    );
    check(
        tty::set(stdio::STDIN, &silent, When::Drained) == 0,
        "cannot change the settings",
    );
    if let Ok(s) = tty::size(stdio::STDOUT) {
        uprintln!(
            "sandbox-probe: the terminal of a session OK, {} by {}",
            s.columns,
            s.rows
        );
    }
    // not 0: the boot test of the login waits for a number of programs that end with it
    exit(HELD)
}

/// A program that a shell started can do with its own children what the shell does with it.
fn children() {
    let child = fork();
    if child == 0 {
        loop {
            sleep_ms(1000);
        }
    }
    check(child > 0, "a program cannot start a child");
    check(
        setpgid(child, child) == 0 && getpgid(child) == child,
        "a program cannot give its child a group",
    );
    for (sig, flags, event) in [
        (SIGTSTP, WUNTRACED, ChildEvent::Stopped(SIGTSTP)),
        (SIGCONT, WCONTINUED, ChildEvent::Continued),
        (SIGINT, 0, ChildEvent::Ended(128 + SIGINT as i64)),
    ] {
        check(
            kill_group(child, sig) >= 0 && wait_for(child, flags, 20_000) == Ok((child, event)),
            "a program has no hold on the group of its child",
        );
    }
}

/// Prints without end.
pub fn flood() -> ! {
    stdio::attach();
    loop {
        print("flood flood flood flood flood flood flood flood\n");
    }
}

/// Never reads what is typed.
pub fn deaf() -> ! {
    stdio::attach();
    uprintln!("sandbox-probe: does not listen");
    loop {
        sleep_ms(1000);
    }
}

/// Gives the terminal to its shell while that waits for it, as if it had been lost, and then reads. The
/// shell must give it back.
pub fn gives_away() -> ! {
    if !stdio::attach() {
        exit(2)
    }
    let t0 = uptime_ms();
    while tty::foreground(stdio::STDIN) != getpgid(0) {
        check(
            uptime_ms() < t0 + 20_000,
            "the program is not in the foreground",
        );
        sleep_ms(5);
    }
    let shell = getpgid(getsid(0));
    check(
        shell > 0 && tty::set_foreground(stdio::STDIN, shell) == 0,
        "the terminal cannot be given away",
    );
    uprintln!("sandbox-probe: the terminal is with the shell");
    let mut line = [0; 32];
    let n = stream_read(stdio::STDIN, &mut line, 60_000);
    check(
        n > 0 && line[..n as usize] == *b"for the program\n",
        "the terminal did not come back",
    );
    check(
        tty::foreground(stdio::STDIN) == getpgid(0),
        "it reads from the background",
    );
    exit(HELD)
}
