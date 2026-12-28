//! Terminals: a pair of handles whose bytes are moved with [crate::stream_read] and
//! [crate::stream_write]. The functions return 0 or more, or a negative error.
use crate::{SYS_TTY_CONTROL, SYS_TTY_OPEN, syscall, syscall2};
pub use termios::{Keys, RESET, Termios, Winsize, cc, iflag, lflag, oflag};

pub const TCGETS: u64 = 0x5401;
pub const TCSETS: u64 = 0x5402;
pub const TCSETSW: u64 = 0x5403;
pub const TCSETSF: u64 = 0x5404;
pub const TCFLSH: u64 = 0x540b;
pub const TIOCSCTTY: u64 = 0x540e;
pub const TIOCGPGRP: u64 = 0x540f;
pub const TIOCSPGRP: u64 = 0x5410;
pub const TIOCGWINSZ: u64 = 0x5413;
pub const TIOCSWINSZ: u64 = 0x5414;
pub const TIOCNOTTY: u64 = 0x5422;
pub const TIOCGSID: u64 = 0x5429;

/// When [set] takes effect.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum When {
    Now,
    /// When all output was read by the master.
    Drained,
    /// The same, and what was typed before is thrown away.
    Flushed,
}

/// A new terminal: (master, slave), or the negative error.
pub fn open(columns: u16, rows: u16) -> Result<(u64, u64), i64> {
    let (master, slave) = syscall2(SYS_TTY_OPEN, columns.into(), rows.into(), 0);
    if master < 0 {
        Err(master)
    } else {
        Ok((master as u64, slave as u64))
    }
}

/// A terminal for a session whose keyboard and screen this process has: like [open], but with ends of
/// lines as the programs write them. The console and the desktop's window begin a new line at an LF.
pub fn open_session(columns: u16, rows: u16) -> Result<(u64, u64), i64> {
    let (master, slave) = open(columns, rows)?;
    let done = settings(slave).and_then(|mut s| {
        s.output &= !oflag::ONLCR;
        match set(slave, &s, When::Now) {
            0 => Ok((master, slave)),
            e => Err(e),
        }
    });
    if done.is_err() {
        crate::cap_close(master);
        crate::cap_close(slave);
    }
    done
}

/// Any request, with a number or the address of what is read or written as its argument.
pub fn control(h: u64, request: u64, arg: u64) -> i64 {
    syscall(SYS_TTY_CONTROL, h, request, arg)
}

fn get<const N: usize>(h: u64, request: u64) -> Result<[u8; N], i64> {
    let mut b = [0u8; N];
    match control(h, request, b.as_mut_ptr() as u64) {
        0 => Ok(b),
        e => Err(e),
    }
}

fn put(h: u64, request: u64, b: &[u8]) -> i64 {
    control(h, request, b.as_ptr() as u64)
}

pub fn settings(h: u64) -> Result<Termios, i64> {
    get(h, TCGETS).map(|b| Termios::decode(&b))
}

pub fn set(h: u64, settings: &Termios, when: When) -> i64 {
    let request = match when {
        When::Now => TCSETS,
        When::Drained => TCSETSW,
        When::Flushed => TCSETSF,
    };
    put(h, request, &settings.encode())
}

/// Throws away what waits: 0 = typed input, 1 = output, 2 = both.
pub fn flush(h: u64, what: u64) -> i64 {
    control(h, TCFLSH, what)
}

pub fn size(h: u64) -> Result<Winsize, i64> {
    get(h, TIOCGWINSZ).map(|b| Winsize::decode(&b))
}

pub fn set_size(h: u64, size: Winsize) -> i64 {
    put(h, TIOCSWINSZ, &size.encode())
}

/// Makes it the terminal of the session whose first process calls this.
pub fn take_session(h: u64) -> i64 {
    control(h, TIOCSCTTY, 0)
}

pub fn leave_session(h: u64) -> i64 {
    control(h, TIOCNOTTY, 0)
}

fn id(h: u64, request: u64) -> i64 {
    match get(h, request) {
        Ok(b) => u32::from_le_bytes(b).into(),
        Err(e) => e,
    }
}

/// The group in the foreground.
pub fn foreground(h: u64) -> i64 {
    id(h, TIOCGPGRP)
}

pub fn set_foreground(h: u64, group: i64) -> i64 {
    match u32::try_from(group) {
        Ok(g) => put(h, TIOCSPGRP, &g.to_le_bytes()),
        Err(_) => crate::errno::EINVAL,
    }
}

/// The session whose terminal it is.
pub fn session(h: u64) -> i64 {
    id(h, TIOCGSID)
}
