//! What the kernel says on the console about programs, where a program has a hand in it.
//!
//! The console is where people sign in, so a program without console output must not be able to have
//! the kernel write for it. A line of the kernel can name a program, and the name of a program from
//! memory is whatever its starter says: [Shown] prints it. And a program can bring such lines about at
//! will, by asking for what it will be refused: [Reports] says how often a job is worth a line.
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

/// Most bytes of a name that are printed, escapes included; what is cut off is replaced by `...`.
pub const NAME_SHOWN: usize = 64;

/// A name that came from a program, as the kernel prints it: one word of at most [NAME_SHOWN] printable
/// ASCII characters. Every other byte is written `\xNN`, and so are the space (a name cannot be padded
/// until it begins a new row of the terminal), the colon (it ends a prompt; the kernel puts none behind a
/// name either) and the backslash (an escape is always the kernel's).
pub struct Shown<'a>(pub &'a str);

impl fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut room = NAME_SHOWN;
        for b in self.0.bytes() {
            let plain = b.is_ascii_graphic() && b != b':' && b != b'\\';
            let width = if plain { 1 } else { 4 };
            if width > room {
                return f.write_str("...");
            }
            room -= width;
            if plain {
                fmt::Write::write_char(f, b as char)?;
            } else {
                write!(f, "\\x{b:02x}")?;
            }
        }
        Ok(())
    }
}

/// Lines one job may have at once.
pub const REPORTS_AT_ONCE: u64 = 16;
/// A job that has used them up gets another one after this long.
pub const REPORT_EVERY_MS: u64 = 1000;

/// How much one job has had the kernel print. The processes of an unprivileged job cannot start a job
/// of their own, so starting more of them does not help.
#[derive(Debug, Default)]
pub struct Reports {
    /// When the lines printed so far are paid for, at one per [REPORT_EVERY_MS].
    paid_ms: AtomicU64,
    /// Lines that were not printed since the last one that was.
    unsaid: AtomicU64,
}

impl Reports {
    pub const fn new() -> Reports {
        Reports {
            paid_ms: AtomicU64::new(0),
            unsaid: AtomicU64::new(0),
        }
    }

    /// May a line about this job be printed at `now_ms` (time since the start of the machine)? Then the
    /// result is how many before it were not. Exact also when several CPUs ask at once.
    pub fn admit(&self, now_ms: u64) -> Option<u64> {
        let paid = |paid: u64| {
            let next = paid.max(now_ms).saturating_add(REPORT_EVERY_MS);
            (next - now_ms <= REPORTS_AT_ONCE * REPORT_EVERY_MS).then_some(next)
        };
        match self
            .paid_ms
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, paid)
        {
            Ok(_) => Some(self.unsaid.swap(0, Ordering::Relaxed)),
            Err(_) => {
                self.unsaid.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }
}
