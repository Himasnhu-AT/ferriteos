//! Writes what the kernel refused to the audit log, one line for each record (SANDBOXING.md 6.11).
//!
//! Handle 0 is a file-service session that can do nothing but add to the end of files in the log's
//! directory, up to a size that the file service sets. Whatever happens to the log, the records are
//! fetched: a log or a disk that is full, or one that refuses writes, costs lines, which is counted and
//! said, but the kernel never waits for this program.
#![no_std]
#![no_main]

use audit::{Event, LOG_NAME, Line};
use core::fmt::Write;
use fsproto::wire::{O_APPEND, O_WRITE, status_msg};
use userland::fs::{Fs, FsError};
use userland::*;

/// Records fetched at once.
const BATCH: usize = 32;

/// Lines that are written with one request. A batch of the longest lines fits.
struct Text {
    b: [u8; Text::SIZE],
    n: usize,
}

impl Text {
    const SIZE: usize = 12 * 1024;
}

impl Write for Text {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.n + s.len();
        let to = self.b.get_mut(self.n..end).ok_or(core::fmt::Error)?;
        to.copy_from_slice(s.as_bytes());
        self.n = end;
        Ok(())
    }
}

fn append(fs: &Fs, text: &[u8]) -> Result<(), FsError> {
    let log = fs.open(LOG_NAME, O_WRITE | O_APPEND)?;
    let mut done = 0;
    while done < text.len() {
        match log.write(0, &text[done..])? {
            0 => return Err(FsError(fsproto::wire::ENOSPC)),
            n => done += n,
        }
    }
    log.close()
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start() -> ! {
    let fs = Fs::connect(0).unwrap_or_else(|FsError(e)| {
        uprintln!(
            "auditd: cannot connect to the file service: {}",
            status_msg(e)
        );
        exit(1)
    });
    // refusals the log does not have, since the last that it has
    let mut unwritten = 0;
    loop {
        let mut raw = [0u8; BATCH * Event::SIZE];
        let (n, lost) = audit_take(&mut raw, FOREVER);
        if n < 0 {
            uprintln!("auditd: cannot fetch records ({n})");
            exit(1)
        }
        let started_at = clock_secs().saturating_sub(uptime_ms() / 1000);
        let mut text = Text {
            b: [0; Text::SIZE],
            n: 0,
        };
        let mut refusals = 0;
        let mut fits = Ok(());
        if lost + unwritten != 0 {
            fits = writeln!(text, "missing lost={lost} unwritten={unwritten}");
        }
        for raw in raw.chunks_exact(Event::SIZE).take(n as usize) {
            fits = fits.and(match Event::decode(raw) {
                Some(event) => {
                    refusals += event.refusals();
                    writeln!(
                        text,
                        "{}",
                        Line {
                            event: &event,
                            started_at
                        }
                    )
                }
                None => writeln!(text, "missing: a record that is none"),
            });
        }
        if fits.is_err() {
            uprintln!("auditd: a batch is longer than its buffer");
            exit(1)
        }
        match append(&fs, &text.b[..text.n]) {
            Ok(()) => unwritten = 0,
            Err(FsError(e)) => {
                if unwritten == 0 {
                    uprintln!("auditd: cannot write {}: {}", audit::LOG, status_msg(e));
                }
                unwritten += lost + refusals;
            }
        }
    }
}
